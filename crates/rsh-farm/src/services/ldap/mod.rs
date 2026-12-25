//! LDAP, LDAPS (implicit TLS), StartTLS and CLDAP over the `rsh-proto-ldap` engine.
//!
//! The directory surface of a decoy comes from the service descriptor
//! `descriptor("ldap", <profile name>)` ([`descriptor::LdapDescriptor`]) and the documents it
//! names: engine persona, directory and enumeration-shape table, with `{{fact}}` placeholders
//! filled from the decoy's facts. Binds are decided by the decoy persona's accounts through
//! [`auth::LdapAuth`]; NTLM and SPNEGO binds go through the catalogue's NTLM persona. Every
//! search, bind, write and anomaly becomes a typed event ([`telemetry`]). CLDAP is answered
//! sans-IO within the node's amplification ratio ([`cldap`]). Referral and continuation URLs
//! are text returned to the client: the service never connects anywhere.
//!
//! Surface protocols: `ldap` over TCP (StartTLS when the persona offers it), `ldaps` over TCP
//! (TLS from the first byte), `ldap` or `cldap` over UDP (CLDAP).

pub mod auth;
pub mod cldap;
pub mod descriptor;
pub mod telemetry;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, TlsUpgrader, TokenExchangeFactory, Transport};
use rsh_proto_ldap::persona::{ExtendedKind, OtherAuthRole, SaslBehaviour, WriteMode};
use rsh_proto_ldap::{
    CldapResponder, DirectoryDescriptor, DirectoryStore, EnumerationShapes, LdapEvent, LdapHandler,
    LdapPersona, MemDirectory, WriteOverlay,
};

use crate::catalog::world::DecoyWorld;
use crate::catalog::world::directory as world_directory;
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::descriptor::load_text as load;
use crate::shared::facts::{
    load_with_facts, resolve_text_facts as resolve_facts, substitute_braces as substitute,
};
use crate::shared::honeytokens::TokenPlace;
use crate::shared::pump::{BridgeLimits, EventPump};
use crate::shared::text::label_any as label;
use crate::shared::tls::{ServiceTls as DirTls, StartTls, implicit_handshake, resolve_tls};
use auth::LdapAuth;

/// Name of the directory services' event queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "directory-bridge";
use descriptor::{DIRECTORY_KIND, KIND, LdapDescriptor, PERSONA_KIND, SHAPES_KIND};
use telemetry::Telemetry;

/// Engine name.
pub const ENGINE: &str = "ldap";

/// The LDAP service.
#[derive(Debug, Default)]
pub struct LdapService;

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(LdapService)
}

/// How a surface is served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// LDAP over TCP, StartTLS when offered.
    Plain,
    /// LDAPS: TLS from the first byte.
    Implicit,
    /// CLDAP over UDP.
    Cldap,
}

fn mode(protocol: &str, transport: Transport) -> Result<Mode, String> {
    match (protocol.to_ascii_lowercase().as_str(), transport) {
        ("ldap", Transport::Tcp) => Ok(Mode::Plain),
        ("ldaps", Transport::Tcp) => Ok(Mode::Implicit),
        ("ldap" | "cldap", Transport::Udp) => Ok(Mode::Cldap),
        (p, t) => Err(format!("ldap: protocol {p} is not served over {t:?}")),
    }
}

impl Service for LdapService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["ldap", "ldaps", "cldap"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp, Transport::Udp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        build(ctx)
    }
}

/// Everything both instance kinds need.
struct Built {
    profile: String,
    warnings: Vec<String>,
    descriptor: LdapDescriptor,
    persona: Arc<LdapPersona>,
    directory: Arc<dyn DirectoryStore>,
    auth: Arc<LdapAuth>,
    telemetry: Arc<Telemetry>,
}

fn offers_start_tls(p: &LdapPersona) -> bool {
    p.extended
        .iter()
        .any(|e| matches!(e.kind, ExtendedKind::StartTls))
}

fn offers_exchange(p: &LdapPersona) -> bool {
    p.sasl
        .mechanisms
        .iter()
        .any(|m| matches!(m.behaviour, SaslBehaviour::Exchange { .. }))
        || p.sasl
            .other_auth
            .iter()
            .any(|o| matches!(o.role, OtherAuthRole::Negotiate { .. }))
}

/// Warns when no naming context is the decoy's DNS domain.
fn check_naming_contexts(
    ctx: &DecoyContext<'_>,
    directory: &dyn DirectoryStore,
    warnings: &mut Vec<String>,
) {
    let Some(domain) = ctx.persona.persona.host.dns_domain.as_deref() else {
        return;
    };
    let expected = domain
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| format!("dc={}", l.to_lowercase()))
        .collect::<Vec<_>>()
        .join(",");
    if !directory
        .naming_contexts()
        .iter()
        .any(|nc| nc.eq_ignore_ascii_case(&expected))
    {
        warnings.push(format!(
            "no naming context of the directory is the decoy's DNS domain {domain} ({expected})"
        ));
    }
}

fn prepare(ctx: &DecoyContext<'_>) -> Result<Built, String> {
    let mut warnings = Vec::new();
    let name = ctx.binding.profile.name();
    let text =
        load(ctx, KIND, name).map_err(|e| format!("the ldap service needs a descriptor: {e}"))?;
    let descriptor = LdapDescriptor::parse(&text).map_err(|e| format!("{KIND}/{name}: {e}"))?;
    let facts =
        resolve_facts(ctx, KIND, &descriptor.facts).map_err(|e| format!("{KIND}/{name}: {e}"))?;
    let port = ctx.surface.port;

    let persona_name = descriptor.persona_for(port);
    let persona_text = load_with_facts(ctx, PERSONA_KIND, persona_name, &facts)?;
    let persona = LdapPersona::from_yaml(&persona_text)
        .map_err(|e| format!("{PERSONA_KIND}/{persona_name}: {e}"))?;

    let directory_name = descriptor.directory_for(port);
    let directory_text = load_with_facts(ctx, DIRECTORY_KIND, directory_name, &facts)?;
    let in_directory = |e: String| format!("{DIRECTORY_KIND}/{directory_name}: {e}");
    let mut password_tokens = BTreeMap::new();
    let store = match &descriptor.world {
        None => MemDirectory::from_yaml(&directory_text),
        Some(spec) => {
            let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)
                .map_err(|e| format!("{KIND}/{name}: {e}"))?;
            let mut own: DirectoryDescriptor =
                serde_yaml_ng::with::singleton_map_recursive::deserialize(
                    serde_yaml_ng::Deserializer::from_str(&directory_text),
                )
                .map_err(|e: serde_yaml_ng::Error| in_directory(e.to_string()))?;
            world_directory::merge(&view, spec, &mut own)
                .map_err(|e| format!("{KIND}/{name}: world: {e}"))?;
            password_tokens = view.password_tokens();
            MemDirectory::from_descriptor(&own)
        }
    };
    let directory: Arc<dyn DirectoryStore> =
        Arc::new(store.map_err(|e| in_directory(e.to_string()))?);
    check_naming_contexts(ctx, directory.as_ref(), &mut warnings);

    let mut domains = BTreeMap::new();
    for (k, v) in &descriptor.accounts.domains {
        let what = format!("{KIND}/{name} accounts.domains");
        domains.insert(substitute(&what, k, &facts)?, substitute(&what, v, &facts)?);
    }
    let mut names = BTreeMap::new();
    for (k, v) in &descriptor.accounts.names {
        let what = format!("{KIND}/{name} accounts.names");
        names.insert(substitute(&what, k, &facts)?, substitute(&what, v, &facts)?);
    }
    if let Some(attr) = &descriptor.accounts.dn_attribute
        && !directory.schema().is_known(attr)
    {
        warnings.push(format!(
            "accounts.dn_attribute {attr} is not in the directory schema"
        ));
    }
    let auth = Arc::new(LdapAuth::new(
        ctx.auth.clone(),
        directory.clone(),
        descriptor.accounts.dn_attribute.clone(),
        &names,
        &domains,
    ));
    let telemetry = Arc::new(Telemetry {
        auth: auth.clone(),
        directory: directory.clone(),
        place: TokenPlace {
            decoy: ctx.decoy.id.to_string(),
            profile: ctx.binding.profile.to_string(),
        },
        honeytokens: ctx.shared.honeytokens.clone(),
        basis: descriptor.basis.basis(),
        account_tokens: password_tokens
            .into_iter()
            .chain(
                descriptor
                    .accounts
                    .tokens
                    .iter()
                    .map(|(k, v)| (k.to_lowercase(), v.clone())),
            )
            .collect(),
    });
    Ok(Built {
        profile: ctx.binding.profile.to_string(),
        warnings,
        descriptor,
        persona: Arc::new(persona),
        directory,
        auth,
        telemetry,
    })
}

fn build(ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
    let mode = mode(&ctx.surface.protocol, ctx.surface.transport)?;
    let b = prepare(ctx)?;
    match mode {
        Mode::Cldap => build_cldap(ctx, b),
        Mode::Plain | Mode::Implicit => build_stream(ctx, b, mode == Mode::Implicit),
    }
}

fn build_cldap(ctx: &DecoyContext<'_>, b: Built) -> Result<Arc<dyn ServiceInstance>, String> {
    let mut warnings = b.warnings;
    let ratio = ctx.shared.config.limits.datagram.amplification_ratio;
    if let Some(policy) = &b.persona.cldap
        && f64::from(policy.max_amplification) > ratio
    {
        warnings.push(format!(
            "persona cldap.max_amplification {} exceeds the node's amplification ratio {ratio}: larger answers are not sent",
            policy.max_amplification
        ));
    }
    let responder = CldapResponder::new(b.persona.clone(), b.directory.clone())
        .map_err(|e| format!("{PERSONA_KIND}/{}: {e}", b.persona.name))?;
    Ok(Arc::new(cldap::CldapInstance::new(
        b.profile,
        warnings,
        responder,
        b.telemetry,
        b.descriptor.node.events.clone(),
        ratio,
        ctx.shared.env.monotonic(),
    )))
}

fn build_stream(
    ctx: &DecoyContext<'_>,
    b: Built,
    implicit: bool,
) -> Result<Arc<dyn ServiceInstance>, String> {
    let mut warnings = b.warnings;
    let port = ctx.surface.port;
    let tls = resolve_tls(ctx, b.descriptor.tls_for(port), &mut warnings)?;
    if implicit && tls.is_none() {
        return Err(
            "an ldaps surface needs TLS: a surface tls block or the descriptor's tls".into(),
        );
    }
    if !implicit && offers_start_tls(&b.persona) && tls.is_none() {
        return Err(format!(
            "persona {} offers StartTLS: name a TLS persona (surface tls block or descriptor tls)",
            b.persona.name
        ));
    }
    let tokens: Option<Arc<dyn TokenExchangeFactory>> = match &b.descriptor.ntlm_persona {
        Some(name) => {
            if !offers_exchange(&b.persona) {
                warnings.push(format!(
                    "NTLM persona {name} is named but persona {} offers no token exchange",
                    b.persona.name
                ));
            }
            let persona = ctx.catalog.ntlm_persona(name).map_err(|e| e.to_string())?;
            let mut f = rsh_proto_ntlm::NtlmFactory::new(
                persona,
                b.auth.clone() as Arc<dyn AuthPolicy>,
                ctx.shared.env.clone(),
            )
            .map_err(|e| format!("NTLM persona {name}: {e}"))?;
            // NTLMv2 channel bindings of binds over LDAPS or after StartTLS are checked
            // against the certificate the connection was served.
            if let Some(bindings) = crate::shared::credentials::tls_bindings(tls.as_deref()) {
                f = f.with_channel_bindings(bindings);
            }
            Some(Arc::new(f))
        }
        None if offers_exchange(&b.persona) => {
            return Err(format!(
                "persona {} offers NTLM or SPNEGO binds: name an ntlm_persona in the descriptor",
                b.persona.name
            ));
        }
        None => None,
    };
    let shapes = match &b.descriptor.shapes {
        Some(n) => EnumerationShapes::from_yaml(&load(ctx, SHAPES_KIND, n)?)
            .map_err(|e| format!("{SHAPES_KIND}/{n}: {e}"))?,
        None => EnumerationShapes::heuristic_defaults().map_err(|e| e.to_string())?,
    };
    let overlay =
        matches!(b.persona.writes.mode, WriteMode::Overlay).then(|| Arc::new(WriteOverlay::new()));
    Ok(Arc::new(LdapInstance {
        profile: b.profile,
        warnings,
        persona: b.persona,
        directory: b.directory,
        auth: b.auth,
        tokens,
        tls,
        implicit,
        overlay,
        shapes: Arc::new(shapes),
        telemetry: b.telemetry,
        bridge: b.descriptor.bridge,
    }))
}

/// One LDAP or LDAPS surface of one decoy.
pub struct LdapInstance {
    profile: String,
    warnings: Vec<String>,
    persona: Arc<LdapPersona>,
    directory: Arc<dyn DirectoryStore>,
    auth: Arc<LdapAuth>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    tls: Option<Arc<DirTls>>,
    implicit: bool,
    overlay: Option<Arc<WriteOverlay>>,
    shapes: Arc<EnumerationShapes>,
    telemetry: Arc<Telemetry>,
    bridge: BridgeLimits,
}

impl std::fmt::Debug for LdapInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapInstance")
            .field("profile", &self.profile)
            .field("persona", &self.persona.name)
            .field("tls", &self.tls.is_some())
            .field("implicit", &self.implicit)
            .field("tokens", &self.tokens.is_some())
            .finish_non_exhaustive()
    }
}

/// The engine's view of one session.
struct SessionHandler {
    inst: Arc<LdapInstance>,
    pump: Arc<EventPump>,
    start_tls: Option<StartTls>,
    /// The actor (or the source address): a password written to the directory is the new one
    /// for them alone, whichever address they come back from.
    author: String,
}

impl LdapHandler for SessionHandler {
    fn event(&self, _conn: &rsh_base::ConnInfo, event: LdapEvent) {
        for e in self.inst.telemetry.events(self.pump.emitter(), &event) {
            self.pump.push(*e);
        }
    }

    fn directory(&self) -> &dyn DirectoryStore {
        self.inst.directory.as_ref()
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.inst.auth.as_ref()
    }

    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.inst.tokens.as_deref()
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.start_tls.as_ref().map(|s| s as &dyn TlsUpgrader)
    }

    fn overlay(&self) -> Option<&WriteOverlay> {
        self.inst.overlay.as_deref()
    }

    fn author(&self, _conn: &rsh_base::ConnInfo) -> String {
        self.author.clone()
    }

    fn shapes(&self) -> Option<&EnumerationShapes> {
        Some(self.inst.shapes.as_ref())
    }
}

impl LdapInstance {
    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (pump, task) = EventPump::start(&ctx, self.bridge.event_queue, EVENT_QUEUE);
        let (io, conn) = match (&self.tls, self.implicit) {
            (Some(tls), true) => match implicit_handshake(tls, io, &ctx, pump.as_ref()).await {
                Ok(v) => v,
                Err(end) => {
                    pump.finish(task).await;
                    return end;
                }
            },
            _ => (io, ctx.emitter.conn()),
        };
        let start_tls = match (&self.tls, self.implicit) {
            (Some(t), false) => Some(StartTls::new(t.clone(), ctx.clone(), pump.clone())),
            _ => None,
        };
        let handler = Arc::new(SessionHandler {
            inst: self.clone(),
            pump: pump.clone(),
            start_tls,
            author: ctx
                .actor
                .clone()
                .unwrap_or_else(|| ctx.conn.peer.ip().to_string()),
        });
        let result = tokio::select! {
            r = rsh_proto_ldap::serve_connection(
                io,
                conn,
                self.persona.clone(),
                handler.clone() as Arc<dyn LdapHandler>,
                ctx.env.clone(),
            ) => Some(r),
            () = ctx.cancel.cancelled() => None,
        };
        drop(handler);
        pump.finish(task).await;
        match result {
            None => SessionEnd {
                close_reason: "cancelled".into(),
                tls_upgraded: ctx.emitter.conn().tls.is_some() && !self.implicit,
            },
            Some(Ok(summary)) => SessionEnd {
                close_reason: if ctx.cancel.is_cancelled() {
                    "cancelled".into()
                } else {
                    label(&summary.end)
                },
                tls_upgraded: summary.tls && !self.implicit,
            },
            Some(Err(e)) => {
                tracing::warn!(error = %e, "LDAP persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

impl ServiceInstance for LdapInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.serve_session(io, ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_ldap_ldaps_and_cldap() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["ldap", "ldaps", "cldap"]);
        assert_eq!(s.transports(), &[Transport::Tcp, Transport::Udp]);
    }

    #[test]
    fn modes_follow_protocol_and_transport() {
        assert_eq!(mode("LDAP", Transport::Tcp), Ok(Mode::Plain));
        assert_eq!(mode("ldaps", Transport::Tcp), Ok(Mode::Implicit));
        assert_eq!(mode("ldap", Transport::Udp), Ok(Mode::Cldap));
        assert_eq!(mode("cldap", Transport::Udp), Ok(Mode::Cldap));
        assert!(mode("cldap", Transport::Tcp).is_err());
        assert!(mode("ldaps", Transport::Udp).is_err());
    }
}
