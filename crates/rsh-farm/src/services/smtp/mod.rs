//! SMTP, submission and SMTPS, backed by `rsh-proto-smtp`.
//!
//! One [`SmtpInstance`] per surface of a decoy version. Everything the client sees comes from
//! documents named by the service descriptor `descriptor("smtp", <profile name>)` (see
//! [`descriptor`] and `README.md` in this directory): the engine persona, the TLS persona and
//! certificate for STARTTLS and implicit TLS, the NTLM persona for AUTH NTLM/GSSAPI, and the
//! mail store local deliveries go to.
//!
//! * credentials go to the decoy's honey accounts ([`HoneyAuth`](crate::shared::auth::HoneyAuth)) and become
//!   `rshoney.credential` events;
//! * STARTTLS and implicit TLS go through the recorder (clear text recorded as a child
//!   stream) with handshake capture and the TLS event;
//! * every message is stored in the recording and reported (`rshoney.line` with ECS `email`,
//!   envelope, size and hashes, and `rshoney.file`); nothing is relayed: the engine never
//!   delivers, and local delivery only appends to the decoy's in-memory mail store;
//! * commands, anomalies and the client profile (greeting name, command order, capabilities
//!   used) become events; `ctx.cancel` makes the engine send its persona's shutdown reply.
//!
//! [`common`] also holds the building blocks of the IMAP and POP3 services.

pub mod descriptor;
mod session;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, TokenExchangeFactory, Transport};
use rsh_proto_smtp::{MechanismKind, SmtpHandler, SmtpPersona};

use self::descriptor::{PERSONA_KIND, SmtpDescriptor};
use self::session::{Delivery, SmtpSession};
use crate::catalog::world::{DecoyWorld, mail};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::mail::{
    BridgeLimits, EVENT_QUEUE, EventPump, StartTls, SurfaceTls, any_account_for, check_hostname,
    close_reason, implicit_handshake, load_descriptor, ntlm_factory, resolve_tls,
};

/// Engine name in events and metrics.
pub const ENGINE: &str = "smtp";
/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "smtp";
/// Protocols served with TLS from the first byte.
const IMPLICIT_TLS: &[&str] = &["smtps"];

/// The SMTP service.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmtpService;

impl Service for SmtpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["smtp", "submission", "smtps"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        SmtpInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(SmtpService)
}

/// One built SMTP surface.
pub struct SmtpInstance {
    profile: String,
    persona: Arc<SmtpPersona>,
    tls: SurfaceTls,
    pub(crate) ntlm: Option<Arc<dyn TokenExchangeFactory>>,
    pub(crate) auth: Arc<HoneyAuth>,
    pub(crate) delivery: Option<Arc<Delivery>>,
    bridge: BridgeLimits,
    warnings: Vec<String>,
}

impl std::fmt::Debug for SmtpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.tls.is_some())
            .field("implicit_tls", &self.tls.implicit)
            .field("ntlm", &self.ntlm.is_some())
            .field("delivery", &self.delivery.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether a keyword line advertises `keyword` (its first word).
fn advertises(lines: &[rsh_proto_smtp::Template], keyword: &str) -> bool {
    lines.iter().any(|t| {
        t.source()
            .split_whitespace()
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case(keyword))
    })
}

/// Makes the mailboxes of the decoy's world local recipients of `persona`; returns the
/// addresses its accounts read.
fn add_world(
    ctx: &DecoyContext<'_>,
    persona: &mut SmtpPersona,
    roots: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)?;
    let found = mail::recipients(&view, roots)?;
    let recipients = &mut persona.recipients;
    for domain in &found.domains {
        if !recipients
            .domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
        {
            recipients.domains.push(domain.clone());
        }
    }
    if let Some(users) = &mut recipients.users {
        for local in &found.local_parts {
            if !users.iter().any(|u| u.eq_ignore_ascii_case(local)) {
                users.push(local.clone());
            }
        }
    }
    Ok(found.addresses)
}

impl SmtpInstance {
    /// Builds the instance for one surface.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let desc: SmtpDescriptor = load_descriptor(ctx, DESCRIPTOR_KIND, profile)?;
        let over = desc
            .by_protocol
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(&ctx.surface.protocol))
            .map(|(_, o)| o);
        let persona_name = over
            .and_then(|o| o.persona.as_deref())
            .unwrap_or(&desc.persona);
        let mut persona: SmtpPersona = load_descriptor(ctx, PERSONA_KIND, persona_name)?;
        let mut world_addresses = BTreeMap::new();
        if let Some(world) = &desc.world {
            world_addresses = add_world(ctx, &mut persona, &world.roots)
                .map_err(|e| format!("SMTP descriptor {profile}: world: {e}"))?;
        }
        persona
            .validate()
            .map_err(|e| format!("SMTP persona {persona_name}: {e}"))?;
        let tls = resolve_tls(
            ctx,
            IMPLICIT_TLS,
            over.and_then(|o| o.tls.as_ref()),
            desc.tls.as_ref(),
            &mut warnings,
        )?;
        let k = &persona.ehlo.keywords;
        let starttls = advertises(&k.plain, "STARTTLS")
            || k.plain_authenticated
                .as_deref()
                .is_some_and(|l| advertises(l, "STARTTLS"));
        if starttls && tls.tls.is_none() {
            return Err(format!(
                "SMTP persona {persona_name} advertises STARTTLS but neither the surface nor the service descriptor names TLS"
            ));
        }
        if tls.implicit && starttls {
            warnings.push(format!(
                "SMTP persona {persona_name} advertises STARTTLS in clear text but serves an implicit-TLS surface"
            ));
        }
        let offered: Vec<String> = persona
            .auth
            .mechanisms
            .iter()
            .filter(|(_, m)| matches!(m, MechanismKind::TokenExchange { .. }))
            .map(|(n, _)| n.clone())
            .collect();
        let auth = Arc::new(ctx.auth.clone());
        let ntlm = ntlm_factory(
            ctx,
            desc.ntlm_persona.as_deref(),
            &offered,
            auth.clone(),
            tls.tls.as_deref(),
            &mut warnings,
        )?;
        if !persona.auth.mechanisms.is_empty() && !any_account_for(ctx, rsh_proto_smtp::SERVICE) {
            warnings.push("no persona account accepts smtp: every AUTH fails".into());
        }
        check_hostname(ctx, "SMTP", &persona.identity.hostname, &mut warnings);
        let delivery = match &desc.delivery {
            Some(d) => {
                let (store, readers) = crate::services::imap::mailbox::delivery_store(
                    ctx,
                    &d.store,
                    &d.store_limits,
                    &mut warnings,
                )?;
                let mut cfg = d.clone();
                for (address, principal) in world_addresses {
                    if !cfg
                        .addresses
                        .keys()
                        .any(|a| a.eq_ignore_ascii_case(&address))
                    {
                        cfg.addresses.insert(address, principal);
                    }
                }
                for (address, principal) in &cfg.addresses {
                    if !readers.contains(principal) {
                        warnings.push(format!(
                            "delivery address {address} maps to principal {principal}, whom no \
                             seeded mailbox or IMAP/POP3 account serves"
                        ));
                    }
                }
                Some(Arc::new(Delivery {
                    store,
                    readers,
                    cfg,
                }))
            }
            None => None,
        };
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            tls,
            ntlm,
            auth,
            delivery,
            bridge: desc.bridge,
            warnings,
        })
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (pump, task) = EventPump::start(&ctx, self.bridge.event_queue, EVENT_QUEUE);
        let (io, conn) = match (&self.tls.tls, self.tls.implicit) {
            (Some(tls), true) => match implicit_handshake(tls, io, &ctx, pump.as_ref()).await {
                Ok(v) => v,
                Err(end) => {
                    pump.finish(task).await;
                    return end;
                }
            },
            _ => (io, ctx.emitter.conn()),
        };
        let upgrader = match (&self.tls.tls, self.tls.implicit) {
            (Some(t), false) => Some(StartTls::new(t.clone(), ctx.clone(), pump.clone())),
            _ => None,
        };
        let session = Arc::new(SmtpSession::new(
            self.clone(),
            ctx.clone(),
            pump.clone(),
            upgrader,
        ));
        let result = rsh_proto_smtp::serve_connection(
            io,
            conn,
            self.persona.clone(),
            session.clone() as Arc<dyn SmtpHandler>,
            ctx.env.clone(),
        )
        .await;
        session.finish();
        drop(session);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, ctx.cancel.is_cancelled()),
                tls_upgraded: summary.tls.is_some(),
            },
            Err(e) => {
                tracing::warn!(error = %e, "SMTP persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

impl ServiceInstance for SmtpInstance {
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
    use crate::shared::mail::parse_descriptor;

    #[test]
    fn claims_its_protocols_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["smtp", "submission", "smtps"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
        assert!(IMPLICIT_TLS.iter().all(|p| s.protocols().contains(p)));
    }

    #[test]
    fn descriptor_fixture_parses_with_delivery() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-mail/illustrative-smtp-service.yaml");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let d: SmtpDescriptor = parse_descriptor(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.persona, "illustrative-postfix-like");
        let delivery = d.delivery.unwrap_or_else(|| panic!("delivery"));
        assert_eq!(delivery.folder, "INBOX");
        assert_eq!(
            delivery.principal_for("Bob@Example.Test").as_deref(),
            Some("Bob")
        );
        assert_eq!(delivery.principal_for("x@elsewhere.example"), None);
    }
}
