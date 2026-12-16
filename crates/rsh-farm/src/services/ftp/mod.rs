//! FTP and implicit FTPS, backed by `rsh-proto-ftp`.
//!
//! One [`FtpInstance`] per surface of a decoy version. Everything the client sees comes from
//! documents named by the service descriptor `descriptor("ftp", <profile name>)` (see
//! [`descriptor`] and `README.md` in this directory): the engine persona (greeting, replies,
//! FEAT, SYST, listing formats, limits, passive and active behaviour), the TLS persona and
//! certificate (AUTH TLS, protected data connections, implicit FTPS), and the file-system
//! manifest.
//!
//! * credentials (`USER`/`PASS`) go to the decoy's honey accounts
//!   ([`HoneyAuth`](crate::shared::auth::HoneyAuth)) and become `rshoney.credential` events;
//!   anonymous logins follow the persona's `anonymous` section and are reported the same way;
//! * every command becomes an `rshoney.line` event (listing, transfer, data-connection and
//!   login details folded in), every protocol anomaly an `rshoney.anomaly`;
//! * each actor works on a copy-on-write overlay of the decoy's rsh-vfs tree ([`vfs`]);
//!   uploads (`STOR`, `APPE`, `STOU`) land there and are stored in the recording (capped) and
//!   reported as `rshoney.file`; nothing uploaded is executed or interpreted;
//! * passive mode opens listeners through the node's data-listener hook
//!   (`SessionCtx::data_listeners`), accepting only the control peer unless the descriptor
//!   says otherwise; active mode (`PORT`, `EPRT`) is never dialled: the persona's refusal is
//!   sent and an `active_mode_target` anomaly carries the target;
//! * `ctx.cancel` makes the engine send its persona's shutdown reply and ends data
//!   connections.

pub mod bridge;
pub mod descriptor;
pub mod vfs;

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, Transport};
use rsh_proto_ftp::{FtpHandler, FtpPersona};
use rsh_vfs::{Actor, BaseTree, Manifest, NullObserver, TemplateProvider, Vfs};

use self::bridge::{Bridge, BridgeParts, FtpTls, Pump, close_reason, handshake};
use self::descriptor::{FtpDescriptor, MANIFEST_KIND, PERSONA_KIND, TlsRef};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Engine name in events and metrics.
pub const ENGINE: &str = "ftp";
/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "ftp";
/// Protocols served with TLS from the first byte.
const IMPLICIT_TLS: &[&str] = &["ftps"];

/// The FTP service.
#[derive(Debug, Default, Clone, Copy)]
pub struct FtpService;

impl Service for FtpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["ftp", "ftps"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        FtpInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(FtpService)
}

/// One built FTP surface.
pub struct FtpInstance {
    profile: String,
    persona: Arc<FtpPersona>,
    desc: FtpDescriptor,
    tls: Option<Arc<FtpTls>>,
    implicit: bool,
    vfs: Arc<Vfs>,
    auth: Arc<HoneyAuth>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for FtpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .field("implicit_tls", &self.implicit)
            .field("fs_id", &self.vfs.fs_id())
            .finish_non_exhaustive()
    }
}

fn descriptor_text(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("ftp service: {e}"))
}

fn resolve_tls(
    ctx: &DecoyContext<'_>,
    implicit: bool,
    named: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<FtpTls>>, String> {
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
        }),
        None => named.cloned(),
    };
    let Some(r) = chosen else {
        if implicit {
            return Err(format!(
                "{} surface on port {} has no tls block and the ftp descriptor names no tls",
                ctx.surface.protocol, ctx.surface.port
            ));
        }
        return Ok(None);
    };
    let persona = ctx
        .catalog
        .tls_persona(&r.tls_persona)
        .map_err(|e| e.to_string())?;
    if !persona.alpn.protocols.is_empty() {
        warnings.push(format!(
            "TLS persona {} offers ALPN {:?} on an ftp surface",
            r.tls_persona, persona.alpn.protocols
        ));
    }
    let identity = ctx
        .catalog
        .identity(&ctx.decoy.id, &ctx.persona.persona, &r.certificate)
        .map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(FtpTls { persona, identity })))
}

fn build_vfs(ctx: &DecoyContext<'_>, desc: &FtpDescriptor) -> Result<Vfs, String> {
    let fs = &desc.filesystem;
    let text = descriptor_text(ctx, MANIFEST_KIND, &fs.manifest)?;
    let manifest = Manifest::from_yaml(&text)
        .map_err(|e| format!("ftp service: manifest {}: {e}", fs.manifest))?;
    let base = BaseTree::from_manifest(manifest)
        .map_err(|e| format!("ftp service: manifest {}: {e}", fs.manifest))?;
    let mut builder = Vfs::builder(Arc::new(base), fs.config.clone(), ctx.shared.env.clone())
        .observer(Arc::new(NullObserver));
    for (name, template) in &fs.providers {
        builder = builder.provider(name.clone(), Arc::new(TemplateProvider::new(template)));
    }
    builder
        .build()
        .map_err(|e| format!("ftp service: file system: {e}"))
}

/// Problems that do not prevent serving: the persona against the node and the descriptor.
fn check_persona(
    ctx: &DecoyContext<'_>,
    persona_name: &str,
    persona: &FtpPersona,
    desc: &FtpDescriptor,
    warnings: &mut Vec<String>,
) {
    let node = &ctx.shared.config.frontend.data_listeners;
    let passive = persona.passive.pasv.is_some() || persona.passive.epsv.is_some();
    if passive && !node.enabled {
        warnings.push(format!(
            "FTP persona {persona_name} offers passive mode but frontend.data_listeners is \
             disabled: every PASV/EPSV gets the persona's unavailable reply"
        ));
    }
    if let Some(r) = persona.passive.port_range
        && (r.max < node.port_min || r.min > node.port_max)
    {
        warnings.push(format!(
            "FTP persona {persona_name} passive ports {}-{} lie outside the node's range \
             {}-{}: the node's range is used",
            r.min, r.max, node.port_min, node.port_max
        ));
    }
    if desc.data.any_peer && !persona.passive.check_peer {
        warnings.push(format!(
            "data.any_peer with FTP persona {persona_name} (check_peer off): data connections \
             from any address are served"
        ));
    }
    if !ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(rsh_proto_ftp::SERVICE))
    }) {
        warnings.push("no persona account accepts ftp: every non-anonymous login fails".into());
    }
    let host = &ctx.persona.persona.host;
    let name = &persona.identity.hostname;
    if !host.hostname.eq_ignore_ascii_case(name)
        && !host
            .fqdn
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(name))
    {
        warnings.push(format!(
            "FTP persona host name {name} is neither the decoy persona's host name nor its FQDN"
        ));
    }
}

impl FtpInstance {
    /// Builds the instance for one surface. Every input is read through the catalogue
    /// (reload); a missing or invalid document is an error naming it.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let text = descriptor_text(ctx, DESCRIPTOR_KIND, profile)?;
        let desc = FtpDescriptor::parse(&text)
            .map_err(|e| format!("ftp service: descriptor {DESCRIPTOR_KIND}/{profile}: {e}"))?;
        let (persona_name, tls_ref) = desc.for_protocol(&ctx.surface.protocol);
        let persona_text = descriptor_text(ctx, PERSONA_KIND, persona_name)?;
        let persona: FtpPersona = serde_yaml_ng::from_str(&persona_text)
            .map_err(|e| format!("ftp service: FTP persona {persona_name}: {e}"))?;
        persona
            .validate()
            .map_err(|e| format!("ftp service: FTP persona {persona_name}: {e}"))?;
        let implicit = IMPLICIT_TLS
            .iter()
            .any(|p| ctx.surface.protocol.eq_ignore_ascii_case(p));
        let tls = resolve_tls(ctx, implicit, tls_ref, &mut warnings)?;
        if persona.tls.is_some() && tls.is_none() {
            return Err(format!(
                "ftp service: FTP persona {persona_name} offers AUTH TLS but neither the \
                 surface nor the ftp descriptor names TLS"
            ));
        }
        check_persona(ctx, persona_name, &persona, &desc, &mut warnings);
        let vfs = build_vfs(ctx, &desc)?;
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            tls,
            implicit,
            vfs: Arc::new(vfs),
            auth: Arc::new(ctx.auth.clone()),
            desc,
            warnings,
        })
    }

    /// The key of the actor's overlay: the node's actor key, else the session alone.
    fn actor(ctx: &SessionCtx) -> Actor {
        let id = ctx
            .actor
            .clone()
            .unwrap_or_else(|| format!("session:{}", ctx.conn.session_id));
        Actor::new(id).with_session(ctx.conn.session_id.clone())
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (pump, task) = Pump::start(&ctx, self.desc.capture.event_queue);
        let (io, conn) = match (&self.tls, self.implicit) {
            (Some(tls), true) => {
                let conn = ctx.emitter.conn();
                match handshake(tls, io, &conn, &ctx, &pump, true).await {
                    Ok((io, _)) => (io, ctx.emitter.conn()),
                    Err(_) => {
                        pump.finish(task).await;
                        return SessionEnd::reason(if ctx.cancel.is_cancelled() {
                            "cancelled"
                        } else {
                            "tls_failed"
                        });
                    }
                }
            }
            _ => (io, ctx.emitter.conn()),
        };
        let actor = Self::actor(&ctx);
        let fs = Arc::new(vfs::ActorFs::new(self.vfs.clone(), actor.clone()));
        let bridge = Arc::new(Bridge::new(BridgeParts {
            ctx: ctx.clone(),
            pump: pump.clone(),
            auth: self.auth.clone(),
            fs,
            data: self.desc.data,
            capture: self.desc.capture,
            tls: self.tls.clone(),
            implicit: self.implicit,
        }));
        let result = rsh_proto_ftp::serve_connection(
            io,
            conn,
            self.persona.clone(),
            bridge.clone() as Arc<dyn FtpHandler>,
            ctx.env.clone(),
        )
        .await;
        if let Err(e) = self.vfs.end_session(&actor).await {
            tracing::debug!(error = %e, "ftp: actor overlay not saved");
        }
        drop(bridge);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, ctx.cancel.is_cancelled()),
                tls_upgraded: summary.tls.is_some(),
            },
            Err(e) => {
                tracing::warn!(error = %e, "FTP persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

impl ServiceInstance for FtpInstance {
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
    fn claims_its_protocols_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["ftp", "ftps"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
        assert!(IMPLICIT_TLS.iter().all(|p| s.protocols().contains(p)));
    }
}
