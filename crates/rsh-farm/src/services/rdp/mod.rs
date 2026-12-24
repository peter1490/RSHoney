//! RDP, backed by `rsh-proto-rdp`.
//!
//! One [`RdpInstance`] per surface of a decoy version. Everything a client sees comes from
//! catalogue documents named by the service descriptor `descriptor("rdp", <profile name>)`
//! (see [`descriptor`] and `README.md` in this directory): the engine persona (negotiation,
//! CredSSP, MCS/GCC answers, endings, timeouts), the TLS persona and certificate, and the NTLM
//! persona behind CredSSP.
//!
//! * the X.224 Connection Request (cookie, requested protocols, raw bytes), the negotiation
//!   result, the CredSSP start and the client data blocks become `rshoney.rdp` events; the
//!   TLS handshake goes through the recorder with capture and the TLS event;
//! * every credential (cookie hint, NLA exchange, decrypted TSCredentials, Client Info)
//!   becomes a `rshoney.credential` event; the decision is
//!   [`HoneyAuth`](crate::shared::auth::HoneyAuth)'s;
//! * after authentication the descriptor decides: the engine plays the persona's endings
//!   (`refuse`), and with `twin` an actor that authenticated is relayed to the decoy's twin
//!   on its next connection when the twin policy qualifies it. There is no made-up desktop;
//! * `ctx.cancel` ends the session at once.

pub mod descriptor;
mod session;

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, TlsUpgrader, TokenExchangeFactory, Transport};
use rsh_core::event::{Payload, TwinDetail, TwinState};
use rsh_proto_rdp::{RdpHandler, RdpPersona};
use rsh_twin::{NullObserver, NullTap, RelayContext};

use self::descriptor::{AfterAuth, PERSONA_KIND, RdpDescriptor, ServiceLimits};
use self::session::{Authenticated, CaptureUpgrader, QUEUE, RdpTls, SessionHandler, Telemetry};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::boxed;
use crate::shared::windows::{Bridge, any_account_for, label, load_descriptor, ntlm_factory};
use crate::twin::{DecoyTwin, TwinManager};

pub use self::session::SERVICE as ENGINE;

/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "rdp";

/// The RDP service.
#[derive(Debug, Default, Clone, Copy)]
pub struct RdpService;

impl Service for RdpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["rdp"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        RdpInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(RdpService)
}

/// The twin hand-over of an instance.
struct Handover {
    decoy: Arc<DecoyTwin>,
    manager: Arc<TwinManager>,
    service: String,
    relay: rsh_twin::RelayLimits,
}

/// One built RDP surface.
pub struct RdpInstance {
    profile: String,
    persona: Arc<RdpPersona>,
    tls: Option<Arc<RdpTls>>,
    ntlm: Option<Arc<dyn TokenExchangeFactory>>,
    auth: Arc<HoneyAuth>,
    limits: ServiceLimits,
    remember: Option<Arc<Authenticated>>,
    handover: Option<Handover>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for RdpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .field("ntlm", &self.ntlm.is_some())
            .field("twin", &self.handover.is_some())
            .finish_non_exhaustive()
    }
}

/// The actor key of a session (the session itself when the node identifies no actor).
fn actor_key(ctx: &SessionCtx) -> String {
    ctx.actor
        .clone()
        .unwrap_or_else(|| format!("session:{}", ctx.conn.session_id))
}

impl RdpInstance {
    /// Builds the instance for one surface. A missing or invalid document is an error naming
    /// it; nothing falls back to a default.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let desc: RdpDescriptor = load_descriptor(ctx, DESCRIPTOR_KIND, profile)?;
        let persona: RdpPersona = load_descriptor(ctx, PERSONA_KIND, &desc.persona)?;
        persona
            .validate()
            .map_err(|e| format!("RDP persona {}: {e}", desc.persona))?;
        let needs_tls = persona.may_select_tls() || persona.may_select_nla();
        let tls_ref = match &ctx.surface.tls {
            Some(t) => Some((t.tls_persona.clone(), t.certificate.clone())),
            None => desc
                .tls
                .as_ref()
                .map(|t| (t.tls_persona.clone(), t.certificate.clone())),
        };
        let tls = match (needs_tls, tls_ref) {
            (true, None) => {
                return Err(format!(
                    "RDP persona {} may select TLS or CredSSP but neither the surface nor the service descriptor names tls",
                    desc.persona
                ));
            }
            (false, Some(_)) => {
                warnings.push(format!(
                    "RDP persona {} never selects TLS: the tls block is unused",
                    desc.persona
                ));
                None
            }
            (false, None) => None,
            (true, Some((tls_persona, certificate))) => {
                let p = ctx
                    .catalog
                    .tls_persona(&tls_persona)
                    .map_err(|e| e.to_string())?;
                let identity = ctx
                    .catalog
                    .identity(&ctx.decoy.id, &ctx.persona.persona, &certificate)
                    .map_err(|e| e.to_string())?;
                Some(Arc::new(RdpTls::new(p, identity)?))
            }
        };
        let auth = Arc::new(ctx.auth.clone());
        let ntlm = match (persona.may_select_nla(), &desc.ntlm_persona) {
            (true, None) => {
                return Err(format!(
                    "RDP persona {} may select CredSSP but the service descriptor names no ntlm_persona",
                    desc.persona
                ));
            }
            (true, Some(name)) => Some(ntlm_factory(
                ctx,
                name,
                auth.clone(),
                tls.as_ref()
                    .map(|t| t.channel_bindings() as Arc<dyn rsh_proto_ntlm::ChannelBindingSource>),
            )?),
            (false, Some(name)) => {
                warnings.push(format!(
                    "RDP persona {} never selects CredSSP: NTLM persona {name} is unused",
                    desc.persona
                ));
                None
            }
            (false, None) => None,
        };
        if !any_account_for(ctx, ENGINE) {
            warnings.push("no persona account accepts rdp: every logon fails".into());
        }
        let (remember, handover) = match &desc.after_auth {
            AfterAuth::Refuse => (None, None),
            AfterAuth::Twin {
                service,
                relay,
                remember_actors,
            } => {
                relay
                    .validate()
                    .map_err(|e| format!("RDP descriptor {profile}: relay: {e}"))?;
                let handover = match (&ctx.twin, &ctx.shared.twins) {
                    (Some(decoy), Some(manager)) => Some(Handover {
                        decoy: decoy.clone(),
                        manager: manager.clone(),
                        service: service.clone(),
                        relay: relay.clone(),
                    }),
                    _ => {
                        warnings.push(
                            "the RDP descriptor hands authenticated actors to a twin but the decoy has no twin policy: sessions are refused".into(),
                        );
                        None
                    }
                };
                (
                    Some(Arc::new(Authenticated::new(*remember_actors))),
                    handover,
                )
            }
        };
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            tls,
            ntlm,
            auth,
            limits: desc.limits,
            remember,
            handover,
            warnings,
        })
    }

    /// Relays the whole connection to the twin when the actor qualifies. Gives the stream
    /// back when it does not.
    async fn try_twin(&self, io: BoxedIo, ctx: &SessionCtx) -> Result<SessionEnd, BoxedIo> {
        let (Some(h), Some(remember)) = (&self.handover, &self.remember) else {
            return Err(io);
        };
        let actor = actor_key(ctx);
        let authenticated = remember.contains(&actor);
        // The watch list and what earlier sessions of the actor showed on this decoy
        // (through any service: a honey login, a command).
        if let Some(actor) = ctx.actor.as_deref() {
            h.manager.recall_actor(&ctx.conn.decoy_id, actor).await;
        }
        let mut facts = h.manager.first_byte_facts(
            &ctx.conn.decoy_id,
            ctx.actor.as_deref(),
            ctx.conn.peer.ip(),
            &ctx.conn.session_id,
            Some(h.decoy.exposure.clone()),
        );
        facts.honey_credential_used |= authenticated;
        if !facts.honey_credential_used
            && !facts.actor_watchlisted
            && facts.exploit_stage == rsh_twin::ExploitStage::None
        {
            return Err(io);
        }
        // Counted by the pool's quotas against the actor key and the source address.
        let requester =
            crate::twin::TwinManager::requester(ctx.actor.as_deref(), ctx.conn.peer.ip());
        let slot = match h.manager.acquire_for(&h.decoy, &facts, &requester).await {
            Ok(s) => s,
            Err(refusal) => {
                let payload = Payload::Twin(TwinDetail {
                    pool: Some(h.decoy.pool.clone()),
                    state: Some(TwinState::Unavailable),
                    reason: Some(refusal.to_string()),
                    ..TwinDetail::default()
                });
                boxed::emit(&ctx.emitter, boxed::event(&ctx.emitter, payload)).await;
                return Err(io);
            }
        };
        let twin_event = |state: TwinState, reason: Option<String>| {
            let payload = Payload::Twin(TwinDetail {
                id: Some(slot.lease.twin_id().to_string()),
                pool: Some(h.decoy.pool.clone()),
                state: Some(state),
                reason,
                ..TwinDetail::default()
            });
            boxed::event(&ctx.emitter, payload)
        };
        boxed::emit(&ctx.emitter, twin_event(TwinState::Attached, None)).await;
        let rctx = RelayContext::for_lease(
            &slot.lease,
            &h.service,
            ctx.env.clone(),
            Arc::new(NullTap),
            Arc::new(NullObserver),
        );
        let relay = rsh_twin::relay_to_lease(io, &slot.lease, &h.service, &rctx, &h.relay);
        let (reason, detail) = tokio::select! {
            r = relay => match r {
                Ok(s) => ("twin_relay_ended".to_owned(), label(&s.end)),
                Err(e) => ("twin_relay_failed".to_owned(), e.to_string()),
            },
            () = ctx.cancel.cancelled() => ("cancelled".to_owned(), "cancelled".to_owned()),
        };
        boxed::emit(&ctx.emitter, twin_event(TwinState::Detached, Some(detail))).await;
        drop(slot);
        Ok(SessionEnd::reason(reason))
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let io = match self.try_twin(io, &ctx).await {
            Ok(end) => return end,
            Err(io) => io,
        };
        let (bridge, rx) = Bridge::new(ctx.emitter.clone(), self.limits.event_queue, QUEUE);
        let public_key = Arc::new(parking_lot::Mutex::new(None));
        let tls = self.tls.as_ref().map(|t| {
            Arc::new(CaptureUpgrader::new(
                t.clone(),
                ctx.clone(),
                bridge.clone(),
                public_key.clone(),
            )) as Arc<dyn TlsUpgrader>
        });
        let telemetry = Telemetry::new(
            ctx.clone(),
            self.auth.clone(),
            actor_key(&ctx),
            self.remember.clone(),
            self.limits.max_events,
            self.limits.kept_events,
        );
        let task = tokio::spawn(telemetry.run(rx));
        let handler = Arc::new(SessionHandler {
            bridge: bridge.clone(),
            tls,
            ntlm: self.ntlm.clone(),
            auth: self.auth.clone(),
            public_key,
        });
        let engine = rsh_proto_rdp::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            handler as Arc<dyn RdpHandler>,
            ctx.env.clone(),
        );
        let result = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => None,
            r = engine => Some(r),
        };
        bridge.close();
        let telemetry = task.await.ok();
        match result {
            Some(Ok(summary)) => {
                if let Some(mut t) = telemetry {
                    t.summary(&summary).await;
                }
                // A cancellation can end the engine first (its TLS upgrade watches it).
                let close_reason = if ctx.cancel.is_cancelled() {
                    "cancelled".to_owned()
                } else {
                    label(&summary.disconnect)
                };
                SessionEnd {
                    close_reason,
                    tls_upgraded: summary.tls.is_some(),
                }
            }
            Some(Err(e)) => {
                tracing::warn!(error = %e, "RDP engine refused the session");
                SessionEnd::reason("engine_error")
            }
            None => SessionEnd::reason("cancelled"),
        }
    }
}

impl ServiceInstance for RdpInstance {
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
    fn claims_rdp_over_tcp() {
        let s = service();
        assert_eq!(s.name(), "rdp");
        assert_eq!(s.protocols(), &["rdp"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }
}
