//! Microsoft SQL Server (TDS), backed by `rsh-proto-tds`.
//!
//! One [`TdsInstance`] per surface of a decoy version. Everything the client sees comes from
//! documents named by the service descriptor `descriptor("tds", <profile name>)` (see
//! [`descriptor`] and `README.md` in this directory): the engine persona (with the decoy's facts
//! written into it), the recorded exchanges, the answers to captured statements, the TLS persona
//! and the NTLM persona.
//!
//! * pre-login answers with the persona's version and encryption option; TLS (inside pre-login
//!   packets, or TLS-first) goes through the farm's TLS personas and capture ([`tls`]);
//! * LOGIN7 is decoded by the engine: the password becomes a `rshoney.credential` event decided
//!   by the decoy's honey accounts ([`HoneyAuth`]); host name, application and library names
//!   are fingerprint material; integrated authentication goes through the catalogue's NTLM
//!   persona;
//! * every batch and procedure call becomes a `rshoney.db` event and is answered from recorded
//!   exchanges, the descriptor's captured answers, or the persona's miss behaviour
//!   ([`responder`]);
//! * statements that would run commands, touch files, the registry or jobs, load code or open a
//!   connection (linked servers, `OPENROWSET`, UNC paths) are stored and reported, never run,
//!   and no connection is ever made ([`telemetry`]).

pub use crate::shared::dbcommon;
pub mod descriptor;
pub mod responder;
pub mod telemetry;
pub mod tls;

use std::sync::Arc;

use rsh_base::{
    AuthPolicy, BoxFuture, BoxedIo, ConnInfo, TlsUpgrader, TokenExchangeFactory, Transport,
};
use rsh_proto_tds::{
    BatchResponder, ClassifierRules, EndReason, LoginTracker, MemoryLoginTracker,
    RecordedResponder, TdsEvent, TdsHandler, TdsPersona, TdsSummary,
};

use self::dbcommon::{
    CredentialGuard, EventPump, label, load_descriptor, load_text, persona_with_facts,
    resolve_facts,
};
use self::descriptor::{
    ClassifierRef, DESCRIPTOR_KIND, EXCHANGES_KIND, HEURISTICS_KIND, KEPT_KIND, PERSONA_KIND,
    TdsDescriptor,
};
use self::responder::SessionResponder;
use self::telemetry::{Bridge, Stash, first_error};
use self::tls::{DbTls, SessionTls};
use crate::events::Basis;
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Engine name in events and metrics.
pub const ENGINE: &str = "tds";
/// Name of the event queue in `events_dropped` reports.
pub const EVENT_QUEUE: &str = "tds-bridge";

/// The TDS service.
#[derive(Debug, Default, Clone, Copy)]
pub struct TdsService;

impl Service for TdsService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["tds", "mssql"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        TdsInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(TdsService)
}

/// One built TDS surface.
pub struct TdsInstance {
    profile: String,
    persona: Arc<TdsPersona>,
    descriptor: Arc<TdsDescriptor>,
    recorded: Arc<RecordedResponder>,
    rules: Arc<ClassifierRules>,
    auth: Arc<HoneyAuth>,
    guard: CredentialGuard,
    ntlm: Option<Arc<dyn TokenExchangeFactory>>,
    tls: Option<Arc<DbTls>>,
    tracker: Arc<MemoryLoginTracker>,
    miss_error: Option<(String, String)>,
    basis: Basis,
    warnings: Vec<String>,
}

impl std::fmt::Debug for TdsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TdsInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls)
            .field("ntlm", &self.ntlm.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether some enabled account accepts `service`.
fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

/// The NTLM exchange factory: required when the persona offers integrated authentication.
fn ntlm_factory(
    ctx: &DecoyContext<'_>,
    persona: &TdsPersona,
    name: Option<&str>,
    auth: Arc<HoneyAuth>,
    tls: Option<&crate::shared::tls::ServiceTls>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<dyn TokenExchangeFactory>>, String> {
    let offered = persona.login.sspi.enabled;
    match name {
        None if offered => Err(
            "the tds persona offers integrated authentication (login.sspi.enabled) but the service descriptor names no ntlm_persona"
                .into(),
        ),
        None => Ok(None),
        Some(name) => {
            if !offered {
                warnings.push(format!(
                    "NTLM persona {name} is named but the tds persona does not offer integrated authentication"
                ));
            }
            // Extended protection: the login's NTLMv2 channel bindings are checked against
            // the certificate of the connection's TLS.
            crate::shared::credentials::ntlm_factory(
                ctx,
                name,
                auth,
                crate::shared::credentials::tls_bindings(tls),
            )
            .map(Some)
        }
    }
}

impl TdsInstance {
    /// Builds the instance for one surface. Every document is named by the descriptor; a
    /// missing one is an error naming it.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let desc: TdsDescriptor = load_descriptor(ctx, DESCRIPTOR_KIND, profile)?;
        desc.validate()
            .map_err(|e| format!("{DESCRIPTOR_KIND}/{profile}: {e}"))?;
        let facts = resolve_facts(ctx, KEPT_KIND, &desc.facts)?;
        let what = format!("{PERSONA_KIND}/{}", desc.persona);
        let text = load_text(ctx, PERSONA_KIND, &desc.persona)?;
        let text = persona_with_facts(&what, &text, &facts)?;
        let persona = TdsPersona::from_yaml(&text).map_err(|e| format!("{what}: {e}"))?;

        let exchanges = load_text(ctx, EXCHANGES_KIND, &desc.exchanges)?;
        let recorded = RecordedResponder::from_yaml(&exchanges)
            .map_err(|e| format!("{EXCHANGES_KIND}/{}: {e}", desc.exchanges))?;
        let rules = match &desc.classifier {
            ClassifierRef::Shipped => {
                ClassifierRules::shipped().map_err(|e| format!("shipped tds heuristics: {e}"))?
            }
            ClassifierRef::Descriptor(name) => {
                let t = load_text(ctx, HEURISTICS_KIND, name)?;
                ClassifierRules::from_yaml(&t)
                    .map_err(|e| format!("{HEURISTICS_KIND}/{name}: {e}"))?
            }
        };

        let auth = Arc::new(ctx.auth.clone());
        let guard = CredentialGuard::new(auth.clone(), rsh_proto_tds::SERVICE);
        if !any_account_for(ctx, rsh_proto_tds::SERVICE) {
            warnings.push("no persona account accepts tds: every login fails".into());
        }
        let tls = tls::resolve(ctx, &persona, desc.tls.as_ref(), &mut warnings)?;
        let ntlm = ntlm_factory(
            ctx,
            &persona,
            desc.ntlm_persona.as_deref(),
            auth.clone(),
            tls.as_deref(),
            &mut warnings,
        )?;
        if desc.captured.is_empty() {
            warnings.push(
                "the descriptor has no captured answers: statements that would act on the host get the persona's miss"
                    .into(),
            );
        }
        let tracker = Arc::new(MemoryLoginTracker::new(
            desc.lockout.max_accounts,
            desc.lockout.max_entries,
        ));
        let miss_error = first_error(&persona.session.miss);
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            basis: desc.basis.basis(),
            descriptor: Arc::new(desc),
            recorded: Arc::new(recorded),
            rules: Arc::new(rules),
            auth,
            guard,
            ntlm,
            tls,
            tracker,
            miss_error,
            warnings,
        })
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let cap = &self.descriptor.capture;
        let (pump, task) =
            EventPump::start_storing(&ctx, cap.event_queue, cap.max_queued_bytes, EVENT_QUEUE);
        let stash = Stash::default();
        let bridge = Bridge {
            ctx: ctx.clone(),
            pump: pump.clone(),
            guard: self.guard.clone(),
            basis: self.basis,
            stash: stash.clone(),
            miss_error: self.miss_error.clone(),
            session: Default::default(),
            cuts: [
                self.persona.limits.max_event_text,
                self.rules.max_extract_chars,
            ],
            held_misses: Default::default(),
            unanswered: Default::default(),
        };
        let tls = self
            .tls
            .clone()
            .map(|t| SessionTls::new(t, ctx.clone(), pump.clone()));
        let handler = Arc::new(SessionHandler {
            instance: self.clone(),
            bridge,
            tls,
            responder: SessionResponder {
                recorded: self.recorded.clone(),
                descriptor: self.descriptor.clone(),
                rules: self.rules.clone(),
                stash,
            },
            cancel: ctx.cancel.clone(),
        });
        let result = rsh_proto_tds::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            handler.clone() as Arc<dyn TdsHandler>,
            ctx.env.clone(),
        )
        .await;
        // Misses no request event followed.
        handler.bridge.release_misses();
        drop(handler);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary, ctx.cancel.is_cancelled()),
                tls_upgraded: summary.tls.is_some(),
            },
            Err(e) => {
                tracing::warn!(error = %e, "TDS persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

/// The close reason of a summary (`client_closed`, `login_failed`, `idle_timeout`…); a
/// shutdown the node asked for is `cancelled`.
fn close_reason(summary: &TdsSummary, cancelled: bool) -> String {
    match &summary.end_reason {
        EndReason::Shutdown if cancelled => "cancelled".to_owned(),
        EndReason::Timeout { state } => format!("{state}_timeout"),
        EndReason::Io { .. } => "io_error".to_owned(),
        EndReason::Internal { .. } => "engine_error".to_owned(),
        other => label(other, "reason"),
    }
}

/// The engine's view of one session.
struct SessionHandler {
    instance: Arc<TdsInstance>,
    bridge: Bridge,
    tls: Option<SessionTls>,
    responder: SessionResponder,
    cancel: tokio_util::sync::CancellationToken,
}

impl TdsHandler for SessionHandler {
    fn on_event(&self, _conn: &ConnInfo, event: &TdsEvent) {
        self.bridge.on_event(event);
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_ref().map(|t| t as &dyn TlsUpgrader)
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.instance.auth.as_ref()
    }

    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.instance.ntlm.as_deref()
    }

    fn responder(&self) -> &dyn BatchResponder {
        &self.responder
    }

    fn login_tracker(&self) -> &dyn LoginTracker {
        self.instance.tracker.as_ref()
    }

    fn classifier(&self) -> &ClassifierRules {
        &self.instance.rules
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        let t = self.cancel.clone();
        Box::pin(async move { t.cancelled_owned().await })
    }

    // `relay()` stays the engine's default (none): the SQL Server service has no twin path,
    // so the persona's relay mode is answered as without a relay.

    fn on_bulk_load(&self, _conn: &ConnInfo, load: &rsh_proto_tds::BulkLoad) {
        self.bridge.bulk_load(load);
    }
}

impl ServiceInstance for TdsInstance {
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
    fn claims_tds_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["tds", "mssql"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }

    fn summary(end_reason: EndReason) -> TdsSummary {
        TdsSummary {
            end_reason,
            spid: 51,
            client_tds_version: None,
            tds_version: None,
            encryption: None,
            tls: None,
            user: None,
            principal: None,
            authenticated: false,
            credentials: 0,
            batches: 0,
            rpcs: 0,
            misses: 0,
            messages: 0,
            bytes_in: 0,
            bytes_out: 0,
            peak_buffered: 0,
            duration_ms: 0,
        }
    }

    #[test]
    fn close_reasons() {
        assert_eq!(
            close_reason(&summary(EndReason::Shutdown), true),
            "cancelled"
        );
        assert_eq!(
            close_reason(&summary(EndReason::Shutdown), false),
            "shutdown"
        );
        assert_eq!(
            close_reason(&summary(EndReason::ClientClosed), false),
            "client_closed"
        );
        assert_eq!(
            close_reason(
                &summary(EndReason::Timeout {
                    state: "idle".into()
                }),
                false
            ),
            "idle_timeout"
        );
        assert_eq!(
            close_reason(&summary(EndReason::Io { error: "x".into() }), false),
            "io_error"
        );
        assert_eq!(
            close_reason(&summary(EndReason::LoginFailed), false),
            "login_failed"
        );
    }

    #[test]
    fn persona_tls_requirements() {
        let alpha = include_str!("../../../tests/fixtures/svc-tds/illustrative-tds-persona.yaml");
        let alpha = alpha
            .replace("${fact:server_name}", "S")
            .replace("${fact:machine_name}", "M");
        let p = TdsPersona::from_yaml(&alpha).unwrap_or_else(|e| panic!("{e}"));
        assert!(tls::tls_offered(&p).is_some());
    }
}
