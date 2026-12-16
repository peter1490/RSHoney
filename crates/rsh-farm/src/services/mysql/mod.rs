//! The `mysql` service: the rsh-proto-mysql engine attached to the farm node.
//!
//! A decoy surface with protocol `mysql` serves MySQL sessions as its descriptor
//! `mysql/<profile name>` says (see [`descriptor`] and `README.md` in this directory): the
//! engine persona (greeting byte layout, version string, capabilities, charset, status flags,
//! authentication plugins and rules, RSA key pair, errors, limits, timeouts), the dialect of
//! recorded exchanges (version, variables, catalogue queries), the TLS persona and
//! certificate for the SSL request, the answers to statements that would touch the host and
//! the session limits.
//!
//! * every authentication attempt (`mysql_native_password`, `caching_sha2_password` fast and
//!   full, `sha256_password`, `mysql_clear_password`) is a credential event, decided by the
//!   decoy's honey accounts ([`HoneyAuth`] with a `ProofVerifier` for
//!   `mysql_native_password` and `caching_sha2_password`);
//! * every statement is a command event; statements that would write or read server files,
//!   load UDFs or plugins or reach other hosts are stored as captured files and answered as
//!   the descriptor says. Nothing is executed, read, written or contacted;
//! * the client is never asked for a local file: the engine refuses `LOAD DATA LOCAL
//!   INFILE` with the persona's error and never sends the request;
//! * `ctx.cancel` ends the session.

pub mod descriptor;
mod responder;
// The SQL helpers live with the PostgreSQL service; they are compiled once, from there when
// that service is built and from here otherwise.
#[cfg(feature = "svc-postgres")]
use super::postgres::sqlcommon;
#[cfg(not(feature = "svc-postgres"))]
#[allow(dead_code)]
#[path = "../postgres/sqlcommon.rs"]
mod sqlcommon;
mod telemetry;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, ConnInfo, Transport};
use rsh_proto_mysql::{
    Classifier, Heuristics, MyEvent, MyHandler, MyPersona, QueryResponder, RecordedResponder,
    UploadSink, auth,
};
use tokio_util::sync::CancellationToken;

use self::descriptor::{
    CapturedSpec, KIND, KIND_DIALECT, KIND_HEURISTICS, KIND_PERSONA, MyServiceDescriptor,
    SessionLimits,
};
use self::responder::SessionResponder;
use self::sqlcommon::{
    BridgeLimits, CapturingUpgrader, DbTls, EventPush, EventQueue, SecretGuard, any_account_for,
    label, load_yaml, resolve_tls,
};
use self::telemetry::{RecorderSink, SYSTEM, Translator, UploadSlots};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Engine name in events and metrics.
pub const ENGINE: &str = "mysql";

/// The MySQL service.
#[derive(Debug, Default, Clone, Copy)]
pub struct MysqlService;

impl Service for MysqlService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["mysql"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(MyInstance::build(ctx)?))
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(MysqlService)
}

/// `mysql_native_password`: the challenge is the scramble, the response the 20-byte token.
fn verify_native(
    password: &str,
    _cred: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    !challenge.is_empty()
        && auth::ct_eq(
            &auth::native_response(password.as_bytes(), challenge),
            response,
        )
}

/// `caching_sha2_password` fast path: the challenge is the scramble, the response the 32-byte
/// token.
fn verify_caching_sha2(
    password: &str,
    _cred: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    !challenge.is_empty()
        && auth::ct_eq(
            &auth::caching_sha2_response(password.as_bytes(), challenge),
            response,
        )
}

/// The decoy's honey accounts with the engine's challenge–response schemes.
fn honey_auth(ctx: &DecoyContext<'_>) -> HoneyAuth {
    ctx.auth
        .clone()
        .with_verifier("mysql_native_password", Arc::new(verify_native))
        .with_verifier("caching_sha2_password", Arc::new(verify_caching_sha2))
}

/// One built MySQL surface.
pub struct MyInstance {
    profile: String,
    persona: Arc<MyPersona>,
    recorded: Arc<RecordedResponder>,
    classifier: Arc<Classifier>,
    tls: Option<Arc<DbTls>>,
    auth: Arc<HoneyAuth>,
    guard: SecretGuard,
    captured: Arc<CapturedSpec>,
    limits: Arc<SessionLimits>,
    bridge: BridgeLimits,
    warnings: Vec<String>,
}

impl std::fmt::Debug for MyInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl MyInstance {
    /// Builds the instance for one surface: every document named by the service descriptor
    /// is loaded and checked; anything missing or inconsistent refuses the decoy version.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let what = |e: String| format!("mysql service descriptor {KIND}/{profile}: {e}");
        let text = ctx
            .catalog
            .descriptor(KIND, profile)
            .map_err(|e| what(e.to_string()))?;
        let desc = MyServiceDescriptor::from_yaml(&text).map_err(what)?;
        desc.validate().map_err(what)?;
        let persona: MyPersona = load_yaml(ctx, KIND_PERSONA, &desc.persona)?;
        persona
            .validate()
            .map_err(|e| format!("{KIND_PERSONA}/{}: {e}", desc.persona))?;
        let dialect_text = ctx
            .catalog
            .descriptor(KIND_DIALECT, &desc.dialect)
            .map_err(|e| format!("{KIND_DIALECT}/{}: {e}", desc.dialect))?;
        let recorded = RecordedResponder::from_yaml(&dialect_text)
            .map_err(|e| format!("{KIND_DIALECT}/{}: {e}", desc.dialect))?;
        let classifier = match &desc.heuristics {
            Some(name) => {
                let h: Heuristics = load_yaml(ctx, KIND_HEURISTICS, name)?;
                Arc::new(
                    h.compile()
                        .map_err(|e| format!("{KIND_HEURISTICS}/{name}: {e}"))?,
                )
            }
            None => rsh_proto_mysql::default_classifier(),
        };
        for (path, key) in desc.error_keys() {
            if !persona.errors.contains_key(key) {
                return Err(what(format!(
                    "{path} names error `{key}`, which persona {} does not define",
                    desc.persona
                )));
            }
        }
        let tls = resolve_tls(ctx, desc.tls.as_ref(), &mut warnings)?;
        let offers_ssl = persona
            .greeting
            .capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case("ssl"));
        if offers_ssl && tls.is_none() {
            return Err(format!(
                "persona {} lists the ssl capability but neither the surface nor the service \
                 descriptor names a TLS persona and certificate",
                desc.persona
            ));
        }
        if !offers_ssl && tls.is_some() {
            warnings.push(format!(
                "TLS is named but persona {} does not list the ssl capability: it is never \
                 offered",
                desc.persona
            ));
        }
        if !any_account_for(ctx, SYSTEM) {
            warnings.push(format!(
                "no persona account accepts `{SYSTEM}`: every password login is refused"
            ));
        }
        let auth = Arc::new(honey_auth(ctx));
        let guard = SecretGuard::new(ctx, auth.clone(), SYSTEM);
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            recorded: Arc::new(recorded),
            classifier,
            tls,
            auth,
            guard,
            captured: Arc::new(desc.captured.clone()),
            limits: Arc::new(desc.limits.clone()),
            bridge: desc.bridge,
            warnings,
        })
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (queue, rx) = EventQueue::<MyEvent>::new(&ctx, self.bridge.event_queue);
        let slots = Arc::new(UploadSlots::default());
        let task = EventQueue::<MyEvent>::spawn(
            Translator::new(ctx.clone(), self.guard.clone(), slots.clone()).run(rx),
        );
        let stop = ctx.cancel.child_token();
        let events: Arc<dyn EventPush> = queue.clone();
        let session = Arc::new(MySession {
            queue: queue.clone(),
            tls: self
                .tls
                .as_ref()
                .map(|t| CapturingUpgrader::new(t.clone(), ctx.clone(), events.clone())),
            auth: self.auth.clone(),
            responder: SessionResponder {
                recorded: self.recorded.clone(),
                classifier: self.classifier.clone(),
                captured: self.captured.clone(),
                limits: self.limits.clone(),
                ctx: ctx.clone(),
                events,
                stop: stop.clone(),
                statements: AtomicU64::new(0),
                stored: Mutex::new(BTreeSet::new()),
                limit_hit: AtomicBool::new(false),
            },
            classifier: self.classifier.clone(),
            sink: RecorderSink {
                ctx: ctx.clone(),
                slots,
            },
            stop,
        });
        let engine = rsh_proto_mysql::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            session.clone() as Arc<dyn MyHandler>,
            ctx.env.clone(),
        );
        tokio::pin!(engine);
        let grace = Duration::from_millis(self.bridge.cancel_grace_ms);
        let result = tokio::select! {
            r = &mut engine => Some(r),
            () = ctx.cancel.cancelled() => tokio::time::timeout(grace, &mut engine).await.ok(),
        };
        let limit_hit = session.responder.limit_hit();
        drop(session);
        queue.finish(task).await;
        let cancelled = ctx.cancel.is_cancelled();
        match result {
            Some(Ok(summary)) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, cancelled, limit_hit),
                tls_upgraded: summary.tls.is_some(),
            },
            Some(Err(e)) => {
                tracing::warn!(error = %e, "mysql persona refused at session start");
                SessionEnd::reason("engine_error")
            }
            None => SessionEnd::reason("cancelled"),
        }
    }
}

fn close_reason(end: &rsh_proto_mysql::EndReason, cancelled: bool, limit_hit: bool) -> String {
    if limit_hit {
        return "statement_limit".to_owned();
    }
    match label(end, "reason").as_str() {
        "shutdown" if cancelled => "cancelled".to_owned(),
        "io" => "io_error".to_owned(),
        other => other.to_owned(),
    }
}

impl ServiceInstance for MyInstance {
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

/// The engine's view of the farm for one session.
struct MySession {
    queue: Arc<EventQueue<MyEvent>>,
    tls: Option<CapturingUpgrader>,
    auth: Arc<HoneyAuth>,
    responder: SessionResponder,
    classifier: Arc<Classifier>,
    sink: RecorderSink,
    stop: CancellationToken,
}

impl MyHandler for MySession {
    fn on_event(&self, _conn: &ConnInfo, event: &MyEvent) {
        self.queue.push(event.clone());
    }

    fn tls_upgrader(&self) -> Option<&dyn rsh_base::TlsUpgrader> {
        self.tls.as_ref().map(|t| t as &dyn rsh_base::TlsUpgrader)
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn responder(&self) -> &dyn QueryResponder {
        &self.responder
    }

    fn classifier(&self) -> &Classifier {
        &self.classifier
    }

    fn upload_sink(&self) -> &dyn UploadSink {
        &self.sink
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.stop.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred() -> CapturedCredential {
        CapturedCredential {
            mechanism: "mysql_native_password".into(),
            username: Some("u".into()),
            domain: None,
            workstation: None,
            secret: rsh_base::CapturedSecret::None,
        }
    }

    #[test]
    fn verifiers_accept_the_right_password_only() {
        let scramble = b"0123456789abcdefghij";
        let native = auth::native_response(b"s3cret", scramble);
        assert!(verify_native("s3cret", &cred(), scramble, &native));
        assert!(!verify_native("s3cret!", &cred(), scramble, &native));
        assert!(!verify_native("s3cret", &cred(), b"", &native));
        let sha2 = auth::caching_sha2_response(b"s3cret", scramble);
        assert!(verify_caching_sha2("s3cret", &cred(), scramble, &sha2));
        assert!(!verify_caching_sha2("other", &cred(), scramble, &sha2));
        assert!(!verify_caching_sha2("s3cret", &cred(), scramble, &native));
    }

    proptest::proptest! {
        #[test]
        fn verifiers_never_panic(
            pw in ".{0,32}",
            challenge in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            response in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        ) {
            let _ = verify_native(&pw, &cred(), &challenge, &response);
            let _ = verify_caching_sha2(&pw, &cred(), &challenge, &response);
        }
    }
}
