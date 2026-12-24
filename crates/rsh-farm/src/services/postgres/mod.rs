//! The `postgres` service: the rsh-proto-postgres engine attached to the farm node.
//!
//! A decoy surface with protocol `postgres` (or `postgresql`) serves PostgreSQL sessions as
//! its descriptor `postgres/<profile name>` says (see [`descriptor`] and `README.md` in this
//! directory): the engine persona (startup, TLS answer, authentication rules, errors, limits,
//! timeouts), the dialect of recorded exchanges (version, parameters, the catalogue queries
//! clients and scanners send), the TLS persona and certificate for `SSLRequest`, an answer to
//! a `GSSENCRequest` that replaces the persona's, the answers to statements that would touch
//! the host, the session limits and the per-actor tables.
//!
//! * every authentication attempt (clear text, MD5, SCRAM-SHA-256 and -PLUS) is a credential
//!   event, decided by the decoy's honey accounts ([`HoneyAuth`] with a `ProofVerifier` for
//!   `postgres-md5`, `scram-sha-256` and `scram-sha-256-plus`);
//! * every statement is a command event; statements that would run programs, read or write
//!   server files, load code or reach other hosts are stored as captured files and answered as
//!   the descriptor says — nothing is executed, read, written or contacted;
//! * `ctx.cancel` ends the session (the persona's shutdown error, then close).

pub mod descriptor;
mod responder;
#[cfg_attr(not(feature = "svc-mysql"), allow(dead_code))]
pub(crate) use crate::shared::sqlcommon;
mod tables;
mod telemetry;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rsh_base::{
    AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, ConnInfo, TokenExchangeFactory, Transport,
};
use rsh_core::event::DatabaseDetail;
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_proto_postgres::{
    CancelRegistry, Classifier, GssEncAnswer, Heuristics, Method, PgEvent, PgEventKind, PgHandler,
    PgPersona, PrefixedIo, QueryResponder, RecordedResponder, TlsAnswer, UploadSink, scram,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use self::descriptor::{
    ActorStateSpec, CapturedSpec, GssEncryption, KIND, KIND_DIALECT, KIND_HEURISTICS, KIND_PERSONA,
    PgServiceDescriptor, SessionLimits,
};
use self::responder::SessionResponder;
use self::sqlcommon::{
    BridgeLimits, CapturingUpgrader, DbTls, EventPush, EventQueue, SecretGuard, anomaly_event,
    any_account_for, database_event, label, load_yaml, resolve_tls,
};
use self::tables::ActorTables;
use self::telemetry::{RecorderSink, SYSTEM, Translator, UploadSlots};
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Engine name in events and metrics.
pub const ENGINE: &str = "postgres";
/// The first packet of a GSS encryption request: length 8, code 80877104.
const GSSENC_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];
/// Longest wait for the state store when loading or saving an actor's tables.
const STATE_IO: Duration = Duration::from_secs(2);

/// The PostgreSQL service.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresService;

impl Service for PostgresService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["postgres", "postgresql"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        PgInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(PostgresService)
}

/// Constant-time equality (length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `postgres-md5`: the challenge is the 4-byte salt, the response `md5` + hex digest.
fn verify_md5(
    password: &str,
    cred: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    let Ok(salt) = <[u8; 4]>::try_from(challenge) else {
        return false;
    };
    let user = cred.username.as_deref().unwrap_or_default();
    let expected = scram::md5_response(password.as_bytes(), user.as_bytes(), &salt);
    ct_eq(expected.as_bytes(), response)
}

/// `scram-sha-256[-plus]`: the challenge is the AuthMessage, the response the ClientProof.
/// Salt and iterations come from the persona (the per-user salt the engine announced), never
/// from the message, so a client cannot choose the cost.
fn scram_verifier(
    persona: &PgPersona,
) -> impl Fn(&str, &CapturedCredential, &[u8], &[u8]) -> bool + Send + Sync + 'static {
    let sc = &persona.auth.scram;
    let seed = hex::decode(&sc.salt_seed).unwrap_or_default();
    let salt_len = sc.salt_len;
    let iterations = sc
        .iterations
        .clamp(1, rsh_proto_postgres::MAX_SCRAM_ITERATIONS);
    move |password: &str, cred: &CapturedCredential, challenge: &[u8], response: &[u8]| {
        if response.len() != 32 {
            return false;
        }
        let user = cred.username.as_deref().unwrap_or_default();
        let salt = scram::user_salt(&seed, user, salt_len);
        let keys = scram::keys(password.as_bytes(), &salt, iterations);
        scram::verify_proof(&keys, challenge, response).is_some()
    }
}

/// The decoy's honey accounts with the engine's challenge–response schemes.
fn honey_auth(ctx: &DecoyContext<'_>, persona: &PgPersona) -> HoneyAuth {
    let scram = Arc::new(scram_verifier(persona));
    ctx.auth
        .clone()
        .with_verifier("postgres-md5", Arc::new(verify_md5))
        .with_verifier("scram-sha-256", scram.clone())
        .with_verifier("scram-sha-256-plus", scram)
}

/// The answers to `GSSENCRequest` the engine has no setting for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum GssPrelude {
    Close,
    Reply(Vec<u8>),
}

/// Applies the descriptor's GSS answer: the engine persona's `tls.gssenc` where the engine can
/// give it, otherwise what the service must do before the engine sees the first packet.
fn apply_gss(gss: Option<&GssEncryption>, persona: &mut PgPersona) -> Option<GssPrelude> {
    match gss? {
        GssEncryption::Refuse => persona.tls.gssenc.answer = GssEncAnswer::Refuse,
        GssEncryption::Accept { max_token_bytes } => {
            persona.tls.gssenc.answer = GssEncAnswer::Accept;
            persona.tls.gssenc.max_token_bytes = *max_token_bytes;
        }
        GssEncryption::Close => return Some(GssPrelude::Close),
        GssEncryption::Reply { reply_hex } => {
            // `validate` refused anything that does not decode.
            return Some(hex::decode(reply_hex).map_or(GssPrelude::Close, GssPrelude::Reply));
        }
    }
    None
}

/// One built PostgreSQL surface.
pub struct PgInstance {
    profile: String,
    persona: Arc<PgPersona>,
    recorded: Arc<RecordedResponder>,
    classifier: Arc<Classifier>,
    tls: Option<Arc<DbTls>>,
    auth: Arc<HoneyAuth>,
    guard: SecretGuard,
    fatal: Arc<BTreeSet<String>>,
    /// What the service does itself with a first-packet `GSSENCRequest`, when the engine
    /// cannot; `None`: the engine answers from its persona.
    gss: Option<GssPrelude>,
    captured: Arc<CapturedSpec>,
    limits: Arc<SessionLimits>,
    actor_state: Option<Arc<ActorStateSpec>>,
    state: Arc<dyn StateStore>,
    bridge: BridgeLimits,
    /// Backend keys of the surface's sessions, for cancel requests on other connections.
    cancels: Arc<CancelRegistry>,
    /// NTLM and SPNEGO exchange of `gss` and `sspi` authentication.
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for PgInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgInstance")
            .field("profile", &self.profile)
            .field("tls", &self.tls.is_some())
            .field("actor_state", &self.actor_state.is_some())
            .finish_non_exhaustive()
    }
}

impl PgInstance {
    /// Builds the instance for one surface: every document named by the service descriptor
    /// is loaded and checked; anything missing or inconsistent refuses the decoy version.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let text = ctx
            .catalog
            .descriptor(KIND, profile)
            .map_err(|e| format!("postgres service descriptor {KIND}/{profile}: {e}"))?;
        let desc = PgServiceDescriptor::from_yaml(&text)
            .map_err(|e| format!("postgres service descriptor {KIND}/{profile}: {e}"))?;
        desc.validate()
            .map_err(|e| format!("postgres service descriptor {KIND}/{profile}: {e}"))?;
        let mut persona: PgPersona = load_yaml(ctx, KIND_PERSONA, &desc.persona)?;
        let gss = apply_gss(desc.gss_encryption.as_ref(), &mut persona);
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
            None => rsh_proto_postgres::default_classifier(),
        };
        for (path, key) in desc.error_keys() {
            if persona.error(key).is_none() {
                return Err(format!(
                    "postgres service descriptor {KIND}/{profile}: {path} names error `{key}`, \
                     which persona {} does not define",
                    desc.persona
                ));
            }
        }
        if persona
            .error(&desc.limits.statements_exceeded_error)
            .is_some_and(|e| !e.fatal)
        {
            warnings.push(format!(
                "error {} sent past the statement limit is not fatal in persona {}: the session \
                 still ends",
                desc.limits.statements_exceeded_error, desc.persona
            ));
        }
        let tls = resolve_tls(ctx, desc.tls.as_ref(), &mut warnings)?;
        let wants_tls = persona.tls.ssl_request == TlsAnswer::Accept || persona.tls.direct;
        if wants_tls && tls.is_none() {
            return Err(format!(
                "persona {} accepts TLS but neither the surface nor the service descriptor names \
                 a TLS persona and certificate",
                desc.persona
            ));
        }
        if !wants_tls && tls.is_some() {
            warnings.push(format!(
                "TLS is named but persona {} refuses SSLRequest and direct TLS",
                desc.persona
            ));
        }
        if !any_account_for(ctx, SYSTEM) {
            warnings.push(format!(
                "no persona account accepts `{SYSTEM}`: every password login is refused"
            ));
        }
        if let Some(s) = &desc.actor_state
            && ctx.shared.config.limits.max_session_ms == 0
        {
            warnings.push(format!(
                "actor tables are kept {} s but sessions are unbounded",
                s.ttl_secs
            ));
        }
        let auth = Arc::new(honey_auth(ctx, &persona));
        let tokens = token_exchange(ctx, &desc, &persona, &auth, tls.as_deref(), &mut warnings)?;
        let guard = SecretGuard::new(auth.clone(), SYSTEM);
        let fatal = Arc::new(persona_errors_fatal(&persona));
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            recorded: Arc::new(recorded),
            classifier,
            tls,
            auth,
            guard,
            fatal,
            gss,
            captured: Arc::new(desc.captured.clone()),
            limits: Arc::new(desc.limits.clone()),
            actor_state: desc.actor_state.clone().map(Arc::new),
            state: ctx.shared.state.clone(),
            bridge: desc.bridge,
            cancels: Arc::new(CancelRegistry::new(desc.cancel_keys)),
            tokens,
            warnings,
        })
    }

    fn state_key(ctx: &SessionCtx) -> Option<StateKey> {
        ctx.actor.as_ref().map(|a| StateKey {
            decoy: ctx.conn.decoy_id.clone(),
            profile: ENGINE.to_owned(),
            scope: ScopeKey::Actor(a.clone()),
            name: "tables".to_owned(),
        })
    }

    async fn load_tables(&self, ctx: &SessionCtx) -> Option<Mutex<ActorTables>> {
        let spec = self.actor_state.clone()?;
        let stored = match Self::state_key(ctx) {
            Some(key) => match tokio::time::timeout(STATE_IO, self.state.get(&key)).await {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "actor tables not loaded");
                    None
                }
                Err(_) => None,
            },
            None => None,
        };
        let ident = self.persona.startup.identifier_max_bytes;
        Some(Mutex::new(ActorTables::new(spec, ident, stored)))
    }

    async fn save_tables(&self, ctx: &SessionCtx, tables: &Mutex<ActorTables>) {
        let (Some(spec), Some(key)) = (&self.actor_state, Self::state_key(ctx)) else {
            return;
        };
        let value = {
            let t = tables.lock();
            if !t.dirty() {
                return;
            }
            t.to_value()
        };
        let ttl = Some(Duration::from_secs(spec.ttl_secs));
        match tokio::time::timeout(STATE_IO, self.state.put(&key, value, ttl)).await {
            Ok(Ok(())) => {}
            other => {
                let detail = match other {
                    Ok(Err(e)) => e.to_string(),
                    _ => "state store timed out".to_owned(),
                };
                let e = anomaly_event(ctx, "service", "actor_state_not_saved", &detail);
                ctx.emitter.emit(e).await;
            }
        }
    }

    /// Reads the first packet when the service answers a `GSSENCRequest` itself. Returns the
    /// bytes read (handed to the engine) or the end of the session.
    async fn gss_prelude(
        &self,
        answer: &GssPrelude,
        io: &mut BoxedIo,
        ctx: &SessionCtx,
    ) -> Result<Bytes, SessionEnd> {
        let mut buf = BytesMut::with_capacity(GSSENC_REQUEST.len());
        let wait = Duration::from_millis(self.persona.timeouts.authentication.ms.max(1));
        let read = async {
            while buf.len() < GSSENC_REQUEST.len() {
                let mut chunk = [0u8; GSSENC_REQUEST.len()];
                let want = GSSENC_REQUEST.len().saturating_sub(buf.len());
                let n = io
                    .read(chunk.get_mut(..want).unwrap_or_default())
                    .await
                    .unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if buf.first().is_some_and(|b| *b != 0) {
                    // Not a request packet (direct TLS, garbage): the engine decides.
                    break;
                }
            }
        };
        tokio::select! {
            r = tokio::time::timeout(wait, read) => {
                if r.is_err() {
                    return Err(SessionEnd::reason("timeout"));
                }
            }
            () = ctx.cancel.cancelled() => return Err(SessionEnd::reason("cancelled")),
        }
        if buf.as_ref() != GSSENC_REQUEST {
            return Ok(buf.freeze());
        }
        let mut d = DatabaseDetail {
            system: Some(SYSTEM.to_owned()),
            command: Some("GSSENCRequest".to_owned()),
            ..DatabaseDetail::default()
        };
        let reply = match answer {
            GssPrelude::Close => None,
            GssPrelude::Reply(bytes) => Some(bytes.clone()),
        };
        d.extra.insert(
            "answer".into(),
            serde_json::json!(if reply.is_some() { "reply" } else { "close" }),
        );
        ctx.emitter.emit(database_event(ctx, d)).await;
        if let Some(bytes) = reply {
            let _ = tokio::time::timeout(wait, async {
                io.write_all(&bytes).await?;
                io.flush().await
            })
            .await;
        }
        Err(SessionEnd::reason("gss_encryption_refused"))
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        // Statements and parameters, uploads and classification targets are cut at these.
        ctx.emitter
            .engine_cuts(&[self.persona.limits.max_event_bytes, 1024, 512]);
        let mut io = io;
        let prefix = match &self.gss {
            None => Bytes::new(),
            Some(answer) => match self.gss_prelude(answer, &mut io, &ctx).await {
                Ok(p) => p,
                Err(end) => return end,
            },
        };
        let io: BoxedIo = if prefix.is_empty() {
            io
        } else {
            Box::new(PrefixedIo::new(prefix, io))
        };
        let tables = self.load_tables(&ctx).await;
        let (queue, rx) = EventQueue::<PgEvent>::new(
            &ctx,
            self.bridge.event_queue.max(16),
            sqlcommon::EVENT_QUEUE,
        );
        let slots = Arc::new(UploadSlots::default());
        let task = EventQueue::<PgEvent>::spawn(
            Translator::new(ctx.clone(), self.guard.clone(), slots.clone())
                .engine_text_limit(self.persona.limits.max_event_bytes)
                .run(rx),
        );
        let stop = ctx.cancel.child_token();
        let events: Arc<dyn EventPush> = queue.clone();
        let session = Arc::new(PgSession {
            queue: queue.clone(),
            credential_wait: Duration::from_millis(self.bridge.credential_wait_ms),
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
                tables,
                ctx: ctx.clone(),
                events,
                engine_events: queue.clone(),
                fatal: self.fatal.clone(),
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
            cancels: self.cancels.clone(),
            tokens: self.tokens.clone(),
            ctx: ctx.clone(),
        });
        let engine = rsh_proto_postgres::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            session.clone() as Arc<dyn PgHandler>,
            ctx.env.clone(),
        );
        tokio::pin!(engine);
        let grace = Duration::from_millis(self.bridge.cancel_grace_ms);
        let result = tokio::select! {
            r = &mut engine => Some(r),
            () = ctx.cancel.cancelled() => tokio::time::timeout(grace, &mut engine).await.ok(),
        };
        let limit_hit = session.responder.limit_hit();
        if let Some(t) = session.responder.tables() {
            self.save_tables(&ctx, t).await;
        }
        drop(session);
        queue.finish(task).await;
        let cancelled = ctx.cancel.is_cancelled();
        match result {
            Some(Ok(summary)) => SessionEnd {
                close_reason: close_reason(&summary.end_reason, cancelled, limit_hit),
                tls_upgraded: summary.tls.is_some(),
            },
            Some(Err(e)) => {
                tracing::warn!(error = %e, "postgres persona refused at session start");
                SessionEnd::reason("engine_error")
            }
            None => SessionEnd::reason("cancelled"),
        }
    }
}

/// The token exchange of the persona's `gss` and `sspi` rules: the NTLM persona the
/// descriptor names, with the channel bindings of the surface's certificate.
fn token_exchange(
    ctx: &DecoyContext<'_>,
    desc: &PgServiceDescriptor,
    persona: &PgPersona,
    auth: &Arc<HoneyAuth>,
    tls: Option<&DbTls>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<dyn TokenExchangeFactory>>, String> {
    let gss = persona
        .auth
        .rules
        .iter()
        .any(|r| matches!(r.method, Method::Gss | Method::Sspi));
    let exchanged = gss && persona.auth.gss.exchange;
    match &desc.ntlm_persona {
        None => {
            if exchanged {
                warnings.push(
                    "the persona's gss/sspi rules exchange tokens but the service descriptor                      names no ntlm_persona: only the first token is captured"
                        .to_owned(),
                );
            }
            Ok(None)
        }
        Some(name) => {
            if !exchanged {
                warnings.push(format!(
                    "NTLM persona {name} is named but the engine persona has no gss or sspi                      rule that exchanges tokens"
                ));
            }
            crate::shared::credentials::ntlm_factory(
                ctx,
                name,
                auth.clone(),
                crate::shared::credentials::tls_bindings(tls),
            )
            .map(Some)
        }
    }
}

/// Keys of the persona's fatal errors.
fn persona_errors_fatal(persona: &PgPersona) -> BTreeSet<String> {
    persona
        .errors
        .iter()
        .filter(|(_, e)| e.fatal)
        .map(|(k, _)| k.clone())
        .collect()
}

fn close_reason(end: &rsh_proto_postgres::EndReason, cancelled: bool, limit_hit: bool) -> String {
    if limit_hit {
        return "statement_limit".to_owned();
    }
    match label(end, "reason").as_str() {
        "shutdown" if cancelled => "cancelled".to_owned(),
        "io" => "io_error".to_owned(),
        other => other.to_owned(),
    }
}

impl ServiceInstance for PgInstance {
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
struct PgSession {
    queue: Arc<EventQueue<PgEvent>>,
    /// Longest wait for room in the queue before the engine reads more.
    credential_wait: Duration,
    tls: Option<CapturingUpgrader>,
    auth: Arc<HoneyAuth>,
    responder: SessionResponder,
    classifier: Arc<Classifier>,
    sink: RecorderSink,
    stop: CancellationToken,
    cancels: Arc<CancelRegistry>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    ctx: SessionCtx,
}

impl PgHandler for PgSession {
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent) {
        if matches!(event.kind, PgEventKind::Credential { .. }) {
            self.on_credential(conn, event);
        } else {
            self.queue.push(event.clone());
        }
    }

    fn on_credential(&self, _conn: &ConnInfo, event: &PgEvent) -> bool {
        // A credential is noted at once, before the responder is asked about the statement
        // that writes it: what the responder reports of that statement is cut by it. One the
        // queue cannot take is in no event, so it is cut nowhere.
        let kept = self.queue.push_credential(event.clone());
        if kept && let PgEventKind::Credential { credential, .. } = &event.kind {
            self.queue
                .emitter()
                .reported()
                .note_queued(&credential.secret);
        }
        kept
    }

    fn wait_for_room(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.queue.room(self.credential_wait))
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

    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.tokens.as_deref()
    }

    fn on_backend_key(&self, conn: &ConnInfo, pid: u32, secret: &[u8]) {
        if !self.cancels.register(&conn.session_id, pid, secret) {
            tracing::debug!(
                session = %conn.session_id,
                "cancel registry full: the session's key is not registered"
            );
        }
    }

    fn on_backend_end(&self, conn: &ConnInfo, _pid: u32) {
        self.cancels.unregister(&conn.session_id);
    }

    fn on_cancel_request(&self, _conn: &ConnInfo, pid: u32, secret: &[u8]) {
        // The engine reports the request itself (`CancelRequest`); this notes whether it named
        // a live session of the surface. Published on the emitter directly: the connection
        // closes right after, and its queue with it.
        let matched = self.cancels.cancel(pid, secret);
        let mut d = DatabaseDetail {
            system: Some(SYSTEM.to_owned()),
            command: Some("CancelRequest".to_owned()),
            ..DatabaseDetail::default()
        };
        d.extra.insert("pid".into(), serde_json::json!(pid));
        d.extra.insert("routed".into(), serde_json::json!(matched));
        let event = database_event(&self.ctx, d);
        let emitter = self.ctx.emitter.clone();
        tokio::spawn(async move { emitter.emit(event).await });
    }

    fn cancel_signal(&self, conn: &ConnInfo) -> BoxFuture<'_, ()> {
        self.cancels.signal(&conn.session_id)
    }
}
