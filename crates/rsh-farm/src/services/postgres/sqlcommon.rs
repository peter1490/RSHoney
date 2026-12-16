//! Building blocks shared by the database services (`postgres` here, `mysql` includes this
//! same file with `#[path]`, so each service still builds alone behind its own feature).
//!
//! Descriptor loading, TLS (in-band upgrade with handshake capture and the TLS event), the
//! bounded queue between a synchronous engine callback and the event bus, stored objects in
//! the recording, and the typed events every database service emits (credential, command,
//! database detail, file, anomaly). Nothing here is visible to the client: every byte a client
//! sees comes from an engine persona, a dialect descriptor or a TLS persona (rule R1).

use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, TlsSummary,
    TlsUpgrader, UpgradeError,
};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CommandDetail, CommandExecution,
    CredentialAttempt, DatabaseDetail, Event, File, FileArtifact, Hashes, ObjectRef, Payload,
    Process, SecretField,
};
use rsh_recorder::{BodyMeta, BodyRole, BodyWriter};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::events::{Basis, annotate_response};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::auth::HoneyAuth;
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 4096;
/// Most items of a list (parameters, startup options, targets) copied into an event.
pub const MAX_EVENT_ITEMS: usize = 64;
/// Name of the engine-to-bus queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "db-bridge";

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// Parses descriptor `kind`/`name` from the catalogue as YAML (or JSON). A missing document
/// is an error naming it; there is no default (rule R1).
pub fn load_yaml<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = ctx
        .catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind}/{name}: {e}"))?;
    parse_yaml(&text).map_err(|e| format!("descriptor {kind}/{name}: {e}"))
}

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_yaml<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// TLS named by a service descriptor: a catalogue TLS persona and a certificate id of the
/// decoy's persona (or a catalogue certificate name).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
}

/// Bounds of the bridge between an engine and the event bus. Not visible to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLimits {
    /// Engine events queued between the engine and the bus; past it events are dropped and
    /// counted (`events_dropped`).
    pub event_queue: usize,
    /// How long a cancelled session may take to send the persona's shutdown answer before
    /// the connection is dropped, in milliseconds.
    pub cancel_grace_ms: u64,
}

/// Whether some enabled account of the decoy persona accepts `service` (else every login
/// fails).
pub fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A TLS persona and the certificate it serves.
pub struct DbTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
}

impl std::fmt::Debug for DbTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

/// The TLS of the surface: its `tls` block, else the descriptor's. `None` when neither names
/// one.
pub fn resolve_tls(
    ctx: &DecoyContext<'_>,
    descriptor: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<DbTls>>, String> {
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
        }),
        None => descriptor.cloned(),
    };
    let Some(r) = chosen else {
        return Ok(None);
    };
    let persona = ctx
        .catalog
        .tls_persona(&r.tls_persona)
        .map_err(|e| e.to_string())?;
    if !persona.alpn.protocols.is_empty() {
        warnings.push(format!(
            "TLS persona {} offers ALPN {:?} on a {} surface",
            r.tls_persona, persona.alpn.protocols, ctx.surface.protocol
        ));
    }
    let identity = ctx
        .catalog
        .identity(&ctx.decoy.id, &ctx.persona.persona, &r.certificate)
        .map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(DbTls { persona, identity })))
}

/// Stores the captured ClientHello and builds the TLS event.
async fn handshake_event(capture: &HandshakeCapture, ctx: &SessionCtx) -> Option<Event> {
    let captured = capture.take()?;
    let raw = match &captured {
        Captured::Completed(info) => Some(info.client_hello_raw.clone()),
        Captured::Failed {
            client_hello_raw, ..
        } => client_hello_raw.clone(),
    };
    let reference = match raw {
        Some(raw) if !raw.is_empty() => store_bytes(
            ctx,
            BodyRole::Other,
            "tls-client-hello",
            "application/octet-stream",
            &raw,
        )
        .await
        .map(|s| s.object_ref()),
        _ => None,
    };
    Some(ctx.emitter.event(tls_payload(&captured, reference)))
}

/// The in-band TLS upgrader handed to an engine for one session: the persona handshake with
/// capture, the clear text recorded as a child stream, the TLS event through the session's
/// queue, and the session's events stamped with the TLS summary afterwards. Cancelling the
/// session aborts a handshake in progress.
pub struct CapturingUpgrader {
    tls: Arc<DbTls>,
    ctx: SessionCtx,
    events: Arc<dyn EventPush>,
}

impl CapturingUpgrader {
    /// The upgrader of one session.
    pub fn new(tls: Arc<DbTls>, ctx: SessionCtx, events: Arc<dyn EventPush>) -> Self {
        Self { tls, ctx, events }
    }

    async fn handshake(
        &self,
        io: BoxedIo,
        conn: &ConnInfo,
    ) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
        let ctx = &self.ctx;
        let capture = HandshakeCapture::new();
        let upgrader = PersonaUpgrader::new(
            self.tls.persona.clone(),
            self.tls.identity.clone(),
            ctx.env.clone(),
        )
        .with_observer(capture.clone());
        let recording = ctx.recording_upgrader(Arc::new(upgrader));
        let result = tokio::select! {
            r = recording.upgrade(io, conn) => r,
            () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
        };
        if let Some(event) = handshake_event(&capture, ctx).await {
            self.events.push_event(event).await;
        }
        match result {
            Ok((io, summary)) => {
                Metrics::inc(&ctx.metrics.tls_handshakes);
                ctx.emitter.set_tls(summary.clone());
                Ok((io, summary))
            }
            Err(e) => {
                Metrics::inc(&ctx.metrics.tls_failures);
                tracing::debug!(error = %e, "TLS handshake failed");
                Err(e)
            }
        }
    }
}

impl TlsUpgrader for CapturingUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(self.handshake(io, conn))
    }
}

// ---------------------------------------------------------------------------------------------
// The engine-to-bus queue
// ---------------------------------------------------------------------------------------------

/// What goes through a session's queue: an engine event still to translate, or a finished
/// event (TLS handshake, captured statement).
pub enum Item<T> {
    /// An engine event.
    Engine(T),
    /// A ready event.
    Ready(Box<Event>),
}

/// Pushes finished events into a session's queue, waiting for room.
pub trait EventPush: Send + Sync + 'static {
    /// Queues `event` in order with the engine's events.
    fn push_event(&self, event: Event) -> BoxFuture<'_, ()>;
}

/// The bounded queue between an engine (whose callbacks must not block) and the bus.
pub struct EventQueue<T: Send + 'static> {
    tx: Mutex<Option<mpsc::Sender<Item<T>>>>,
    emitter: Arc<crate::events::Emitter>,
}

impl<T: Send + 'static> std::fmt::Debug for EventQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventQueue").finish_non_exhaustive()
    }
}

/// The task draining a session's queue.
#[derive(Debug)]
pub struct QueueTask(JoinHandle<()>);

impl<T: Send + 'static> EventQueue<T> {
    /// A queue of `capacity` items and its receiving end.
    pub fn new(ctx: &SessionCtx, capacity: usize) -> (Arc<Self>, mpsc::Receiver<Item<T>>) {
        let (tx, rx) = mpsc::channel(capacity.max(16));
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                emitter: ctx.emitter.clone(),
            }),
            rx,
        )
    }

    /// Queues an engine event without waiting; a full queue drops it, and the drop is
    /// counted and reported by the node.
    pub fn push(&self, event: T) {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(Item::Engine(event)).is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(EVENT_QUEUE);
        }
    }

    /// Starts the task that hands every item to `run`.
    pub fn spawn<F>(run: F) -> QueueTask
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        QueueTask(tokio::spawn(run))
    }

    /// Closes the queue and waits until every queued item was handled.
    pub async fn finish(&self, task: QueueTask) {
        drop(self.tx.lock().take());
        let _ = task.0.await;
    }
}

impl<T: Send + 'static> EventPush for EventQueue<T> {
    fn push_event(&self, event: Event) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let tx = self.tx.lock().clone();
            let sent = match tx {
                Some(tx) => tx.send(Item::Ready(Box::new(event))).await.is_ok(),
                None => false,
            };
            if !sent {
                self.emitter.event_dropped(EVENT_QUEUE);
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Stored objects
// ---------------------------------------------------------------------------------------------

/// An object the recording kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    /// SHA-256 (hex) of the stored bytes.
    pub sha256: String,
    /// Stored size.
    pub size: u64,
    /// The recorder cut it at its size limit.
    pub truncated: bool,
}

impl StoredObject {
    /// The rsh-core reference.
    pub fn object_ref(&self) -> ObjectRef {
        ObjectRef {
            sha256: Some(self.sha256.clone()),
            size: Some(self.size),
            truncated: self.truncated.then_some(true),
            ..ObjectRef::default()
        }
    }
}

/// Stores `data` in the session's recording. `None` when the recorder refuses (body limit)
/// or fails; the session goes on.
pub async fn store_bytes(
    ctx: &SessionCtx,
    role: BodyRole,
    label: &str,
    media_type: &str,
    data: &[u8],
) -> Option<StoredObject> {
    if data.is_empty() {
        return None;
    }
    let mut meta = BodyMeta::new(role);
    meta.label = Some(cap(label, 256));
    meta.media_type = Some(media_type.to_owned());
    match ctx.recorder.store_body(meta, data).await {
        Ok(entry) => Some(StoredObject {
            sha256: entry.sha256.to_hex(),
            size: entry.size,
            truncated: entry.truncated,
        }),
        Err(e) => {
            tracing::debug!(error = %e, "body not stored");
            None
        }
    }
}

/// A body streamed into the recording (uploads).
pub struct BodyCapture {
    writer: Option<BodyWriter>,
}

impl std::fmt::Debug for BodyCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyCapture")
            .field("storing", &self.writer.is_some())
            .finish()
    }
}

impl BodyCapture {
    /// Opens a body in the recording. When the recorder refuses (body limit), the bytes are
    /// still received (and hashed by the engine), only not stored.
    pub async fn open(ctx: &SessionCtx, label: &str) -> Self {
        let mut meta = BodyMeta::new(BodyRole::Upload);
        meta.label = Some(cap(label, 256));
        meta.media_type = Some("application/octet-stream".into());
        let writer = match ctx.recorder.body_writer(meta).await {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::debug!(error = %e, "upload not stored");
                None
            }
        };
        Self { writer }
    }

    /// Appends bytes. A storage failure stops storing, never the transfer.
    pub async fn write(&mut self, chunk: &[u8]) {
        if let Some(w) = self.writer.as_mut()
            && let Err(e) = w.write(chunk).await
        {
            tracing::debug!(error = %e, "upload storage failed");
            self.writer = None;
        }
    }

    /// Commits the stored object.
    pub async fn finish(self) -> Option<StoredObject> {
        match self.writer {
            Some(w) => match w.finish().await {
                Ok(entry) => Some(StoredObject {
                    sha256: entry.sha256.to_hex(),
                    size: entry.size,
                    truncated: entry.truncated,
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "upload not committed");
                    None
                }
            },
            None => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// Counts a handled statement for the node and the decoy.
pub fn count_request(ctx: &SessionCtx) {
    Metrics::inc(&ctx.metrics.requests);
    ctx.metrics.decoy(&ctx.conn.decoy_id, DecoyCounter::Request);
}

// ---------------------------------------------------------------------------------------------
// Account passwords
// ---------------------------------------------------------------------------------------------

/// Text put in place of an account's password.
pub const REDACTED: &str = "[redacted]";
/// Longest literal checked against the accounts (a password is never longer).
const MAX_SECRET_CANDIDATE: usize = 1024;
/// Most literals of one statement checked against the accounts.
pub const MAX_SECRET_CANDIDATES: usize = 64;

/// An account's identity and services (never its password).
#[derive(Clone, Debug)]
struct AccountName {
    user: String,
    domain: Option<String>,
    services: Vec<String>,
}

/// Keeps the passwords of the decoy persona's accounts out of every event: a clear secret, a
/// string literal or a parameter that is the password of any enabled account (for any of its
/// services) is replaced by [`REDACTED`]. The check goes through [`HoneyAuth::decide`]; no
/// password is read here.
#[derive(Clone)]
pub struct SecretGuard {
    auth: Arc<HoneyAuth>,
    service: String,
    accounts: Arc<Vec<AccountName>>,
}

impl std::fmt::Debug for SecretGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretGuard")
            .field("service", &self.service)
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

impl SecretGuard {
    /// A guard for `service` over the decoy persona's enabled accounts.
    pub fn new(ctx: &DecoyContext<'_>, auth: Arc<HoneyAuth>, service: &str) -> Self {
        let accounts = ctx
            .persona
            .persona
            .accounts
            .iter()
            .filter(|a| !a.disabled)
            .map(|a| AccountName {
                user: a.username.clone(),
                domain: a.domain.clone(),
                services: a.services.clone(),
            })
            .collect();
        Self {
            auth,
            service: service.to_owned(),
            accounts: Arc::new(accounts),
        }
    }

    /// Whether `secret` is the clear password of one of the persona's accounts.
    pub fn reveals_password(&self, secret: &CapturedSecret) -> bool {
        let len = match secret {
            CapturedSecret::Plaintext { password } => password.len(),
            CapturedSecret::PlaintextBytes { password } => password.len(),
            _ => return false,
        };
        if len == 0 || len > MAX_SECRET_CANDIDATE {
            return false;
        }
        self.accounts.iter().any(|a| {
            let cred = CapturedCredential {
                mechanism: "password".into(),
                username: Some(a.user.clone()),
                domain: a.domain.clone(),
                workstation: None,
                secret: secret.clone(),
            };
            a.services.iter().any(|s| {
                let service = if s == "*" { self.service.as_str() } else { s };
                matches!(
                    self.auth.decide(service, &cred),
                    AuthDecision::Accept { .. }
                )
            })
        })
    }

    /// Whether `text` is the clear password of one of the persona's accounts.
    pub fn reveals_text(&self, text: &str) -> bool {
        !text.is_empty()
            && self.reveals_password(&CapturedSecret::Plaintext {
                password: text.to_owned(),
            })
    }

    /// `text`, or [`REDACTED`] when it is an account's password.
    pub fn text(&self, text: &str) -> String {
        if self.reveals_text(text) {
            REDACTED.to_owned()
        } else {
            text.to_owned()
        }
    }

    /// `sql` with every string literal (byte range in `sql` and decoded value, from the
    /// engine's tokenizer) that is an account's password replaced by `'[redacted]'`, or
    /// `None` when no literal is one.
    pub fn scrub_sql(
        &self,
        sql: &str,
        literals: impl IntoIterator<Item = (std::ops::Range<usize>, String)>,
    ) -> Option<String> {
        let spans: Vec<std::ops::Range<usize>> = literals
            .into_iter()
            .take(MAX_SECRET_CANDIDATES)
            .filter(|(_, v)| self.reveals_text(v))
            .map(|(r, _)| r)
            .collect();
        if spans.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(sql.len());
        let mut at = 0usize;
        for r in spans {
            if r.start < at || r.end > sql.len() || !sql.is_char_boundary(r.start) {
                continue;
            }
            out.push_str(sql.get(at..r.start).unwrap_or_default());
            out.push('\'');
            out.push_str(REDACTED);
            out.push('\'');
            at = r.end;
        }
        out.push_str(sql.get(at..).unwrap_or_default());
        Some(out)
    }
}

/// The credential event of an attempt. `extra` carries protocol details (method, plugin,
/// verification); the secret stays as captured (the ingest workers seal it) unless it is the
/// clear password of one of the persona's accounts, which is redacted.
pub fn credential_event(
    ctx: &SessionCtx,
    guard: &SecretGuard,
    service: &str,
    credential: &CapturedCredential,
    decision: Option<&AuthDecision>,
    extra: Map<String, Value>,
) -> Event {
    // A password typed into another field (role, database, application name).
    let scrub = |v: &Option<String>| match v {
        Some(t) if guard.reveals_text(t) => Some(REDACTED.to_owned()),
        other => other.clone(),
    };
    let shown = CapturedCredential {
        mechanism: credential.mechanism.clone(),
        username: scrub(&credential.username),
        domain: scrub(&credential.domain),
        workstation: scrub(&credential.workstation),
        secret: credential.secret.clone(),
    };
    let mut attempt = CredentialAttempt::from_captured(service, &shown, decision);
    attempt.credential.honey_account = Some(guard.auth.is_honey_credential(credential));
    if guard.reveals_password(&credential.secret) {
        attempt.credential.secret = Some(SecretField::Redacted);
        attempt.credential.extra.insert(
            "secret_redacted".into(),
            Value::String("account_password".into()),
        );
    }
    attempt.credential.extra.extend(extra);
    ctx.emitter.event(Payload::Credential(attempt))
}

/// A `rshoney.db` event.
pub fn database_event(ctx: &SessionCtx, detail: DatabaseDetail) -> Event {
    ctx.emitter.event(Payload::Database(detail))
}

/// A `rshoney.command` event for one statement (a new transaction) with the basis of its
/// answer.
pub fn command_event(
    ctx: &SessionCtx,
    sequence: u64,
    command_line: String,
    basis: Basis,
    route: Option<&str>,
    extra: Map<String, Value>,
) -> Event {
    let name = command_line
        .split_whitespace()
        .next()
        .map(|w| cap(&w.to_ascii_uppercase(), 64));
    let process = Process {
        command_line: Some(command_line),
        name,
        ..Process::default()
    };
    let mut detail = CommandDetail {
        interface: Some("sql".into()),
        sequence: Some(sequence),
        synthetic: Some(matches!(basis, Basis::Synthetic)),
        ..CommandDetail::default()
    };
    detail.extra.extend(extra);
    let mut event = ctx
        .emitter
        .transaction_event(Payload::Command(CommandExecution {
            process,
            detail: Some(detail),
        }));
    annotate_response(&mut event, basis, route);
    event
}

/// What a file event says about a captured object.
#[derive(Clone, Debug, Default)]
pub struct FileFacts {
    /// Name the attacker gave (copy target, path, label).
    pub name: Option<String>,
    /// The object the recording kept.
    pub stored: Option<StoredObject>,
    /// SHA-256 (hex) of every byte received, when known (may differ from the stored
    /// object's when the store cut it).
    pub sha256: Option<String>,
    /// Bytes received.
    pub size: u64,
    /// Protocol details.
    pub extra: Map<String, Value>,
}

/// The `rshoney.file` event of a captured object.
pub fn file_event(ctx: &SessionCtx, via: &str, origin: ArtifactOrigin, facts: FileFacts) -> Event {
    let FileFacts {
        name,
        stored,
        sha256,
        size,
        extra,
    } = facts;
    let mut artifact = ArtifactDetail {
        origin: Some(origin),
        names: name.clone().map(|n| vec![n]),
        via: Some(via.to_owned()),
        object: stored.as_ref().map(StoredObject::object_ref),
        ..ArtifactDetail::default()
    };
    artifact.extra.extend(extra);
    let sha = sha256.or_else(|| stored.as_ref().map(|s| s.sha256.clone()));
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name,
            size: Some(size),
            mime_type: Some("application/octet-stream".into()),
            hash: sha.map(|s| Hashes {
                sha256: Some(s),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact,
    }))
}

/// The anomaly event of a protocol anomaly.
pub fn anomaly_event(ctx: &SessionCtx, protocol: &str, code: &str, detail: &str) -> Event {
    ctx.emitter.event(Payload::Anomaly(AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(cap(code, 128)),
        detail: Some(cap(detail, MAX_EVENT_TEXT)),
        ..AnomalyDetail::default()
    }))
}

/// The snake-case label of a serde unit enum value or of a tagged enum's tag field.
pub fn label<T: serde::Serialize>(v: &T, tag: &str) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => m
            .get(tag)
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// A compact JSON rendering of a value for an event detail, bounded.
pub fn json_text<T: serde::Serialize>(v: &T) -> String {
    cap(
        &serde_json::to_string(v).unwrap_or_default(),
        MAX_EVENT_TEXT,
    )
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// At most `max` characters of `s`.
pub fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Bytes as text (non-UTF-8 replaced), at most [`MAX_EVENT_TEXT`] characters.
pub fn lossy(b: &[u8]) -> String {
    let end = b.len().min(MAX_EVENT_TEXT.saturating_mul(4));
    cap(
        &String::from_utf8_lossy(b.get(..end).unwrap_or_default()),
        MAX_EVENT_TEXT,
    )
}

/// Bytes as lower-case hex, at most `max_bytes` of them.
pub fn hex_capped(b: &[u8], max_bytes: usize) -> String {
    hex::encode(b.get(..b.len().min(max_bytes)).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_helpers_are_bounded() {
        let long = "é".repeat(MAX_EVENT_TEXT * 2);
        assert_eq!(cap(&long, 10).chars().count(), 10);
        assert_eq!(lossy(long.as_bytes()).chars().count(), MAX_EVENT_TEXT);
        assert_eq!(lossy(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(hex_capped(&[1, 2, 3], 2), "0102");
    }

    #[test]
    fn labels_of_tagged_and_unit_enums() {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Unit {
            ClientClosed,
        }
        #[derive(serde::Serialize)]
        #[serde(tag = "reason", rename_all = "snake_case")]
        enum Tagged {
            Timeout { state: String },
        }
        assert_eq!(label(&Unit::ClientClosed, "reason"), "client_closed");
        assert_eq!(
            label(
                &Tagged::Timeout {
                    state: "idle".into()
                },
                "reason"
            ),
            "timeout"
        );
    }

    proptest::proptest! {
        #[test]
        fn lossy_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20000)) {
            let s = lossy(&bytes);
            proptest::prop_assert!(s.chars().count() <= MAX_EVENT_TEXT);
        }
    }
}
