//! Building blocks shared by the mail services (SMTP here, IMAP and POP3 under
//! `services::imap::mailbox`): descriptor loading, TLS (in-band and implicit) with handshake
//! capture and the TLS event, the credential policy, the NTLM factory, the bounded event pump
//! between an engine and the bus, message storage in the recording, and text helpers.
//!
//! Nothing here is visible to the client: every byte a client sees comes from an engine
//! persona or a TLS persona named by a descriptor (rule R1).

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    TlsSummary, TlsUpgrader, TokenExchangeFactory, UpgradeError,
};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CredentialAttempt, Event, File, FileArtifact,
    Hashes, LineCommand, LineDetail, ObjectRef, Payload,
};
use rsh_recorder::{BodyMeta, BodyRole, BodyWriter};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::metrics::{DecoyCounter, Metrics};
use crate::services::{DecoyContext, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};

/// Longest text (in characters) copied from client input into an event field.
pub const MAX_EVENT_TEXT: usize = 2048;
/// Bytes of a message kept in memory to read its header fields for the event.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Longest header value (in characters) written to an event.
const MAX_HEADER_VALUE: usize = 1024;
/// Stored objects remembered until the engine reports the message they belong to.
const MAX_PENDING_OBJECTS: usize = 4;

fn default_event_queue() -> usize {
    1024
}

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

/// TLS settings named by a service descriptor: a catalogue TLS persona and a certificate id
/// of the decoy's persona (or a catalogue certificate name).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
}

/// Override of the engine persona and TLS for one surface protocol (`submission`, `imaps`…).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceOverride {
    /// Engine persona for surfaces of this protocol.
    #[serde(default)]
    pub persona: Option<String>,
    /// TLS for surfaces of this protocol (a surface `tls` block still wins).
    #[serde(default)]
    pub tls: Option<TlsRef>,
}

/// Bounds of the bridge between an engine and the event bus. Not visible to the client.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLimits {
    /// Events queued between the engine and the bus; past it events are dropped and counted
    /// as rejected.
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
}

impl Default for BridgeLimits {
    fn default() -> Self {
        Self {
            event_queue: default_event_queue(),
        }
    }
}

/// Parses descriptor `kind`/`name` from the catalogue as YAML (or JSON).
pub fn load_descriptor<T: DeserializeOwned>(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<T, String> {
    let text = ctx
        .catalog
        .descriptor(kind, name)
        .map_err(|e| e.to_string())?;
    parse_descriptor(&text).map_err(|e| format!("descriptor {kind}/{name}: {e}"))
}

/// Parses a descriptor text as YAML (a superset of JSON).
pub fn parse_descriptor<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
}

/// The descriptor text and its SHA-256 (hex), for documents that key shared state.
pub fn descriptor_text(
    ctx: &DecoyContext<'_>,
    kind: &str,
    name: &str,
) -> Result<(String, String), String> {
    use sha2::Digest;
    let text = ctx
        .catalog
        .descriptor(kind, name)
        .map_err(|e| e.to_string())?;
    let digest = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    Ok((text, digest))
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A TLS persona and the certificate it serves.
pub struct MailTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
}

impl std::fmt::Debug for MailTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

/// How a surface serves TLS.
#[derive(Debug, Default, Clone)]
pub struct SurfaceTls {
    /// TLS persona and certificate, when the surface offers TLS at all.
    pub tls: Option<Arc<MailTls>>,
    /// TLS from the first byte (`smtps`, `imaps`, `pop3s`); otherwise in band.
    pub implicit: bool,
}

/// Resolves the TLS of the surface: the surface's `tls` block, else the override for its
/// protocol, else the descriptor's. Implicit-TLS protocols must have one.
pub fn resolve_tls(
    ctx: &DecoyContext<'_>,
    implicit_protocols: &[&str],
    over: Option<&TlsRef>,
    descriptor: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<SurfaceTls, String> {
    let implicit = implicit_protocols
        .iter()
        .any(|p| ctx.surface.protocol.eq_ignore_ascii_case(p));
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
        }),
        None => over.or(descriptor).cloned(),
    };
    let Some(r) = chosen else {
        if implicit {
            return Err(format!(
                "{} surface on port {} has no tls block and the service descriptor names no tls",
                ctx.surface.protocol, ctx.surface.port
            ));
        }
        return Ok(SurfaceTls {
            tls: None,
            implicit,
        });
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
    Ok(SurfaceTls {
        tls: Some(Arc::new(MailTls { persona, identity })),
        implicit,
    })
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
        Some(raw) if !raw.is_empty() => {
            let mut meta = BodyMeta::new(BodyRole::Other);
            meta.label = Some("tls-client-hello".into());
            meta.media_type = Some("application/octet-stream".into());
            match ctx.recorder.store_body(meta, &raw).await {
                Ok(entry) => Some(ObjectRef {
                    sha256: Some(entry.sha256.to_hex()),
                    size: Some(entry.size),
                    ..ObjectRef::default()
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "client hello not stored");
                    None
                }
            }
        }
        _ => None,
    };
    Some(ctx.emitter.event(tls_payload(&captured, reference)))
}

/// One server handshake with capture: the clear text is recorded as a child stream, the TLS
/// event goes through `pump`, and the session's events carry the TLS summary afterwards.
async fn handshake(
    tls: &MailTls,
    io: BoxedIo,
    conn: &ConnInfo,
    ctx: &SessionCtx,
    pump: &EventPump,
) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
    let capture = HandshakeCapture::new();
    let upgrader = PersonaUpgrader::new(tls.persona.clone(), tls.identity.clone(), ctx.env.clone())
        .with_observer(capture.clone());
    let recording = ctx.recording_upgrader(Arc::new(upgrader));
    let result = tokio::select! {
        r = recording.upgrade(io, conn) => r,
        () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
    };
    if let Some(event) = handshake_event(&capture, ctx).await {
        pump.send(event).await;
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

/// TLS from the first byte. On success the returned [`ConnInfo`] carries the TLS summary.
pub async fn implicit_handshake(
    tls: &MailTls,
    io: BoxedIo,
    ctx: &SessionCtx,
    pump: &EventPump,
) -> Result<(BoxedIo, ConnInfo), SessionEnd> {
    let conn = ctx.emitter.conn();
    match handshake(tls, io, &conn, ctx, pump).await {
        Ok((io, _)) => Ok((io, ctx.emitter.conn())),
        Err(_) if ctx.cancel.is_cancelled() => Err(SessionEnd::reason("cancelled")),
        Err(_) => Err(SessionEnd::reason("tls_failed")),
    }
}

/// The in-band upgrader (STARTTLS, STLS) handed to an engine for one session.
pub struct StartTls {
    tls: Arc<MailTls>,
    ctx: SessionCtx,
    pump: Arc<EventPump>,
}

impl StartTls {
    /// The upgrader of one session.
    pub fn new(tls: Arc<MailTls>, ctx: SessionCtx, pump: Arc<EventPump>) -> Self {
        Self { tls, ctx, pump }
    }
}

impl TlsUpgrader for StartTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(handshake(&self.tls, io, conn, &self.ctx, &self.pump))
    }
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// Challenge–response schemes whose response the engine (or the NTLM exchange) verifies
/// against [`AuthPolicy::known_password`] after the policy accepted the account.
const VERIFIED_SCHEMES: &[&str] = &["cram-md5", "apop", "ntlmv2", "ntlmv1", "ntlmv1-ess", "lm"];

/// The persona's account table as the mail engines need it: plain-text secrets are decided by
/// [`HoneyAuth`]; a challenge–response of a verified scheme is accepted for an account that
/// exists for the service, and the engine then checks the response against the known
/// password (rejecting it when it does not verify).
#[derive(Clone, Debug)]
pub struct MailAuth {
    inner: HoneyAuth,
}

impl MailAuth {
    /// Over the decoy's honey accounts.
    pub fn new(inner: HoneyAuth) -> Self {
        Self { inner }
    }

    /// The account table.
    pub fn honey(&self) -> &HoneyAuth {
        &self.inner
    }

    /// The synchronous verdict.
    pub fn decide(&self, service: &str, cred: &CapturedCredential) -> AuthDecision {
        match &cred.secret {
            CapturedSecret::ChallengeResponse { scheme, .. }
                if VERIFIED_SCHEMES
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(scheme)) =>
            {
                let Some(user) = cred.username.as_deref() else {
                    return AuthDecision::Reject;
                };
                match self
                    .inner
                    .known_password(service, user, cred.domain.as_deref())
                {
                    Some(password) => {
                        let probe = CapturedCredential {
                            secret: CapturedSecret::Plaintext { password },
                            ..cred.clone()
                        };
                        self.inner.decide(service, &probe)
                    }
                    None => AuthDecision::Reject,
                }
            }
            _ => self.inner.decide(service, cred),
        }
    }
}

impl AuthPolicy for MailAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(service, credential);
        Box::pin(async move { d })
    }

    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        self.inner.known_password(service, user, domain)
    }
}

/// Whether some enabled account accepts `service` (else every login fails).
pub fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

/// The NTLM/SPNEGO exchange factory named by a descriptor. `offered` lists the persona's
/// token-exchange mechanisms: when it is not empty the descriptor must name a persona.
pub fn ntlm_factory(
    ctx: &DecoyContext<'_>,
    name: Option<&str>,
    offered: &[String],
    auth: Arc<MailAuth>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<dyn TokenExchangeFactory>>, String> {
    match name {
        None if !offered.is_empty() => Err(format!(
            "the engine persona offers {} but the service descriptor names no ntlm_persona",
            offered.join(", ")
        )),
        None => Ok(None),
        Some(name) => {
            if offered.is_empty() {
                warnings.push(format!(
                    "NTLM persona {name} is named but the engine persona offers no token exchange"
                ));
            }
            let persona = ctx.catalog.ntlm_persona(name).map_err(|e| e.to_string())?;
            let factory = rsh_proto_ntlm::NtlmFactory::new(
                persona,
                auth as Arc<dyn AuthPolicy>,
                ctx.shared.env.clone(),
            )
            .map_err(|e| format!("NTLM persona {name}: {e}"))?;
            Ok(Some(Arc::new(factory) as Arc<dyn TokenExchangeFactory>))
        }
    }
}

/// The credential event of an attempt.
pub fn credential_event(
    ctx: &SessionCtx,
    honey: &HoneyAuth,
    service: &str,
    credential: &CapturedCredential,
    decision: Option<&AuthDecision>,
    authzid: Option<&str>,
) -> Event {
    let mut attempt = CredentialAttempt::from_captured(service, credential, decision);
    attempt.credential.honey_account = Some(
        credential
            .username
            .as_deref()
            .is_some_and(|u| honey.is_honey(u)),
    );
    if let Some(z) = authzid {
        attempt
            .credential
            .extra
            .insert("authzid".into(), Value::String(capped_str(z)));
    }
    ctx.emitter.event(Payload::Credential(attempt))
}

/// A user name given before an authentication was abandoned (no secret, no verdict).
pub fn aborted_credential(mechanism: &str, username: &str) -> CapturedCredential {
    CapturedCredential {
        mechanism: mechanism.to_ascii_lowercase(),
        username: Some(username.to_owned()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::None,
    }
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// The bounded queue between an engine (whose callbacks must not block) and the bus.
pub struct EventPump {
    tx: Mutex<Option<mpsc::Sender<Event>>>,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for EventPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPump").finish_non_exhaustive()
    }
}

/// The task emitting a session's queued events.
#[derive(Debug)]
pub struct PumpTask(JoinHandle<()>);

impl EventPump {
    /// A pump for one session, and the task that empties it into the session's emitter.
    pub fn start(ctx: &SessionCtx, capacity: usize) -> (Arc<Self>, PumpTask) {
        let (tx, mut rx) = mpsc::channel::<Event>(capacity.max(1));
        let emitter = ctx.emitter.clone();
        let task = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                emitter.emit(e).await;
            }
        });
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
                metrics: ctx.metrics.clone(),
            }),
            PumpTask(task),
        )
    }

    /// Queues `event` without waiting; a full queue drops it (counted as rejected).
    pub fn push(&self, event: Event) {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(event).is_ok(),
            None => false,
        };
        if !sent {
            Metrics::inc(&self.metrics.events_rejected);
            tracing::warn!("mail event queue full or closed: event dropped");
        }
    }

    /// Queues `event`, waiting for room.
    pub async fn send(&self, event: Event) {
        let tx = self.tx.lock().clone();
        match tx {
            Some(tx) => {
                if tx.send(event).await.is_err() {
                    Metrics::inc(&self.metrics.events_rejected);
                }
            }
            None => Metrics::inc(&self.metrics.events_rejected),
        }
    }

    /// Closes the queue and waits until every queued event was emitted.
    pub async fn finish(&self, task: PumpTask) {
        drop(self.tx.lock().take());
        let _ = task.0.await;
    }
}

/// Counts a handled command for the node and the decoy.
pub fn count_request(ctx: &SessionCtx) {
    Metrics::inc(&ctx.metrics.requests);
    ctx.metrics.decoy(&ctx.conn.decoy_id, DecoyCounter::Request);
}

/// The anomaly event of a protocol anomaly. `code` is the engine's anomaly kind.
pub fn anomaly_event(
    ctx: &SessionCtx,
    protocol: &str,
    code: &str,
    detail: &str,
    raw: Option<&[u8]>,
) -> Event {
    let mut a = AnomalyDetail {
        protocol: Some(protocol.to_owned()),
        code: Some(code.to_owned()),
        detail: Some(capped_str(detail)),
        ..AnomalyDetail::default()
    };
    if let Some(raw) = raw {
        a.extra
            .insert("excerpt".into(), Value::String(lossy_capped(raw)));
    }
    ctx.emitter.event(Payload::Anomaly(a))
}

/// The snake-case label of a serde unit enum value (engine kinds, reasons).
pub fn label<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_owned(),
    }
}

/// The close reason of an engine end reason tagged `reason` (`quit`, `client_closed`,
/// `timeout`…). The engine's `shutdown` is `cancelled` when the node cancelled the session.
pub fn close_reason<T: serde::Serialize>(reason: &T, cancelled: bool) -> String {
    let label = match serde_json::to_value(reason) {
        Ok(Value::Object(m)) => m
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        Ok(Value::String(s)) => s,
        _ => "unknown".to_owned(),
    };
    match label.as_str() {
        "shutdown" if cancelled => "cancelled".to_owned(),
        "io" => "io_error".to_owned(),
        _ => label,
    }
}

/// A JSON rendering of an engine event for `rshoney.line` details: byte arrays named `raw`
/// become lossy text.
pub fn jsonify<T: serde::Serialize>(v: &T) -> Value {
    let mut value = serde_json::to_value(v).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        textify_raw(map);
    }
    value
}

fn textify_raw(map: &mut Map<String, Value>) {
    if let Some(Value::Array(items)) = map.get("raw") {
        let bytes: Vec<u8> = items
            .iter()
            .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
        map.insert("raw".into(), Value::String(lossy_capped(&bytes)));
    }
}

/// A `rshoney.line` event for one command (a new transaction).
pub fn line_event(
    ctx: &SessionCtx,
    line: LineDetail,
    email: Option<rsh_core::event::Email>,
) -> Event {
    ctx.emitter
        .transaction_event(Payload::Line(LineCommand { line, email }))
}

/// Splits a command line as sent into its verb and argument (case preserved). `skip` leading
/// tokens are dropped first (the IMAP tag), `words` tokens form the verb (`UID FETCH`).
pub fn split_command(raw: &[u8], skip: usize, words: usize) -> (Option<String>, Option<String>) {
    let text = lossy_capped(raw);
    let mut rest = text.as_str();
    for _ in 0..skip {
        rest = rest.trim_start_matches(' ');
        rest = rest.find(' ').map_or("", |i| rest.get(i..).unwrap_or(""));
    }
    rest = rest.trim_start_matches(' ');
    let mut end = 0usize;
    let mut taken = 0usize;
    let bytes = rest.as_bytes();
    while taken < words.max(1) && end < bytes.len() {
        while end < bytes.len() && bytes.get(end) == Some(&b' ') {
            end = end.saturating_add(1);
        }
        while end < bytes.len() && bytes.get(end) != Some(&b' ') {
            end = end.saturating_add(1);
        }
        taken = taken.saturating_add(1);
    }
    let verb = rest.get(..end).unwrap_or("").trim();
    let arg = rest.get(end..).unwrap_or("").trim_start_matches(' ');
    (
        (!verb.is_empty()).then(|| verb.to_owned()),
        (!arg.is_empty()).then(|| arg.to_owned()),
    )
}

// ---------------------------------------------------------------------------------------------
// Stored messages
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
            truncated: Some(self.truncated),
            ..ObjectRef::default()
        }
    }
}

/// A message a sink received: what the recording kept and its first bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedMessage {
    /// SHA-256 (hex) the engine computed over the bytes it handed to the sink.
    pub key: String,
    /// The stored object, when the recording kept it.
    pub object: Option<StoredObject>,
    /// The first bytes of the message (at most [`MAX_HEAD_BYTES`]).
    pub head: Vec<u8>,
    /// Principals whose mailbox received a copy (SMTP local delivery).
    pub delivered: Vec<String>,
}

/// Messages captured by a sink, waiting for the engine event that reports them.
#[derive(Debug, Default)]
pub struct ObjectSlot {
    pending: Mutex<VecDeque<CapturedMessage>>,
}

impl ObjectSlot {
    /// Remembers a message (the oldest is forgotten past a small bound).
    pub fn put(&self, m: CapturedMessage) {
        let mut p = self.pending.lock();
        if p.len() >= MAX_PENDING_OBJECTS {
            p.pop_front();
        }
        p.push_back(m);
    }

    /// The message whose engine digest is `key`, else the most recent one.
    pub fn take(&self, key: &str) -> Option<CapturedMessage> {
        let mut p = self.pending.lock();
        match p.iter().position(|m| m.key.eq_ignore_ascii_case(key)) {
            Some(i) => p.remove(i),
            None => p.pop_back(),
        }
    }
}

/// Streams one message into the recording and keeps its head for the event.
pub struct MessageCapture {
    body: Option<BodyWriter>,
    head: Vec<u8>,
}

impl std::fmt::Debug for MessageCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageCapture")
            .field("storing", &self.body.is_some())
            .field("head", &self.head.len())
            .finish()
    }
}

impl MessageCapture {
    /// Opens a body in the recording (`label` names the origin). When the recorder refuses
    /// (body limit), the message is still received, only not stored.
    pub async fn open(ctx: &SessionCtx, label: &str) -> Self {
        let mut meta = BodyMeta::new(BodyRole::Upload);
        meta.label = Some(label.to_owned());
        meta.media_type = Some("message/rfc822".into());
        let body = match ctx.recorder.body_writer(meta).await {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::debug!(error = %e, "message not stored");
                None
            }
        };
        Self {
            body,
            head: Vec::new(),
        }
    }

    /// Appends bytes. A storage failure stops storing, never the transfer.
    pub async fn write(&mut self, chunk: &[u8]) {
        let room = MAX_HEAD_BYTES.saturating_sub(self.head.len());
        if room > 0 {
            self.head
                .extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or(&[]));
        }
        if let Some(w) = self.body.as_mut()
            && let Err(e) = w.write(chunk).await
        {
            tracing::debug!(error = %e, "message storage failed");
            self.body = None;
        }
    }

    /// Commits the stored object and returns it with the message head.
    pub async fn finish(self) -> (Option<StoredObject>, Vec<u8>) {
        let stored = match self.body {
            Some(w) => match w.finish().await {
                Ok(entry) => Some(StoredObject {
                    sha256: entry.sha256.to_hex(),
                    size: entry.size,
                    truncated: entry.truncated,
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "message not committed");
                    None
                }
            },
            None => None,
        };
        (stored, self.head)
    }
}

/// The `rshoney.file` event of a stored message (dataset of uploaded artifacts).
pub fn file_event(
    ctx: &SessionCtx,
    via: &str,
    object: &StoredObject,
    name: Option<String>,
) -> Event {
    ctx.emitter.event(Payload::File(FileArtifact {
        file: File {
            name: name.clone(),
            size: Some(object.size),
            mime_type: Some("message/rfc822".into()),
            hash: Some(Hashes {
                sha256: Some(object.sha256.clone()),
                ..Hashes::default()
            }),
            ..File::default()
        },
        artifact: ArtifactDetail {
            origin: Some(ArtifactOrigin::Upload),
            names: name.map(|n| vec![n]),
            via: Some(via.to_owned()),
            object: Some(object.object_ref()),
            ..ArtifactDetail::default()
        },
    }))
}

/// Header fields of a message, as far as its first bytes show them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageHead {
    /// Addresses of `From:`.
    pub from: Vec<String>,
    /// `Subject:`, undecoded.
    pub subject: Option<String>,
    /// `Message-ID:`.
    pub message_id: Option<String>,
    /// `X-Mailer:` or `User-Agent:`.
    pub x_mailer: Option<String>,
    /// `Content-Type:`.
    pub content_type: Option<String>,
}

/// Reads the header fields of `head` (the first bytes of a message). Bounded, lossy, never
/// fails: malformed input yields fewer fields.
pub fn parse_head(head: &[u8]) -> MessageHead {
    let end = find(head, b"\r\n\r\n")
        .or_else(|| find(head, b"\n\n"))
        .unwrap_or(head.len());
    let text = String::from_utf8_lossy(head.get(..end).unwrap_or(&[]));
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = fields.last_mut()
                && v.chars().count() < MAX_HEADER_VALUE
            {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if fields.len() >= 256 {
                break;
            }
            fields.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.chars().take(MAX_HEADER_VALUE).collect::<String>())
    };
    MessageHead {
        from: get("from").map(|v| addresses(&v)).unwrap_or_default(),
        subject: get("subject"),
        message_id: get("message-id"),
        x_mailer: get("x-mailer").or_else(|| get("user-agent")),
        content_type: get("content-type"),
    }
}

/// Addresses in an address-list header value (bracketed when brackets are used).
fn addresses(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find('<') {
        let after = rest.get(open.saturating_add(1)..).unwrap_or("");
        let Some(close) = after.find('>') else { break };
        let a = after.get(..close).unwrap_or("").trim();
        if !a.is_empty() && out.len() < 16 {
            out.push(a.chars().take(320).collect());
        }
        rest = after.get(close.saturating_add(1)..).unwrap_or("");
    }
    if out.is_empty() {
        for part in value.split(',') {
            let a = part.trim();
            if a.contains('@') && out.len() < 16 {
                out.push(a.chars().take(320).collect());
            }
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------------

/// Bytes as text (non-UTF-8 replaced), at most [`MAX_EVENT_TEXT`] characters.
pub fn lossy_capped(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(
        b.get(..MAX_EVENT_TEXT.saturating_mul(4).min(b.len()))
            .unwrap_or(&[]),
    );
    capped_str(&s)
}

/// At most [`MAX_EVENT_TEXT`] characters of `s`.
pub fn capped_str(s: &str) -> String {
    s.chars().take(MAX_EVENT_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_split_with_case_preserved() {
        assert_eq!(
            split_command(b"ehlo Client.Example", 0, 1),
            (Some("ehlo".into()), Some("Client.Example".into()))
        );
        assert_eq!(
            split_command(b"a1 uid fetch 1:* (FLAGS)", 1, 2),
            (Some("uid fetch".into()), Some("1:* (FLAGS)".into()))
        );
        assert_eq!(split_command(b"", 0, 1), (None, None));
        assert_eq!(split_command(b"a1", 1, 1), (None, None));
        assert_eq!(split_command(b"QUIT", 0, 1), (Some("QUIT".into()), None));
    }

    #[test]
    fn message_head_fields() {
        let h = parse_head(
            b"From: \"A, B\" <a@example.test>\r\nSubject: hello\r\n world\r\nMessage-ID: <x@y>\r\nUser-Agent: test/1\r\nContent-Type: text/plain\r\n\r\nFrom: not@header\r\n",
        );
        assert_eq!(h.from, vec!["a@example.test".to_owned()]);
        assert_eq!(h.subject.as_deref(), Some("hello world"));
        assert_eq!(h.message_id.as_deref(), Some("<x@y>"));
        assert_eq!(h.x_mailer.as_deref(), Some("test/1"));
        assert_eq!(h.content_type.as_deref(), Some("text/plain"));
        assert_eq!(parse_head(b"").from, Vec::<String>::new());
        assert_eq!(
            parse_head(b"From: x@y.test\n\n").from,
            vec!["x@y.test".to_owned()]
        );
    }

    #[test]
    fn raw_byte_arrays_become_text() {
        #[derive(serde::Serialize)]
        struct E {
            raw: Vec<u8>,
            n: u32,
        }
        let v = jsonify(&E {
            raw: b"ab\xffc".to_vec(),
            n: 3,
        });
        assert_eq!(v["raw"], Value::String("ab\u{fffd}c".into()));
        assert_eq!(v["n"], 3);
    }

    #[test]
    fn slot_matches_by_digest_then_recency() {
        let slot = ObjectSlot::default();
        for i in 0..6u8 {
            slot.put(CapturedMessage {
                key: format!("{i:064x}"),
                head: vec![i],
                ..CapturedMessage::default()
            });
        }
        assert_eq!(
            slot.take(&format!("{:064x}", 3)).map(|m| m.head),
            Some(vec![3])
        );
        assert_eq!(slot.take("nope").map(|m| m.head), Some(vec![5]));
        assert!(
            slot.take(&format!("{:064x}", 0))
                .is_some_and(|m| m.head != vec![0])
        );
    }

    proptest::proptest! {
        #[test]
        fn text_helpers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            let _ = parse_head(&bytes);
            let _ = split_command(&bytes, 1, 2);
            let s = lossy_capped(&bytes);
            proptest::prop_assert!(s.chars().count() <= MAX_EVENT_TEXT);
        }
    }
}
