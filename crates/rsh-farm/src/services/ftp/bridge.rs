//! What the FTP engine calls back into for one session: event translation, uploads into the
//! recording, passive data connections through the node's data-listener hook, active mode
//! refused (never dialled), TLS with handshake capture.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CredentialAttempt, Event, File, FileArtifact,
    Hashes, LineCommand, LineDetail, ObjectRef, Payload,
};
use rsh_proto_ftp::{
    DataChannelProvider, DataError, FtpEvent, FtpEventKind, FtpFileSystem, FtpHandler,
    PassiveListener, PassiveRequest, SinkError, UploadInfo, UploadOutcome, UploadSink,
    UploadWriter,
};
use rsh_recorder::{BodyMeta, BodyRole, BodyWriter};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::descriptor::{CaptureSpec, DataSpec};
use crate::events::Emitter;
use crate::frontend::data::{DataListenRequest, DataListener, DataListeners};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;
use crate::shared::auth::HoneyAuth;
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};

/// Engine name in events.
pub const PROTOCOL: &str = "ftp";
/// Name of the bridge's event queue in `events_dropped` events.
pub const EVENT_QUEUE: &str = "ftp-bridge";
/// Label of recorded data streams.
pub const DATA_LABEL: &str = "ftp-data";
/// Longest text (in characters) copied from client input into an event field.
const MAX_TEXT: usize = 2048;
/// Uploads remembered until the engine reports them.
const MAX_PENDING_UPLOADS: usize = 4;

/// Lossy UTF-8 of attacker bytes, capped.
pub fn lossy_capped(b: &[u8]) -> String {
    String::from_utf8_lossy(b).chars().take(MAX_TEXT).collect()
}

fn capped(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// The snake-case label of a serde unit enum value.
pub fn label<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_owned(),
    }
}

/// The session close reason of an engine end reason (`shutdown` is `cancelled` when the node
/// cancelled the session).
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

/// JSON of an engine value with byte arrays named `raw`/`name_raw` turned into lossy text.
fn jsonify<T: serde::Serialize>(v: &T) -> Value {
    let mut value = serde_json::to_value(v).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        for key in ["raw", "name_raw", "username_raw"] {
            if let Some(Value::Array(items)) = map.get(key) {
                let bytes: Vec<u8> = items
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect();
                map.insert(key.into(), Value::String(lossy_capped(&bytes)));
            }
        }
    }
    value
}

// ---------------------------------------------------------------------------------------------
// Event pump
// ---------------------------------------------------------------------------------------------

/// The bounded queue between the engine (whose callbacks must not block) and the bus.
pub struct Pump {
    tx: Mutex<Option<mpsc::Sender<Event>>>,
    emitter: Arc<Emitter>,
}

impl std::fmt::Debug for Pump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pump").finish_non_exhaustive()
    }
}

/// The task emptying a pump.
#[derive(Debug)]
pub struct PumpTask(JoinHandle<()>);

impl Pump {
    /// A pump for one session and the task that empties it into the session's emitter.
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
                emitter: ctx.emitter.clone(),
            }),
            PumpTask(task),
        )
    }

    /// Queues without waiting; a full queue drops the event, counted and reported.
    pub fn push(&self, event: Event) {
        let sent = match self.tx.lock().as_ref() {
            Some(tx) => tx.try_send(event).is_ok(),
            None => false,
        };
        if !sent {
            self.emitter.event_dropped(EVENT_QUEUE);
        }
    }

    /// Queues, waiting for room.
    pub async fn send(&self, event: Event) {
        let tx = self.tx.lock().clone();
        match tx {
            Some(tx) => {
                if tx.send(event).await.is_err() {
                    self.emitter.event_dropped(EVENT_QUEUE);
                }
            }
            None => self.emitter.event_dropped(EVENT_QUEUE),
        }
    }

    /// Closes the queue and waits until every queued event was emitted.
    pub async fn finish(&self, task: PumpTask) {
        drop(self.tx.lock().take());
        let _ = task.0.await;
    }
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A TLS persona and the certificate it serves.
pub struct FtpTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
}

impl std::fmt::Debug for FtpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

async fn handshake_event(
    capture: &HandshakeCapture,
    ctx: &SessionCtx,
    control: bool,
) -> Option<Event> {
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
    let mut payload = tls_payload(&captured, reference);
    if !control && let Payload::Tls(t) = &mut payload {
        t.detail
            .get_or_insert_with(Default::default)
            .extra
            .insert("channel".into(), Value::String("data".into()));
    }
    Some(ctx.emitter.event(payload))
}

/// One server handshake with capture: the clear text is recorded as a child stream, the TLS
/// event goes through `pump`. `control` handshakes also stamp the session's later events.
pub async fn handshake(
    tls: &FtpTls,
    io: BoxedIo,
    conn: &ConnInfo,
    ctx: &SessionCtx,
    pump: &Pump,
    control: bool,
) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
    let capture = HandshakeCapture::new();
    let upgrader = PersonaUpgrader::new(tls.persona.clone(), tls.identity.clone(), ctx.env.clone())
        .with_observer(capture.clone());
    let recording = ctx.recording_upgrader(Arc::new(upgrader));
    let result = tokio::select! {
        r = recording.upgrade(io, conn) => r,
        () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
    };
    if let Some(event) = handshake_event(&capture, ctx, control).await {
        pump.send(event).await;
    }
    match result {
        Ok((io, summary)) => {
            Metrics::inc(&ctx.metrics.tls_handshakes);
            if control {
                ctx.emitter.set_tls(summary.clone());
            }
            Ok((io, summary))
        }
        Err(e) => {
            Metrics::inc(&ctx.metrics.tls_failures);
            tracing::debug!(error = %e, "TLS handshake failed");
            Err(e)
        }
    }
}

/// The in-band upgrader handed to the engine: `AUTH TLS`/`AUTH SSL` on the control
/// connection, then `PROT P` data connections.
pub struct SessionTls {
    tls: Arc<FtpTls>,
    ctx: SessionCtx,
    pump: Arc<Pump>,
    /// The control connection is TLS (implicit, or after the first upgrade).
    control_done: AtomicBool,
}

impl SessionTls {
    /// The upgrader of one session; `implicit` when the control connection is already TLS.
    pub fn new(tls: Arc<FtpTls>, ctx: SessionCtx, pump: Arc<Pump>, implicit: bool) -> Self {
        Self {
            tls,
            ctx,
            pump,
            control_done: AtomicBool::new(implicit),
        }
    }
}

impl TlsUpgrader for SessionTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        // The engine upgrades the control connection once (AUTH), before any protected data
        // connection (PROT P needs PBSZ, which needs AUTH).
        let control = !self.control_done.swap(true, Ordering::AcqRel);
        Box::pin(handshake(
            &self.tls, io, conn, &self.ctx, &self.pump, control,
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Data connections
// ---------------------------------------------------------------------------------------------

/// Passive listeners from the node's hook; active mode refused.
pub struct FarmData {
    listeners: Option<Arc<dyn DataListeners>>,
    spec: DataSpec,
    opened: AtomicU32,
}

impl std::fmt::Debug for FarmData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FarmData")
            .field("available", &self.listeners.is_some())
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

impl FarmData {
    /// The data channels of one session.
    pub fn new(listeners: Option<Arc<dyn DataListeners>>, spec: DataSpec) -> Self {
        Self {
            listeners,
            spec,
            opened: AtomicU32::new(0),
        }
    }
}

struct Passive(DataListener);

impl PassiveListener for Passive {
    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            self.0
                .accept()
                .await
                .map(|c| (c.io, c.peer))
                .map_err(|e| DataError::Io(e.to_string()))
        })
    }
}

impl DataChannelProvider for FarmData {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let Some(listeners) = &self.listeners else {
                return Err(DataError::Unavailable("no data listeners".into()));
            };
            let max = self.spec.max_listeners;
            if self
                .opened
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < max).then_some(n.saturating_add(1))
                })
                .is_err()
            {
                return Err(DataError::Unavailable("listener bound".into()));
            }
            let req = DataListenRequest {
                ports: request.port_range.map(|r| (r.min, r.max)),
                wait: Some(Duration::from_millis(self.spec.wait_ms)),
                any_peer: self.spec.any_peer,
                label: Some(DATA_LABEL.into()),
            };
            listeners
                .listen(req)
                .await
                .map(|l| Box::new(Passive(l)) as Box<dyn PassiveListener>)
                .map_err(|e| DataError::Unavailable(e.to_string()))
        })
    }

    /// Active mode (`PORT`, `EPRT`, site-to-site transfers) asks for an outbound connection
    /// to an address the client chose. Never dialled: the engine answers with the persona's
    /// reply for a refused data connection, and the bridge reports the target.
    fn connect_active<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _target: SocketAddr,
    ) -> BoxFuture<'a, Result<BoxedIo, DataError>> {
        Box::pin(std::future::ready(Err(DataError::Refused)))
    }
}

// ---------------------------------------------------------------------------------------------
// Uploads
// ---------------------------------------------------------------------------------------------

/// What the recording kept of one upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredUpload {
    /// Upload path, as the engine reported it.
    pub path: String,
    /// SHA-256 (hex) of the stored object.
    pub sha256: String,
    /// Stored size.
    pub size: u64,
    /// Cut at the descriptor's or the recorder's cap.
    pub truncated: bool,
}

/// Uploads stored, waiting for the engine event that reports them.
#[derive(Debug, Default)]
pub struct UploadSlot {
    pending: Mutex<VecDeque<StoredUpload>>,
}

impl UploadSlot {
    fn put(&self, u: StoredUpload) {
        let mut p = self.pending.lock();
        if p.len() >= MAX_PENDING_UPLOADS {
            p.pop_front();
        }
        p.push_back(u);
    }

    fn take(&self, path: &str) -> Option<StoredUpload> {
        let mut p = self.pending.lock();
        let i = p.iter().position(|u| u.path == path)?;
        p.remove(i)
    }
}

/// Stores every upload in the session's recording (never executed, never interpreted).
pub struct RecorderSink {
    ctx: SessionCtx,
    slot: Arc<UploadSlot>,
    cap: u64,
}

impl RecorderSink {
    /// The sink of one session.
    pub fn new(ctx: SessionCtx, slot: Arc<UploadSlot>, capture: &CaptureSpec) -> Self {
        Self {
            ctx,
            slot,
            cap: capture.max_upload_bytes,
        }
    }
}

struct RecorderUpload {
    writer: Option<BodyWriter>,
    slot: Arc<UploadSlot>,
    path: String,
    room: u64,
    cut: bool,
}

impl UploadSink for RecorderSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        info: &'a UploadInfo,
    ) -> BoxFuture<'a, Result<Box<dyn UploadWriter>, SinkError>> {
        Box::pin(async move {
            let mut meta = BodyMeta::new(BodyRole::Upload);
            meta.label = Some(capped(&info.path));
            meta.stream = self.ctx.wire.as_ref().map(|w| w.id());
            let writer = self
                .ctx
                .recorder
                .body_writer(meta)
                .await
                .map_err(|e| SinkError(e.to_string()))?;
            Ok(Box::new(RecorderUpload {
                writer: Some(writer),
                slot: self.slot.clone(),
                path: info.path.clone(),
                room: self.cap,
                cut: false,
            }) as Box<dyn UploadWriter>)
        })
    }
}

impl UploadWriter for RecorderUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let take = usize::try_from(self.room.min(chunk.len() as u64)).unwrap_or(0);
            if take < chunk.len() {
                self.cut = true;
            }
            let part = chunk.get(..take).unwrap_or(&[]);
            if part.is_empty() {
                return Ok(());
            }
            self.room = self.room.saturating_sub(part.len() as u64);
            match self.writer.as_mut() {
                Some(w) => w.write(part).await.map_err(|e| {
                    self.writer = None;
                    SinkError(e.to_string())
                }),
                None => Err(SinkError("storage failed earlier".into())),
            }
        })
    }

    fn finish(
        self: Box<Self>,
        _outcome: UploadOutcome,
    ) -> BoxFuture<'static, Result<(), SinkError>> {
        Box::pin(async move {
            let Some(w) = self.writer else {
                return Err(SinkError("storage failed".into()));
            };
            let entry = w.finish().await.map_err(|e| SinkError(e.to_string()))?;
            self.slot.put(StoredUpload {
                path: self.path,
                sha256: entry.sha256.to_hex(),
                size: entry.size,
                truncated: entry.truncated || self.cut,
            });
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The handler
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct State {
    sequence: u64,
    details: Vec<(String, Value)>,
    details_dropped: u64,
}

/// The engine's handler for one session.
pub struct Bridge {
    ctx: SessionCtx,
    pump: Arc<Pump>,
    auth: Arc<HoneyAuth>,
    fs: Arc<dyn FtpFileSystem>,
    data: FarmData,
    sink: RecorderSink,
    slot: Arc<UploadSlot>,
    tls: Option<SessionTls>,
    max_details: usize,
    state: Mutex<State>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("session", &self.ctx.conn.session_id)
            .finish_non_exhaustive()
    }
}

/// The parts of a [`Bridge`].
pub struct BridgeParts {
    /// The session.
    pub ctx: SessionCtx,
    /// Its event pump.
    pub pump: Arc<Pump>,
    /// Credential verdicts.
    pub auth: Arc<HoneyAuth>,
    /// The actor's file system.
    pub fs: Arc<dyn FtpFileSystem>,
    /// Data connections.
    pub data: DataSpec,
    /// Upload capture.
    pub capture: CaptureSpec,
    /// TLS, when the surface offers it.
    pub tls: Option<Arc<FtpTls>>,
    /// The control connection is already TLS.
    pub implicit: bool,
}

impl Bridge {
    /// The handler of one session.
    pub fn new(p: BridgeParts) -> Self {
        let slot = Arc::new(UploadSlot::default());
        let tls = p
            .tls
            .map(|t| SessionTls::new(t, p.ctx.clone(), p.pump.clone(), p.implicit));
        Self {
            data: FarmData::new(p.ctx.data_listeners.clone(), p.data),
            sink: RecorderSink::new(p.ctx.clone(), slot.clone(), &p.capture),
            slot,
            tls,
            max_details: p.capture.max_details_per_command,
            ctx: p.ctx,
            pump: p.pump,
            auth: p.auth,
            fs: p.fs,
            state: Mutex::new(State::default()),
        }
    }

    fn detail(&self, key: &str, value: Value) {
        let mut st = self.state.lock();
        if st.details.len() >= self.max_details {
            st.details_dropped = st.details_dropped.saturating_add(1);
            return;
        }
        st.details.push((key.to_owned(), value));
    }

    fn anomaly(&self, code: &str, detail: &str, raw: Option<&[u8]>, extra: Vec<(&str, Value)>) {
        let mut a = AnomalyDetail {
            protocol: Some(PROTOCOL.to_owned()),
            code: Some(code.to_owned()),
            detail: Some(capped(detail)),
            ..AnomalyDetail::default()
        };
        if let Some(raw) = raw {
            a.extra
                .insert("excerpt".into(), Value::String(lossy_capped(raw)));
        }
        for (k, v) in extra {
            a.extra.insert(k.into(), v);
        }
        self.pump.push(self.ctx.emitter.event(Payload::Anomaly(a)));
    }

    fn command(&self, verb: &str, raw: &[u8], redacted: bool, ending: Value, replies: &[u16]) {
        Metrics::inc(&self.ctx.metrics.requests);
        self.ctx
            .metrics
            .decoy(&self.ctx.conn.decoy_id, DecoyCounter::Request);
        let text = lossy_capped(raw);
        let (sent, argument) = match text.split_once(' ') {
            Some((v, a)) => (v.to_owned(), Some(a.to_owned())),
            None => (text.clone(), None),
        };
        let mut st = self.state.lock();
        let seq = st.sequence;
        st.sequence = st.sequence.saturating_add(1);
        let mut line = LineDetail {
            protocol: Some(PROTOCOL.into()),
            verb: (!sent.is_empty())
                .then_some(sent)
                .or_else(|| (!verb.is_empty()).then(|| verb.to_owned())),
            argument: argument.filter(|a| !a.is_empty()),
            raw: Some(text),
            reply_code: replies.last().copied(),
            sequence: Some(seq),
            ..LineDetail::default()
        };
        let extra = &mut line.extra;
        extra.insert("command".into(), Value::String(verb.to_owned()));
        extra.insert("replies".into(), json!(replies));
        extra.insert("line_ending".into(), ending);
        if redacted {
            extra.insert("redacted".into(), Value::Bool(true));
        }
        for (k, v) in std::mem::take(&mut st.details) {
            match extra.get_mut(&k) {
                Some(Value::Array(items)) => items.push(v),
                Some(old) => {
                    let prev = std::mem::take(old);
                    *old = Value::Array(vec![prev, v]);
                }
                None => {
                    extra.insert(k, v);
                }
            }
        }
        if st.details_dropped > 0 {
            extra.insert("details_dropped".into(), json!(st.details_dropped));
            st.details_dropped = 0;
        }
        drop(st);
        self.pump.push(
            self.ctx
                .emitter
                .transaction_event(Payload::Line(LineCommand { line, email: None })),
        );
    }

    fn upload(&self, kind: &FtpEventKind) {
        let FtpEventKind::Upload {
            path,
            name_raw,
            outcome,
            stored_in_sink,
            stored_in_fs,
            mode,
            offset,
        } = kind
        else {
            return;
        };
        self.detail("upload", jsonify(kind));
        let stored = self.slot.take(path);
        let object = stored.as_ref().map(|s| ObjectRef {
            sha256: Some(s.sha256.clone()),
            size: Some(s.size),
            truncated: Some(s.truncated),
            ..ObjectRef::default()
        });
        let raw_name = lossy_capped(name_raw);
        let mut names = vec![capped(path)];
        if raw_name != *path {
            names.push(raw_name);
        }
        let mut file = FileArtifact {
            file: File {
                name: Some(capped(path)),
                size: Some(outcome.size),
                hash: Some(Hashes {
                    sha256: Some(outcome.sha256.clone()),
                    ..Hashes::default()
                }),
                ..File::default()
            },
            artifact: ArtifactDetail {
                origin: Some(ArtifactOrigin::Upload),
                names: Some(names),
                via: Some(PROTOCOL.into()),
                object,
                ..ArtifactDetail::default()
            },
        };
        let extra = &mut file.artifact.extra;
        extra.insert("mode".into(), Value::String(label(mode)));
        extra.insert("offset".into(), json!(offset));
        extra.insert("stored_bytes".into(), json!(outcome.stored));
        extra.insert("truncated".into(), json!(outcome.truncated));
        extra.insert("complete".into(), json!(outcome.complete));
        extra.insert("stored_in_recording".into(), json!(*stored_in_sink));
        extra.insert("stored_in_fs".into(), json!(*stored_in_fs));
        self.pump.push(self.ctx.emitter.event(Payload::File(file)));
    }

    fn on(&self, kind: &FtpEventKind) {
        match kind {
            FtpEventKind::SessionStart { .. } | FtpEventKind::SessionEnd(_) => {}
            FtpEventKind::Command {
                verb,
                raw,
                redacted,
                line_ending,
                replies,
            } => self.command(
                verb,
                raw,
                *redacted,
                Value::String(label(line_ending)),
                replies,
            ),
            FtpEventKind::Credential {
                credential,
                username_raw,
                decision,
            } => {
                let mut attempt =
                    CredentialAttempt::from_captured(PROTOCOL, credential, Some(decision));
                attempt.credential.honey_account = Some(
                    credential
                        .username
                        .as_deref()
                        .is_some_and(|u| self.auth.is_honey(u)),
                );
                if std::str::from_utf8(username_raw).is_err() {
                    attempt.credential.extra.insert(
                        "username_hex".into(),
                        Value::String(hex::encode(username_raw)),
                    );
                }
                self.pump
                    .push(self.ctx.emitter.event(Payload::Credential(attempt)));
            }
            FtpEventKind::Anomaly {
                kind: k,
                detail,
                raw,
                shapes,
            } => {
                let extra = if shapes.is_empty() {
                    Vec::new()
                } else {
                    vec![("shapes", json!(shapes))]
                };
                self.anomaly(&label(k), detail, raw.as_deref(), extra);
            }
            FtpEventKind::ActiveTarget {
                verb,
                target,
                foreign,
                privileged,
                accepted,
            } => {
                // Never dialled (`FarmData::connect_active`); the target is evidence.
                self.detail("active_target", jsonify(kind));
                self.anomaly(
                    "active_mode_target",
                    &format!("{verb} names {target}; no connection is made"),
                    None,
                    vec![
                        ("verb", Value::String(verb.clone())),
                        ("target", Value::String(target.to_string())),
                        ("target_ip", Value::String(target.ip().to_string())),
                        ("target_port", json!(target.port())),
                        ("foreign", json!(foreign)),
                        ("privileged", json!(privileged)),
                        ("accepted", json!(accepted)),
                    ],
                );
            }
            FtpEventKind::Upload { .. } => self.upload(kind),
            FtpEventKind::Login { .. } => self.detail("login", jsonify(kind)),
            FtpEventKind::Tls(_) => self.detail("tls", jsonify(kind)),
            FtpEventKind::PassiveOpened { .. } => self.detail("passive", jsonify(kind)),
            FtpEventKind::DataConnection { .. } => self.detail("data_connection", jsonify(kind)),
            FtpEventKind::Listing { .. } => self.detail("listing", jsonify(kind)),
            FtpEventKind::Download { .. } => self.detail("download", jsonify(kind)),
            FtpEventKind::FsChange { .. } => self.detail("fs_change", jsonify(kind)),
        }
    }
}

impl FtpHandler for Bridge {
    fn on_event(&self, _conn: &ConnInfo, event: &FtpEvent) {
        self.on(&event.kind);
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_ref().map(|t| t as &dyn TlsUpgrader)
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn filesystem(&self, _conn: &ConnInfo, _principal: &str) -> Arc<dyn FtpFileSystem> {
        self.fs.clone()
    }

    fn data_channels(&self) -> &dyn DataChannelProvider {
        &self.data
    }

    fn upload_sink(&self) -> &dyn UploadSink {
        &self.sink
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.ctx.cancel.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_reasons_and_labels() {
        assert_eq!(
            close_reason(&rsh_proto_ftp::EndReason::Shutdown, true),
            "cancelled"
        );
        assert_eq!(close_reason(&rsh_proto_ftp::EndReason::Quit, false), "quit");
        assert_eq!(
            close_reason(&rsh_proto_ftp::EndReason::Io { error: "x".into() }, false),
            "io_error"
        );
        assert_eq!(
            label(&rsh_proto_ftp::AnomalyKind::BounceAttempt),
            "bounce_attempt"
        );
    }

    #[test]
    fn raw_bytes_become_lossy_text() {
        let v = jsonify(&FtpEventKind::Command {
            verb: "STOR".into(),
            raw: b"STOR \xff.bin".to_vec(),
            redacted: false,
            line_ending: rsh_proto_ftp::LineEndingSeen::Crlf,
            replies: vec![150, 226],
        });
        assert_eq!(
            v.get("raw").and_then(Value::as_str),
            Some("STOR \u{fffd}.bin")
        );
    }

    #[test]
    fn upload_slot_is_bounded_and_keyed_by_path() {
        let s = UploadSlot::default();
        for i in 0..10 {
            s.put(StoredUpload {
                path: format!("/p{i}"),
                sha256: String::new(),
                size: i,
                truncated: false,
            });
        }
        assert!(s.take("/p0").is_none());
        assert_eq!(s.take("/p9").map(|u| u.size), Some(9));
        assert!(s.take("/p9").is_none());
    }
}
