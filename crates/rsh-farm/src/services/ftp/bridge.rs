//! What the FTP engine calls back into for one session: event translation, uploads into the
//! recording, passive data connections through the node's data-listener hook, active mode
//! refused (never dialled), TLS with handshake capture.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_core::event::{
    AnomalyDetail, ArtifactDetail, ArtifactOrigin, CredentialAttempt, Event, File, FileArtifact,
    Hashes, HoneytokenAction, HoneytokenDetail, HoneytokenKind, LineCommand, LineDetail, ObjectRef,
    Payload,
};
use rsh_core::ids::HoneytokenId;
use rsh_proto_ftp::{
    DataChannelProvider, DataError, DataTlsUpgrader, FtpEvent, FtpEventKind, FtpFileSystem,
    FtpHandler, PassiveListener, PassiveRequest, SinkError, UnixIdentity, UpgradedData, UploadInfo,
    UploadOutcome, UploadSink, UploadWriter,
};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_tls::{HandshakeInfo, TlsPersona};
use serde_json::{Value, json};

use super::descriptor::{CaptureSpec, DataSpec};
use super::vfs::ActorFs;
use crate::frontend::data::{DataListenRequest, DataListener, DataListeners};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::SessionCtx;
use crate::shared::auth::HoneyAuth;
use crate::shared::mail::MarkedBody;
use crate::shared::redact::{Held, is_auth_verb};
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
    crate::shared::text::lossy(b, MAX_TEXT)
}

fn capped(s: &str) -> String {
    crate::shared::text::cap(s, MAX_TEXT)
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

pub use crate::shared::pump::{EventPump as Pump, PumpTask};

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A TLS persona and the certificate it serves. The FTP handshake itself stays here: data
/// connections (`PROT P`) are upgraded too, and their TLS event is marked `channel: data`
/// without stamping the session.
pub use crate::shared::tls::ServiceTls as FtpTls;

async fn handshake_event(
    capture: &HandshakeCapture,
    ctx: &SessionCtx,
    control: bool,
) -> Option<(Event, Option<HandshakeInfo>)> {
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
    let info = match captured {
        Captured::Completed(info) => Some(*info),
        Captured::Failed { .. } => None,
    };
    Some((ctx.emitter.event(payload), info))
}

/// One server handshake with capture: the clear text is recorded as a child stream, the TLS
/// event goes through `pump`. `control` handshakes also stamp the session's later events.
/// A completed handshake also returns what was captured of it.
pub async fn handshake(
    tls: &FtpTls,
    io: BoxedIo,
    conn: &ConnInfo,
    ctx: &SessionCtx,
    pump: &Pump,
    control: bool,
) -> Result<(BoxedIo, TlsSummary, Option<HandshakeInfo>), UpgradeError> {
    // The listener's session cache is shared by the control connection and its data
    // connections, so a data connection can resume the control connection's TLS session as
    // the persona's `sessions` rules allow.
    let capture = HandshakeCapture::reporting(ctx.emitter.clone(), (!control).then_some("data"));
    let upgrader = tls.upgrader(ctx.env.clone(), capture.clone());
    let recording = ctx.recording_upgrader(Arc::new(upgrader));
    let result = tokio::select! {
        r = recording.upgrade(io, conn) => r,
        () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
    };
    let mut info = None;
    if let Some((event, captured)) = handshake_event(&capture, ctx, control).await {
        pump.send(event).await;
        info = captured;
    }
    match result {
        Ok((io, summary)) => {
            Metrics::inc(&ctx.metrics.tls_handshakes);
            if control {
                ctx.emitter.set_tls(summary.clone());
            }
            Ok((io, summary, info))
        }
        Err(e) => {
            Metrics::inc(&ctx.metrics.tls_failures);
            tracing::debug!(error = %e, "TLS handshake failed");
            Err(e)
        }
    }
}

/// What the control connection's TLS session lets a data connection resume: the session id
/// the server gave (TLS 1.2 and earlier) and whether the TLS persona issues tickets.
///
/// rsh-tls never resumes a session (every handshake is a full one), so "resumed" here means
/// that the client *offered* to resume the control connection's session on the data
/// connection, as a client of a server that requires session reuse (vsftpd's
/// `require_ssl_reuse`) does: TLS 1.3 with a `pre_shared_key` when the persona issues
/// tickets; TLS 1.2 and earlier with the control session's id, or a session ticket when the
/// persona issues them. A client that offers nothing gets the persona's
/// `tls.data_not_resumed` reply, as on the real server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlSession {
    /// The control connection negotiated TLS 1.3.
    pub tls13: bool,
    /// `ServerHello.session_id` of the control connection (TLS 1.2 and earlier).
    pub session_id: Vec<u8>,
    /// The persona sends TLS 1.3 tickets.
    pub tls13_tickets: bool,
    /// The persona issues RFC 5077 tickets.
    pub tls12_tickets: bool,
}

/// `ServerHello.legacy_session_id` of a ServerHello handshake message.
fn server_hello_session_id(raw: &[u8]) -> Vec<u8> {
    // type (1), length (3), version (2), random (32), session id length (1), session id
    let Some(&len) = raw.get(38) else {
        return Vec::new();
    };
    raw.get(39..39 + usize::from(len))
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

impl ControlSession {
    /// The resumable session of a completed control handshake under `persona`.
    pub fn of(info: &HandshakeInfo, persona: &TlsPersona) -> Self {
        let tls13 = info.version == rsh_tls::codes::ProtocolVersion::TLS13;
        Self {
            tls13,
            session_id: if tls13 {
                Vec::new()
            } else {
                server_hello_session_id(&info.server_hello_raw)
            },
            tls13_tickets: persona.sessions.tls13_ticket_count > 0,
            tls12_tickets: persona.sessions.tls12_tickets,
        }
    }

    /// Whether the data connection's ClientHello offered to resume this session.
    pub fn resumed_by(&self, data: &HandshakeInfo) -> bool {
        let hello = &data.client_hello;
        let has = |t: u16, non_empty: bool| {
            hello
                .extensions
                .iter()
                .any(|e| e.ext_type.0 == t && (!non_empty || !e.data.is_empty()))
        };
        if data.version == rsh_tls::codes::ProtocolVersion::TLS13 {
            return self.tls13 && self.tls13_tickets && has(41, false);
        }
        (!self.session_id.is_empty() && hello.session_id == self.session_id)
            || (self.tls12_tickets && has(35, true))
    }
}

/// The in-band upgrader handed to the engine: `AUTH TLS`/`AUTH SSL` on the control
/// connection, then `PROT P` data connections (which report whether they resumed the
/// control connection's session, see [`ControlSession`]).
pub struct SessionTls {
    tls: Arc<FtpTls>,
    ctx: SessionCtx,
    pump: Arc<Pump>,
    /// The control connection is TLS (implicit, or after the first upgrade).
    control_done: AtomicBool,
    /// The control connection's session, once its handshake completed.
    control: Mutex<Option<ControlSession>>,
}

impl SessionTls {
    /// The upgrader of one session; `implicit` when the control connection is already TLS
    /// (`control` is then what its handshake gave).
    pub fn new(
        tls: Arc<FtpTls>,
        ctx: SessionCtx,
        pump: Arc<Pump>,
        implicit: bool,
        control: Option<ControlSession>,
    ) -> Self {
        Self {
            tls,
            ctx,
            pump,
            control_done: AtomicBool::new(implicit),
            control: Mutex::new(control),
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
        Box::pin(async move {
            let (io, summary, info) =
                handshake(&self.tls, io, conn, &self.ctx, &self.pump, control).await?;
            if control && let Some(info) = info {
                *self.control.lock() = Some(ControlSession::of(&info, &self.tls.persona));
            }
            Ok((io, summary))
        })
    }
}

impl DataTlsUpgrader for SessionTls {
    fn upgrade_data<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<UpgradedData, UpgradeError>> {
        Box::pin(async move {
            let (io, summary, info) =
                handshake(&self.tls, io, conn, &self.ctx, &self.pump, false).await?;
            let control = self.control.lock().clone();
            let resumed = match (control, info) {
                (Some(c), Some(d)) => Some(c.resumed_by(&d)),
                _ => None,
            };
            Ok(UpgradedData {
                io,
                summary,
                resumed,
            })
        })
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
    /// It holds a persona password: the object is marked.
    pub holds_password: bool,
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
    auth: Arc<HoneyAuth>,
}

impl RecorderSink {
    /// The sink of one session; an upload holding a password of `auth`'s accounts is marked.
    pub fn new(
        ctx: SessionCtx,
        slot: Arc<UploadSlot>,
        capture: &CaptureSpec,
        auth: Arc<HoneyAuth>,
    ) -> Self {
        Self {
            ctx,
            slot,
            cap: capture.max_upload_bytes,
            auth,
        }
    }
}

struct RecorderUpload {
    body: Option<MarkedBody>,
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
            meta.stream = self.ctx.wire.as_ref().map(|w| w.id());
            let body = MarkedBody::new(&self.ctx, meta, &capped(&info.path), self.auth.clone());
            Ok(Box::new(RecorderUpload {
                body: Some(body),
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
            match self.body.as_mut() {
                Some(b) => b.write(part).await.map_err(|e| {
                    self.body = None;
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
            let Some(body) = self.body else {
                return Err(SinkError("storage failed".into()));
            };
            let (entry, holds_password) =
                body.finish().await.map_err(|e| SinkError(e.to_string()))?;
            self.slot.put(StoredUpload {
                path: self.path,
                sha256: entry.sha256.to_hex(),
                size: entry.size,
                truncated: entry.truncated || self.cut,
                holds_password,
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
    /// Anomalies of the command being read.
    held: Held,
}

/// Honeytoken files of the file system: path → token id and kind.
pub type HoneyPaths = BTreeMap<String, (String, Option<String>)>;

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
    identities: Arc<BTreeMap<String, UnixIdentity>>,
    honeytokens: Arc<HoneyPaths>,
    clients: u32,
    max_details: usize,
    logins: Option<Arc<ActorFs>>,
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
    /// The same, where it is told who logged in.
    pub logins: Option<Arc<ActorFs>>,
    /// Data connections.
    pub data: DataSpec,
    /// Upload capture.
    pub capture: CaptureSpec,
    /// TLS, when the surface offers it.
    pub tls: Option<Arc<FtpTls>>,
    /// The control connection is already TLS.
    pub implicit: bool,
    /// What the implicit TLS handshake of the control connection gave.
    pub control_session: Option<ControlSession>,
    /// Unix identities of principals.
    pub identities: Arc<BTreeMap<String, UnixIdentity>>,
    /// Honeytoken files: reading one is reported.
    pub honeytokens: Arc<HoneyPaths>,
    /// Clients of the decoy connected when this session started, itself included.
    pub clients: u32,
}

impl Bridge {
    /// The handler of one session.
    pub fn new(p: BridgeParts) -> Self {
        let slot = Arc::new(UploadSlot::default());
        let tls = p.tls.map(|t| {
            SessionTls::new(
                t,
                p.ctx.clone(),
                p.pump.clone(),
                p.implicit,
                p.control_session,
            )
        });
        Self {
            data: FarmData::new(p.ctx.data_listeners.clone(), p.data),
            sink: RecorderSink::new(p.ctx.clone(), slot.clone(), &p.capture, p.auth.clone()),
            slot,
            tls,
            identities: p.identities,
            honeytokens: p.honeytokens,
            clients: p.clients,
            max_details: p.capture.max_details_per_command,
            ctx: p.ctx,
            pump: p.pump,
            auth: p.auth,
            fs: p.fs,
            logins: p.logins,
            state: Mutex::new(State::default()),
        }
    }

    /// Publishes the held anomalies; `secret`: their command carried a password.
    fn release(&self, secret: bool) {
        let reported = self.ctx.emitter.reported();
        let held = self.state.lock().held.release(secret, reported);
        held.into_iter().for_each(|e| self.pump.push(e));
    }

    /// Publishes what is still held: the session ended before its command did.
    pub fn finish(&self) {
        self.release(false);
    }

    fn detail(&self, key: &str, value: Value) {
        let mut st = self.state.lock();
        if st.details.len() >= self.max_details {
            st.details_dropped = st.details_dropped.saturating_add(1);
            return;
        }
        st.details.push((key.to_owned(), value));
    }

    /// Reports a download of a honeytoken file.
    fn honeytoken(&self, path: &str, bytes: u64) {
        let Some((token, kind)) = self.honeytokens.get(path) else {
            return;
        };
        let mut d = HoneytokenDetail {
            id: token.parse::<HoneytokenId>().ok().map(|_| token.clone()),
            kind: kind
                .as_deref()
                .and_then(|k| k.parse::<HoneytokenKind>().ok()),
            action: Some(HoneytokenAction::Emitted),
            planted_decoy: Some(self.ctx.conn.decoy_id.clone()),
            planted_session: Some(self.ctx.conn.session_id.clone()),
            planted_in: Some(capped(path)),
            ..HoneytokenDetail::default()
        };
        d.extra
            .insert("token_ref".into(), Value::String(capped(token)));
        if let Some(k) = kind {
            d.extra
                .insert("token_kind".into(), Value::String(capped(k)));
        }
        d.extra.insert("bytes_read".into(), json!(bytes));
        self.pump
            .push(self.ctx.emitter.event(Payload::Honeytoken(d)));
    }

    fn anomaly(&self, code: &str, detail: &str, raw: Option<&[u8]>, extra: Vec<(&str, Value)>) {
        let mut a = AnomalyDetail {
            protocol: Some(PROTOCOL.to_owned()),
            code: Some(code.to_owned()),
            detail: Some(capped(detail)),
            ..AnomalyDetail::default()
        };
        if let Some(raw) = raw {
            // Held until its command is known: what that command reports is cut out.
            a.extra
                .insert("excerpt".into(), Value::String(lossy_capped(raw)));
        }
        for (k, v) in extra {
            a.extra.insert(k.into(), v);
        }
        let event = self.ctx.emitter.event(Payload::Anomaly(a));
        let reported = self.ctx.emitter.reported();
        let now = self.state.lock().held.hold(event, raw, reported);
        if let Some(e) = now {
            self.pump.push(e);
        }
    }

    fn command(
        &self,
        verb: &str,
        raw: &[u8],
        redacted: bool,
        ending: Value,
        replies: &[u16],
        served: bool,
    ) {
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
        if !served {
            // Received and not acted on: nothing was answered or run.
            extra.insert("answered".into(), Value::Bool(false));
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
        if stored.as_ref().is_some_and(|s| s.holds_password) {
            extra.insert("access".into(), Value::String("credential".into()));
        }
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
                served,
            } => {
                self.release(*redacted || is_auth_verb(verb));
                self.command(
                    verb,
                    raw,
                    *redacted,
                    Value::String(label(line_ending)),
                    replies,
                    *served,
                );
            }
            FtpEventKind::Credential {
                credential,
                username_raw,
                decision,
                served,
            } => {
                // A login that was not served was not judged either.
                let judged = served.then_some(decision);
                let mut attempt = CredentialAttempt::from_captured(PROTOCOL, credential, judged);
                if !served {
                    attempt
                        .credential
                        .extra
                        .insert("answered".into(), Value::Bool(false));
                }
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
            FtpEventKind::Download { path, bytes, .. } => {
                self.detail("download", jsonify(kind));
                self.honeytoken(path, *bytes);
            }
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

    fn filesystem(&self, _conn: &ConnInfo, principal: &str) -> Arc<dyn FtpFileSystem> {
        // Asked at each login (and, without a principal, to look an account up).
        if let Some(logins) = &self.logins
            && !principal.is_empty()
        {
            logins.logged_in(principal);
        }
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

    fn unix_identity(&self, _conn: &ConnInfo, principal: &str) -> Option<UnixIdentity> {
        self.identities.get(principal).cloned()
    }

    fn client_count(&self, _conn: &ConnInfo) -> u32 {
        self.clients
    }

    fn data_tls_upgrader(&self) -> Option<&dyn DataTlsUpgrader> {
        self.tls.as_ref().map(|t| t as &dyn DataTlsUpgrader)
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
            served: true,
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
                holds_password: false,
            });
        }
        assert!(s.take("/p0").is_none());
        assert_eq!(s.take("/p9").map(|u| u.size), Some(9));
        assert!(s.take("/p9").is_none());
    }
}
