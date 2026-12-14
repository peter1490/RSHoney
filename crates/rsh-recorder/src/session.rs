//! [`Recorder`] (one per farm node), [`SessionRecorder`] (one per session) and the cloneable
//! [`SessionHandle`] used to wrap streams and add material while the session runs.
//!
//! Lifecycle: `Recorder::start_session` → `SessionHandle::wrap` each stream (wire layer, and
//! the clear-text layer of TLS connections) → record datagrams, raw packets, TLS key-log
//! lines, bodies and notes → `SessionRecorder::finish` → sealed [`SessionManifest`].
//!
//! Finishing runs in its own task: if the caller's task is cancelled while finishing, or drops
//! the `SessionRecorder` without finishing, the session is still written out and sealed (with
//! end reason `cancelled`). Objects only become visible once complete; a capture is never
//! listed half-written.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, Env};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;
use tracing::warn;

use crate::config::{FailurePolicy, RecorderConfig};
use crate::events::{FailureAction, RecorderEvent, RecorderObserver};
use crate::io::{RecordingIo, StreamTap};
use crate::manifest::{
    ArtifactEntry, ArtifactKind, BodyRole, CaptureSource, ChainHead, DatagramFlowRecord,
    LimitHitRecord, LimitKind, LimitsReport, MANIFEST_FORMAT, ManifestChain, ManifestError,
    ManifestSigner, RawInterfaceRecord, SessionEndReason, SessionManifest, Software,
    StorageFailureRecord, TrustedKey, to_canonical_json,
};
use crate::pcapng::{
    InterfaceDesc, LINKTYPE_RAW, PacketDirection, PacketRecord, PcapngBuffer, PcapngError,
    SECRETS_TYPE_TLS_KEY_LOG,
};
use crate::sink::{ObjectSink, ObjectWriter, Sha256Digest, StorageError, StoredObject};
use crate::stamp::{Stamp, WallTime};
use crate::synth::{Datagram, MergeByTime, SynthPacket, TcpSeeds, TcpSynth, udp_datagram};
use crate::transcript::{
    DirBytes, Direction, Layer, StreamId, StreamRecord, StreamSpec, Transcript,
};

/// Media type of PCAPNG files.
pub const MEDIA_PCAPNG: &str = "application/x-pcapng";
/// Media type of the key log.
pub const MEDIA_KEYLOG: &str = "text/plain; charset=us-ascii";
/// Media type of notes.
pub const MEDIA_NOTES: &str = "application/x-ndjson";
/// Media type of manifests.
pub const MEDIA_MANIFEST: &str = "application/json";

const MAX_FAILURE_RECORDS: usize = 64;
const MAX_NOTE_KIND: usize = 128;

/// Recorder failure.
#[derive(Debug, thiserror::Error)]
pub enum RecorderError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("the session has already finished")]
    AlreadyFinished,
    #[error("recording limit reached: {0:?}")]
    Limit(LimitKind),
    #[error("note could not be serialised: {0}")]
    Note(serde_json::Error),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Pcapng(#[from] PcapngError),
    #[error("the finishing task failed: {0}")]
    Join(String),
}

// ---------------------------------------------------------------------------------------------
// Recorder
// ---------------------------------------------------------------------------------------------

pub(crate) struct RecorderShared {
    config: RecorderConfig,
    sink: Arc<dyn ObjectSink>,
    observer: Arc<dyn RecorderObserver>,
    env: Arc<dyn Env>,
    signer: ManifestSigner,
    chain: ManifestChain,
    total_used: AtomicU64,
}

/// Shared recorder of a farm node: configuration, storage, event delivery, manifest key and
/// per-decoy chain state. Cheap to clone.
#[derive(Clone)]
pub struct Recorder {
    inner: Arc<RecorderShared>,
}

impl fmt::Debug for Recorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorder")
            .field("signer", &self.inner.signer)
            .field("bytes_in_use", &self.bytes_in_use())
            .finish_non_exhaustive()
    }
}

impl Recorder {
    /// A recorder with a fresh chain (every decoy starts at sequence 0).
    pub fn new(
        config: RecorderConfig,
        sink: Arc<dyn ObjectSink>,
        observer: Arc<dyn RecorderObserver>,
        env: Arc<dyn Env>,
        signer: ManifestSigner,
    ) -> Self {
        Self::with_chain(config, sink, observer, env, signer, ManifestChain::new())
    }

    /// A recorder resuming existing chains (see [`ManifestChain::with_heads`]).
    pub fn with_chain(
        config: RecorderConfig,
        sink: Arc<dyn ObjectSink>,
        observer: Arc<dyn RecorderObserver>,
        env: Arc<dyn Env>,
        signer: ManifestSigner,
        chain: ManifestChain,
    ) -> Self {
        Self {
            inner: Arc::new(RecorderShared {
                config,
                sink,
                observer,
                env,
                signer,
                chain,
                total_used: AtomicU64::new(0),
            }),
        }
    }

    /// Starts recording a session. `conn` is the connection that opened it; its `session_id`
    /// and `decoy_id` identify the session and its chain.
    pub fn start_session(&self, conn: ConnInfo) -> SessionRecorder {
        let started = Stamp::now(&*self.inner.env);
        let (fail_tx, _) = watch::channel(false);
        let shared = Arc::new(SessionShared {
            rec: Arc::clone(&self.inner),
            conn,
            started,
            used: AtomicU64::new(0),
            released: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            fail_tx,
            state: Mutex::new(SessionState::default()),
        });
        shared.emit(RecorderEvent::CaptureStarted {
            session_id: shared.conn.session_id.clone(),
            decoy_id: shared.conn.decoy_id.clone(),
            at: started.wall,
            connection: shared.conn.clone(),
        });
        SessionRecorder {
            handle: SessionHandle { shared },
            done: false,
        }
    }

    /// Per-decoy chain state (checkpoint [`ManifestChain::heads`] to detect tail deletion).
    pub fn chain(&self) -> &ManifestChain {
        &self.inner.chain
    }

    /// Chain heads, for checkpointing.
    pub fn chain_heads(&self) -> Vec<ChainHead> {
        self.inner.chain.heads()
    }

    /// The public key manifests are sealed with.
    pub fn trusted_key(&self) -> TrustedKey {
        self.inner.signer.trusted_key()
    }

    /// Bytes of recorded material currently held in memory across sessions.
    pub fn bytes_in_use(&self) -> u64 {
        self.inner.total_used.load(Ordering::Acquire)
    }

    /// The configuration.
    pub fn config(&self) -> &RecorderConfig {
        &self.inner.config
    }
}

// ---------------------------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------------------------

struct RawPacket {
    iface: u32,
    at: Stamp,
    data: Bytes,
    original_len: u32,
}

#[derive(Default)]
struct SessionState {
    frozen: bool,
    taps: Vec<Arc<StreamTap>>,
    next_stream: u32,
    datagrams: Vec<(Stamp, Datagram)>,
    raw_ifaces: Vec<RawInterfaceRecord>,
    raw_packets: Vec<RawPacket>,
    key_log: String,
    key_log_lines: u64,
    key_log_rejected: u64,
    notes: Vec<u8>,
    notes_count: u64,
    notes_range: Option<(WallTime, WallTime)>,
    bodies: Vec<ArtifactEntry>,
    bodies_started: u32,
    limits_hit: Vec<LimitHitRecord>,
    limits_seen: HashSet<(LimitKind, Option<StreamId>)>,
    failures: Vec<StorageFailureRecord>,
    failures_dropped: u64,
}

pub(crate) struct SessionShared {
    rec: Arc<RecorderShared>,
    conn: ConnInfo,
    started: Stamp,
    used: AtomicU64,
    released: AtomicBool,
    finished: AtomicBool,
    failed: AtomicBool,
    fail_tx: watch::Sender<bool>,
    state: Mutex<SessionState>,
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        self.release_budget();
    }
}

impl SessionShared {
    pub(crate) fn env(&self) -> &dyn Env {
        &*self.rec.env
    }

    pub(crate) fn config(&self) -> &RecorderConfig {
        &self.rec.config
    }

    fn now(&self) -> Stamp {
        Stamp::now(&*self.rec.env)
    }

    /// Reserves `n` bytes of the session and recorder budgets.
    pub(crate) fn reserve(&self, n: u64) -> Result<(), LimitKind> {
        let limits = &self.rec.config.limits;
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let new = cur
                .checked_add(n)
                .filter(|v| *v <= limits.max_session_bytes)
                .ok_or(LimitKind::SessionBytes)?;
            match self
                .used
                .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(c) => cur = c,
            }
        }
        let total = &self.rec.total_used;
        let mut cur = total.load(Ordering::Acquire);
        loop {
            match cur.checked_add(n).filter(|v| *v <= limits.max_total_bytes) {
                None => {
                    let _ = self
                        .used
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                            Some(v.saturating_sub(n))
                        });
                    return Err(LimitKind::TotalBytes);
                }
                Some(new) => {
                    match total.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
                    {
                        Ok(_) => return Ok(()),
                        Err(c) => cur = c,
                    }
                }
            }
        }
    }

    fn release_budget(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let n = self.used.swap(0, Ordering::AcqRel);
        let _ = self
            .rec
            .total_used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(n))
            });
    }

    fn emit(&self, event: RecorderEvent) {
        self.rec.observer.on_event(&event);
    }

    /// Records (once per limit and stream) that a limit was reached.
    pub(crate) fn limit_hit(&self, limit: LimitKind, stream: Option<StreamId>, detail: String) {
        let at = self.now().wall;
        {
            let mut st = self.state.lock();
            if !st.limits_seen.insert((limit, stream)) {
                return;
            }
            st.limits_hit.push(LimitHitRecord {
                limit,
                at,
                stream,
                detail: detail.clone(),
            });
        }
        self.emit(RecorderEvent::LimitHit {
            session_id: self.conn.session_id.clone(),
            decoy_id: self.conn.decoy_id.clone(),
            at,
            limit,
            stream,
            detail,
        });
    }

    /// Records a storage failure and applies the failure policy.
    pub(crate) fn storage_failure(&self, operation: &str, error: &dyn fmt::Display) {
        let at = self.now().wall;
        let error = error.to_string();
        {
            let mut st = self.state.lock();
            if st.failures.len() < MAX_FAILURE_RECORDS {
                st.failures.push(StorageFailureRecord {
                    at,
                    operation: operation.to_owned(),
                    error: error.clone(),
                });
            } else {
                st.failures_dropped = st.failures_dropped.saturating_add(1);
            }
        }
        let policy = self.rec.config.failure_policy;
        if policy == FailurePolicy::FailClosed {
            self.failed.store(true, Ordering::Release);
            self.fail_tx.send_replace(true);
        }
        warn!(
            session_id = %self.conn.session_id,
            decoy_id = %self.conn.decoy_id,
            operation,
            %error,
            ?policy,
            "recording storage failure"
        );
        self.emit(RecorderEvent::StorageFailure {
            session_id: self.conn.session_id.clone(),
            decoy_id: self.conn.decoy_id.clone(),
            at,
            operation: operation.to_owned(),
            error,
            action: FailureAction::from(policy),
        });
    }

    pub(crate) fn fail_closed_tripped(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------------------------
// Session handle
// ---------------------------------------------------------------------------------------------

/// Signals the caller to stop serving when recording failed under
/// [`FailurePolicy::FailClosed`].
#[derive(Clone, Debug)]
pub struct StopSignal {
    rx: watch::Receiver<bool>,
}

impl StopSignal {
    /// Whether the session must stop.
    pub fn is_set(&self) -> bool {
        *self.rx.borrow()
    }

    /// Completes when the session must stop. Never completes otherwise.
    pub async fn wait(&mut self) {
        if self.rx.wait_for(|v| *v).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// What a body or file is, for [`SessionHandle::body_writer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyMeta {
    pub role: BodyRole,
    /// Stream the body was carried on.
    pub stream: Option<StreamId>,
    /// Free-form label (URL path, file name as given by the attacker…).
    pub label: Option<String>,
    /// Media type, when known.
    pub media_type: Option<String>,
}

impl BodyMeta {
    /// A body of `role` with no other facts.
    pub fn new(role: BodyRole) -> Self {
        Self {
            role,
            stream: None,
            label: None,
            media_type: None,
        }
    }
}

/// Cloneable handle to a running session's recording.
#[derive(Clone)]
pub struct SessionHandle {
    shared: Arc<SessionShared>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHandle")
            .field("session_id", &self.shared.conn.session_id)
            .field("decoy_id", &self.shared.conn.decoy_id)
            .finish_non_exhaustive()
    }
}

fn key_log_line_ok(line: &str, max: usize) -> bool {
    if line.is_empty() || line.len() > max {
        return false;
    }
    let mut parts = line.split(' ');
    let label_ok = parts.next().is_some_and(|l| {
        !l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    });
    let rest: Vec<&str> = parts.collect();
    label_ok
        && rest.len() >= 2
        && rest
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl SessionHandle {
    /// The session identifier.
    pub fn session_id(&self) -> &str {
        &self.shared.conn.session_id
    }

    /// The decoy identifier.
    pub fn decoy_id(&self) -> &str {
        &self.shared.conn.decoy_id
    }

    /// The connection the session started with.
    pub fn connection(&self) -> &ConnInfo {
        &self.shared.conn
    }

    /// Wraps a stream for recording. Never fails: when the stream limit is reached or the
    /// session has finished, the stream is passed through unrecorded (the limit is recorded).
    pub fn wrap<S>(&self, io: S, spec: StreamSpec) -> RecordingIo<S> {
        let max = self.shared.config().limits.max_streams_per_session;
        let opened = self.shared.now();
        let tap = {
            let mut st = self.shared.state.lock();
            if st.frozen {
                None
            } else if st.next_stream >= max {
                Some(Err(()))
            } else {
                let id = StreamId(st.next_stream);
                st.next_stream += 1;
                let tap = Arc::new(StreamTap::new(
                    Arc::clone(&self.shared),
                    Transcript::new(id, spec, opened),
                ));
                st.taps.push(Arc::clone(&tap));
                Some(Ok(tap))
            }
        };
        match tap {
            Some(Ok(tap)) => RecordingIo::new(io, Some(tap)),
            Some(Err(())) => {
                self.shared.limit_hit(
                    LimitKind::Streams,
                    None,
                    format!("more than {max} streams; further streams are not recorded"),
                );
                RecordingIo::new(io, None)
            }
            None => RecordingIo::new(io, None),
        }
    }

    /// Wraps the session's own connection at the wire layer.
    pub fn wrap_connection<S>(&self, io: S) -> RecordingIo<S> {
        self.wrap(io, StreamSpec::wire(self.shared.conn.clone()))
    }

    /// Records one UDP datagram between `peer` (remote) and `local` (decoy).
    pub fn record_datagram(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
        dir: Direction,
        payload: &[u8],
    ) {
        let cost =
            (payload.len() as u64).saturating_add(self.shared.config().limits.chunk_overhead_bytes);
        let hit = {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return;
            }
            match self.shared.reserve(cost) {
                Ok(()) => {
                    let at = self.shared.now();
                    st.datagrams.push((
                        at,
                        Datagram {
                            mono: at.mono,
                            dir,
                            peer,
                            local,
                            payload: Bytes::copy_from_slice(payload),
                        },
                    ));
                    None
                }
                Err(kind) => Some(kind),
            }
        };
        if let Some(kind) = hit {
            self.shared.limit_hit(
                kind,
                None,
                "byte budget reached; further datagrams are not recorded".to_owned(),
            );
        }
    }

    /// Declares an interface for raw packets (for example `LINKTYPE_RAW` from the userspace
    /// network stack). Returns its index, or `None` past the interface limit.
    pub fn raw_interface(&self, link_type: u16, name: &str) -> Option<u32> {
        let max = self.shared.config().limits.max_raw_interfaces;
        let idx = {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return None;
            }
            let n = u32::try_from(st.raw_ifaces.len()).unwrap_or(u32::MAX);
            if n >= max {
                None
            } else {
                st.raw_ifaces.push(RawInterfaceRecord {
                    index: n,
                    link_type,
                    name: name.chars().take(256).collect(),
                    packets: 0,
                    bytes: 0,
                });
                Some(n)
            }
        };
        if idx.is_none() {
            self.shared.limit_hit(
                LimitKind::RawInterfaces,
                None,
                format!("more than {max} raw interfaces"),
            );
        }
        idx
    }

    /// Records one raw packet on interface `iface`, as captured. Packets longer than the
    /// configured limit are cut; the original length is kept.
    pub fn record_raw_packet(&self, iface: u32, data: &[u8]) {
        let limits = &self.shared.config().limits;
        let max = usize::try_from(limits.max_raw_packet_bytes).unwrap_or(usize::MAX);
        let kept = data.get(..max).unwrap_or(data);
        let original_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let cost = (kept.len() as u64).saturating_add(limits.chunk_overhead_bytes);
        let mut hits: Vec<(LimitKind, String)> = Vec::new();
        {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return;
            }
            let Some(slot) = usize::try_from(iface)
                .ok()
                .filter(|i| *i < st.raw_ifaces.len())
            else {
                return;
            };
            match self.shared.reserve(cost) {
                Ok(()) => {
                    let at = self.shared.now();
                    st.raw_packets.push(RawPacket {
                        iface,
                        at,
                        data: Bytes::copy_from_slice(kept),
                        original_len,
                    });
                    if let Some(r) = st.raw_ifaces.get_mut(slot) {
                        r.packets = r.packets.saturating_add(1);
                        r.bytes = r.bytes.saturating_add(data.len() as u64);
                    }
                    if kept.len() < data.len() {
                        hits.push((
                            LimitKind::RawPacketCut,
                            format!("raw packets cut to {max} bytes"),
                        ));
                    }
                }
                Err(kind) => hits.push((
                    kind,
                    "byte budget reached; further raw packets are not recorded".to_owned(),
                )),
            }
        }
        for (kind, detail) in hits {
            self.shared.limit_hit(kind, None, detail);
        }
    }

    /// Adds one TLS key-log line (NSS `SSLKEYLOGFILE` format: `LABEL <hex> <hex>`). Returns
    /// whether it was kept; malformed lines are counted and refused.
    pub fn add_tls_key_log_line(&self, line: &str) -> bool {
        let limits = &self.shared.config().limits;
        let line = line.trim_end_matches(['\r', '\n']);
        let max_line = usize::try_from(limits.max_key_log_line).unwrap_or(usize::MAX);
        let ok = key_log_line_ok(line, max_line);
        let over = {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return false;
            }
            if !ok {
                st.key_log_rejected = st.key_log_rejected.saturating_add(1);
                return false;
            }
            let new_len = (st.key_log.len() as u64).saturating_add(line.len() as u64 + 1);
            if new_len > limits.max_key_log_bytes {
                true
            } else {
                st.key_log.push_str(line);
                st.key_log.push('\n');
                st.key_log_lines = st.key_log_lines.saturating_add(1);
                false
            }
        };
        if over {
            self.shared.limit_hit(
                LimitKind::KeyLog,
                None,
                "TLS key-log budget reached".to_owned(),
            );
        }
        !over
    }

    /// The key log collected so far (SSLKEYLOGFILE format).
    pub fn tls_key_log(&self) -> String {
        self.shared.state.lock().key_log.clone()
    }

    /// Adds a semantic note: a typed annotation passed through to the `notes.jsonl` artifact
    /// (`{"at","mono_ns","kind","stream","data"}` per line).
    pub fn note<T: Serialize + ?Sized>(
        &self,
        kind: &str,
        stream: Option<StreamId>,
        data: &T,
    ) -> Result<(), RecorderError> {
        #[derive(Serialize)]
        struct Line<'a, T: ?Sized> {
            at: WallTime,
            mono_ns: u64,
            kind: &'a str,
            stream: Option<StreamId>,
            data: &'a T,
        }
        let at = self.shared.now();
        let kind: String = kind.chars().take(MAX_NOTE_KIND).collect();
        let mut line = serde_json::to_vec(&Line {
            at: at.wall,
            mono_ns: u64::try_from(at.mono.as_nanos()).unwrap_or(u64::MAX),
            kind: &kind,
            stream,
            data,
        })
        .map_err(RecorderError::Note)?;
        line.push(b'\n');
        let max = self.shared.config().limits.max_notes_bytes;
        {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return Err(RecorderError::AlreadyFinished);
            }
            if (st.notes.len() as u64).saturating_add(line.len() as u64) <= max {
                st.notes.extend_from_slice(&line);
                st.notes_count = st.notes_count.saturating_add(1);
                st.notes_range = Some(match st.notes_range {
                    Some((first, _)) => (first, at.wall),
                    None => (at.wall, at.wall),
                });
                return Ok(());
            }
        }
        self.shared.limit_hit(
            LimitKind::Notes,
            None,
            "notes budget reached; further notes are dropped".to_owned(),
        );
        Err(RecorderError::Limit(LimitKind::Notes))
    }

    /// Starts storing a body or file, streamed in bounded memory.
    pub async fn body_writer(&self, meta: BodyMeta) -> Result<BodyWriter, RecorderError> {
        let limits = &self.shared.config().limits;
        let index = {
            let mut st = self.shared.state.lock();
            if st.frozen {
                return Err(RecorderError::AlreadyFinished);
            }
            if st.bodies_started >= limits.max_bodies_per_session {
                None
            } else {
                st.bodies_started += 1;
                Some(st.bodies_started)
            }
        };
        let Some(index) = index else {
            self.shared.limit_hit(
                LimitKind::Bodies,
                None,
                format!(
                    "more than {} bodies; further bodies are not stored",
                    limits.max_bodies_per_session
                ),
            );
            return Err(RecorderError::Limit(LimitKind::Bodies));
        };
        let media = meta
            .media_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let first = self.shared.now();
        match ObjectWriter::begin(&*self.shared.rec.sink, &media, limits.max_object_bytes).await {
            Ok(writer) => Ok(BodyWriter {
                session: Arc::clone(&self.shared),
                meta,
                media,
                index,
                writer: Some(writer),
                first,
                limit_reported: false,
            }),
            Err(e) => {
                self.shared.storage_failure("store body", &e);
                Err(e.into())
            }
        }
    }

    /// Stores a body held in memory.
    pub async fn store_body(
        &self,
        meta: BodyMeta,
        data: &[u8],
    ) -> Result<ArtifactEntry, RecorderError> {
        let mut w = self.body_writer(meta).await?;
        let chunk = self.shared.config().upload_chunk();
        for part in data.chunks(chunk) {
            w.write(part).await?;
            if w.truncated() {
                break;
            }
        }
        w.finish().await
    }

    /// Stores a body read from `reader` in bounded memory. Reading stops once the object size
    /// limit is exceeded.
    pub async fn store_body_from<R: AsyncRead + Unpin>(
        &self,
        meta: BodyMeta,
        mut reader: R,
    ) -> Result<ArtifactEntry, RecorderError> {
        let mut w = self.body_writer(meta).await?;
        let mut buf = vec![0u8; self.shared.config().upload_chunk()];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    w.abort().await;
                    return Err(RecorderError::Storage(StorageError::Io(e)));
                }
            };
            if n == 0 {
                break;
            }
            w.write(buf.get(..n).unwrap_or(&[])).await?;
            if w.truncated() {
                break;
            }
        }
        w.finish().await
    }

    /// A signal to stop serving, set when recording fails under
    /// [`FailurePolicy::FailClosed`].
    pub fn stop_signal(&self) -> StopSignal {
        StopSignal {
            rx: self.shared.fail_tx.subscribe(),
        }
    }

    /// Whether recording failed under [`FailurePolicy::FailClosed`].
    pub fn must_stop(&self) -> bool {
        self.shared.fail_closed_tripped()
    }

    /// Storage failures so far.
    pub fn storage_failures(&self) -> Vec<StorageFailureRecord> {
        self.shared.state.lock().failures.clone()
    }

    /// A TLS upgrader that records the clear-text stream of every upgrade it performs,
    /// linked to `parent` (the wire stream the TLS runs over).
    pub fn tls_upgrader(
        &self,
        inner: Arc<dyn rsh_base::TlsUpgrader>,
        parent: Option<crate::io::StreamHandle>,
    ) -> crate::tls::RecordingTlsUpgrader {
        crate::tls::RecordingTlsUpgrader::new(inner, self.clone(), parent)
    }
}

/// A body or file being stored. Call [`BodyWriter::finish`]; dropping it discards the object.
pub struct BodyWriter {
    session: Arc<SessionShared>,
    meta: BodyMeta,
    media: String,
    index: u32,
    writer: Option<ObjectWriter>,
    first: Stamp,
    limit_reported: bool,
}

impl fmt::Debug for BodyWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyWriter")
            .field("index", &self.index)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl BodyWriter {
    /// Appends bytes. Past the object size limit they are counted, not stored.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), RecorderError> {
        let Some(w) = self.writer.as_mut() else {
            return Err(RecorderError::Storage(StorageError::Backend(
                "body writer already failed".into(),
            )));
        };
        if let Err(e) = w.write(data).await {
            self.session.storage_failure("store body", &e);
            if let Some(w) = self.writer.take() {
                w.abort().await;
            }
            return Err(e.into());
        }
        if w.truncated() && !self.limit_reported {
            self.limit_reported = true;
            let max = self.session.config().limits.max_object_bytes;
            self.session.limit_hit(
                LimitKind::ObjectBytes,
                self.meta.stream,
                format!(
                    "body-{:04} larger than {max} bytes; stored truncated",
                    self.index
                ),
            );
        }
        Ok(())
    }

    /// Whether bytes were dropped because of the size limit.
    pub fn truncated(&self) -> bool {
        self.writer.as_ref().is_some_and(ObjectWriter::truncated)
    }

    async fn abort(mut self) {
        if let Some(w) = self.writer.take() {
            w.abort().await;
        }
    }

    /// Commits the object and lists it in the session.
    pub async fn finish(mut self) -> Result<ArtifactEntry, RecorderError> {
        let Some(w) = self.writer.take() else {
            return Err(RecorderError::Storage(StorageError::Backend(
                "body writer already failed".into(),
            )));
        };
        let stored = match w.finish().await {
            Ok(s) => s,
            Err(e) => {
                self.session.storage_failure("store body", &e);
                return Err(e.into());
            }
        };
        let last = self.session.now();
        let entry = ArtifactEntry {
            name: format!("body-{:04}", self.index),
            kind: ArtifactKind::Body {
                role: self.meta.role,
                stream: self.meta.stream,
                label: self.meta.label.clone(),
                offered_bytes: stored.offered,
            },
            media_type: self.media.clone(),
            sha256: stored.sha256,
            size: stored.size,
            first_at: Some(self.first.wall),
            last_at: Some(last.wall),
            truncated: stored.truncated,
        };
        let late = {
            let mut st = self.session.state.lock();
            if st.frozen {
                true
            } else {
                st.bodies.push(entry.clone());
                false
            }
        };
        self.session.emit(RecorderEvent::ArtifactStored {
            session_id: self.session.conn.session_id.clone(),
            decoy_id: self.session.conn.decoy_id.clone(),
            at: last.wall,
            artifact: entry.clone(),
            deduplicated: stored.deduplicated,
        });
        if late {
            return Err(RecorderError::AlreadyFinished);
        }
        Ok(entry)
    }
}

// ---------------------------------------------------------------------------------------------
// Session recorder and finishing
// ---------------------------------------------------------------------------------------------

/// The owning handle of a session. Dereferences to [`SessionHandle`]. Dropping it without
/// calling [`SessionRecorder::finish`] finishes the session in the background with end
/// reason `cancelled`.
pub struct SessionRecorder {
    handle: SessionHandle,
    done: bool,
}

impl fmt::Debug for SessionRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.handle.fmt(f)
    }
}

impl Deref for SessionRecorder {
    type Target = SessionHandle;

    fn deref(&self) -> &SessionHandle {
        &self.handle
    }
}

/// Result of finishing a session.
#[derive(Clone, Debug)]
pub struct FinishedSession {
    pub manifest: SessionManifest,
    /// The sealed manifest as stored (canonical JSON).
    pub manifest_json: Bytes,
    /// Its SHA-256: the object key and the chain link of the next manifest.
    pub manifest_sha256: Sha256Digest,
}

impl SessionRecorder {
    /// A cloneable handle for other tasks.
    pub fn handle(&self) -> SessionHandle {
        self.handle.clone()
    }

    /// Stops recording, writes captures, key log and notes, then seals and stores the
    /// manifest. Runs in a separate task: cancelling the caller does not interrupt it.
    pub async fn finish(mut self) -> Result<FinishedSession, RecorderError> {
        self.done = true;
        let shared = Arc::clone(&self.handle.shared);
        let task = tokio::spawn(finalise(shared, SessionEndReason::Finished));
        task.await.map_err(|e| RecorderError::Join(e.to_string()))?
    }
}

impl Drop for SessionRecorder {
    fn drop(&mut self) {
        if self.done || self.handle.shared.finished.load(Ordering::Acquire) {
            return;
        }
        let shared = Arc::clone(&self.handle.shared);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    if let Err(e) = finalise(shared, SessionEndReason::Cancelled).await {
                        warn!(error = %e, "finishing a cancelled session failed");
                    }
                });
            }
            Err(_) => {
                shared.storage_failure(
                    "finish cancelled session",
                    &"no async runtime available; session not written",
                );
            }
        }
    }
}

struct CaptureOut {
    w: ObjectWriter,
    buf: PcapngBuffer,
    chunk: usize,
    packets: u64,
    first: Option<u64>,
    last: Option<u64>,
}

impl CaptureOut {
    async fn begin(s: &SessionShared) -> Result<Self, StorageError> {
        let w = ObjectWriter::begin(&*s.rec.sink, MEDIA_PCAPNG, u64::MAX).await?;
        Ok(Self {
            w,
            buf: PcapngBuffer::new(),
            chunk: s.config().upload_chunk(),
            packets: 0,
            first: None,
            last: None,
        })
    }

    async fn flush_if_full(&mut self) -> Result<(), RecorderError> {
        if self.buf.len() >= self.chunk {
            let bytes = self.buf.take();
            self.w.write(&bytes).await?;
        }
        Ok(())
    }

    async fn packet(&mut self, p: &PacketRecord<'_>) -> Result<(), RecorderError> {
        self.buf.packet(p)?;
        self.packets += 1;
        self.first.get_or_insert(p.ts_unix_nanos);
        self.last = Some(p.ts_unix_nanos);
        self.flush_if_full().await
    }

    async fn finish(
        mut self,
    ) -> Result<(StoredObject, u64, Option<u64>, Option<u64>), RecorderError> {
        let bytes = self.buf.take();
        self.w.write(&bytes).await?;
        let stored = self.w.finish().await?;
        Ok((stored, self.packets, self.first, self.last))
    }
}

fn header_comment(s: &SessionShared, what: &str) -> String {
    format!(
        "RSHoney session {} on decoy {}: {what}",
        s.conn.session_id, s.conn.decoy_id
    )
}

fn user_appl() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn to_ts(s: &SessionShared, mono: std::time::Duration) -> u64 {
    s.started.wall.shifted(s.started.mono, mono).unix_nanos()
}

fn pkt_dir(d: Direction) -> PacketDirection {
    match d {
        Direction::Inbound => PacketDirection::Inbound,
        Direction::Outbound => PacketDirection::Outbound,
    }
}

async fn write_synth_capture(
    s: &SessionShared,
    name: &str,
    layer: Layer,
    transcripts: &[&Transcript],
    datagrams: &[(Stamp, Datagram)],
    key_log: &str,
) -> Result<ArtifactEntry, RecorderError> {
    let mut out = CaptureOut::begin(s).await?;
    let layer_name = match layer {
        Layer::Wire => "wire",
        Layer::Plaintext => "plaintext",
    };
    out.buf.section_header(
        &user_appl(),
        Some(&header_comment(
            s,
            &format!("{layer_name} layer; packets synthesised from recorded byte streams"),
        )),
    )?;
    let embed = !key_log.is_empty() && layer == Layer::Wire;
    if embed {
        out.buf
            .decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, key_log.as_bytes())?;
    }
    out.buf.interface(&InterfaceDesc {
        link_type: LINKTYPE_RAW,
        snaplen: 0,
        name: format!("rsh-synth-{layer_name}"),
        description: Some(format!(
            "Packets synthesised by rsh-recorder from recorded {layer_name} byte streams; \
             payloads and timing as recorded, TCP/IP headers not observed"
        )),
    })?;
    let synth_cfg = &s.config().synthesis;
    let mut sources: Vec<Box<dyn Iterator<Item = SynthPacket> + Send + '_>> = Vec::new();
    for t in transcripts {
        let seeds = TcpSeeds::from_bytes(rsh_base::random_array::<12>(s.env()));
        sources.push(Box::new(TcpSynth::new(t, synth_cfg, seeds)));
    }
    if !datagrams.is_empty() {
        let base = u16::from_be_bytes(rsh_base::random_array::<2>(s.env()));
        let ttl = synth_cfg.ttl;
        sources.push(Box::new(datagrams.iter().enumerate().map(
            move |(i, (_, d))| udp_datagram(d, ttl, base.wrapping_add((i & 0xFFFF) as u16)),
        )));
    }
    for p in MergeByTime::new(sources) {
        let ts = to_ts(s, p.mono);
        let len = u32::try_from(p.data.len()).unwrap_or(u32::MAX);
        out.packet(&PacketRecord {
            interface: 0,
            ts_unix_nanos: ts,
            data: &p.data,
            original_len: len,
            direction: pkt_dir(p.dir),
            comment: p.comment.as_deref(),
        })
        .await?;
    }
    let (stored, packets, first, last) = out.finish().await?;
    Ok(ArtifactEntry {
        name: name.to_owned(),
        kind: ArtifactKind::PacketCapture {
            source: CaptureSource::Synthesised,
            layer: Some(layer),
            streams: transcripts.iter().map(|t| t.id).collect(),
            packets,
            tls_secrets_embedded: embed,
        },
        media_type: MEDIA_PCAPNG.to_owned(),
        sha256: stored.sha256,
        size: stored.size,
        first_at: first.map(WallTime::from_unix_nanos),
        last_at: last.map(WallTime::from_unix_nanos),
        truncated: transcripts.iter().any(|t| t.truncated()),
    })
}

async fn write_raw_capture(
    s: &SessionShared,
    ifaces: &[RawInterfaceRecord],
    packets: &[RawPacket],
    key_log: &str,
    truncated: bool,
) -> Result<ArtifactEntry, RecorderError> {
    let mut out = CaptureOut::begin(s).await?;
    out.buf.section_header(
        &user_appl(),
        Some(&header_comment(
            s,
            "raw packets as supplied by the capture point",
        )),
    )?;
    let embed = !key_log.is_empty();
    if embed {
        out.buf
            .decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, key_log.as_bytes())?;
    }
    for i in ifaces {
        out.buf.interface(&InterfaceDesc {
            link_type: i.link_type,
            snaplen: s.config().limits.max_raw_packet_bytes,
            name: i.name.clone(),
            description: None,
        })?;
    }
    for p in packets {
        out.packet(&PacketRecord {
            interface: p.iface,
            ts_unix_nanos: to_ts(s, p.at.mono),
            data: &p.data,
            original_len: p.original_len,
            direction: PacketDirection::Unknown,
            comment: None,
        })
        .await?;
    }
    let (stored, n, first, last) = out.finish().await?;
    Ok(ArtifactEntry {
        name: "raw.pcapng".to_owned(),
        kind: ArtifactKind::PacketCapture {
            source: CaptureSource::Raw,
            layer: None,
            streams: Vec::new(),
            packets: n,
            tls_secrets_embedded: embed,
        },
        media_type: MEDIA_PCAPNG.to_owned(),
        sha256: stored.sha256,
        size: stored.size,
        first_at: first.map(WallTime::from_unix_nanos),
        last_at: last.map(WallTime::from_unix_nanos),
        truncated,
    })
}

async fn write_blob(
    s: &SessionShared,
    media: &str,
    data: &[u8],
) -> Result<StoredObject, RecorderError> {
    let mut w = ObjectWriter::begin(&*s.rec.sink, media, u64::MAX).await?;
    for part in data.chunks(s.config().upload_chunk()) {
        w.write(part).await?;
    }
    Ok(w.finish().await?)
}

fn datagram_flows(datagrams: &[(Stamp, Datagram)]) -> Vec<DatagramFlowRecord> {
    let mut index: HashMap<(SocketAddr, SocketAddr), usize> = HashMap::new();
    let mut flows: Vec<DatagramFlowRecord> = Vec::new();
    for (at, d) in datagrams {
        let i = *index.entry((d.peer, d.local)).or_insert_with(|| {
            flows.push(DatagramFlowRecord {
                peer: d.peer,
                local: d.local,
                inbound_datagrams: 0,
                outbound_datagrams: 0,
                bytes: DirBytes::default(),
                first_at: at.wall,
                last_at: at.wall,
            });
            flows.len() - 1
        });
        if let Some(f) = flows.get_mut(i) {
            match d.dir {
                Direction::Inbound => f.inbound_datagrams = f.inbound_datagrams.saturating_add(1),
                Direction::Outbound => {
                    f.outbound_datagrams = f.outbound_datagrams.saturating_add(1)
                }
            }
            f.bytes.add(d.dir, d.payload.len() as u64);
            f.last_at = at.wall;
        }
    }
    flows
}

/// One synthesised capture to write: file name, layer, streams, datagrams.
type CapturePlan<'a> = (
    &'static str,
    Layer,
    Vec<&'a Transcript>,
    &'a [(Stamp, Datagram)],
);

async fn finalise(
    s: Arc<SessionShared>,
    reason: SessionEndReason,
) -> Result<FinishedSession, RecorderError> {
    if s.finished.swap(true, Ordering::AcqRel) {
        return Err(RecorderError::AlreadyFinished);
    }
    let end = s.now();
    let st = {
        let mut st = s.state.lock();
        let taken = std::mem::take(&mut *st);
        // The state left behind only collects failures and limits hit while writing.
        st.frozen = true;
        taken
    };
    let mut transcripts: Vec<Transcript> = st.taps.iter().map(|t| t.freeze(end)).collect();
    transcripts.sort_by_key(|t| t.id);
    drop(st.taps);

    let emit_stored = |a: &ArtifactEntry, dedup: bool| {
        s.emit(RecorderEvent::ArtifactStored {
            session_id: s.conn.session_id.clone(),
            decoy_id: s.conn.decoy_id.clone(),
            at: end.wall,
            artifact: a.clone(),
            deduplicated: dedup,
        });
    };

    let mut artifacts: Vec<ArtifactEntry> = st.bodies;

    // TLS key log, exposed on its own.
    if !st.key_log.is_empty() {
        match write_blob(&s, MEDIA_KEYLOG, st.key_log.as_bytes()).await {
            Ok(o) => {
                let a = ArtifactEntry {
                    name: "keylog.txt".to_owned(),
                    kind: ArtifactKind::TlsKeyLog {
                        lines: st.key_log_lines,
                    },
                    media_type: MEDIA_KEYLOG.to_owned(),
                    sha256: o.sha256,
                    size: o.size,
                    first_at: None,
                    last_at: None,
                    truncated: st.limits_seen.contains(&(LimitKind::KeyLog, None)),
                };
                emit_stored(&a, o.deduplicated);
                artifacts.push(a);
            }
            Err(e) => s.storage_failure("store keylog.txt", &e),
        }
    }

    // Packet captures.
    let wire: Vec<&Transcript> = transcripts
        .iter()
        .filter(|t| t.spec.layer == Layer::Wire)
        .collect();
    let plain: Vec<&Transcript> = transcripts
        .iter()
        .filter(|t| t.spec.layer == Layer::Plaintext)
        .collect();
    let mut captures: Vec<CapturePlan<'_>> = Vec::new();
    if !wire.is_empty() || !st.datagrams.is_empty() {
        captures.push(("wire.pcapng", Layer::Wire, wire, &st.datagrams));
    }
    if !plain.is_empty() {
        captures.push(("plaintext.pcapng", Layer::Plaintext, plain, &[]));
    }
    for (name, layer, ts, dgrams) in captures {
        match write_synth_capture(&s, name, layer, &ts, dgrams, &st.key_log).await {
            Ok(a) => {
                emit_stored(&a, false);
                artifacts.push(a);
            }
            Err(e) => s.storage_failure(&format!("store {name}"), &e),
        }
    }
    if !st.raw_packets.is_empty() {
        let truncated = st
            .limits_seen
            .iter()
            .any(|(k, _)| matches!(k, LimitKind::RawPacketCut));
        match write_raw_capture(&s, &st.raw_ifaces, &st.raw_packets, &st.key_log, truncated).await {
            Ok(a) => {
                emit_stored(&a, false);
                artifacts.push(a);
            }
            Err(e) => s.storage_failure("store raw.pcapng", &e),
        }
    }

    // Notes.
    if !st.notes.is_empty() {
        match write_blob(&s, MEDIA_NOTES, &st.notes).await {
            Ok(o) => {
                let a = ArtifactEntry {
                    name: "notes.jsonl".to_owned(),
                    kind: ArtifactKind::Notes {
                        count: st.notes_count,
                    },
                    media_type: MEDIA_NOTES.to_owned(),
                    sha256: o.sha256,
                    size: o.size,
                    first_at: st.notes_range.map(|r| r.0),
                    last_at: st.notes_range.map(|r| r.1),
                    truncated: st.limits_seen.contains(&(LimitKind::Notes, None)),
                };
                emit_stored(&a, o.deduplicated);
                artifacts.push(a);
            }
            Err(e) => s.storage_failure("store notes.jsonl", &e),
        }
    }

    // The recorded material is written; give the memory back.
    let streams: Vec<StreamRecord> = transcripts
        .iter()
        .map(StreamRecord::from_transcript)
        .collect();
    let flows = datagram_flows(&st.datagrams);
    drop(transcripts);
    s.release_budget();

    let (mut limits_hit, mut failures) = {
        let late = s.state.lock();
        (late.limits_hit.clone(), late.failures.clone())
    };
    // Limits and failures recorded before the freeze, then those recorded while writing.
    let mut all_limits = st.limits_hit;
    all_limits.append(&mut limits_hit);
    let mut all_failures = st.failures;
    all_failures.append(&mut failures);
    if st.failures_dropped > 0 {
        all_failures.push(StorageFailureRecord {
            at: end.wall,
            operation: "failure log".to_owned(),
            error: format!("{} further failures not listed", st.failures_dropped),
        });
    }

    let mut manifest = SessionManifest {
        format: MANIFEST_FORMAT.to_owned(),
        software: Software::this(),
        decoy_id: s.conn.decoy_id.clone(),
        session_id: s.conn.session_id.clone(),
        chain: crate::manifest::ChainLink {
            sequence: 0,
            prev_manifest_sha256: None,
        },
        connection: s.conn.clone(),
        started_at: s.started.wall,
        finished_at: end.wall,
        end_reason: reason,
        streams,
        datagram_flows: flows,
        raw_interfaces: st.raw_ifaces,
        artifacts,
        limits: LimitsReport {
            configured: s.config().limits.clone(),
            hit: all_limits,
        },
        storage_failures: all_failures,
        key_log_lines_rejected: st.key_log_rejected,
        seal: None,
    };

    // Seal and store under the decoy's chain lock, so that sequence numbers stay contiguous.
    let _guard = s.rec.chain.lock_decoy(&s.conn.decoy_id).await;
    manifest.chain = s.rec.chain.next_link(&s.conn.decoy_id);
    s.rec.signer.seal(&mut manifest)?;
    let json = to_canonical_json(&manifest)?;
    let digest = Sha256Digest::of(&json);
    let stored = match write_blob(&s, MEDIA_MANIFEST, &json).await {
        Ok(o) => o,
        Err(e) => {
            s.storage_failure("store manifest", &e);
            return Err(e);
        }
    };
    debug_assert_eq!(stored.sha256, digest);
    s.rec.chain.advance(ChainHead {
        decoy_id: s.conn.decoy_id.clone(),
        sequence: manifest.chain.sequence,
        manifest_sha256: digest,
    });
    s.emit(RecorderEvent::CaptureFinished {
        session_id: s.conn.session_id.clone(),
        decoy_id: s.conn.decoy_id.clone(),
        at: end.wall,
        manifest_sha256: digest,
        sequence: manifest.chain.sequence,
        artifacts: manifest.artifacts.len() as u64,
        truncated: manifest.truncated(),
        end_reason: reason,
    });
    Ok(FinishedSession {
        manifest,
        manifest_json: Bytes::from(json),
        manifest_sha256: digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_log_line_validation() {
        assert!(key_log_line_ok("CLIENT_RANDOM abcd 0123", 100));
        assert!(key_log_line_ok(
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET 00ff 11ee",
            100
        ));
        assert!(!key_log_line_ok("# comment", 100));
        assert!(!key_log_line_ok("CLIENT_RANDOM abcd", 100));
        assert!(!key_log_line_ok("CLIENT_RANDOM abcd zz", 100));
        assert!(!key_log_line_ok("client_random abcd 00", 100));
        assert!(!key_log_line_ok("CLIENT_RANDOM  abcd 00", 100));
        assert!(!key_log_line_ok("CLIENT_RANDOM abcd 0011", 10));
    }
}
