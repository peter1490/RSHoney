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
//!
//! **Spilling.** With [`crate::config::SpillConfig::threshold_bytes`] set (or on
//! [`SessionHandle::spill`]), what was recorded so far is synthesised into the session's capture
//! uploads while it runs, and the payload memory is released; `finish` appends the rest and
//! commits. A failed spill write is a storage failure (under `fail_closed` the session must
//! stop); the captures are then rewritten at finish from what is still in memory and marked
//! truncated.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, Env};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::checkpoint::CheckpointStore;
use crate::config::{FailurePolicy, RecorderConfig};
use crate::events::{FailureAction, RecorderEvent, RecorderObserver};
use crate::inflate::{Companion, InflateMark, InflateRecord};
use crate::io::{RecordingIo, StreamTap};
use crate::manifest::{
    ArtifactEntry, ArtifactKind, BodyRole, CaptureSource, ChainHead, DatagramFlowRecord,
    LimitHitRecord, LimitKind, LimitsReport, MANIFEST_FORMAT, ManifestChain, ManifestError,
    ManifestSigner, PendingBodyRecord, RawInterfaceRecord, SessionEndReason, SessionManifest,
    Software, StorageFailureRecord, TrustedKey, to_canonical_json,
};
use crate::pcapng::{
    InterfaceDesc, LINKTYPE_RAW, PacketDirection, PacketRecord, PcapngBuffer, PcapngError,
    SECRETS_TYPE_TLS_KEY_LOG,
};
use crate::sink::{ObjectSink, ObjectWriter, Sha256Digest, StorageError, StoredObject};
use crate::stamp::{Stamp, WallTime};
use crate::synth::{
    Datagram, MergeByTime, SynthCursor, SynthPacket, TcpSeeds, TcpSynth, udp_datagram,
};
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
    /// Under [`FailurePolicy::FailClosed`]: the session was sealed and its manifest stored,
    /// but the artifacts named could not be stored. The recorder also tells every session it
    /// starts from now on to stop, until one is stored whole ([`Recorder::capture_lost`]).
    #[error("captured material not stored: {}", lost.join(", "))]
    CaptureLost {
        finished: Box<FinishedSession>,
        lost: Vec<String>,
    },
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
    checkpoint: Option<Arc<dyn CheckpointStore>>,
    checkpoint_lock: tokio::sync::Mutex<()>,
    /// Why the checkpoint store may not be written (another recorder holds it).
    checkpoint_refused: Option<String>,
    /// The latest finished session could not be stored whole (`fail_closed` only).
    capture_lost: AtomicBool,
}

impl RecorderShared {
    /// Saves the chain checkpoint (heads and manifests being stored), if a store is set.
    async fn save_checkpoint(&self) -> Result<(), StorageError> {
        let Some(store) = &self.checkpoint else {
            return Ok(());
        };
        if let Some(why) = &self.checkpoint_refused {
            return Err(StorageError::Backend(why.clone()));
        }
        let _g = self.checkpoint_lock.lock().await;
        let cp = self.chain.checkpoint();
        store.save(&cp).await
    }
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
        Self::build(config, sink, observer, env, signer, chain, None)
    }

    /// A recorder resuming `chain` (from [`crate::checkpoint::recover_chain`]) that keeps
    /// `store` up to date: before each manifest is stored its future head is checkpointed as
    /// pending, and after it the head itself. After a crash between the two,
    /// `recover_chain` finds the stored manifest and the next one follows it instead of
    /// reusing its sequence number.
    ///
    /// A store serves one recorder. `chain` from `recover_chain` carries the claim on it; for
    /// a chain built another way the store is claimed here, and a recorder refused the claim
    /// never writes it: every save fails, as a storage failure of the session.
    pub fn with_checkpoint(
        config: RecorderConfig,
        sink: Arc<dyn ObjectSink>,
        observer: Arc<dyn RecorderObserver>,
        env: Arc<dyn Env>,
        signer: ManifestSigner,
        chain: ManifestChain,
        store: Arc<dyn CheckpointStore>,
    ) -> Self {
        Self::build(config, sink, observer, env, signer, chain, Some(store))
    }

    fn build(
        config: RecorderConfig,
        sink: Arc<dyn ObjectSink>,
        observer: Arc<dyn RecorderObserver>,
        env: Arc<dyn Env>,
        signer: ManifestSigner,
        mut chain: ManifestChain,
        checkpoint: Option<Arc<dyn CheckpointStore>>,
    ) -> Self {
        let mut checkpoint_refused = None;
        if let Some(store) = &checkpoint
            && !chain.holds_claim()
        {
            match store.claim() {
                Ok(claim) => chain.set_claim(claim),
                Err(e) => {
                    warn!(error = %e, "checkpoint store refused");
                    checkpoint_refused = Some(e.to_string());
                }
            }
        }
        Self {
            inner: Arc::new(RecorderShared {
                config,
                sink,
                observer,
                env,
                signer,
                chain,
                total_used: AtomicU64::new(0),
                checkpoint,
                checkpoint_lock: tokio::sync::Mutex::new(()),
                checkpoint_refused,
                capture_lost: AtomicBool::new(false),
            }),
        }
    }

    /// Saves the chain checkpoint now (no-op without a checkpoint store).
    pub async fn save_checkpoint(&self) -> Result<(), StorageError> {
        self.inner.save_checkpoint().await
    }

    /// Starts recording a session. `conn` is the connection that opened it; its `session_id`
    /// and `decoy_id` identify the session and its chain.
    pub fn start_session(&self, conn: ConnInfo) -> SessionRecorder {
        let started = Stamp::now(&*self.inner.env);
        let (fail_tx, _) = watch::channel(false);
        let shared = Arc::new_cyclic(|me| SessionShared {
            rec: Arc::clone(&self.inner),
            conn,
            started,
            used: AtomicU64::new(0),
            released: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            fail_tx,
            state: Mutex::new(SessionState::default()),
            me: me.clone(),
            spill: tokio::sync::Mutex::new(SpillState::default()),
            spill_running: AtomicBool::new(false),
            spill_off: AtomicBool::new(false),
            body_lost: AtomicBool::new(false),
            spill_floor: AtomicU64::new(0),
            body_done: tokio::sync::Notify::new(),
        });
        shared.emit(RecorderEvent::CaptureStarted {
            session_id: shared.conn.session_id.clone(),
            decoy_id: shared.conn.decoy_id.clone(),
            at: started.wall,
            connection: shared.conn.clone(),
        });
        if self.inner.config.failure_policy == FailurePolicy::FailClosed && self.capture_lost() {
            shared.storage_failure(
                "start session",
                &"captured material of an earlier session could not be stored",
            );
        }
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

    /// Under [`FailurePolicy::FailClosed`]: whether a session that finished could not be
    /// stored whole. While set, every new session starts with its stop signal set, so that
    /// nothing is served that cannot be recorded; those sessions are still recorded, and the
    /// first one stored whole clears the state. A session that lost content to a failed spill,
    /// or a body or file to a storage failure, does not clear it.
    pub fn capture_lost(&self) -> bool {
        self.inner.capture_lost.load(Ordering::Acquire)
    }
}

// ---------------------------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct RawPacket {
    iface: u32,
    at: Stamp,
    data: Bytes,
    original_len: u32,
}

/// A body whose writer is open.
struct OpenBody {
    meta: BodyMeta,
    media: String,
    first: WallTime,
    offered: Arc<AtomicU64>,
}

/// Datagram flows accumulated across spills.
#[derive(Default)]
struct FlowAcc {
    index: HashMap<(SocketAddr, SocketAddr), usize>,
    flows: Vec<DatagramFlowRecord>,
}

impl FlowAcc {
    fn add(&mut self, datagrams: &[(Stamp, Datagram)]) {
        for (at, d) in datagrams {
            let flows = &mut self.flows;
            let i = *self.index.entry((d.peer, d.local)).or_insert_with(|| {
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
                    Direction::Inbound => {
                        f.inbound_datagrams = f.inbound_datagrams.saturating_add(1)
                    }
                    Direction::Outbound => {
                        f.outbound_datagrams = f.outbound_datagrams.saturating_add(1)
                    }
                }
                f.bytes.add(d.dir, d.payload.len() as u64);
                f.last_at = at.wall;
            }
        }
    }
}

/// Captures being written while the session runs.
#[derive(Default)]
struct SpillState {
    /// Successful spills.
    spills: u64,
    wire: Option<SynthCapture>,
    plain: Option<SynthCapture>,
    raw: Option<RawCapture>,
    /// Where the synthesis of each spilled stream stopped.
    cursors: HashMap<StreamId, SynthCursor>,
    flows: FlowAcc,
    /// Part of the wire, plaintext or raw capture was lost with a failed spill.
    lost: [bool; 3],
    /// Bytes (data and gaps) per direction of each stream written out by spills.
    stream_pos: HashMap<StreamId, [u64; 2]>,
    /// Decoded companions of streams marked compressed, and their capture.
    companions: HashMap<StreamId, Companion>,
    inflated: Option<SynthCapture>,
    inflated_lost: bool,
    /// `notes.jsonl` and `keylog.txt` uploads, filled by spills.
    notes: Option<ObjectWriter>,
    notes_written: u64,
    notes_lost: bool,
    keylog: Option<ObjectWriter>,
    /// Bytes of the key log (from its start) written to the `keylog.txt` upload.
    keylog_written: u64,
    keylog_lost: bool,
}

#[derive(Default)]
struct SessionState {
    frozen: bool,
    taps: Vec<Arc<StreamTap>>,
    next_stream: u32,
    datagrams: Vec<(Stamp, Datagram)>,
    raw_ifaces: Vec<RawInterfaceRecord>,
    raw_packets: Vec<RawPacket>,
    /// Key-log lines not yet released by a spill (from `key_log_base` on).
    key_log: String,
    /// Bytes of the key log released by spills (written to every capture that embeds it and
    /// to the `keylog.txt` upload).
    key_log_base: u64,
    key_log_lines: u64,
    key_log_rejected: u64,
    /// Notes not yet written by a spill.
    notes: Vec<u8>,
    /// Bytes of notes accepted in all (`max_notes_bytes` bounds it).
    notes_total: u64,
    notes_count: u64,
    notes_range: Option<(WallTime, WallTime)>,
    bodies: Vec<ArtifactEntry>,
    bodies_started: u32,
    open_bodies: HashMap<u32, OpenBody>,
    limits_hit: Vec<LimitHitRecord>,
    limits_seen: HashSet<(LimitKind, Option<StreamId>)>,
    failures: Vec<StorageFailureRecord>,
    failures_dropped: u64,
    /// Streams marked compressed ([`crate::StreamHandle::inflate_from`]).
    inflate_streams: u32,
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
    me: Weak<SessionShared>,
    spill: tokio::sync::Mutex<SpillState>,
    spill_running: AtomicBool,
    /// Spilling stopped after a failed spill.
    spill_off: AtomicBool,
    /// A body or file the sink took up was not stored for a storage failure.
    body_lost: AtomicBool,
    /// Bytes still held after the last spill (what a spill cannot release).
    spill_floor: AtomicU64,
    body_done: tokio::sync::Notify,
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

    /// Gives `n` bytes back to the session and recorder budgets (spilled material).
    fn release(&self, n: u64) {
        if n == 0 || self.released.load(Ordering::Acquire) {
            return;
        }
        let mut took = 0u64;
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                took = v.min(n);
                Some(v.saturating_sub(n))
            });
        let _ = self
            .rec
            .total_used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(took))
            });
    }

    /// Starts a spill in the background when the configured threshold of new material is
    /// reached. Called after material was added, with no lock held.
    pub(crate) fn maybe_spill(&self) {
        let threshold = self.rec.config.spill.threshold_bytes;
        if threshold == 0 || self.spill_off.load(Ordering::Acquire) {
            return;
        }
        let used = self.used.load(Ordering::Acquire);
        let floor = self.spill_floor.load(Ordering::Acquire);
        if used.saturating_sub(floor) < threshold || self.finished.load(Ordering::Acquire) {
            return;
        }
        if self.spill_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let (Some(me), Ok(rt)) = (self.me.upgrade(), tokio::runtime::Handle::try_current()) else {
            self.spill_running.store(false, Ordering::Release);
            return;
        };
        rt.spawn(async move {
            if let Err(e) = spill_now(&me).await {
                debug!(error = %e, "spill failed");
            }
            me.spill_running.store(false, Ordering::Release);
        });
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

    /// Records why a body was not stored: a sink that declines it under its own limits is
    /// a limit hit, anything else a storage failure.
    fn body_not_stored(&self, error: &StorageError, stream: Option<StreamId>, index: u32) {
        match error {
            StorageError::Refused(why) => self.limit_hit(
                LimitKind::Bodies,
                stream,
                format!("body-{index:04} declined by the object sink: {why}"),
            ),
            _ => {
                self.body_lost.store(true, Ordering::Release);
                self.storage_failure("store body", error);
            }
        }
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

    /// Counts one more stream marked compressed; `false` past `inflate.max_streams` or once
    /// the session is finishing.
    pub(crate) fn admit_inflate_stream(&self) -> bool {
        let max = self.rec.config.inflate.max_streams;
        let mut st = self.state.lock();
        if st.frozen || self.finished.load(Ordering::Acquire) || st.inflate_streams >= max {
            return false;
        }
        st.inflate_streams = st.inflate_streams.saturating_add(1);
        true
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
        match hit {
            Some(kind) => self.shared.limit_hit(
                kind,
                None,
                "byte budget reached; further datagrams are not recorded".to_owned(),
            ),
            None => self.shared.maybe_spill(),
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
        let spill = hits.iter().all(|(k, _)| *k == LimitKind::RawPacketCut);
        for (kind, detail) in hits {
            self.shared.limit_hit(kind, None, detail);
        }
        if spill {
            self.shared.maybe_spill();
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
            let new_len = st
                .key_log_base
                .saturating_add(st.key_log.len() as u64)
                .saturating_add(line.len() as u64 + 1);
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

    /// The key-log lines still held in memory (SSLKEYLOGFILE format): every line, unless a
    /// spill already wrote and released the earlier ones (they are in `keylog.txt`).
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
            if st.notes_total.saturating_add(line.len() as u64) <= max {
                st.notes_total = st.notes_total.saturating_add(line.len() as u64);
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
            if st.frozen || self.shared.finished.load(Ordering::Acquire) {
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
        match ObjectWriter::begin_body(
            &*self.shared.rec.sink,
            &media,
            self.shared.conn.peer.ip(),
            limits.max_object_bytes,
        )
        .await
        {
            Ok(writer) => {
                let offered = Arc::new(AtomicU64::new(0));
                self.shared.state.lock().open_bodies.insert(
                    index,
                    OpenBody {
                        meta: meta.clone(),
                        media: media.clone(),
                        first: first.wall,
                        offered: Arc::clone(&offered),
                    },
                );
                Ok(BodyWriter {
                    session: Arc::clone(&self.shared),
                    meta,
                    media,
                    index,
                    writer: Some(writer),
                    first,
                    limit_reported: false,
                    offered,
                })
            }
            Err(e) => {
                self.shared.body_not_stored(&e, meta.stream, index);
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

    /// Spills now, whatever the threshold: synthesises what was recorded since the last spill
    /// into the session's capture uploads and releases its memory. On a storage failure the
    /// failure policy applies (under `fail_closed` the session must stop), spilling stops,
    /// and the captures are rewritten at finish from what is still held.
    pub async fn spill(&self) -> Result<(), RecorderError> {
        if self.shared.finished.load(Ordering::Acquire) {
            return Err(RecorderError::AlreadyFinished);
        }
        spill_now(&self.shared).await
    }

    /// Spills completed so far.
    pub async fn spills(&self) -> u64 {
        self.shared.spill.lock().await.spills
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
    offered: Arc<AtomicU64>,
}

impl Drop for BodyWriter {
    fn drop(&mut self) {
        let removed = self
            .session
            .state
            .lock()
            .open_bodies
            .remove(&self.index)
            .is_some();
        if removed {
            self.session.body_done.notify_waiters();
        }
    }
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
            self.session
                .body_not_stored(&e, self.meta.stream, self.index);
            if let Some(w) = self.writer.take() {
                w.abort().await;
            }
            return Err(e.into());
        }
        self.offered.store(w.offered(), Ordering::Release);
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
                self.session
                    .body_not_stored(&e, self.meta.stream, self.index);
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
            st.open_bodies.remove(&self.index);
            if st.frozen {
                true
            } else {
                st.bodies.push(entry.clone());
                false
            }
        };
        self.session.body_done.notify_waiters();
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
            self.flush().await?;
        }
        Ok(())
    }

    /// Writes everything buffered to the upload.
    async fn flush(&mut self) -> Result<(), RecorderError> {
        if !self.buf.is_empty() {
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

    async fn abort(self) {
        self.w.abort().await;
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

/// A synthesised capture being written: header, key-log blocks, packets.
struct SynthCapture {
    out: CaptureOut,
    layer: Layer,
    /// Bytes of the key log (from its start) already written as decryption-secrets blocks.
    key_log_written: u64,
    embed: bool,
    /// IP identifier of the next synthesised datagram (drawn when the first one is written).
    udp_id: Option<u16>,
    /// Content of an earlier spill was committed to it.
    committed: bool,
}

impl SynthCapture {
    /// Section header, the key log so far (wire layer), the synthetic interface. `key_log` is
    /// the part of the key log still held, starting at byte `key_log_base` of the whole log.
    async fn begin(
        s: &SessionShared,
        layer: Layer,
        layer_name: &str,
        key_log_base: u64,
        key_log: &str,
    ) -> Result<Self, RecorderError> {
        let mut out = CaptureOut::begin(s).await?;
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
        Ok(Self {
            out,
            layer,
            key_log_written: key_log_base.saturating_add(key_log.len() as u64),
            embed,
            udp_id: None,
            committed: false,
        })
    }

    /// A decryption-secrets block for the key-log lines added since the last one.
    fn secrets(&mut self, key_log_base: u64, key_log: &str) -> Result<(), RecorderError> {
        if self.layer != Layer::Wire {
            return Ok(());
        }
        let new = unwritten(key_log, key_log_base, self.key_log_written);
        if !new.is_empty() {
            self.out
                .buf
                .decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, new.as_bytes())?;
            self.key_log_written = key_log_base.saturating_add(key_log.len() as u64);
            self.embed = true;
        }
        Ok(())
    }

    /// Synthesises `parts` (transcript, first item, cursor of an earlier spill) and
    /// `datagrams` in time order. Returns where each stream's synthesis stopped.
    async fn synth(
        &mut self,
        s: &SessionShared,
        parts: &[SynthPart<'_>],
        datagrams: &[(Stamp, Datagram)],
    ) -> Result<Vec<(StreamId, SynthCursor)>, RecorderError> {
        let synth_cfg = &s.config().synthesis;
        let mut synths: Vec<TcpSynth<'_>> = Vec::with_capacity(parts.len());
        for (t, start, cursor) in parts {
            synths.push(match cursor {
                Some(c) => TcpSynth::resume(t, synth_cfg, c.clone(), *start),
                None => TcpSynth::new(
                    t,
                    synth_cfg,
                    TcpSeeds::from_bytes(rsh_base::random_array::<12>(s.env())),
                ),
            });
        }
        let base = if datagrams.is_empty() {
            0
        } else {
            *self
                .udp_id
                .get_or_insert_with(|| u16::from_be_bytes(rsh_base::random_array::<2>(s.env())))
        };
        {
            let ttl = synth_cfg.ttl;
            let mut sources: Vec<Box<dyn Iterator<Item = SynthPacket> + Send + '_>> =
                Vec::with_capacity(synths.len().saturating_add(1));
            for sy in synths.iter_mut() {
                sources.push(Box::new(sy));
            }
            if !datagrams.is_empty() {
                sources.push(Box::new(datagrams.iter().enumerate().map(
                    move |(i, (_, d))| udp_datagram(d, ttl, base.wrapping_add((i & 0xFFFF) as u16)),
                )));
            }
            for p in MergeByTime::new(sources) {
                let ts = to_ts(s, p.mono);
                let len = u32::try_from(p.data.len()).unwrap_or(u32::MAX);
                self.out
                    .packet(&PacketRecord {
                        interface: 0,
                        ts_unix_nanos: ts,
                        data: &p.data,
                        original_len: len,
                        direction: pkt_dir(p.dir),
                        comment: p.comment.as_deref(),
                    })
                    .await?;
            }
        }
        if !datagrams.is_empty() {
            self.udp_id = Some(base.wrapping_add((datagrams.len() & 0xFFFF) as u16));
        }
        Ok(parts
            .iter()
            .zip(&synths)
            .map(|((t, _, _), sy)| (t.id, sy.cursor()))
            .collect())
    }
}

/// One stream to synthesise: its transcript, the first item, and where an earlier spill
/// stopped.
type SynthPart<'a> = (&'a Transcript, usize, Option<SynthCursor>);

/// The part of `held` (the key log from byte `base` on) after byte `written` of the whole log.
fn unwritten(held: &str, base: u64, written: u64) -> &str {
    let from = usize::try_from(written.saturating_sub(base)).unwrap_or(usize::MAX);
    held.get(from..).unwrap_or("")
}

/// The raw capture being written.
struct RawCapture {
    out: CaptureOut,
    ifaces: usize,
    key_log_written: u64,
    embed: bool,
    committed: bool,
}

impl RawCapture {
    async fn begin(
        s: &SessionShared,
        key_log_base: u64,
        key_log: &str,
    ) -> Result<Self, RecorderError> {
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
        Ok(Self {
            out,
            ifaces: 0,
            key_log_written: key_log_base.saturating_add(key_log.len() as u64),
            embed,
            committed: false,
        })
    }

    /// Interface blocks for interfaces declared since the last call, then a secrets block for
    /// new key-log lines, then `packets`.
    async fn write(
        &mut self,
        s: &SessionShared,
        ifaces: &[RawInterfaceRecord],
        packets: &[RawPacket],
        key_log_base: u64,
        key_log: &str,
    ) -> Result<(), RecorderError> {
        for i in ifaces.iter().skip(self.ifaces) {
            self.out.buf.interface(&InterfaceDesc {
                link_type: i.link_type,
                snaplen: s.config().limits.max_raw_packet_bytes,
                name: i.name.clone(),
                description: None,
            })?;
            self.ifaces = self.ifaces.saturating_add(1);
        }
        let new = unwritten(key_log, key_log_base, self.key_log_written);
        if !new.is_empty() {
            self.out
                .buf
                .decryption_secrets(SECRETS_TYPE_TLS_KEY_LOG, new.as_bytes())?;
            self.key_log_written = key_log_base.saturating_add(key_log.len() as u64);
            self.embed = true;
        }
        for p in packets {
            self.out
                .packet(&PacketRecord {
                    interface: p.iface,
                    ts_unix_nanos: to_ts(s, p.at.mono),
                    data: &p.data,
                    original_len: p.original_len,
                    direction: PacketDirection::Unknown,
                    comment: None,
                })
                .await?;
        }
        Ok(())
    }
}

/// What a synthesised capture at finish is.
struct CaptureSpec<'a> {
    name: &'a str,
    layer: Layer,
    layer_name: &'a str,
    source: CaptureSource,
}

/// Appends the remaining packets to `open` (or a new capture) and commits it.
#[allow(clippy::too_many_arguments)]
async fn finish_synth_capture(
    s: &SessionShared,
    spec: &CaptureSpec<'_>,
    open: Option<SynthCapture>,
    all: &[&Transcript],
    parts: &[SynthPart<'_>],
    datagrams: &[(Stamp, Datagram)],
    key_log: (u64, &str),
    lost: bool,
) -> Result<ArtifactEntry, RecorderError> {
    let (key_log_base, key_log) = key_log;
    let (name, layer) = (spec.name, spec.layer);
    let mut cap = match open {
        Some(c) => c,
        None => SynthCapture::begin(s, layer, spec.layer_name, key_log_base, key_log).await?,
    };
    cap.secrets(key_log_base, key_log)?;
    cap.synth(s, parts, datagrams).await?;
    let embed = cap.embed;
    let (stored, packets, first, last) = cap.out.finish().await?;
    Ok(ArtifactEntry {
        name: name.to_owned(),
        kind: ArtifactKind::PacketCapture {
            source: spec.source,
            layer: Some(layer),
            streams: all.iter().map(|t| t.id).collect(),
            packets,
            tls_secrets_embedded: embed,
        },
        media_type: MEDIA_PCAPNG.to_owned(),
        sha256: stored.sha256,
        size: stored.size,
        first_at: first.map(WallTime::from_unix_nanos),
        last_at: last.map(WallTime::from_unix_nanos),
        truncated: lost || all.iter().any(|t| t.truncated()),
    })
}

async fn finish_raw_capture(
    s: &SessionShared,
    open: Option<RawCapture>,
    ifaces: &[RawInterfaceRecord],
    packets: &[RawPacket],
    key_log: (u64, &str),
    truncated: bool,
) -> Result<ArtifactEntry, RecorderError> {
    let (key_log_base, key_log) = key_log;
    let mut cap = match open {
        Some(c) => c,
        None => RawCapture::begin(s, key_log_base, key_log).await?,
    };
    cap.write(s, ifaces, packets, key_log_base, key_log).await?;
    let embed = cap.embed;
    let (stored, n, first, last) = cap.out.finish().await?;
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

// ---------------------------------------------------------------------------------------------
// Spilling
// ---------------------------------------------------------------------------------------------

/// What one spill takes: stream parts, datagrams, raw packets, key log and notes recorded so
/// far.
struct SpillTake {
    parts: Vec<(Arc<StreamTap>, Transcript, usize)>,
    /// Compression marks of the streams in `parts`.
    marks: HashMap<StreamId, [Option<InflateMark>; 2]>,
    datagrams: Vec<(Stamp, Datagram)>,
    raw_packets: Vec<RawPacket>,
    raw_ifaces: Vec<RawInterfaceRecord>,
    /// The key log still held, from byte `key_log_base` of the whole log.
    key_log: String,
    key_log_base: u64,
    notes: Vec<u8>,
}

/// What a successful capture write of a spill produced.
struct SpillWritten {
    cursors: Vec<(StreamId, SynthCursor)>,
    /// Companions advanced over the spilled items (installed only once the spill succeeded).
    companions: Vec<(StreamId, Companion)>,
}

/// Writes what was recorded since the last spill into the open capture uploads, then
/// releases its memory. Serialised with other spills and with finishing.
async fn spill_now(s: &SessionShared) -> Result<(), RecorderError> {
    let mut sp = s.spill.lock().await;
    if s.finished.load(Ordering::Acquire) || s.spill_off.load(Ordering::Acquire) {
        return Ok(());
    }
    let cut = s.now().mono;
    let (taps, mut take) = {
        let st = s.state.lock();
        if st.frozen {
            return Ok(());
        }
        (
            st.taps.clone(),
            SpillTake {
                parts: Vec::new(),
                marks: HashMap::new(),
                datagrams: st.datagrams.clone(),
                raw_packets: st.raw_packets.clone(),
                raw_ifaces: st.raw_ifaces.clone(),
                key_log: st.key_log.clone(),
                key_log_base: st.key_log_base,
                notes: st.notes.clone(),
            },
        )
    };
    for tap in taps {
        if let Some((part, end)) = tap.spill_peek(cut) {
            let marks = tap.inflate_marks();
            if marks.iter().any(Option::is_some) {
                take.marks.insert(part.id, marks);
            }
            take.parts.push((tap, part, end));
        }
    }
    if take.parts.is_empty()
        && take.datagrams.is_empty()
        && take.raw_packets.is_empty()
        && take.notes.is_empty()
        && take.key_log.is_empty()
    {
        return Ok(());
    }
    match spill_write(s, &mut sp, &take).await {
        Ok(written) => {
            sp.cursors.extend(written.cursors);
            sp.companions.extend(written.companions);
            let overhead = s.config().limits.chunk_overhead_bytes;
            let mut freed = 0u64;
            for (tap, part, end) in &take.parts {
                let pos = crate::inflate::positions(&part.items);
                let acc = sp.stream_pos.entry(part.id).or_insert([0, 0]);
                for (a, p) in acc.iter_mut().zip(pos) {
                    *a = a.saturating_add(p);
                }
                freed = freed.saturating_add(tap.spill_commit(*end));
            }
            {
                let mut st = s.state.lock();
                let n = take.datagrams.len().min(st.datagrams.len());
                st.datagrams.drain(..n);
                let n = take.raw_packets.len().min(st.raw_packets.len());
                st.raw_packets.drain(..n);
            }
            for (_, d) in &take.datagrams {
                freed = freed.saturating_add((d.payload.len() as u64).saturating_add(overhead));
            }
            for p in &take.raw_packets {
                freed = freed.saturating_add((p.data.len() as u64).saturating_add(overhead));
            }
            sp.flows.add(&take.datagrams);
            if let Some(c) = sp.wire.as_mut() {
                c.committed = true;
            }
            if let Some(c) = sp.plain.as_mut() {
                c.committed = true;
            }
            if let Some(r) = sp.raw.as_mut() {
                r.committed = true;
            }
            if let Some(c) = sp.inflated.as_mut() {
                c.committed = true;
            }
            sp.spills = sp.spills.saturating_add(1);
            s.release(freed);
            s.spill_floor
                .store(s.used.load(Ordering::Acquire), Ordering::Release);
            debug!(
                session_id = %s.conn.session_id,
                spills = sp.spills,
                freed,
                "recording spilled"
            );
            spill_side(s, &mut sp, &take).await
        }
        Err(e) => {
            s.spill_off.store(true, Ordering::Release);
            s.storage_failure("spill captures", &e);
            if let Some(c) = sp.wire.take() {
                sp.lost[0] |= c.committed;
                c.out.abort().await;
            }
            if let Some(c) = sp.plain.take() {
                sp.lost[1] |= c.committed;
                c.out.abort().await;
            }
            if let Some(c) = sp.raw.take() {
                sp.lost[2] |= c.committed;
                c.out.abort().await;
            }
            if let Some(c) = sp.inflated.take() {
                sp.inflated_lost |= c.committed;
                c.out.abort().await;
            }
            Err(e)
        }
    }
}

async fn spill_write(
    s: &SessionShared,
    sp: &mut SpillState,
    take: &SpillTake,
) -> Result<SpillWritten, RecorderError> {
    let mut cursors = Vec::new();
    let (kl_base, kl) = (take.key_log_base, take.key_log.as_str());
    for layer in [Layer::Wire, Layer::Plaintext] {
        let parts: Vec<SynthPart<'_>> = take
            .parts
            .iter()
            .filter(|(_, t, _)| t.spec.layer == layer)
            .map(|(_, t, _)| (t, 0, sp.cursors.get(&t.id).cloned()))
            .collect();
        let datagrams: &[(Stamp, Datagram)] = if layer == Layer::Wire {
            &take.datagrams
        } else {
            &[]
        };
        if parts.is_empty() && datagrams.is_empty() {
            continue;
        }
        let (slot, name) = if layer == Layer::Wire {
            (&mut sp.wire, "wire")
        } else {
            (&mut sp.plain, "plaintext")
        };
        if slot.is_none() {
            *slot = Some(SynthCapture::begin(s, layer, name, kl_base, kl).await?);
        }
        if let Some(cap) = slot.as_mut() {
            cap.secrets(kl_base, kl)?;
            cursors.extend(cap.synth(s, &parts, datagrams).await?);
            cap.out.flush().await?;
        }
    }
    // A wire capture holds the key log even before its first packets, so that the lines can
    // be released from memory.
    if !kl.is_empty() {
        if sp.wire.is_none() {
            sp.wire = Some(SynthCapture::begin(s, Layer::Wire, "wire", kl_base, kl).await?);
        }
        if let Some(cap) = sp.wire.as_mut() {
            cap.secrets(kl_base, kl)?;
            cap.out.flush().await?;
        }
    }
    if !take.raw_packets.is_empty() || (!kl.is_empty() && !take.raw_ifaces.is_empty()) {
        if sp.raw.is_none() {
            sp.raw = Some(RawCapture::begin(s, kl_base, kl).await?);
        }
        if let Some(cap) = sp.raw.as_mut() {
            cap.write(s, &take.raw_ifaces, &take.raw_packets, kl_base, kl)
                .await?;
            cap.out.flush().await?;
        }
    }
    // Decoded companions, advanced on copies until the spill has succeeded.
    let cfg = &s.config().inflate;
    let mut companions: Vec<(StreamId, Companion)> = Vec::new();
    let mut inflated: Vec<Transcript> = Vec::new();
    for (_, t, _) in &take.parts {
        let Some(marks) = take.marks.get(&t.id) else {
            continue;
        };
        let mut c = sp.companions.get(&t.id).cloned().unwrap_or_else(|| {
            Companion::new(
                t.id,
                sp.stream_pos.get(&t.id).copied().unwrap_or([0, 0]),
                cfg,
            )
        });
        c.set_marks(*marks);
        let ct = c.feed(t, 0);
        companions.push((t.id, c));
        inflated.push(ct);
    }
    let parts: Vec<SynthPart<'_>> = inflated
        .iter()
        .filter(|t| !t.items.is_empty())
        .map(|t| {
            let cursor = companions
                .iter()
                .find(|(id, _)| *id == t.id)
                .and_then(|(_, c)| c.cursor.clone());
            (t, 0, cursor)
        })
        .collect();
    if !parts.is_empty() {
        if sp.inflated.is_none() {
            sp.inflated = Some(SynthCapture::begin(s, Layer::Plaintext, "inflated", 0, "").await?);
        }
        if let Some(cap) = sp.inflated.as_mut() {
            for (id, cursor) in cap.synth(s, &parts, &[]).await? {
                if let Some((_, c)) = companions.iter_mut().find(|(i, _)| *i == id) {
                    c.cursor = Some(cursor);
                }
            }
            cap.out.flush().await?;
        }
    }
    Ok(SpillWritten {
        cursors,
        companions,
    })
}

/// Appends the spilled notes and key-log lines to their uploads, then releases what every
/// consumer has: notes once in `notes.jsonl`, key-log lines once in `keylog.txt` and in every
/// capture that embeds them (the wire capture, and the raw capture when the session declared
/// a raw interface). A failed write is a storage failure: spilling stops, the upload is
/// abandoned and the artifact is written at finish from what is still held, marked truncated.
async fn spill_side(
    s: &SessionShared,
    sp: &mut SpillState,
    take: &SpillTake,
) -> Result<(), RecorderError> {
    let mut first_err: Option<RecorderError> = None;
    if !take.notes.is_empty() && !sp.notes_lost {
        let r = async {
            if sp.notes.is_none() {
                sp.notes = Some(ObjectWriter::begin(&*s.rec.sink, MEDIA_NOTES, u64::MAX).await?);
            }
            if let Some(w) = sp.notes.as_mut() {
                for part in take.notes.chunks(s.config().upload_chunk()) {
                    w.write(part).await?;
                }
            }
            Ok::<(), StorageError>(())
        }
        .await;
        match r {
            Ok(()) => {
                sp.notes_written = sp.notes_written.saturating_add(take.notes.len() as u64);
                let mut st = s.state.lock();
                let n = take.notes.len().min(st.notes.len());
                st.notes.drain(..n);
            }
            Err(e) => {
                s.storage_failure("spill notes.jsonl", &e);
                sp.notes_lost = sp.notes_written > 0;
                if let Some(w) = sp.notes.take() {
                    w.abort().await;
                }
                sp.notes_written = 0;
                first_err.get_or_insert(e.into());
            }
        }
    }
    let kl_end = take.key_log_base.saturating_add(take.key_log.len() as u64);
    if kl_end > sp.keylog_written && !sp.keylog_lost {
        let new = unwritten(&take.key_log, take.key_log_base, sp.keylog_written);
        let r = async {
            if sp.keylog.is_none() {
                sp.keylog = Some(ObjectWriter::begin(&*s.rec.sink, MEDIA_KEYLOG, u64::MAX).await?);
            }
            if let Some(w) = sp.keylog.as_mut() {
                w.write(new.as_bytes()).await?;
            }
            Ok::<(), StorageError>(())
        }
        .await;
        match r {
            Ok(()) => sp.keylog_written = kl_end,
            Err(e) => {
                s.storage_failure("spill keylog.txt", &e);
                sp.keylog_lost = sp.keylog_written > 0;
                if let Some(w) = sp.keylog.take() {
                    w.abort().await;
                }
                first_err.get_or_insert(e.into());
            }
        }
    }
    // Key-log bytes every consumer holds can leave memory.
    if sp.keylog.is_some() {
        let mut release = sp.keylog_written;
        release = release.min(sp.wire.as_ref().map_or(0, |c| c.key_log_written));
        if !take.raw_ifaces.is_empty() {
            release = release.min(sp.raw.as_ref().map_or(0, |c| c.key_log_written));
        }
        let mut st = s.state.lock();
        if release > st.key_log_base {
            let n = usize::try_from(release.saturating_sub(st.key_log_base))
                .unwrap_or(usize::MAX)
                .min(st.key_log.len());
            // Lines end with '\n', and releases happen at line ends only.
            if st.key_log.is_char_boundary(n) {
                st.key_log.drain(..n);
                st.key_log_base = st.key_log_base.saturating_add(n as u64);
            }
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) => {
            s.spill_off.store(true, Ordering::Release);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Finishing
// ---------------------------------------------------------------------------------------------

/// Waits (bounded by the configuration) for open body writers to finish.
async fn wait_for_bodies(s: &SessionShared) {
    let wait_ms = s.config().body_finish_wait_ms;
    if wait_ms == 0 {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(wait_ms));
    loop {
        let notified = s.body_done.notified();
        if s.state.lock().open_bodies.is_empty() {
            return;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return;
        }
    }
}

async fn finalise(
    s: Arc<SessionShared>,
    reason: SessionEndReason,
) -> Result<FinishedSession, RecorderError> {
    if s.finished.swap(true, Ordering::AcqRel) {
        return Err(RecorderError::AlreadyFinished);
    }
    wait_for_bodies(&s).await;
    // Waits for a running spill, then keeps what the spills wrote.
    let mut sp = std::mem::take(&mut *s.spill.lock().await);
    let end = s.now();
    let st = {
        let mut st = s.state.lock();
        let taken = std::mem::take(&mut *st);
        // The state left behind only collects failures and limits hit while writing.
        st.frozen = true;
        taken
    };
    let marks: HashMap<StreamId, [Option<InflateMark>; 2]> = st
        .taps
        .iter()
        .map(|t| (t.id(), t.inflate_marks()))
        .filter(|(_, m)| m.iter().any(Option::is_some))
        .collect();
    let mut transcripts: Vec<(Transcript, usize)> =
        st.taps.iter().map(|t| t.freeze_spilled(end)).collect();
    transcripts.sort_by_key(|t| t.0.id);
    drop(st.taps);
    let mut pending: Vec<(u32, OpenBody)> = st.open_bodies.into_iter().collect();
    pending.sort_by_key(|(i, _)| *i);
    let bodies_in_progress: Vec<PendingBodyRecord> = pending
        .into_iter()
        .map(|(i, b)| PendingBodyRecord {
            name: format!("body-{i:04}"),
            role: b.meta.role,
            stream: b.meta.stream,
            label: b.meta.label,
            media_type: b.media,
            first_at: b.first,
            offered_bytes: b.offered.load(Ordering::Acquire),
        })
        .collect();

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
    // Artifacts the final write could not store.
    let mut lost_names: Vec<String> = Vec::new();

    // TLS key log, exposed on its own: the spilled upload completed, or written whole.
    let key_log = (st.key_log_base, st.key_log.as_str());
    let keylog_open = sp.keylog.take();
    if !st.key_log.is_empty() || keylog_open.is_some() {
        let rest = unwritten(&st.key_log, st.key_log_base, sp.keylog_written);
        let stored = match keylog_open {
            Some(mut w) => {
                async {
                    w.write(rest.as_bytes()).await?;
                    Ok::<StoredObject, RecorderError>(w.finish().await?)
                }
                .await
            }
            None => write_blob(&s, MEDIA_KEYLOG, st.key_log.as_bytes()).await,
        };
        let keylog_lost = sp.keylog_lost || (sp.keylog_written == 0 && st.key_log_base > 0);
        match stored {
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
                    truncated: keylog_lost || st.limits_seen.contains(&(LimitKind::KeyLog, None)),
                };
                emit_stored(&a, o.deduplicated);
                artifacts.push(a);
            }
            Err(e) => {
                s.storage_failure("store keylog.txt", &e);
                lost_names.push("keylog.txt".to_owned());
            }
        }
    }

    // Packet captures: what spills did not write yet, appended to their uploads.
    for (name, layer, layer_name, idx) in [
        ("wire.pcapng", Layer::Wire, "wire", 0usize),
        ("plaintext.pcapng", Layer::Plaintext, "plaintext", 1),
    ] {
        let all: Vec<&Transcript> = transcripts
            .iter()
            .map(|(t, _)| t)
            .filter(|t| t.spec.layer == layer)
            .collect();
        let parts: Vec<SynthPart<'_>> = transcripts
            .iter()
            .filter(|(t, _)| t.spec.layer == layer)
            .map(|(t, start)| (t, *start, sp.cursors.get(&t.id).cloned()))
            .collect();
        let datagrams: &[(Stamp, Datagram)] = if layer == Layer::Wire {
            &st.datagrams
        } else {
            &[]
        };
        let open = if layer == Layer::Wire {
            sp.wire.take()
        } else {
            sp.plain.take()
        };
        let lost = sp.lost.get(idx).copied().unwrap_or(false);
        if all.is_empty() && datagrams.is_empty() && open.is_none() && !lost {
            continue;
        }
        let spec = CaptureSpec {
            name,
            layer,
            layer_name,
            source: CaptureSource::Synthesised,
        };
        match finish_synth_capture(&s, &spec, open, &all, &parts, datagrams, key_log, lost).await {
            Ok(a) => {
                emit_stored(&a, false);
                artifacts.push(a);
            }
            Err(e) => {
                s.storage_failure(&format!("store {name}"), &e);
                lost_names.push(name.to_owned());
            }
        }
    }
    let raw_open = sp.raw.take();
    let raw_lost = sp.lost.get(2).copied().unwrap_or(false);
    if !st.raw_packets.is_empty() || raw_open.is_some() || raw_lost {
        let truncated = raw_lost
            || st
                .limits_seen
                .iter()
                .any(|(k, _)| matches!(k, LimitKind::RawPacketCut));
        match finish_raw_capture(
            &s,
            raw_open,
            &st.raw_ifaces,
            &st.raw_packets,
            key_log,
            truncated,
        )
        .await
        {
            Ok(a) => {
                emit_stored(&a, false);
                artifacts.push(a);
            }
            Err(e) => {
                s.storage_failure("store raw.pcapng", &e);
                lost_names.push("raw.pcapng".to_owned());
            }
        }
    }

    // Decoded companions of streams marked compressed.
    let inflate_cfg = &s.config().inflate;
    let mut companions: Vec<Companion> = Vec::new();
    let mut inflated: Vec<(Transcript, Option<SynthCursor>)> = Vec::new();
    for (t, start) in &transcripts {
        let Some(m) = marks.get(&t.id) else {
            continue;
        };
        let mut c = sp.companions.remove(&t.id).unwrap_or_else(|| {
            Companion::new(
                t.id,
                sp.stream_pos.get(&t.id).copied().unwrap_or([0, 0]),
                inflate_cfg,
            )
        });
        c.set_marks(*m);
        let ct = c.feed(t, *start);
        inflated.push((ct, c.cursor.clone()));
        companions.push(c);
    }
    let inflated_open = sp.inflated.take();
    if inflated.iter().any(|(t, _)| !t.items.is_empty())
        || inflated_open.is_some()
        || sp.inflated_lost
    {
        let all: Vec<&Transcript> = inflated.iter().map(|(t, _)| t).collect();
        let parts: Vec<SynthPart<'_>> = inflated
            .iter()
            .filter(|(t, _)| !t.items.is_empty())
            .map(|(t, c)| (t, 0, c.clone()))
            .collect();
        let lost = sp.inflated_lost || companions.iter().any(Companion::incomplete);
        let spec = CaptureSpec {
            name: "inflated.pcapng",
            layer: Layer::Plaintext,
            layer_name: "inflated",
            source: CaptureSource::Inflated,
        };
        match finish_synth_capture(&s, &spec, inflated_open, &all, &parts, &[], (0, ""), lost).await
        {
            Ok(a) => {
                emit_stored(&a, false);
                artifacts.push(a);
            }
            Err(e) => {
                s.storage_failure("store inflated.pcapng", &e);
                lost_names.push("inflated.pcapng".to_owned());
            }
        }
    }
    drop(inflated);
    let mut inflated_records: Vec<InflateRecord> =
        companions.iter().flat_map(Companion::records).collect();
    inflated_records.sort_by_key(|r| (r.stream, r.direction.index()));
    drop(companions);

    // Notes: the spilled upload completed, or written whole.
    let notes_open = sp.notes.take();
    if !st.notes.is_empty() || notes_open.is_some() {
        let stored = match notes_open {
            Some(mut w) => {
                async {
                    for part in st.notes.chunks(s.config().upload_chunk()) {
                        w.write(part).await?;
                    }
                    Ok::<StoredObject, RecorderError>(w.finish().await?)
                }
                .await
            }
            None => write_blob(&s, MEDIA_NOTES, &st.notes).await,
        };
        let notes_lost = sp.notes_lost;
        match stored {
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
                    truncated: notes_lost || st.limits_seen.contains(&(LimitKind::Notes, None)),
                };
                emit_stored(&a, o.deduplicated);
                artifacts.push(a);
            }
            Err(e) => {
                s.storage_failure("store notes.jsonl", &e);
                lost_names.push("notes.jsonl".to_owned());
            }
        }
    }

    // The recorded material is written; give the memory back.
    let streams: Vec<StreamRecord> = transcripts
        .iter()
        .map(|(t, _)| StreamRecord::from_transcript(t))
        .collect();
    sp.flows.add(&st.datagrams);
    let flows = std::mem::take(&mut sp.flows.flows);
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
        bodies_in_progress,
        inflated: inflated_records,
        seal: None,
    };

    // Seal and store under the decoy's chain lock, so that sequence numbers stay contiguous.
    let _guard = s.rec.chain.lock_decoy(&s.conn.decoy_id).await;
    manifest.chain = s.rec.chain.next_link(&s.conn.decoy_id);
    s.rec.signer.seal(&mut manifest)?;
    let json = to_canonical_json(&manifest)?;
    let digest = Sha256Digest::of(&json);
    let head = ChainHead {
        decoy_id: s.conn.decoy_id.clone(),
        sequence: manifest.chain.sequence,
        manifest_sha256: digest,
    };
    // Write-ahead: the checkpoint names the manifest before it exists, so that a crash before
    // the head is saved is repaired at start-up instead of reusing the sequence number.
    let mut unsaved = false;
    if s.rec.checkpoint.is_some() {
        s.rec.chain.set_pending(head.clone());
        if let Err(e) = s.rec.save_checkpoint().await {
            s.storage_failure("checkpoint pending manifest", &e);
            unsaved = true;
        }
    }
    let fail_closed = s.config().failure_policy == FailurePolicy::FailClosed;
    let stored = match write_blob(&s, MEDIA_MANIFEST, &json).await {
        Ok(o) => o,
        Err(e) => {
            s.storage_failure("store manifest", &e);
            if fail_closed {
                s.rec.capture_lost.store(true, Ordering::Release);
            }
            if s.rec.checkpoint.is_some() {
                s.rec.chain.clear_pending(&s.conn.decoy_id);
                if let Err(e) = s.rec.save_checkpoint().await {
                    s.storage_failure("checkpoint chain head", &e);
                }
            }
            return Err(e);
        }
    };
    debug_assert_eq!(stored.sha256, digest);
    s.rec.chain.advance(head.clone());
    if s.rec.checkpoint.is_some()
        && let Err(e) = s.rec.save_checkpoint().await
    {
        s.storage_failure("checkpoint chain head", &e);
        unsaved = true;
    }
    // A checkpoint that could not be written does not know this manifest: the object store
    // is told, so that `recover_chain` finds it after a restart.
    if unsaved && let Err(e) = s.rec.sink.record_chain_head(&head).await {
        s.storage_failure("record chain head", &e);
    }
    if fail_closed {
        // Content lost with a failed spill or a failed body write: stored, but not whole.
        let lost_on_the_way = sp.lost.iter().any(|l| *l)
            || sp.keylog_lost
            || sp.notes_lost
            || sp.inflated_lost
            || s.body_lost.load(Ordering::Acquire);
        if !lost_names.is_empty() {
            s.rec.capture_lost.store(true, Ordering::Release);
        } else if !lost_on_the_way {
            s.rec.capture_lost.store(false, Ordering::Release);
        }
    }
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
    let finished = FinishedSession {
        manifest,
        manifest_json: Bytes::from(json),
        manifest_sha256: digest,
    };
    if fail_closed && !lost_names.is_empty() {
        return Err(RecorderError::CaptureLost {
            finished: Box::new(finished),
            lost: lost_names,
        });
    }
    Ok(finished)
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
