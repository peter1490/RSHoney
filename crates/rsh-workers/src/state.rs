//! Checkpointed stage state.
//!
//! At every checkpoint the pipeline collects one blob per stage and lane (what
//! [`crate::stage::Stage::snapshot`] returned) plus the pipeline's own state (the identities of
//! messages already committed, so that a redelivery after a crash is recognised), encodes them
//! into one [`Checkpoint`], and hands it to a [`StateBackend`]. The checkpoint is written before
//! any message it covers is acknowledged; on restart the latest one is restored before the first
//! message is read.
//!
//! Backends:
//!
//! * [`MemoryStateBackend`]: tests and the replay command.
//! * [`KvStateBackend`]: a bus key-value bucket (JetStream in production). Checkpoints are
//!   incremental (see `incremental.rs`): content-defined chunks stored once under their
//!   SHA-256, a manifest per checkpoint, and a head record naming the manifest written last, so
//!   a checkpoint is either complete or invisible and a commit writes only the chunks that
//!   changed. Checkpoints written whole by earlier versions are still read.
//! * [`StoreStateBackend`]: rsh-store's keyed-document table (PostgreSQL), incremental like the
//!   bucket backend, the head written under compare-and-set.
//! * [`FileStateBackend`]: one file, replaced atomically (development).
//!
//! **Orphan sweep.** A commit deletes what the previous checkpoint used and the new one does
//! not, and the chunks of commits that failed in this process. Chunks written by a process
//! that crashed before its head moved, or deletes that failed, are left behind; the chunked
//! backends therefore list their namespace every [`OrphanSweep::every`] commits (the first
//! commit after start included), right after the head moved and before the next commit
//! starts, and delete every chunk key (`k<sha256>`) and head part (`c<id>.<n>`) the new head
//! does not use. Keys of any other shape are left alone. The listing and the deletes are
//! bounded ([`OrphanSweep`]); a sweep that fails or times out is logged and never fails the
//! commit. Where the next sweep goes on from is kept beside the checkpoint (key `sweep`,
//! `{"format":"rsh-workers/sweep/1","after":<key or null>}`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::idempotency::sha256;

mod incremental;

use self::incremental::{ChunkIo, MANIFEST_FORMAT, Manifest};

/// Encoding magic and version.
const MAGIC: &[u8; 8] = b"RSHCKPT1";
/// Largest header accepted when decoding.
const MAX_HEADER: usize = 16 * 1024 * 1024;
/// Largest checkpoint accepted when decoding (1 GiB).
const MAX_CHECKPOINT: usize = 1 << 30;

/// State backend failure.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StateError {
    /// The backend could not be reached or refused the operation.
    #[error("backend: {0}")]
    Backend(String),
    /// A stored checkpoint is damaged or of another format.
    #[error("corrupt checkpoint: {0}")]
    Corrupt(String),
    /// The stored checkpoint does not fit the running pipeline (lane counts changed).
    #[error("incompatible checkpoint: {0}")]
    Incompatible(String),
}

/// One stage's state on one lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageState {
    /// Stage name.
    pub stage: String,
    /// Lane index.
    pub lane: usize,
    /// Lanes of the stage's segment when the snapshot was taken.
    pub lanes: usize,
    /// The blob.
    pub data: Vec<u8>,
}

/// A consistent snapshot of the pipeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    /// Increasing identifier.
    pub id: u64,
    /// Wall-clock time of the checkpoint, milliseconds since the Unix epoch.
    pub created_unix_ms: u64,
    /// Stage names of the plan that wrote it, in order (diagnostics).
    pub plan: Vec<String>,
    /// Stage blobs.
    pub stages: Vec<StageState>,
    /// The pipeline's own state (JSON).
    pub pipeline: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Header {
    id: u64,
    created_unix_ms: u64,
    plan: Vec<String>,
    entries: Vec<HeaderEntry>,
    pipeline_len: u64,
}

#[derive(Serialize, Deserialize)]
struct HeaderEntry {
    stage: String,
    lane: usize,
    lanes: usize,
    len: u64,
}

impl Checkpoint {
    /// The blob of `stage` on `lane`.
    pub fn stage_state(&self, stage: &str, lane: usize) -> Option<&StageState> {
        self.stages
            .iter()
            .find(|s| s.stage == stage && s.lane == lane)
    }

    /// Encodes: magic, header length (u32 LE), JSON header, pipeline state, blobs, SHA-256 of
    /// everything before it.
    pub fn encode(&self) -> Vec<u8> {
        let header = Header {
            id: self.id,
            created_unix_ms: self.created_unix_ms,
            plan: self.plan.clone(),
            entries: self
                .stages
                .iter()
                .map(|s| HeaderEntry {
                    stage: s.stage.clone(),
                    lane: s.lane,
                    lanes: s.lanes,
                    len: s.data.len() as u64,
                })
                .collect(),
            pipeline_len: self.pipeline.len() as u64,
        };
        let h = serde_json::to_vec(&header).unwrap_or_default();
        let total: usize = self.stages.iter().map(|s| s.data.len()).sum();
        let mut out = Vec::with_capacity(8 + 4 + h.len() + self.pipeline.len() + total + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(h.len() as u32).to_le_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(&self.pipeline);
        for s in &self.stages {
            out.extend_from_slice(&s.data);
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// Decodes and verifies [`Checkpoint::encode`]'s output.
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let corrupt = |m: &str| StateError::Corrupt(m.to_owned());
        if bytes.len() > MAX_CHECKPOINT {
            return Err(corrupt("too large"));
        }
        let body_len = bytes
            .len()
            .checked_sub(32)
            .ok_or_else(|| corrupt("truncated"))?;
        let (body, digest) = bytes.split_at(body_len);
        if sha256(body) != digest {
            return Err(corrupt("digest mismatch"));
        }
        let rest = body
            .strip_prefix(MAGIC)
            .ok_or_else(|| corrupt("bad magic"))?;
        let (len_bytes, rest) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| corrupt("truncated header length"))?;
        let hlen = u32::from_le_bytes(*len_bytes) as usize;
        if hlen > MAX_HEADER || hlen > rest.len() {
            return Err(corrupt("bad header length"));
        }
        let (h, mut rest) = rest.split_at(hlen);
        let header: Header =
            serde_json::from_slice(h).map_err(|e| StateError::Corrupt(format!("header: {e}")))?;
        let take = |rest: &mut &[u8], n: u64| -> Result<Vec<u8>, StateError> {
            let n = usize::try_from(n).map_err(|_| corrupt("length overflow"))?;
            if n > rest.len() {
                return Err(corrupt("truncated blob"));
            }
            let (a, b) = rest.split_at(n);
            *rest = b;
            Ok(a.to_vec())
        };
        let pipeline = take(&mut rest, header.pipeline_len)?;
        let mut stages = Vec::with_capacity(header.entries.len().min(4096));
        for e in header.entries {
            let data = take(&mut rest, e.len)?;
            stages.push(StageState {
                stage: e.stage,
                lane: e.lane,
                lanes: e.lanes,
                data,
            });
        }
        if !rest.is_empty() {
            return Err(corrupt("trailing bytes"));
        }
        Ok(Checkpoint {
            id: header.id,
            created_unix_ms: header.created_unix_ms,
            plan: header.plan,
            stages,
            pipeline,
        })
    }
}

/// Where checkpoints are kept.
#[async_trait]
pub trait StateBackend: Send + Sync {
    /// Short name for logs and `--check`.
    fn describe(&self) -> String;

    /// Stores `checkpoint` and makes it the latest. Must be durable when it returns: the
    /// pipeline acknowledges the messages it covers right after.
    async fn commit(&self, checkpoint: &Checkpoint) -> Result<(), StateError>;

    /// The latest committed checkpoint.
    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError>;
}

/// In-memory backend. Clones share state. Can be told to fail, for tests.
#[derive(Clone, Default)]
pub struct MemoryStateBackend {
    inner: Arc<Mutex<MemInner>>,
}

#[derive(Default)]
struct MemInner {
    latest: Option<Vec<u8>>,
    commits: u64,
    fail_next: u32,
}

impl std::fmt::Debug for MemoryStateBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStateBackend").finish_non_exhaustive()
    }
}

impl MemoryStateBackend {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of successful commits.
    pub fn commits(&self) -> u64 {
        self.inner.lock().commits
    }

    /// Size of the latest encoded checkpoint.
    pub fn latest_len(&self) -> usize {
        self.inner.lock().latest.as_ref().map_or(0, Vec::len)
    }

    /// The next `n` commits fail.
    pub fn fail_next(&self, n: u32) {
        self.inner.lock().fail_next = n;
    }
}

#[async_trait]
impl StateBackend for MemoryStateBackend {
    fn describe(&self) -> String {
        "memory".to_owned()
    }

    async fn commit(&self, checkpoint: &Checkpoint) -> Result<(), StateError> {
        let bytes = checkpoint.encode();
        let mut g = self.inner.lock();
        if g.fail_next > 0 {
            g.fail_next -= 1;
            return Err(StateError::Backend("injected failure".into()));
        }
        g.latest = Some(bytes);
        g.commits = g.commits.saturating_add(1);
        Ok(())
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        let bytes = self.inner.lock().latest.clone();
        bytes.map(|b| Checkpoint::decode(&b)).transpose()
    }
}

/// Head record of [`KvStateBackend`] and [`StoreStateBackend`]: the chunks `c<id>.<n>` hold
/// the whole encoded checkpoint (earlier versions) or, with `format: manifest/1`, its
/// manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct KvHead {
    id: u64,
    chunks: u32,
    len: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    format: Option<String>,
}

impl KvHead {
    fn is_manifest(&self) -> bool {
        self.format.as_deref() == Some(MANIFEST_FORMAT)
    }
}

/// What an incremental backend remembers between commits.
#[derive(Default)]
struct IncrementalState {
    /// The last manifest committed or loaded.
    last: Option<Manifest>,
    /// Chunks written by commits that failed (deleted once a commit no longer needs them).
    garbage: BTreeSet<String>,
    /// Commits that moved the head since start.
    commits: u64,
    /// Where the next orphan sweep lists from (`None`: the first key).
    sweep_after: Option<String>,
    /// `sweep_after` was read from where an earlier process left it.
    sweep_loaded: bool,
}

/// Key of the stored sweep cursor (neither a chunk nor a head part: no sweep deletes it).
const SWEEP_KEY: &str = "sweep";
/// `format` of the stored cursor.
const SWEEP_FORMAT: &str = "rsh-workers/sweep/1";
/// Longest key a stored cursor may name (chunk keys are 65 characters).
const MAX_SWEEP_CURSOR: usize = 256;

#[derive(Serialize, Deserialize)]
struct SweepCursor {
    format: String,
    after: Option<String>,
}

/// The cursor to begin with: the stored one on the first sweep of this process.
async fn sweep_cursor(
    io: &dyn ChunkIo,
    inc: &Mutex<IncrementalState>,
    namespace: &str,
) -> Option<String> {
    {
        let g = inc.lock();
        if g.sweep_loaded {
            return g.sweep_after.clone();
        }
    }
    let stored = match io.get(SWEEP_KEY).await {
        Ok(v) => v.and_then(|v| serde_json::from_slice::<SweepCursor>(&v).ok()),
        Err(e) => {
            // Read again at the next sweep; this one starts at the first key.
            tracing::warn!(namespace, error = %e, "checkpoint orphan sweep: cursor not read");
            return None;
        }
    };
    let after = stored
        .filter(|c| c.format == SWEEP_FORMAT)
        .and_then(|c| c.after)
        .filter(|a| a.len() <= MAX_SWEEP_CURSOR);
    let mut g = inc.lock();
    g.sweep_loaded = true;
    g.sweep_after = after.clone();
    after
}

/// Orphan sweep of the chunked backends (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OrphanSweep {
    /// Sweep after every `every` commits, the first commit after start included; 0: never.
    pub every: u32,
    /// Most keys listed per sweep. Each sweep goes on where the last one stopped and starts
    /// over after the last key, so every key is reached. The cursor is stored: a restart goes
    /// on from it too.
    pub max_keys: usize,
    /// Most keys deleted per sweep.
    pub max_deletes: usize,
    /// Deadline of the listing, milliseconds.
    pub list_timeout_ms: u64,
}

impl Default for OrphanSweep {
    fn default() -> Self {
        Self {
            every: 100,
            max_keys: 100_000,
            max_deletes: 10_000,
            list_timeout_ms: 30_000,
        }
    }
}

/// What the orphan sweeps of a backend did.
#[derive(Debug, Default)]
pub struct SweepStats {
    /// Sweeps run.
    pub sweeps: AtomicU64,
    /// Orphan keys deleted.
    pub deleted: AtomicU64,
    /// Sweeps whose listing hit `max_keys` or whose deletes hit `max_deletes`.
    pub truncated: AtomicU64,
    /// Sweeps that failed (listing refused or timed out).
    pub failed: AtomicU64,
}

/// Whether `key` has the shape of a head part key (`c<id>.<n>`).
fn is_head_part_key(key: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    key.strip_prefix('c')
        .and_then(|r| r.split_once('.'))
        .is_some_and(|(id, n)| digits(id) && digits(n))
}

/// Counts a commit; whether the sweep is due.
fn sweep_due(inc: &Mutex<IncrementalState>, sweep: &OrphanSweep) -> bool {
    let mut g = inc.lock();
    let due = sweep.every > 0 && g.commits.is_multiple_of(u64::from(sweep.every));
    g.commits = g.commits.saturating_add(1);
    due
}

/// What a backend brings to a sweep of its namespace.
struct Sweeping<'a> {
    sweep: &'a OrphanSweep,
    inc: &'a Mutex<IncrementalState>,
    stats: &'a SweepStats,
    namespace: &'a str,
}

/// Deletes the chunk keys and head parts of the namespace that `head` and `manifest` (the
/// checkpoint just committed) do not use.
async fn sweep_orphans(
    io: &dyn ChunkIo,
    head: &KvHead,
    manifest: &Manifest,
    on: Sweeping<'_>,
    key: impl Fn(u64, u32) -> String,
) {
    let Sweeping {
        sweep,
        inc,
        stats,
        namespace,
    } = on;
    stats.sweeps.fetch_add(1, Ordering::Relaxed);
    let after = sweep_cursor(io, inc, namespace).await;
    let listed = tokio::time::timeout(
        Duration::from_millis(sweep.list_timeout_ms.max(1)),
        io.list(after.as_deref(), sweep.max_keys),
    )
    .await;
    let (keys, mut truncated) = match listed {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => {
            stats.failed.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(namespace, error = %e, "checkpoint orphan sweep: listing failed");
            return;
        }
        Err(_) => {
            stats.failed.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(namespace, "checkpoint orphan sweep: listing timed out");
            return;
        }
    };
    let keep_chunks: BTreeSet<String> = manifest
        .chunk_set()
        .iter()
        .map(|d| incremental::chunk_key(d))
        .collect();
    let keep_parts: BTreeSet<String> = (0..head.chunks).map(|n| key(head.id, n)).collect();
    let mut deleted = 0usize;
    let mut capped = false;
    let mut examined: Option<&String> = None;
    for k in &keys {
        let orphan = (incremental::is_chunk_key(k) && !keep_chunks.contains(k))
            || (is_head_part_key(k) && !keep_parts.contains(k));
        if orphan {
            if deleted >= sweep.max_deletes {
                capped = true;
                break;
            }
            io.delete(k).await;
            deleted = deleted.saturating_add(1);
        }
        examined = Some(k);
    }
    // The next sweep goes on from here, and from the first key once this one reached the end.
    let next = if capped {
        examined.cloned().or_else(|| after.clone())
    } else if truncated {
        keys.last().cloned()
    } else {
        None
    };
    inc.lock().sweep_after = next.clone();
    if next != after {
        let cursor = SweepCursor {
            format: SWEEP_FORMAT.to_owned(),
            after: next,
        };
        // Not kept: a restart goes over keys it has seen.
        let kept = match serde_json::to_vec(&cursor) {
            Ok(v) => io.put(SWEEP_KEY, Bytes::from(v)).await,
            Err(e) => Err(StateError::Backend(e.to_string())),
        };
        if let Err(e) = kept {
            tracing::warn!(namespace, error = %e, "checkpoint orphan sweep: cursor not kept");
        }
    }
    truncated |= capped;
    stats.deleted.fetch_add(
        u64::try_from(deleted).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    if truncated {
        stats.truncated.fetch_add(1, Ordering::Relaxed);
    }
    if deleted > 0 {
        tracing::info!(namespace, deleted, truncated, "checkpoint orphan sweep");
    }
}

/// Reads the head's chunks `c<id>.<n>` (whole checkpoint or manifest) and checks the digest.
async fn read_head_chunks(
    io: &dyn ChunkIo,
    head: &KvHead,
    key: impl Fn(u64, u32) -> String,
) -> Result<Vec<u8>, StateError> {
    let len = usize::try_from(head.len).map_err(|_| StateError::Corrupt("length".into()))?;
    if len > MAX_CHECKPOINT {
        return Err(StateError::Corrupt("too large".into()));
    }
    let mut bytes = Vec::with_capacity(len);
    for n in 0..head.chunks {
        let value = io
            .get(&key(head.id, n))
            .await?
            .ok_or_else(|| StateError::Corrupt(format!("chunk {n} missing")))?;
        if bytes.len().saturating_add(value.len()) > len {
            return Err(StateError::Corrupt("chunks longer than head".into()));
        }
        bytes.extend_from_slice(&value);
    }
    if bytes.len() != len || hex::encode(sha256(&bytes)) != head.sha256 {
        return Err(StateError::Corrupt("head digest mismatch".into()));
    }
    Ok(bytes)
}

/// The manifest the previous head names (from memory when it is the last one committed).
async fn previous_manifest(
    io: &dyn ChunkIo,
    head: Option<&KvHead>,
    inc: &Mutex<IncrementalState>,
    key: impl Fn(u64, u32) -> String,
) -> Option<Manifest> {
    let head = head.filter(|h| h.is_manifest())?;
    if let Some(m) = inc.lock().last.clone().filter(|m| m.id() == head.id) {
        return Some(m);
    }
    let bytes = read_head_chunks(io, head, key).await.ok()?;
    Manifest::decode(&bytes).ok()
}

/// Writes the new chunks and the manifest of `checkpoint`; returns the head to write and the
/// manifest. Chunks written are recorded as garbage until the head is written.
async fn write_incremental(
    io: &dyn ChunkIo,
    checkpoint: &Checkpoint,
    chunk_bytes: usize,
    previous: Option<&Manifest>,
    inc: &Mutex<IncrementalState>,
    key: impl Fn(u64, u32) -> String,
) -> Result<(KvHead, Manifest), StateError> {
    let (manifest, chunks) = incremental::split(checkpoint, chunk_bytes);
    let existing = previous.map(Manifest::chunk_set).unwrap_or_default();
    let mut written = BTreeSet::new();
    let res = incremental::write_new(io, &chunks, &existing, &mut written).await;
    inc.lock().garbage.extend(written);
    res?;
    let bytes = manifest.encode()?;
    let parts: Vec<&[u8]> = bytes.chunks(chunk_bytes).collect();
    let count = u32::try_from(parts.len())
        .map_err(|_| StateError::Backend("checkpoint manifest too large".into()))?;
    for (n, c) in parts.iter().enumerate() {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        io.put(&key(checkpoint.id, n), Bytes::copy_from_slice(c))
            .await?;
    }
    let head = KvHead {
        id: checkpoint.id,
        chunks: count,
        len: bytes.len() as u64,
        sha256: hex::encode(sha256(&bytes)),
        format: Some(MANIFEST_FORMAT.to_owned()),
    };
    Ok((head, manifest))
}

/// After the head moved to `manifest`: deletes the previous head's chunks, the chunks the
/// previous manifest and failed commits wrote that `manifest` no longer references.
async fn clean_up(
    io: &dyn ChunkIo,
    previous_head: Option<&KvHead>,
    previous: Option<&Manifest>,
    manifest: Manifest,
    inc: &Mutex<IncrementalState>,
    key: impl Fn(u64, u32) -> String,
) {
    if let Some(prev) = previous_head.filter(|p| p.id != manifest.id()) {
        for n in 0..prev.chunks {
            io.delete(&key(prev.id, n)).await;
        }
    }
    let keep = manifest.chunk_set();
    let mut old = previous.map(Manifest::chunk_set).unwrap_or_default();
    {
        let mut g = inc.lock();
        old.extend(std::mem::take(&mut g.garbage));
        g.last = Some(manifest);
    }
    incremental::delete_unreferenced(io, &old, &keep).await;
}

/// Loads the checkpoint a head names (whole or manifest).
async fn load_from_head(
    io: &dyn ChunkIo,
    head: &KvHead,
    inc: &Mutex<IncrementalState>,
    key: impl Fn(u64, u32) -> String,
) -> Result<Checkpoint, StateError> {
    let bytes = read_head_chunks(io, head, key).await?;
    if !head.is_manifest() {
        return Checkpoint::decode(&bytes);
    }
    let manifest = Manifest::decode(&bytes)?;
    let checkpoint = incremental::assemble(io, manifest.clone()).await?;
    inc.lock().last = Some(manifest);
    Ok(checkpoint)
}

struct KvChunks<'a> {
    kv: &'a dyn rsh_bus::KvStore,
    namespace: &'a str,
}

#[async_trait]
impl ChunkIo for KvChunks<'_> {
    async fn put(&self, key: &str, value: Bytes) -> Result<(), StateError> {
        self.kv
            .put(&format!("{}.{key}", self.namespace), value, None)
            .await
            .map(|_| ())
            .map_err(|e| StateError::Backend(e.to_string()))
    }
    async fn get(&self, key: &str) -> Result<Option<Bytes>, StateError> {
        self.kv
            .get(&format!("{}.{key}", self.namespace))
            .await
            .map(|e| e.map(|e| e.value))
            .map_err(|e| StateError::Backend(e.to_string()))
    }
    async fn delete(&self, key: &str) {
        let _ = self.kv.delete(&format!("{}.{key}", self.namespace)).await;
    }
    async fn list(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, bool), StateError> {
        let prefix = format!("{}.", self.namespace);
        let after = after.map(|a| format!("{prefix}{a}"));
        let l = self
            .kv
            .keys_after(&prefix, after.as_deref(), limit)
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        let keys = l
            .keys
            .iter()
            .filter_map(|k| k.strip_prefix(&prefix).map(str::to_owned))
            .collect();
        Ok((keys, l.truncated))
    }
}

struct StoreChunks<'a> {
    store: &'a dyn rsh_store::actor_state::CasActorStateStore,
    namespace: &'a str,
}

#[async_trait]
impl ChunkIo for StoreChunks<'_> {
    async fn put(&self, key: &str, value: Bytes) -> Result<(), StateError> {
        self.store
            .put(self.namespace, key, value, None)
            .await
            .map_err(|e| StateError::Backend(e.to_string()))
    }
    async fn get(&self, key: &str) -> Result<Option<Bytes>, StateError> {
        self.store
            .get(self.namespace, key)
            .await
            .map_err(|e| StateError::Backend(e.to_string()))
    }
    async fn delete(&self, key: &str) {
        let _ = self.store.delete(self.namespace, key).await;
    }
    async fn list(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, bool), StateError> {
        let mut keys = self
            .store
            .keys_after(self.namespace, after, limit.saturating_add(1))
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        let truncated = keys.len() > limit;
        keys.truncate(limit);
        Ok((keys, truncated))
    }
}

/// Checkpoints in a bus key-value bucket.
///
/// Keys: `<namespace>.head` and `<namespace>.c<id>.<n>`. The bucket must not expire values
/// (`max_age_secs: 0`) and its `max_value_bytes` must be at least `chunk_bytes`.
pub struct KvStateBackend {
    kv: Arc<dyn rsh_bus::KvStore>,
    namespace: String,
    chunk_bytes: usize,
    inc: Mutex<IncrementalState>,
    sweep: OrphanSweep,
    sweep_stats: Arc<SweepStats>,
}

impl std::fmt::Debug for KvStateBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvStateBackend")
            .field("namespace", &self.namespace)
            .field("chunk_bytes", &self.chunk_bytes)
            .finish()
    }
}

impl KvStateBackend {
    /// A backend writing under `namespace` (`[A-Za-z0-9_-]{1,64}`) in chunks of `chunk_bytes`.
    pub fn new(
        kv: Arc<dyn rsh_bus::KvStore>,
        namespace: &str,
        chunk_bytes: usize,
    ) -> Result<Self, StateError> {
        let ok = !namespace.is_empty()
            && namespace.len() <= 64
            && namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !ok {
            return Err(StateError::Backend(format!(
                "invalid state namespace {namespace:?}"
            )));
        }
        Ok(Self {
            kv,
            namespace: namespace.to_owned(),
            chunk_bytes: chunk_bytes.max(1024),
            inc: Mutex::new(IncrementalState::default()),
            sweep: OrphanSweep::default(),
            sweep_stats: Arc::new(SweepStats::default()),
        })
    }

    /// Uses `sweep` for the orphan sweep (default: [`OrphanSweep::default`]).
    pub fn with_orphan_sweep(mut self, sweep: OrphanSweep) -> Self {
        self.sweep = sweep;
        self
    }

    /// What the orphan sweeps did.
    pub fn sweep_stats(&self) -> Arc<SweepStats> {
        self.sweep_stats.clone()
    }

    fn head_key(&self) -> String {
        format!("{}.head", self.namespace)
    }

    fn io(&self) -> KvChunks<'_> {
        KvChunks {
            kv: self.kv.as_ref(),
            namespace: &self.namespace,
        }
    }

    async fn head(&self) -> Result<Option<KvHead>, StateError> {
        let entry = self
            .kv
            .get(&self.head_key())
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        entry
            .map(|e| {
                serde_json::from_slice::<KvHead>(&e.value)
                    .map_err(|e| StateError::Corrupt(format!("head: {e}")))
            })
            .transpose()
    }
}

#[async_trait]
impl StateBackend for KvStateBackend {
    fn describe(&self) -> String {
        format!("kv namespace {}", self.namespace)
    }

    async fn commit(&self, checkpoint: &Checkpoint) -> Result<(), StateError> {
        let io = self.io();
        let previous = self.head().await.ok().flatten();
        let prev_manifest =
            previous_manifest(&io, previous.as_ref(), &self.inc, head_chunk_key).await;
        let (head, manifest) = write_incremental(
            &io,
            checkpoint,
            self.chunk_bytes,
            prev_manifest.as_ref(),
            &self.inc,
            head_chunk_key,
        )
        .await?;
        let head_bytes =
            serde_json::to_vec(&head).map_err(|e| StateError::Backend(e.to_string()))?;
        self.kv
            .put(&self.head_key(), Bytes::from(head_bytes), None)
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        let sweep = sweep_due(&self.inc, &self.sweep).then(|| manifest.clone());
        // The previous checkpoint is no longer reachable: delete what only it used (best
        // effort).
        clean_up(
            &io,
            previous.as_ref(),
            prev_manifest.as_ref(),
            manifest,
            &self.inc,
            head_chunk_key,
        )
        .await;
        if let Some(m) = sweep {
            sweep_orphans(
                &io,
                &head,
                &m,
                Sweeping {
                    sweep: &self.sweep,
                    inc: &self.inc,
                    stats: &self.sweep_stats,
                    namespace: &self.namespace,
                },
                head_chunk_key,
            )
            .await;
        }
        Ok(())
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        let Some(head) = self.head().await? else {
            return Ok(None);
        };
        load_from_head(&self.io(), &head, &self.inc, head_chunk_key)
            .await
            .map(Some)
    }
}

/// Key of chunk `n` of the head record of checkpoint `id` (relative to the namespace).
fn head_chunk_key(id: u64, n: u32) -> String {
    format!("c{id}.{n}")
}

/// Checkpoints in rsh-store's keyed-document table (PostgreSQL in production; the
/// `actor_state` table behind [`rsh_store::actor_state::CasActorStateStore`]).
///
/// Namespace `rsh-workers/checkpoint/<name>`; keys `head` and `c<id>.<n>`. Chunks are written
/// first, then the head under compare-and-set on the revision read at the start of the commit:
/// a checkpoint is complete or invisible, and a second pipeline writing the same namespace is
/// refused (its commit fails) instead of interleaving with the first.
pub struct StoreStateBackend {
    store: Arc<dyn rsh_store::actor_state::CasActorStateStore>,
    namespace: String,
    chunk_bytes: usize,
    inc: Mutex<IncrementalState>,
    sweep: OrphanSweep,
    sweep_stats: Arc<SweepStats>,
}

impl std::fmt::Debug for StoreStateBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreStateBackend")
            .field("namespace", &self.namespace)
            .field("chunk_bytes", &self.chunk_bytes)
            .finish()
    }
}

impl StoreStateBackend {
    /// A backend writing checkpoints named `name` (`[A-Za-z0-9_-]{1,64}`) in chunks of at most
    /// `chunk_bytes` (and at most the store's value limit).
    pub fn new(
        store: Arc<dyn rsh_store::actor_state::CasActorStateStore>,
        name: &str,
        chunk_bytes: usize,
    ) -> Result<Self, StateError> {
        let ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !ok {
            return Err(StateError::Backend(format!(
                "invalid checkpoint name {name:?}"
            )));
        }
        let max = store.limits().max_value_bytes;
        Ok(Self {
            store,
            namespace: format!("rsh-workers/checkpoint/{name}"),
            chunk_bytes: chunk_bytes.clamp(1024, max.max(1024)),
            inc: Mutex::new(IncrementalState::default()),
            sweep: OrphanSweep::default(),
            sweep_stats: Arc::new(SweepStats::default()),
        })
    }

    /// Uses `sweep` for the orphan sweep (default: [`OrphanSweep::default`]).
    pub fn with_orphan_sweep(mut self, sweep: OrphanSweep) -> Self {
        self.sweep = sweep;
        self
    }

    /// What the orphan sweeps did.
    pub fn sweep_stats(&self) -> Arc<SweepStats> {
        self.sweep_stats.clone()
    }

    fn io(&self) -> StoreChunks<'_> {
        StoreChunks {
            store: self.store.as_ref(),
            namespace: &self.namespace,
        }
    }

    async fn head(&self) -> Result<Option<(KvHead, i64)>, StateError> {
        let entry = self
            .store
            .get_entry(&self.namespace, "head")
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        entry
            .map(|e| {
                serde_json::from_slice::<KvHead>(&e.value)
                    .map(|h| (h, e.revision))
                    .map_err(|e| StateError::Corrupt(format!("head: {e}")))
            })
            .transpose()
    }
}

#[async_trait]
impl StateBackend for StoreStateBackend {
    fn describe(&self) -> String {
        format!("store {}", self.namespace)
    }

    async fn commit(&self, checkpoint: &Checkpoint) -> Result<(), StateError> {
        let previous = match self.head().await {
            Ok(h) => h,
            // A damaged head is replaced (its revision is needed for the write).
            Err(StateError::Corrupt(_)) => self
                .store
                .get_entry(&self.namespace, "head")
                .await
                .map_err(|e| StateError::Backend(e.to_string()))?
                .map(|e| {
                    (
                        KvHead {
                            id: u64::MAX,
                            chunks: 0,
                            len: 0,
                            sha256: String::new(),
                            format: None,
                        },
                        e.revision,
                    )
                }),
            Err(e) => return Err(e),
        };
        let io = self.io();
        let previous_head = previous.as_ref().map(|(h, _)| h);
        let prev_manifest = previous_manifest(&io, previous_head, &self.inc, head_chunk_key).await;
        let (head, manifest) = write_incremental(
            &io,
            checkpoint,
            self.chunk_bytes,
            prev_manifest.as_ref(),
            &self.inc,
            head_chunk_key,
        )
        .await?;
        let head_bytes =
            serde_json::to_vec(&head).map_err(|e| StateError::Backend(e.to_string()))?;
        let outcome = self
            .store
            .compare_and_set(
                &self.namespace,
                "head",
                previous.as_ref().map(|(_, rev)| *rev),
                Bytes::from(head_bytes),
                None,
            )
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        if !outcome.is_applied() {
            // Another pipeline moved the head: what this commit wrote is not ours to keep,
            // and the remembered manifest may be stale.
            self.inc.lock().last = None;
            return Err(StateError::Backend(format!(
                "the checkpoint head of {} moved during the commit (another pipeline writes it?)",
                self.namespace
            )));
        }
        let sweep = sweep_due(&self.inc, &self.sweep).then(|| manifest.clone());
        clean_up(
            &io,
            previous_head,
            prev_manifest.as_ref(),
            manifest,
            &self.inc,
            head_chunk_key,
        )
        .await;
        if let Some(m) = sweep {
            sweep_orphans(
                &io,
                &head,
                &m,
                Sweeping {
                    sweep: &self.sweep,
                    inc: &self.inc,
                    stats: &self.sweep_stats,
                    namespace: &self.namespace,
                },
                head_chunk_key,
            )
            .await;
        }
        Ok(())
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        let Some((head, _)) = self.head().await? else {
            return Ok(None);
        };
        load_from_head(&self.io(), &head, &self.inc, head_chunk_key)
            .await
            .map(Some)
    }
}

/// Checkpoints in one file, replaced atomically (write to a temporary file, sync, rename).
#[derive(Clone, Debug)]
pub struct FileStateBackend {
    path: PathBuf,
}

impl FileStateBackend {
    /// A backend writing `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[async_trait]
impl StateBackend for FileStateBackend {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    async fn commit(&self, checkpoint: &Checkpoint) -> Result<(), StateError> {
        let bytes = checkpoint.encode();
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let tmp = path.with_extension("tmp");
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
                && let Ok(d) = std::fs::File::open(dir)
            {
                let _ = d.sync_all();
            }
            Ok(())
        })
        .await
        .map_err(|e| StateError::Backend(e.to_string()))?
        .map_err(|e| StateError::Backend(e.to_string()))
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        match tokio::fs::read(&self.path).await {
            Ok(b) => Checkpoint::decode(&b).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StateError::Backend(e.to_string())),
        }
    }
}

/// Per-stage, per-lane view of a restored checkpoint, keyed for lookups.
#[derive(Clone, Debug, Default)]
pub struct RestoredState {
    blobs: BTreeMap<(String, usize), (usize, Vec<u8>)>,
}

impl RestoredState {
    /// Indexes `checkpoint`.
    pub fn new(checkpoint: &Checkpoint) -> Self {
        let blobs = checkpoint
            .stages
            .iter()
            .map(|s| ((s.stage.clone(), s.lane), (s.lanes, s.data.clone())))
            .collect();
        Self { blobs }
    }

    /// The lane count `stage` had, if it stored anything.
    pub fn lanes_of(&self, stage: &str) -> Option<usize> {
        self.blobs
            .iter()
            .find(|((s, _), _)| s == stage)
            .map(|(_, (l, _))| *l)
    }

    /// The blob of `stage` on `lane`.
    pub fn take(&mut self, stage: &str, lane: usize) -> Option<Vec<u8>> {
        self.blobs.remove(&(stage.to_owned(), lane)).map(|(_, d)| d)
    }

    /// Stages with state left (not in the running plan).
    pub fn leftover(&self) -> Vec<String> {
        let mut v: Vec<String> = self.blobs.keys().map(|(s, _)| s.clone()).collect();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Checkpoint {
        Checkpoint {
            id: 7,
            created_unix_ms: 1,
            plan: vec!["a".into(), "b".into()],
            stages: vec![
                StageState {
                    stage: "a".into(),
                    lane: 0,
                    lanes: 2,
                    data: vec![1, 2, 3],
                },
                StageState {
                    stage: "a".into(),
                    lane: 1,
                    lanes: 2,
                    data: vec![0; 5000],
                },
            ],
            pipeline: b"{}".to_vec(),
        }
    }

    #[test]
    fn roundtrip_and_corruption() {
        let c = sample();
        let e = c.encode();
        assert_eq!(Checkpoint::decode(&e).ok(), Some(c));
        let mut bad = e.clone();
        if let Some(b) = bad.get_mut(20) {
            *b ^= 1;
        }
        assert!(Checkpoint::decode(&bad).is_err());
        assert!(Checkpoint::decode(&e[..10]).is_err());
        assert!(Checkpoint::decode(b"").is_err());
    }

    #[tokio::test]
    async fn kv_backend_chunks() {
        use rsh_base::{Env, TestEnv};
        use rsh_bus::{KvBucketSpec, KvSource, Provisioner, Topology};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let bus = rsh_bus::memory::MemoryBus::new(
            env,
            rsh_bus::Telemetry::new(Arc::new(rsh_bus::telemetry::NoopObserver)),
        );
        let topo = Topology {
            kv_buckets: vec![KvBucketSpec {
                bucket: "WORKERS".into(),
                max_age_secs: 0,
                per_key_ttl: false,
                max_bytes: 0,
                max_value_bytes: 2048,
                replicas: 1,
                storage: Default::default(),
            }],
            ..Default::default()
        };
        bus.provision(&topo).await.ok();
        let kv = bus.open_kv("WORKERS").await.ok();
        let Some(kv) = kv else {
            panic!("bucket");
        };
        let b = KvStateBackend::new(kv, "main", 1024).ok();
        let Some(b) = b else { panic!("backend") };
        assert!(b.load_latest().await.ok().flatten().is_none());
        let mut c = sample();
        b.commit(&c).await.ok();
        assert_eq!(b.load_latest().await.ok().flatten(), Some(c.clone()));
        c.id = 8;
        b.commit(&c).await.ok();
        assert_eq!(b.load_latest().await.ok().flatten().map(|c| c.id), Some(8));
    }

    #[tokio::test]
    async fn store_backend_chunks_and_fences() {
        use rsh_base::{Env, TestEnv};
        use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store: Arc<dyn CasActorStateStore> = Arc::new(MemoryCasActorStateStore::new(env));
        assert!(StoreStateBackend::new(store.clone(), "a/b", 1024).is_err());
        let b = StoreStateBackend::new(store.clone(), "main", 1024).unwrap();
        assert!(b.load_latest().await.unwrap().is_none());
        let mut c = sample();
        b.commit(&c).await.unwrap();
        assert_eq!(b.load_latest().await.unwrap(), Some(c.clone()));
        let ns = "rsh-workers/checkpoint/main";
        let chunks_7 = store.keys(ns, 100).await.unwrap().len();
        assert!(chunks_7 > 2, "chunked: {chunks_7}");
        c.id = 8;
        b.commit(&c).await.unwrap();
        assert_eq!(b.load_latest().await.unwrap().map(|c| c.id), Some(8));
        // The chunks of checkpoint 7 are gone.
        let keys = store.keys(ns, 100).await.unwrap();
        assert!(keys.iter().all(|k| !k.starts_with("c7.")), "{keys:?}");
        // A damaged chunk is detected.
        store
            .put(ns, "c8.0", Bytes::from_static(b"garbage"), None)
            .await
            .unwrap();
        assert!(matches!(b.load_latest().await, Err(StateError::Corrupt(_))));
    }

    /// A checkpoint of many different chunks.
    fn many_chunks(id: u64) -> Checkpoint {
        let mut c = sample();
        c.id = id;
        c.stages[1].data = (0..20_000u32)
            .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).unwrap_or(0))
            .collect();
        c
    }

    /// Keys a writer that died may leave behind: head parts and chunks no head names.
    fn orphans() -> Vec<String> {
        vec![
            "c1.0".to_owned(),
            "c1.1".to_owned(),
            chunk("00", 0),
            chunk("00", 1),
            chunk("ff", 0),
            chunk("ff", 1),
        ]
    }

    /// A chunk-shaped key sorting before (`00`) or after (`ff`) real digests.
    fn chunk(edge: &str, n: u8) -> String {
        format!("k{}{n:02x}", edge.repeat(31))
    }

    #[tokio::test]
    async fn the_store_orphan_sweep_reaches_every_key_and_spares_the_checkpoint() {
        use rsh_base::{Env, TestEnv};
        use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store: Arc<dyn CasActorStateStore> = Arc::new(MemoryCasActorStateStore::new(env));
        let ns = "rsh-workers/checkpoint/main";
        for k in orphans().iter().map(String::as_str).chain(["note"]) {
            store
                .put(ns, k, Bytes::from_static(b"x"), None)
                .await
                .unwrap();
        }
        // Far fewer keys a sweep than the checkpoint has, and fewer deletes than orphans.
        let backend = || {
            StoreStateBackend::new(store.clone(), "main", 1024)
                .unwrap()
                .with_orphan_sweep(OrphanSweep {
                    every: 1,
                    max_keys: 4,
                    max_deletes: 1,
                    list_timeout_ms: 1000,
                })
        };
        let b = backend();
        b.commit(&many_chunks(2)).await.unwrap();
        assert!(store.keys(ns, 1000).await.unwrap().len() > 20);
        for id in 3..40 {
            b.commit(&many_chunks(id)).await.unwrap();
        }
        let keys = store.keys(ns, 1000).await.unwrap();
        for k in orphans() {
            assert!(!keys.contains(&k), "{k} left: {keys:?}");
        }
        assert!(keys.iter().any(|k| k == "note"), "not a chunk: kept");
        assert_eq!(b.load_latest().await.unwrap(), Some(many_chunks(39)));
        assert_eq!(
            backend().load_latest().await.unwrap(),
            Some(many_chunks(39))
        );
        let stats = b.sweep_stats();
        assert_eq!(stats.deleted.load(Ordering::Relaxed), 6);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 0);
        assert!(stats.truncated.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn the_sweep_cursor_survives_a_restart() {
        use rsh_base::{Env, TestEnv};
        use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store: Arc<dyn CasActorStateStore> = Arc::new(MemoryCasActorStateStore::new(env));
        let ns = "rsh-workers/checkpoint/main";
        for k in orphans().iter().map(String::as_str).chain(["note"]) {
            store
                .put(ns, k, Bytes::from_static(b"x"), None)
                .await
                .unwrap();
        }
        // A process per commit: each one's only sweep sees four keys. Without the stored
        // cursor, every one would see the same four.
        for id in 2..60 {
            StoreStateBackend::new(store.clone(), "main", 1024)
                .unwrap()
                .with_orphan_sweep(OrphanSweep {
                    every: 1,
                    max_keys: 4,
                    max_deletes: 4,
                    list_timeout_ms: 1000,
                })
                .commit(&many_chunks(id))
                .await
                .unwrap();
        }
        let keys = store.keys(ns, 1000).await.unwrap();
        for k in orphans() {
            assert!(!keys.contains(&k), "{k} left: {keys:?}");
        }
        assert!(keys.iter().any(|k| k == "note"), "not a chunk: kept");
        // What is stored there but is not a cursor is passed over.
        store
            .put(ns, "sweep", Bytes::from_static(b"not json"), None)
            .await
            .unwrap();
        let b = StoreStateBackend::new(store.clone(), "main", 1024).unwrap();
        b.commit(&many_chunks(60)).await.unwrap();
        assert_eq!(b.load_latest().await.unwrap(), Some(many_chunks(60)));
        assert_eq!(b.sweep_stats().failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn the_bus_orphan_sweep_reaches_every_key_and_spares_the_checkpoint() {
        use rsh_base::{Env, TestEnv};
        use rsh_bus::{KvBucketSpec, KvSource, Provisioner, Topology};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let bus = rsh_bus::memory::MemoryBus::new(env, rsh_bus::Telemetry::default());
        bus.provision(&Topology {
            kv_buckets: vec![KvBucketSpec {
                bucket: "WORKERS".into(),
                max_age_secs: 0,
                per_key_ttl: false,
                max_bytes: 0,
                max_value_bytes: 2048,
                replicas: 1,
                storage: Default::default(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
        let kv = bus.open_kv("WORKERS").await.unwrap();
        for k in orphans().iter().map(String::as_str).chain(["note"]) {
            kv.put(&format!("main.{k}"), Bytes::from_static(b"x"), None)
                .await
                .unwrap();
        }
        // Far fewer keys a sweep than the checkpoint has, and fewer deletes than orphans:
        // the orphans that sort after the live chunks are reached only by going on.
        let b = KvStateBackend::new(kv.clone(), "main", 1024)
            .unwrap()
            .with_orphan_sweep(OrphanSweep {
                every: 1,
                max_keys: 4,
                max_deletes: 1,
                list_timeout_ms: 1000,
            });
        b.commit(&many_chunks(2)).await.unwrap();
        assert!(kv.keys("main.", 1000).await.unwrap().keys.len() > 20);
        for id in 3..40 {
            b.commit(&many_chunks(id)).await.unwrap();
        }
        let keys = kv.keys("main.", 1000).await.unwrap().keys;
        for k in orphans() {
            assert!(!keys.contains(&format!("main.{k}")), "{k} left: {keys:?}");
        }
        assert!(keys.iter().any(|k| k == "main.note"), "not a chunk: kept");
        assert_eq!(b.load_latest().await.unwrap(), Some(many_chunks(39)));
        let stats = b.sweep_stats();
        assert_eq!(stats.deleted.load(Ordering::Relaxed), 6);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn the_bus_orphan_sweep_stays_in_its_namespace() {
        use rsh_base::{Env, TestEnv};
        use rsh_bus::{KvBucketSpec, KvSource, Provisioner, Topology};
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let bus = rsh_bus::memory::MemoryBus::new(env, rsh_bus::Telemetry::default());
        bus.provision(&Topology {
            kv_buckets: vec![KvBucketSpec {
                bucket: "WORKERS".into(),
                max_age_secs: 0,
                per_key_ttl: false,
                max_bytes: 0,
                max_value_bytes: 2048,
                replicas: 1,
                storage: Default::default(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
        let kv = bus.open_kv("WORKERS").await.unwrap();
        let other: Vec<String> = orphans().iter().map(|k| format!("main2.{k}")).collect();
        for k in orphans()
            .iter()
            .map(|k| format!("main.{k}"))
            .chain(other.clone())
        {
            kv.put(&k, Bytes::from_static(b"x"), None).await.unwrap();
        }
        let b = KvStateBackend::new(kv.clone(), "main", 1024)
            .unwrap()
            .with_orphan_sweep(OrphanSweep {
                every: 1,
                ..OrphanSweep::default()
            });
        b.commit(&many_chunks(2)).await.unwrap();
        let keys = kv.keys("", 1000).await.unwrap().keys;
        for k in orphans() {
            assert!(!keys.contains(&format!("main.{k}")), "{k} left");
        }
        for k in &other {
            assert!(keys.contains(k), "{k} of another namespace deleted");
        }
        assert_eq!(b.load_latest().await.unwrap(), Some(many_chunks(2)));
    }
}
