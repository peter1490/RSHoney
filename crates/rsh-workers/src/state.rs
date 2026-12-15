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
//! * [`KvStateBackend`]: a bus key-value bucket (JetStream in production). Values are chunked to
//!   fit the bucket's value limit; a head record naming the chunks and their SHA-256 is written
//!   last, so a checkpoint is either complete or invisible.
//! * [`StoreStateBackend`]: rsh-store's keyed-document table (PostgreSQL), chunked like the
//!   bucket backend, the head written under compare-and-set.
//! * [`FileStateBackend`]: one file, replaced atomically (development).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::idempotency::sha256;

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

/// Head record of [`KvStateBackend`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct KvHead {
    id: u64,
    chunks: u32,
    len: u64,
    sha256: String,
}

/// Checkpoints in a bus key-value bucket.
///
/// Keys: `<namespace>.head` and `<namespace>.c<id>.<n>`. The bucket must not expire values
/// (`max_age_secs: 0`) and its `max_value_bytes` must be at least `chunk_bytes`.
pub struct KvStateBackend {
    kv: Arc<dyn rsh_bus::KvStore>,
    namespace: String,
    chunk_bytes: usize,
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
        })
    }

    fn head_key(&self) -> String {
        format!("{}.head", self.namespace)
    }

    fn chunk_key(&self, id: u64, n: u32) -> String {
        format!("{}.c{id}.{n}", self.namespace)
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
        let bytes = checkpoint.encode();
        let previous = self.head().await.ok().flatten();
        let chunks: Vec<&[u8]> = bytes.chunks(self.chunk_bytes).collect();
        let count = u32::try_from(chunks.len())
            .map_err(|_| StateError::Backend("checkpoint too large".into()))?;
        for (n, c) in chunks.iter().enumerate() {
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            self.kv
                .put(
                    &self.chunk_key(checkpoint.id, n),
                    Bytes::copy_from_slice(c),
                    None,
                )
                .await
                .map_err(|e| StateError::Backend(e.to_string()))?;
        }
        let head = KvHead {
            id: checkpoint.id,
            chunks: count,
            len: bytes.len() as u64,
            sha256: hex::encode(sha256(&bytes)),
        };
        let head_bytes =
            serde_json::to_vec(&head).map_err(|e| StateError::Backend(e.to_string()))?;
        self.kv
            .put(&self.head_key(), Bytes::from(head_bytes), None)
            .await
            .map_err(|e| StateError::Backend(e.to_string()))?;
        // The previous checkpoint is no longer reachable: delete its chunks (best effort).
        if let Some(prev) = previous.filter(|p| p.id != checkpoint.id) {
            for n in 0..prev.chunks {
                let _ = self.kv.delete(&self.chunk_key(prev.id, n)).await;
            }
        }
        Ok(())
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        let Some(head) = self.head().await? else {
            return Ok(None);
        };
        let len = usize::try_from(head.len).map_err(|_| StateError::Corrupt("length".into()))?;
        if len > MAX_CHECKPOINT {
            return Err(StateError::Corrupt("too large".into()));
        }
        let mut bytes = Vec::with_capacity(len);
        for n in 0..head.chunks {
            let entry = self
                .kv
                .get(&self.chunk_key(head.id, n))
                .await
                .map_err(|e| StateError::Backend(e.to_string()))?
                .ok_or_else(|| StateError::Corrupt(format!("chunk {n} missing")))?;
            if bytes.len().saturating_add(entry.value.len()) > len {
                return Err(StateError::Corrupt("chunks longer than head".into()));
            }
            bytes.extend_from_slice(&entry.value);
        }
        if bytes.len() != len || hex::encode(sha256(&bytes)) != head.sha256 {
            return Err(StateError::Corrupt("head digest mismatch".into()));
        }
        Checkpoint::decode(&bytes).map(Some)
    }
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
        })
    }

    fn chunk_key(id: u64, n: u32) -> String {
        format!("c{id}.{n}")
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
        let backend = |e: rsh_core::ports::PortError| StateError::Backend(e.to_string());
        let bytes = checkpoint.encode();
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
                        },
                        e.revision,
                    )
                }),
            Err(e) => return Err(e),
        };
        let chunks: Vec<&[u8]> = bytes.chunks(self.chunk_bytes).collect();
        let count = u32::try_from(chunks.len())
            .map_err(|_| StateError::Backend("checkpoint too large".into()))?;
        for (n, c) in chunks.iter().enumerate() {
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            self.store
                .put(
                    &self.namespace,
                    &Self::chunk_key(checkpoint.id, n),
                    Bytes::copy_from_slice(c),
                    None,
                )
                .await
                .map_err(backend)?;
        }
        let head = KvHead {
            id: checkpoint.id,
            chunks: count,
            len: bytes.len() as u64,
            sha256: hex::encode(sha256(&bytes)),
        };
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
            return Err(StateError::Backend(format!(
                "the checkpoint head of {} moved during the commit (another pipeline writes it?)",
                self.namespace
            )));
        }
        if let Some((prev, _)) = previous.filter(|(p, _)| p.id != checkpoint.id) {
            for n in 0..prev.chunks {
                let _ = self
                    .store
                    .delete(&self.namespace, &Self::chunk_key(prev.id, n))
                    .await;
            }
        }
        Ok(())
    }

    async fn load_latest(&self) -> Result<Option<Checkpoint>, StateError> {
        let Some((head, _)) = self.head().await? else {
            return Ok(None);
        };
        let len = usize::try_from(head.len).map_err(|_| StateError::Corrupt("length".into()))?;
        if len > MAX_CHECKPOINT {
            return Err(StateError::Corrupt("too large".into()));
        }
        let mut bytes = Vec::with_capacity(len);
        for n in 0..head.chunks {
            let value = self
                .store
                .get(&self.namespace, &Self::chunk_key(head.id, n))
                .await
                .map_err(|e| StateError::Backend(e.to_string()))?
                .ok_or_else(|| StateError::Corrupt(format!("chunk {n} missing")))?;
            if bytes.len().saturating_add(value.len()) > len {
                return Err(StateError::Corrupt("chunks longer than head".into()));
            }
            bytes.extend_from_slice(&value);
        }
        if bytes.len() != len || hex::encode(sha256(&bytes)) != head.sha256 {
            return Err(StateError::Corrupt("head digest mismatch".into()));
        }
        Checkpoint::decode(&bytes).map(Some)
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
}
