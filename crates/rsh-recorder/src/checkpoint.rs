//! Durable chain heads: checkpointing them outside the object store, and repairing the chain
//! after a crash.
//!
//! The hazard: a manifest is stored, then the process dies before the decoy's chain head is
//! checkpointed. On restart the old head is loaded and the next manifest reuses the sequence
//! number, which [`crate::verify_chain`] then reports as a fork. The protocol here prevents it
//! with a write-ahead record:
//!
//! 1. before storing a sealed manifest, the recorder saves the checkpoint with the manifest's
//!    future head (`decoy_id`, `sequence`, `manifest_sha256`) listed as **pending**;
//! 2. it stores the manifest;
//! 3. it advances the head and saves the checkpoint with the pending entry removed.
//!
//! At start-up, [`recover_chain`] loads the checkpoint and, for each pending entry that
//! follows its decoy's head, checks the object store: if the manifest is there (re-hashed to
//! its digest) the head advances to it (repaired); otherwise the entry is dropped (the
//! manifest was never stored). Either way the next manifest gets the right sequence number.
//!
//! **A checkpoint store that was failing.** When a save fails, the recorder stores the
//! manifest all the same and then tells the object store its head
//! ([`crate::ObjectSink::record_chain_head`]). `recover_chain` takes such a head when it is
//! newer than the checkpoint's and the stored manifests lead from it back to the
//! checkpoint's head.
//!
//! **One recorder per store.** Two recorders writing one checkpoint overwrite each other's
//! heads, so [`CheckpointStore::claim`] is taken before the checkpoint is read and held for
//! as long as the chain read from it lives.

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;

use crate::manifest::{ChainHead, ManifestChain};
use crate::refs::MAX_MANIFEST_BYTES;
use crate::sink::{ObjectSource, Sha256Digest, StorageError, rehash, sync_dir};

/// Largest checkpoint file read back (bounded memory).
pub const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

/// Most heads recorded by the object store that [`recover_chain`] reads.
pub const MAX_RECORDED_HEADS: usize = 4096;

/// Most manifests [`recover_chain`] reads to get from a recorded head back to the
/// checkpoint's. A head farther than this is not dropped: recovery fails.
pub const MAX_CHAIN_WALK: u64 = 1 << 20;

/// Held by the one recorder that may write a checkpoint store; dropping it gives the store up.
pub struct CheckpointClaim(#[allow(dead_code)] Box<dyn Any + Send + Sync>);

impl CheckpointClaim {
    /// A claim that lasts as long as `guard`.
    pub fn new(guard: impl Any + Send + Sync) -> Self {
        Self(Box::new(guard))
    }
}

impl fmt::Debug for CheckpointClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckpointClaim")
    }
}

/// What a checkpoint holds: the head of every decoy's chain, and manifests being stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainCheckpoint {
    /// Latest stored manifest per decoy.
    pub heads: Vec<ChainHead>,
    /// Sealed manifests whose storage had begun when the checkpoint was saved (at most one
    /// per decoy).
    #[serde(default)]
    pub pending: Vec<ChainHead>,
}

/// Where checkpoints are kept (outside the object store, so that deleting the latest
/// manifests is detectable).
pub trait CheckpointStore: Send + Sync + 'static {
    /// The last checkpoint saved, if any.
    fn load(&self) -> BoxFuture<'_, Result<Option<ChainCheckpoint>, StorageError>>;
    /// Replaces the checkpoint durably.
    fn save<'a>(
        &'a self,
        checkpoint: &'a ChainCheckpoint,
    ) -> BoxFuture<'a, Result<(), StorageError>>;
    /// Makes the caller the only recorder writing this store until the returned claim is
    /// dropped, and fails while another holds it. A store that cannot be opened twice needs
    /// none, which is the default. Reading ([`CheckpointStore::load`]) needs no claim.
    fn claim(&self) -> Result<Option<CheckpointClaim>, StorageError> {
        Ok(None)
    }
}

/// Keeps the checkpoint in memory (tests; or a caller that persists it by other means).
#[derive(Clone, Debug, Default)]
pub struct MemoryCheckpointStore {
    inner: Arc<Mutex<Option<ChainCheckpoint>>>,
}

impl MemoryCheckpointStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The checkpoint saved last.
    pub fn get(&self) -> Option<ChainCheckpoint> {
        self.inner.lock().clone()
    }

    /// Replaces the stored checkpoint (to simulate a crash at a given point).
    pub fn set(&self, checkpoint: Option<ChainCheckpoint>) {
        *self.inner.lock() = checkpoint;
    }
}

impl CheckpointStore for MemoryCheckpointStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<ChainCheckpoint>, StorageError>> {
        let c = self.get();
        Box::pin(async move { Ok(c) })
    }

    fn save<'a>(
        &'a self,
        checkpoint: &'a ChainCheckpoint,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.set(Some(checkpoint.clone()));
        Box::pin(async { Ok(()) })
    }
}

/// Keeps the checkpoint in a JSON file, replaced atomically: written to `<file>.tmp`, synced,
/// renamed over the file, then the directory is synced (with `fsync`).
#[derive(Clone, Debug)]
pub struct FileCheckpointStore {
    path: PathBuf,
    fsync: bool,
}

impl FileCheckpointStore {
    /// A store at `path`. Its directory must exist.
    pub fn new(path: impl Into<PathBuf>, fsync: bool) -> Self {
        Self {
            path: path.into(),
            fsync,
        }
    }

    /// The checkpoint file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| "checkpoint".into());
        name.push(suffix);
        self.path.with_file_name(name)
    }

    fn tmp_path(&self) -> PathBuf {
        self.sibling(".tmp")
    }
}

impl CheckpointStore for FileCheckpointStore {
    /// An exclusive lock (`flock`) on `<file>.lock`, which the operating system releases
    /// with the process, so that a crash leaves no stale claim. Refused to a second holder,
    /// in this process or another.
    fn claim(&self) -> Result<Option<CheckpointClaim>, StorageError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.sibling(".lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(CheckpointClaim::new(file))),
            Err(std::fs::TryLockError::WouldBlock) => Err(StorageError::Backend(format!(
                "checkpoint {} is in use by another recorder",
                self.path.display()
            ))),
            Err(std::fs::TryLockError::Error(e)) => Err(StorageError::Io(e)),
        }
    }

    fn load(&self) -> BoxFuture<'_, Result<Option<ChainCheckpoint>, StorageError>> {
        Box::pin(async move {
            let meta = match tokio::fs::metadata(&self.path).await {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(StorageError::Io(e)),
            };
            if meta.len() > MAX_CHECKPOINT_BYTES {
                return Err(StorageError::Backend(format!(
                    "checkpoint file larger than {MAX_CHECKPOINT_BYTES} bytes"
                )));
            }
            let bytes = tokio::fs::read(&self.path).await?;
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| StorageError::Backend(format!("checkpoint file: {e}")))
        })
    }

    fn save<'a>(
        &'a self,
        checkpoint: &'a ChainCheckpoint,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let bytes = serde_json::to_vec_pretty(checkpoint)
                .map_err(|e| StorageError::Backend(format!("checkpoint encoding: {e}")))?;
            let tmp = self.tmp_path();
            let mut f = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)
                .await?;
            f.write_all(&bytes).await?;
            f.flush().await?;
            if self.fsync {
                f.sync_all().await?;
            }
            drop(f);
            tokio::fs::rename(&tmp, &self.path).await?;
            if self.fsync
                && let Some(dir) = self.path.parent()
            {
                let dir = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    dir
                };
                sync_dir(dir).await?;
            }
            Ok(())
        })
    }
}

/// What [`recover_chain`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Pending manifests found stored: their decoys' heads were advanced to them.
    pub advanced: Vec<ChainHead>,
    /// Pending manifests not found (never stored) or not following their head: dropped.
    pub discarded: Vec<ChainHead>,
    /// The object store holds more recorded heads than [`MAX_RECORDED_HEADS`]: those past it
    /// were not read, and their decoys may continue an older head.
    pub heads_unread: bool,
}

/// The fields of a stored manifest that place it in its chain.
#[derive(Deserialize)]
struct Placed {
    decoy_id: String,
    chain: PlacedLink,
}

#[derive(Deserialize)]
struct PlacedLink {
    sequence: u64,
    #[serde(default)]
    prev_manifest_sha256: Option<Sha256Digest>,
}

/// The manifest stored under `digest`, if it is there, unchanged and no larger than
/// [`MAX_MANIFEST_BYTES`].
async fn placed(
    source: &dyn ObjectSource,
    digest: &Sha256Digest,
) -> Result<Option<Placed>, StorageError> {
    let Some(reader) = source.open(digest).await? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > MAX_MANIFEST_BYTES || Sha256Digest::of(&bytes) != *digest {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&bytes).ok())
}

/// What the stored manifests say about a recorded head.
enum Follows {
    /// It is stored, and the manifests before it lead back to the current head.
    Yes,
    No,
    /// More than the walk limit of manifests lie between it and the current head.
    TooFar,
}

/// Whether the stored manifest `head` names follows `current`: it is stored, and the
/// manifests before it lead back to `current` (with no `current`, its own is enough). At
/// most `max_walk` of them are read.
async fn follows(
    source: &dyn ObjectSource,
    head: &ChainHead,
    current: Option<&ChainHead>,
    max_walk: u64,
) -> Result<Follows, StorageError> {
    let mut digest = head.manifest_sha256;
    let mut sequence = head.sequence;
    for _ in 0..max_walk {
        let Some(m) = placed(source, &digest).await? else {
            return Ok(Follows::No);
        };
        if m.decoy_id != head.decoy_id || m.chain.sequence != sequence {
            return Ok(Follows::No);
        }
        let Some(current) = current else {
            return Ok(Follows::Yes);
        };
        let Some(prev) = m.chain.prev_manifest_sha256 else {
            return Ok(Follows::No);
        };
        let Some(before) = sequence.checked_sub(1) else {
            return Ok(Follows::No);
        };
        if before == current.sequence {
            return Ok(if prev == current.manifest_sha256 {
                Follows::Yes
            } else {
                Follows::No
            });
        }
        digest = prev;
        sequence = before;
    }
    Ok(Follows::TooFar)
}

/// Claims `store`, loads the checkpoint, repairs it against `source` (the object store the
/// manifests are written to), saves the repaired checkpoint and returns the chain state to
/// give [`crate::Recorder::with_checkpoint`]. Fails while another recorder holds `store`, and
/// when a newer recorded head lies more than [`MAX_CHAIN_WALK`] manifests past the
/// checkpoint's, which would otherwise start a second branch of that decoy's chain.
pub async fn recover_chain(
    store: &dyn CheckpointStore,
    source: &dyn ObjectSource,
) -> Result<(ManifestChain, RecoveryReport), StorageError> {
    recover_chain_within(store, source, MAX_CHAIN_WALK).await
}

/// [`recover_chain`] that reads at most `max_walk` manifests to follow a recorded head.
pub async fn recover_chain_within(
    store: &dyn CheckpointStore,
    source: &dyn ObjectSource,
    max_walk: u64,
) -> Result<(ManifestChain, RecoveryReport), StorageError> {
    let claim = store.claim()?;
    let checkpoint = store.load().await?.unwrap_or_default();
    let mut heads: BTreeMap<String, ChainHead> = checkpoint
        .heads
        .into_iter()
        .map(|h| (h.decoy_id.clone(), h))
        .collect();
    let mut report = RecoveryReport::default();
    let mut pending = checkpoint.pending;
    pending.sort_by(|a, b| {
        a.decoy_id
            .cmp(&b.decoy_id)
            .then(a.sequence.cmp(&b.sequence))
    });
    for p in pending {
        let expected = heads
            .get(&p.decoy_id)
            .map_or(0, |h| h.sequence.saturating_add(1));
        let stored = if p.sequence == expected {
            matches!(
                rehash(source, &p.manifest_sha256).await?,
                Some((d, _)) if d == p.manifest_sha256
            )
        } else {
            false
        };
        if stored {
            heads.insert(p.decoy_id.clone(), p.clone());
            report.advanced.push(p);
        } else {
            report.discarded.push(p);
        }
    }
    // Heads of manifests stored while the checkpoint could not be written.
    let mut recorded = source
        .recorded_heads(MAX_RECORDED_HEADS.saturating_add(1))
        .await?;
    if recorded.len() > MAX_RECORDED_HEADS {
        warn!(
            max = MAX_RECORDED_HEADS,
            "more recorded chain heads than are read: decoys of the others may continue an \
             older head"
        );
        report.heads_unread = true;
        recorded.truncate(MAX_RECORDED_HEADS);
    }
    recorded.sort_by(|a, b| {
        a.decoy_id
            .cmp(&b.decoy_id)
            .then(a.sequence.cmp(&b.sequence))
    });
    for r in recorded {
        let current = heads.get(&r.decoy_id);
        if current.is_some_and(|c| c.sequence >= r.sequence) {
            continue;
        }
        match follows(source, &r, current, max_walk).await? {
            Follows::Yes => {
                heads.insert(r.decoy_id.clone(), r.clone());
                report.advanced.push(r);
            }
            Follows::No => report.discarded.push(r),
            Follows::TooFar => {
                return Err(StorageError::Backend(format!(
                    "chain head of decoy {} recorded at sequence {} lies more than {max_walk} \
                     manifests past the checkpoint: recover it with a larger limit \
                     (recover_chain_within)",
                    r.decoy_id, r.sequence
                )));
            }
        }
    }
    let repaired = ChainCheckpoint {
        heads: heads.into_values().collect(),
        pending: Vec::new(),
    };
    store.save(&repaired).await?;
    let mut chain = ManifestChain::with_heads(repaired.heads);
    chain.set_claim(claim);
    Ok((chain, report))
}
