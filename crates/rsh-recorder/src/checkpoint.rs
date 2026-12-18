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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::manifest::{ChainHead, ManifestChain};
use crate::sink::{ObjectSource, StorageError, rehash, sync_dir};

/// Largest checkpoint file read back (bounded memory).
pub const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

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

    fn tmp_path(&self) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| "checkpoint".into());
        name.push(".tmp");
        self.path.with_file_name(name)
    }
}

impl CheckpointStore for FileCheckpointStore {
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
}

/// Loads the checkpoint from `store`, repairs it against `source` (the object store the
/// manifests are written to), saves the repaired checkpoint and returns the chain state to
/// give [`crate::Recorder::with_checkpoint`].
pub async fn recover_chain(
    store: &dyn CheckpointStore,
    source: &dyn ObjectSource,
) -> Result<(ManifestChain, RecoveryReport), StorageError> {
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
    let repaired = ChainCheckpoint {
        heads: heads.into_values().collect(),
        pending: Vec::new(),
    };
    store.save(&repaired).await?;
    Ok((ManifestChain::with_heads(repaired.heads), report))
}
