//! Persistence: snapshots plus a journal of commands.
//!
//! The engine works in memory within its configured caps. A [`ClusterStore`] keeps the last
//! snapshot and the commands applied since, each with the processing time it ran at;
//! recovery restores the snapshot and replays the journal under those times. Commands are
//! deterministic, so replay rebuilds the same state.

use std::sync::{Arc, Mutex};

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::config::ClusterConfig;
use crate::engine::{Clusterer, Command, CommandError, RestoreError, Snapshot};
use crate::events::ChangeEvent;
use crate::ids::Timestamp;

/// One journaled command with the processing time it ran at.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Processing time when first executed (replay pins the clock to it).
    pub at: Timestamp,
    /// The command.
    pub command: Command,
}

/// A store failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The backend failed.
    #[error("store backend: {0}")]
    Backend(String),
}

/// Where snapshots and the journal live. Implementations must be safe to call from
/// several threads.
pub trait ClusterStore: Send + Sync {
    /// Replaces the stored snapshot.
    fn save_snapshot(&self, bytes: Vec<u8>) -> Result<(), StoreError>;
    /// The stored snapshot, if any.
    fn load_snapshot(&self) -> Result<Option<Vec<u8>>, StoreError>;
    /// Appends an entry; returns its sequence number (strictly increasing).
    fn append(&self, entry: &JournalEntry) -> Result<u64, StoreError>;
    /// Entries with a sequence number greater than `seq`, in order.
    fn read_after(&self, seq: u64) -> Result<Vec<(u64, JournalEntry)>, StoreError>;
    /// Forgets commands up to and including `seq`.
    fn truncate_through(&self, seq: u64) -> Result<(), StoreError>;
}

#[derive(Debug, Default)]
struct MemoryInner {
    snapshot: Option<Vec<u8>>,
    journal: Vec<(u64, JournalEntry)>,
    next: u64,
}

/// An in-memory [`ClusterStore`] (tests, single-process deployments).
#[derive(Debug, Default, Clone)]
pub struct MemoryStore {
    inner: Arc<Mutex<MemoryInner>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryInner>, StoreError> {
        self.inner
            .lock()
            .map_err(|_| StoreError::Backend("memory store lock poisoned".into()))
    }

    /// Number of journal entries held.
    pub fn journal_len(&self) -> usize {
        self.lock().map(|g| g.journal.len()).unwrap_or(0)
    }
}

impl ClusterStore for MemoryStore {
    fn save_snapshot(&self, bytes: Vec<u8>) -> Result<(), StoreError> {
        self.lock()?.snapshot = Some(bytes);
        Ok(())
    }

    fn load_snapshot(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.lock()?.snapshot.clone())
    }

    fn append(&self, entry: &JournalEntry) -> Result<u64, StoreError> {
        let mut g = self.lock()?;
        g.next = g.next.saturating_add(1);
        let seq = g.next;
        g.journal.push((seq, entry.clone()));
        Ok(seq)
    }

    fn read_after(&self, seq: u64) -> Result<Vec<(u64, JournalEntry)>, StoreError> {
        Ok(self
            .lock()?
            .journal
            .iter()
            .filter(|(s, _)| *s > seq)
            .cloned()
            .collect())
    }

    fn truncate_through(&self, seq: u64) -> Result<(), StoreError> {
        self.lock()?.journal.retain(|(s, _)| *s > seq);
        Ok(())
    }
}

/// Why a journaled command failed.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// The store failed (the command was not applied).
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The command was journaled but refused by the engine (replay refuses it again).
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl Clusterer {
    /// Journals a command with the current processing time, then executes it at that time.
    pub fn execute_journaled(
        &mut self,
        store: &dyn ClusterStore,
        cmd: Command,
    ) -> Result<Vec<ChangeEvent>, JournalError> {
        let entry = JournalEntry {
            at: self.now(),
            command: cmd,
        };
        let seq = store.append(&entry)?;
        let out = self.execute_at(entry.command, entry.at);
        self.set_journal_seq(seq);
        Ok(out?)
    }

    /// Saves a snapshot and drops the journal entries it covers.
    pub fn checkpoint(&self, store: &dyn ClusterStore) -> Result<(), StoreError> {
        let snap = self.snapshot();
        let bytes = snap
            .to_bytes()
            .map_err(|e| StoreError::Backend(format!("snapshot encoding: {e}")))?;
        store.save_snapshot(bytes)?;
        store.truncate_through(self.journal_seq())
    }

    /// Restores the stored snapshot (or starts empty) and replays the journal after it.
    /// Commands the engine refused when first executed are refused again and skipped.
    pub fn recover(
        cfg: ClusterConfig,
        env: Arc<dyn Env>,
        store: &dyn ClusterStore,
    ) -> Result<Self, RestoreError> {
        let mut engine = match store.load_snapshot()? {
            Some(bytes) => {
                let snap = Snapshot::from_bytes(&bytes)?;
                Clusterer::restore(cfg, env, snap)?
            }
            None => Clusterer::new(cfg, env)?,
        };
        for (seq, entry) in store.read_after(engine.journal_seq())? {
            // A command refused when first executed is refused again; skipping it is exact.
            let _ = engine.execute_at(entry.command, entry.at);
            engine.set_journal_seq(seq);
        }
        Ok(engine)
    }
}
