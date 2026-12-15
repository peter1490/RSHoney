//! JSON-lines file sinks for development: one record per line, appended.
//!
//! Idempotent across restarts: keys already in the file are read when it is opened (a 64-bit
//! digest per key is kept in memory), and a record whose key is known is not written again.

use std::collections::HashSet;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::Serialize;

use super::{DerivedStore, EventStore, SinkError, SinkPolicy, StoredEvent};
use crate::partition::stable_hash;
use crate::records::Derived;

/// Longest line read back when opening (longer lines are skipped).
const MAX_LINE: usize = 8 * 1024 * 1024;

struct FileState {
    file: std::fs::File,
    keys: HashSet<u64>,
}

#[derive(Clone)]
struct JsonlFile {
    path: PathBuf,
    state: Arc<Mutex<FileState>>,
}

impl JsonlFile {
    fn open(path: &Path) -> std::io::Result<Self> {
        let mut keys = HashSet::new();
        if let Ok(f) = std::fs::File::open(path) {
            let mut reader = std::io::BufReader::new(f);
            let mut line = Vec::new();
            loop {
                line.clear();
                let n = reader
                    .by_ref()
                    .take(MAX_LINE as u64 + 1)
                    .read_until(b'\n', &mut line)?;
                if n == 0 {
                    break;
                }
                if line.len() > MAX_LINE {
                    // Skip the rest of an over-long line.
                    let mut sink = Vec::new();
                    reader.read_until(b'\n', &mut sink)?;
                    continue;
                }
                #[derive(serde::Deserialize)]
                struct K {
                    key: String,
                }
                if let Ok(k) = serde_json::from_slice::<K>(&line) {
                    keys.insert(stable_hash(0, k.key.as_bytes()));
                }
            }
        }
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            path: path.to_owned(),
            state: Arc::new(Mutex::new(FileState { file, keys })),
        })
    }

    async fn append<T: Serialize + Send + Sync + 'static>(
        &self,
        rows: Vec<(String, T)>,
    ) -> Result<(), SinkError> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || -> Result<(), SinkError> {
            let mut g = state.lock();
            let mut buf = Vec::new();
            let mut new_keys = Vec::new();
            for (key, row) in rows {
                let h = stable_hash(0, key.as_bytes());
                if g.keys.contains(&h) || new_keys.contains(&h) {
                    continue;
                }
                serde_json::to_writer(&mut buf, &row).map_err(|e| SinkError(e.to_string()))?;
                buf.push(b'\n');
                new_keys.push(h);
            }
            g.file
                .write_all(&buf)
                .map_err(|e| SinkError(e.to_string()))?;
            g.keys.extend(new_keys);
            Ok(())
        })
        .await
        .map_err(|e| SinkError(e.to_string()))?
    }

    async fn sync(&self) -> Result<(), SinkError> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || state.lock().file.sync_data())
            .await
            .map_err(|e| SinkError(e.to_string()))?
            .map_err(|e| SinkError(e.to_string()))
    }
}

/// [`EventStore`] writing `{"key":…,"event":…}` lines.
#[derive(Clone)]
pub struct JsonlEventStore {
    file: JsonlFile,
    policy: SinkPolicy,
}

impl std::fmt::Debug for JsonlEventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonlEventStore")
            .field("path", &self.file.path)
            .finish()
    }
}

impl JsonlEventStore {
    /// Opens (creates) `path`.
    pub fn open(path: impl AsRef<Path>, policy: SinkPolicy) -> std::io::Result<Self> {
        Ok(Self {
            file: JsonlFile::open(path.as_ref())?,
            policy,
        })
    }
}

#[async_trait]
impl EventStore for JsonlEventStore {
    fn name(&self) -> &str {
        "jsonl-events"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError> {
        let rows = batch.iter().map(|e| (e.key.clone(), e.clone())).collect();
        self.file.append(rows).await
    }
    async fn flush(&self) -> Result<(), SinkError> {
        self.file.sync().await
    }
}

/// [`DerivedStore`] writing `{"key":…,"publish":…,"record":{"kind":…,"body":…}}` lines.
#[derive(Clone)]
pub struct JsonlDerivedStore {
    file: JsonlFile,
    policy: SinkPolicy,
}

impl std::fmt::Debug for JsonlDerivedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonlDerivedStore")
            .field("path", &self.file.path)
            .finish()
    }
}

impl JsonlDerivedStore {
    /// Opens (creates) `path`.
    pub fn open(path: impl AsRef<Path>, policy: SinkPolicy) -> std::io::Result<Self> {
        Ok(Self {
            file: JsonlFile::open(path.as_ref())?,
            policy,
        })
    }
}

#[async_trait]
impl DerivedStore for JsonlDerivedStore {
    fn name(&self) -> &str {
        "jsonl-derived"
    }
    fn policy(&self) -> SinkPolicy {
        self.policy
    }
    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError> {
        let rows = batch.iter().map(|d| (d.key.clone(), d.clone())).collect();
        self.file.append(rows).await
    }
    async fn flush(&self) -> Result<(), SinkError> {
        self.file.sync().await
    }
}
