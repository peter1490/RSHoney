//! Persistence of [`RegistryRecord`]s.
//!
//! Tokens verify offline, so a registry is optional. When one is kept (unsalted hashes, SIEM
//! export, an audit of what was planted where, the scanner's active set), it goes through
//! [`RegistryStore`]: [`MemoryRegistry`] for tests and short-lived tools, [`FileRegistry`] for
//! a single process that must survive restarts.
//!
//! Records hold the planted values (`exact_values`) unless stored
//! [`RegistryRecord::without_values`]: protect the file like a secret.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{HoneytokenError, Result};
use crate::registry::{ActiveSet, RegistryRecord};
use crate::types::PlacementId;

/// Storage of registry records, keyed by `token_id`. Implementations are `Send + Sync` and
/// safe to share between threads.
pub trait RegistryStore: Send + Sync {
    /// Inserts or replaces the record with `record.token_id`.
    fn put(&self, record: RegistryRecord) -> Result<()>;
    /// Inserts or replaces several records.
    fn put_all(&self, records: Vec<RegistryRecord>) -> Result<()> {
        for r in records {
            self.put(r)?;
        }
        Ok(())
    }
    /// The record with `token_id`.
    fn get(&self, token_id: &str) -> Result<Option<RegistryRecord>>;
    /// Removes the record; whether it existed.
    fn remove(&self, token_id: &str) -> Result<bool>;
    /// Every record, ordered by `token_id`.
    fn records(&self) -> Result<Vec<RegistryRecord>>;
    /// Number of records.
    fn len(&self) -> Result<usize> {
        Ok(self.records()?.len())
    }
    /// Whether the store is empty.
    fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    /// Records of placement `placement` of kind `kind`.
    fn by_placement(&self, kind: &str, placement: PlacementId) -> Result<Vec<RegistryRecord>> {
        Ok(self
            .records()?
            .into_iter()
            .filter(|r| r.kind == kind && r.placement == placement)
            .collect())
    }
    /// Removes records whose `expires_at` is at or before `now`; how many were removed.
    fn prune_expired(&self, now: u64) -> Result<usize> {
        let mut n = 0;
        for r in self.records()? {
            if r.expires_at.is_some_and(|e| e <= now) && self.remove(&r.token_id)? {
                n += 1;
            }
        }
        Ok(n)
    }
    /// The active set over the records not expired at `now`.
    fn active_set(&self, now: u64) -> Result<ActiveSet> {
        let live: Vec<RegistryRecord> = self
            .records()?
            .into_iter()
            .filter(|r| r.expires_at.is_none_or(|e| e > now))
            .collect();
        ActiveSet::new(live)
    }
}

fn check_record(r: &RegistryRecord) -> Result<()> {
    if r.token_id.is_empty() || r.token_id.len() > 128 {
        return Err(HoneytokenError::Storage(
            "record token_id must be 1..=128 bytes".into(),
        ));
    }
    Ok(())
}

/// An in-memory store.
#[derive(Debug, Default)]
pub struct MemoryRegistry {
    records: Mutex<BTreeMap<String, RegistryRecord>>,
}

impl MemoryRegistry {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, RegistryRecord>>> {
        self.records
            .lock()
            .map_err(|_| HoneytokenError::Storage("registry lock poisoned".into()))
    }
}

impl RegistryStore for MemoryRegistry {
    fn put(&self, record: RegistryRecord) -> Result<()> {
        check_record(&record)?;
        self.lock()?.insert(record.token_id.clone(), record);
        Ok(())
    }

    fn get(&self, token_id: &str) -> Result<Option<RegistryRecord>> {
        Ok(self.lock()?.get(token_id).cloned())
    }

    fn remove(&self, token_id: &str) -> Result<bool> {
        Ok(self.lock()?.remove(token_id).is_some())
    }

    fn records(&self) -> Result<Vec<RegistryRecord>> {
        Ok(self.lock()?.values().cloned().collect())
    }

    fn len(&self) -> Result<usize> {
        Ok(self.lock()?.len())
    }
}

/// Bounds of a [`FileRegistry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileRegistryLimits {
    /// Largest journal file read at open (bytes).
    pub max_file_bytes: u64,
    /// Longest journal line (bytes).
    pub max_line_bytes: usize,
    /// Most live records.
    pub max_records: usize,
    /// Compact when the journal holds more than `compact_ratio ×` live records (plus 1024).
    pub compact_ratio: usize,
}

impl Default for FileRegistryLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 1 << 30,
            max_line_bytes: 1 << 20,
            max_records: 1_000_000,
            compact_ratio: 2,
        }
    }
}

/// One journal line.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum JournalLine {
    Put { record: RegistryRecord },
    Remove { token_id: String },
}

#[derive(Debug)]
struct FileState {
    records: BTreeMap<String, RegistryRecord>,
    journal_lines: usize,
    file: File,
}

/// A store backed by a JSON-lines journal: every change appends one line (`put` with the
/// record, or `remove` with the id) and is flushed to disk before the call returns; the
/// journal is replayed at open and rewritten (to a temporary file, then renamed over the
/// original) when it grows past [`FileRegistryLimits::compact_ratio`] times the live records.
///
/// A torn last line (a crash mid-append) is ignored at open; any other malformed line is an
/// error. One process should own a file: there is no cross-process locking. On Unix the
/// file is created with mode `0600`.
#[derive(Debug)]
pub struct FileRegistry {
    path: PathBuf,
    limits: FileRegistryLimits,
    state: Mutex<FileState>,
}

fn io_err(path: &Path, what: &str, e: std::io::Error) -> HoneytokenError {
    HoneytokenError::Storage(format!("{what} {}: {e}", path.display()))
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

impl FileRegistry {
    /// Opens (creating if missing) the journal at `path` with default limits.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with(path, FileRegistryLimits::default())
    }

    /// Opens (creating if missing) the journal at `path`.
    pub fn open_with(path: impl Into<PathBuf>, limits: FileRegistryLimits) -> Result<Self> {
        let path = path.into();
        let file = open_append(&path).map_err(|e| io_err(&path, "opening", e))?;
        let len = file
            .metadata()
            .map_err(|e| io_err(&path, "reading metadata of", e))?
            .len();
        if len > limits.max_file_bytes {
            return Err(HoneytokenError::Storage(format!(
                "{} is {len} bytes, above the {}-byte limit",
                path.display(),
                limits.max_file_bytes
            )));
        }
        let (records, journal_lines) = Self::replay(&path, &limits)?;
        let reg = Self {
            path,
            limits,
            state: Mutex::new(FileState {
                records,
                journal_lines,
                file,
            }),
        };
        Ok(reg)
    }

    fn replay(
        path: &Path,
        limits: &FileRegistryLimits,
    ) -> Result<(BTreeMap<String, RegistryRecord>, usize)> {
        let f = File::open(path).map_err(|e| io_err(path, "reading", e))?;
        let mut reader = BufReader::new(f.take(limits.max_file_bytes));
        let mut records = BTreeMap::new();
        let mut lines = 0usize;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = (&mut reader)
                .take(
                    u64::try_from(limits.max_line_bytes)
                        .unwrap_or(u64::MAX)
                        .saturating_add(1),
                )
                .read_until(b'\n', &mut buf)
                .map_err(|e| io_err(path, "reading", e))?;
            if n == 0 {
                break;
            }
            let complete = buf.last() == Some(&b'\n');
            if buf.len() > limits.max_line_bytes {
                return Err(HoneytokenError::Storage(format!(
                    "{}: journal line {} longer than {} bytes",
                    path.display(),
                    lines + 1,
                    limits.max_line_bytes
                )));
            }
            let text = buf.strip_suffix(b"\n").unwrap_or(&buf);
            if text.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice::<JournalLine>(text) {
                Ok(JournalLine::Put { record }) => {
                    check_record(&record)?;
                    records.insert(record.token_id.clone(), record);
                    if records.len() > limits.max_records {
                        return Err(HoneytokenError::Storage(format!(
                            "{}: more than {} records",
                            path.display(),
                            limits.max_records
                        )));
                    }
                }
                Ok(JournalLine::Remove { token_id }) => {
                    records.remove(&token_id);
                }
                Err(_) if !complete => break,
                Err(e) => {
                    return Err(HoneytokenError::Storage(format!(
                        "{}: journal line {}: {e}",
                        path.display(),
                        lines + 1
                    )));
                }
            }
            lines += 1;
        }
        Ok((records, lines))
    }

    /// The journal's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FileState>> {
        self.state
            .lock()
            .map_err(|_| HoneytokenError::Storage("registry lock poisoned".into()))
    }

    fn append(&self, st: &mut FileState, line: &JournalLine) -> Result<()> {
        let mut text = serde_json::to_vec(line)
            .map_err(|e| HoneytokenError::Storage(format!("encoding record: {e}")))?;
        if text.len() > self.limits.max_line_bytes {
            return Err(HoneytokenError::Storage(format!(
                "record encodes to {} bytes, above the {}-byte line limit",
                text.len(),
                self.limits.max_line_bytes
            )));
        }
        text.push(b'\n');
        st.file
            .write_all(&text)
            .and_then(|()| st.file.flush())
            .and_then(|()| st.file.sync_data())
            .map_err(|e| io_err(&self.path, "appending to", e))?;
        st.journal_lines = st.journal_lines.saturating_add(1);
        let threshold = st
            .records
            .len()
            .saturating_mul(self.limits.compact_ratio.max(1))
            .saturating_add(1024);
        if st.journal_lines > threshold {
            self.rewrite(st)?;
        }
        Ok(())
    }

    fn rewrite(&self, st: &mut FileState) -> Result<()> {
        let tmp = self.path.with_extension("compact.tmp");
        {
            let mut o = OpenOptions::new();
            o.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp).map_err(|e| io_err(&tmp, "creating", e))?;
            for r in st.records.values() {
                let mut text = serde_json::to_vec(&JournalLine::Put { record: r.clone() })
                    .map_err(|e| HoneytokenError::Storage(format!("encoding record: {e}")))?;
                text.push(b'\n');
                f.write_all(&text).map_err(|e| io_err(&tmp, "writing", e))?;
            }
            f.sync_all().map_err(|e| io_err(&tmp, "syncing", e))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| io_err(&self.path, "replacing", e))?;
        st.file = open_append(&self.path).map_err(|e| io_err(&self.path, "reopening", e))?;
        st.journal_lines = st.records.len();
        Ok(())
    }

    /// Rewrites the journal with one line per live record.
    pub fn compact(&self) -> Result<()> {
        let mut st = self.lock()?;
        self.rewrite(&mut st)
    }
}

impl RegistryStore for FileRegistry {
    fn put(&self, record: RegistryRecord) -> Result<()> {
        check_record(&record)?;
        let mut st = self.lock()?;
        if !st.records.contains_key(&record.token_id) && st.records.len() >= self.limits.max_records
        {
            return Err(HoneytokenError::Storage(format!(
                "registry full ({} records)",
                self.limits.max_records
            )));
        }
        let id = record.token_id.clone();
        let previous = st.records.insert(id.clone(), record.clone());
        if let Err(e) = self.append(&mut st, &JournalLine::Put { record }) {
            match previous {
                Some(p) => st.records.insert(id, p),
                None => st.records.remove(&id),
            };
            return Err(e);
        }
        Ok(())
    }

    fn get(&self, token_id: &str) -> Result<Option<RegistryRecord>> {
        Ok(self.lock()?.records.get(token_id).cloned())
    }

    fn remove(&self, token_id: &str) -> Result<bool> {
        let mut st = self.lock()?;
        let Some(previous) = st.records.remove(token_id) else {
            return Ok(false);
        };
        let line = JournalLine::Remove {
            token_id: token_id.to_owned(),
        };
        if let Err(e) = self.append(&mut st, &line) {
            st.records.insert(token_id.to_owned(), previous);
            return Err(e);
        }
        Ok(true)
    }

    fn records(&self) -> Result<Vec<RegistryRecord>> {
        Ok(self.lock()?.records.values().cloned().collect())
    }

    fn len(&self) -> Result<usize> {
        Ok(self.lock()?.records.len())
    }
}
