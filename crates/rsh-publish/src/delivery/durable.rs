//! File-backed [`DeadLetterStore`] and [`DeliveryLog`], for a deployment that must keep dead
//! letters and the audit trail across restarts.
//!
//! * [`FileDeliveryLog`]: JSON lines appended to `{prefix}.jsonl` in a directory, rotated by
//!   size (`{prefix}.1.jsonl` is the most recent rotated file, up to `max_files`).
//! * [`FileDeadLetters`]: a journal of `put` and `take` operations (JSON lines), replayed when
//!   opened and compacted when it grows past `compact_after_bytes` (rewritten to a temporary
//!   file, synced, then renamed over the journal). Live letters are also held in memory,
//!   bounded by `capacity` (the oldest is dropped, and the drop journaled, beyond it).
//!
//! Both are synchronous, as their traits are: each call writes one line (and syncs it when
//! `sync` is on). A write error cannot be returned through the traits; it is logged, counted
//! ([`FileDeliveryLog::write_errors`], [`FileDeadLetters::write_errors`]) and the record kept
//! in memory where there is one. A line that cannot be parsed when a journal is replayed (a
//! write cut by a crash) is skipped and counted. Paths come from operator configuration only.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::{DeadLetter, DeadLetterStore, DeliveryLog, DeliveryRecord};

fn default_prefix() -> String {
    "delivery".to_owned()
}
fn default_max_file() -> u64 {
    64 * 1024 * 1024
}
fn default_max_files() -> usize {
    8
}
fn default_max_line() -> usize {
    16 * 1024 * 1024
}

/// Settings of a [`FileDeliveryLog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileLogConfig {
    /// Directory (created when missing).
    pub dir: PathBuf,
    /// File name prefix (`[A-Za-z0-9_-]`).
    #[serde(default = "default_prefix")]
    pub prefix: String,
    /// Size at which the current file is rotated, bytes.
    #[serde(default = "default_max_file")]
    pub max_file_bytes: u64,
    /// Rotated files kept.
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    /// Sync each record to disk.
    #[serde(default)]
    pub sync: bool,
    /// Longest line read back, bytes.
    #[serde(default = "default_max_line")]
    pub max_line_bytes: usize,
}

impl FileLogConfig {
    /// Defaults in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            prefix: default_prefix(),
            max_file_bytes: default_max_file(),
            max_files: default_max_files(),
            sync: false,
            max_line_bytes: default_max_line(),
        }
    }
}

fn valid_prefix(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.to_owned())
}

fn open_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Calls `f` with every line of `path` up to `max_line` bytes (longer lines are skipped and
/// counted). Returns the number of skipped lines. A missing file has no lines.
fn for_each_line(path: &Path, max_line: usize, mut f: impl FnMut(&[u8])) -> std::io::Result<u64> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut r = BufReader::new(file);
    let mut skipped = 0u64;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_line)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    loop {
        buf.clear();
        let n = (&mut r).take(limit).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() != Some(&b'\n') && u64::try_from(n).unwrap_or(u64::MAX) >= limit {
            // Over-long line: skip to its end.
            skipped = skipped.saturating_add(1);
            let mut sink = Vec::new();
            loop {
                sink.clear();
                let m = (&mut r).take(limit).read_until(b'\n', &mut sink)?;
                if m == 0 || sink.last() == Some(&b'\n') {
                    break;
                }
            }
            continue;
        }
        let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.is_empty() {
            f(line);
        }
    }
    Ok(skipped)
}

fn json_line<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    let s = serde_json::to_string(v).ok()?;
    let mut s = crate::escape::json_line_safe(s);
    s.push('\n');
    Some(s.into_bytes())
}

struct LogFile {
    file: File,
    size: u64,
}

/// A delivery log in rotated JSON-lines files.
pub struct FileDeliveryLog {
    cfg: FileLogConfig,
    current: Mutex<LogFile>,
    written: AtomicU64,
    write_errors: AtomicU64,
}

impl std::fmt::Debug for FileDeliveryLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDeliveryLog")
            .field("dir", &self.cfg.dir)
            .field("prefix", &self.cfg.prefix)
            .field("written", &self.written.load(Ordering::Relaxed))
            .field("write_errors", &self.write_errors.load(Ordering::Relaxed))
            .finish()
    }
}

impl FileDeliveryLog {
    /// Opens (creating the directory and file when missing).
    pub fn open(cfg: FileLogConfig) -> std::io::Result<Self> {
        if !valid_prefix(&cfg.prefix) {
            return Err(invalid("prefix must match [A-Za-z0-9_-]{1,64}"));
        }
        if cfg.max_file_bytes == 0 {
            return Err(invalid("max_file_bytes must be positive"));
        }
        std::fs::create_dir_all(&cfg.dir)?;
        let path = Self::path_of(&cfg, 0);
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            current: Mutex::new(LogFile { file, size }),
            cfg,
            written: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        })
    }

    fn path_of(cfg: &FileLogConfig, n: usize) -> PathBuf {
        if n == 0 {
            cfg.dir.join(format!("{}.jsonl", cfg.prefix))
        } else {
            cfg.dir.join(format!("{}.{n}.jsonl", cfg.prefix))
        }
    }

    /// The current file.
    pub fn path(&self) -> PathBuf {
        Self::path_of(&self.cfg, 0)
    }

    /// Records written since opening.
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Records that could not be written.
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    fn rotate(&self, cur: &mut LogFile) -> std::io::Result<()> {
        cur.file.flush()?;
        if self.cfg.max_files == 0 {
            // No history kept: start the current file again.
            let path = Self::path_of(&self.cfg, 0);
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            *cur = LogFile { file: f, size: 0 };
            return Ok(());
        }
        let oldest = Self::path_of(&self.cfg, self.cfg.max_files);
        if oldest.exists() {
            std::fs::remove_file(&oldest)?;
        }
        for n in (1..self.cfg.max_files).rev() {
            let from = Self::path_of(&self.cfg, n);
            if from.exists() {
                std::fs::rename(&from, Self::path_of(&self.cfg, n.saturating_add(1)))?;
            }
        }
        std::fs::rename(Self::path_of(&self.cfg, 0), Self::path_of(&self.cfg, 1))?;
        let file = open_append(&Self::path_of(&self.cfg, 0))?;
        *cur = LogFile { file, size: 0 };
        Ok(())
    }

    fn write(&self, line: &[u8]) -> std::io::Result<()> {
        let mut cur = self.current.lock();
        let len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if cur.size > 0 && cur.size.saturating_add(len) > self.cfg.max_file_bytes {
            self.rotate(&mut cur)?;
        }
        cur.file.write_all(line)?;
        if self.cfg.sync {
            cur.file.sync_data()?;
        }
        cur.size = cur.size.saturating_add(len);
        Ok(())
    }

    /// Reads back at most `max` records, oldest first (rotated files, then the current one).
    /// Unparsable lines are skipped.
    pub fn read_records(&self, max: usize) -> std::io::Result<Vec<DeliveryRecord>> {
        {
            let mut cur = self.current.lock();
            cur.file.flush()?;
        }
        let mut out: std::collections::VecDeque<DeliveryRecord> = std::collections::VecDeque::new();
        for n in (0..=self.cfg.max_files).rev() {
            let path = Self::path_of(&self.cfg, n);
            for_each_line(&path, self.cfg.max_line_bytes, |line| {
                if let Ok(r) = serde_json::from_slice::<DeliveryRecord>(line) {
                    if out.len() >= max.max(1) {
                        out.pop_front();
                    }
                    out.push_back(r);
                }
            })?;
        }
        Ok(out.into_iter().take(max).collect())
    }
}

impl DeliveryLog for FileDeliveryLog {
    fn record(&self, record: DeliveryRecord) {
        let Some(line) = json_line(&record) else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match self.write(&line) {
            Ok(()) => {
                self.written.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e.kind(), "delivery log write failed");
            }
        }
    }
}

fn default_capacity() -> usize {
    100_000
}
fn default_compact() -> u64 {
    64 * 1024 * 1024
}
fn default_journal() -> String {
    "dead-letters".to_owned()
}

/// Settings of a [`FileDeadLetters`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDeadLetterConfig {
    /// Directory (created when missing).
    pub dir: PathBuf,
    /// Journal name (`{name}.journal`, `[A-Za-z0-9_-]`).
    #[serde(default = "default_journal")]
    pub name: String,
    /// Most letters kept (the oldest is dropped beyond).
    #[serde(default = "default_capacity")]
    pub capacity: usize,
    /// Journal size from which it is compacted, bytes.
    #[serde(default = "default_compact")]
    pub compact_after_bytes: u64,
    /// Sync each operation to disk.
    #[serde(default)]
    pub sync: bool,
    /// Longest journal line read, bytes.
    #[serde(default = "default_max_line")]
    pub max_line_bytes: usize,
}

impl FileDeadLetterConfig {
    /// Defaults in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            name: default_journal(),
            capacity: default_capacity(),
            compact_after_bytes: default_compact(),
            sync: false,
            max_line_bytes: default_max_line(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum JournalOp {
    Put { seq: u64, letter: Box<DeadLetter> },
    Take { seqs: Vec<u64> },
}

struct Journal {
    file: File,
    size: u64,
    next_seq: u64,
    live: BTreeMap<u64, DeadLetter>,
}

/// A durable dead-letter store: a journal on disk, replayed when opened.
pub struct FileDeadLetters {
    cfg: FileDeadLetterConfig,
    inner: Mutex<Journal>,
    dropped: AtomicU64,
    corrupt: AtomicU64,
    write_errors: AtomicU64,
}

impl std::fmt::Debug for FileDeadLetters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDeadLetters")
            .field("dir", &self.cfg.dir)
            .field("name", &self.cfg.name)
            .field("len", &self.inner.lock().live.len())
            .finish()
    }
}

impl FileDeadLetters {
    /// Opens the journal (creating it when missing) and replays it.
    pub fn open(cfg: FileDeadLetterConfig) -> std::io::Result<Self> {
        if !valid_prefix(&cfg.name) {
            return Err(invalid("name must match [A-Za-z0-9_-]{1,64}"));
        }
        std::fs::create_dir_all(&cfg.dir)?;
        let path = Self::journal_path(&cfg);
        let mut live: BTreeMap<u64, DeadLetter> = BTreeMap::new();
        let mut next_seq = 1u64;
        let mut corrupt = 0u64;
        let skipped = for_each_line(
            &path,
            cfg.max_line_bytes,
            |line| match serde_json::from_slice::<JournalOp>(line) {
                Ok(JournalOp::Put { seq, letter }) => {
                    next_seq = next_seq.max(seq.saturating_add(1));
                    live.insert(seq, *letter);
                }
                Ok(JournalOp::Take { seqs }) => {
                    for s in seqs {
                        live.remove(&s);
                    }
                }
                Err(_) => corrupt = corrupt.saturating_add(1),
            },
        )?;
        corrupt = corrupt.saturating_add(skipped);
        let mut dropped = 0u64;
        while live.len() > cfg.capacity.max(1) {
            if live.pop_first().is_none() {
                break;
            }
            dropped = dropped.saturating_add(1);
        }
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        let store = Self {
            inner: Mutex::new(Journal {
                file,
                size,
                next_seq,
                live,
            }),
            cfg,
            dropped: AtomicU64::new(dropped),
            corrupt: AtomicU64::new(corrupt),
            write_errors: AtomicU64::new(0),
        };
        // Start from a compact journal: replay cost stays proportional to what is live.
        {
            let mut j = store.inner.lock();
            if dropped > 0 || corrupt > 0 || j.size > store.cfg.compact_after_bytes {
                store.compact(&mut j)?;
            }
        }
        Ok(store)
    }

    fn journal_path(cfg: &FileDeadLetterConfig) -> PathBuf {
        cfg.dir.join(format!("{}.journal", cfg.name))
    }

    /// The journal file.
    pub fn path(&self) -> PathBuf {
        Self::journal_path(&self.cfg)
    }

    /// Letters dropped because the store was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Journal lines skipped on replay (unparsable or too long).
    pub fn corrupt_lines(&self) -> u64 {
        self.corrupt.load(Ordering::Relaxed)
    }

    /// Operations that could not be written.
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// A copy of the stored letters, oldest first.
    pub fn snapshot(&self) -> Vec<DeadLetter> {
        self.inner.lock().live.values().cloned().collect()
    }

    /// Rewrites the journal with the live letters only.
    pub fn compact_now(&self) -> std::io::Result<()> {
        let mut j = self.inner.lock();
        self.compact(&mut j)
    }

    fn compact(&self, j: &mut Journal) -> std::io::Result<()> {
        let path = self.path();
        let tmp = self.cfg.dir.join(format!("{}.journal.tmp", self.cfg.name));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            for (seq, letter) in &j.live {
                let op = JournalOp::Put {
                    seq: *seq,
                    letter: Box::new(letter.clone()),
                };
                if let Some(line) = json_line(&op) {
                    f.write_all(&line)?;
                }
            }
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        if let Ok(d) = File::open(&self.cfg.dir) {
            // Directory sync makes the rename durable where the platform supports it.
            let _ = d.sync_all();
        }
        let file = open_append(&path)?;
        j.size = file.metadata()?.len();
        j.file = file;
        Ok(())
    }

    fn append(&self, j: &mut Journal, op: &JournalOp) {
        let Some(line) = json_line(op) else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let res = j.file.write_all(&line).and_then(|()| {
            if self.cfg.sync {
                j.file.sync_data()
            } else {
                Ok(())
            }
        });
        match res {
            Ok(()) => {
                j.size = j
                    .size
                    .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
            }
            Err(e) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e.kind(), "dead-letter journal write failed");
            }
        }
        if j.size > self.cfg.compact_after_bytes
            && let Err(e) = self.compact(j)
        {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e.kind(), "dead-letter journal compaction failed");
        }
    }
}

impl DeadLetterStore for FileDeadLetters {
    fn put(&self, letter: DeadLetter) {
        let mut j = self.inner.lock();
        let mut evicted = Vec::new();
        while j.live.len() >= self.cfg.capacity.max(1) {
            let Some((seq, _)) = j.live.pop_first() else {
                break;
            };
            evicted.push(seq);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        if !evicted.is_empty() {
            self.append(&mut j, &JournalOp::Take { seqs: evicted });
        }
        let seq = j.next_seq;
        j.next_seq = j.next_seq.saturating_add(1);
        let op = JournalOp::Put {
            seq,
            letter: Box::new(letter.clone()),
        };
        self.append(&mut j, &op);
        j.live.insert(seq, letter);
    }

    fn take(&self, destination: Option<&str>) -> Vec<DeadLetter> {
        let mut j = self.inner.lock();
        let seqs: Vec<u64> = j
            .live
            .iter()
            .filter(|(_, d)| destination.is_none_or(|n| d.destination == n))
            .map(|(s, _)| *s)
            .collect();
        if seqs.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(seqs.len());
        for s in &seqs {
            if let Some(d) = j.live.remove(s) {
                out.push(d);
            }
        }
        // Journaled in chunks so one line stays small.
        for chunk in seqs.chunks(10_000) {
            self.append(
                &mut j,
                &JournalOp::Take {
                    seqs: chunk.to_vec(),
                },
            );
        }
        out
    }

    fn len(&self) -> usize {
        self.inner.lock().live.len()
    }
}
