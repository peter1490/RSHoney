//! Append-only, segmented, checksummed journal with a persisted read cursor.
//!
//! Synchronous; the spooling publisher drives it from blocking tasks.
//!
//! Directory layout:
//!
//! ```text
//! LOCK                      advisory lock held while the journal is open
//! 00000000000000000001.seg  segments, oldest first (see codec for the format)
//! cursor                    position of the next record to forward (atomically replaced)
//! ```
//!
//! Crash safety: an append is a single write of a whole record at the end of the active
//! segment. On open every segment is scanned; the active segment is truncated to its valid
//! prefix (a torn final record is cut off), earlier segments are read up to their first bad
//! record. The cursor file is replaced atomically (write, fsync, rename). If it is lost or
//! lags, records are forwarded again; the idempotency key makes that harmless.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use super::codec::{
    self, RECORD_HEADER_LEN, RecordRead, SEGMENT_HEADER_LEN, SpoolRecord, StopReason,
};
use crate::error::BusError;

/// When appended data and the cursor are flushed to stable storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsyncPolicy {
    /// After every batch of appends and every cursor update. Survives power loss.
    Always,
    /// At most once per interval, in milliseconds. A crash of the host can lose the last
    /// interval; a crash of the process alone loses nothing.
    IntervalMs(u64),
    /// Never; the operating system decides.
    Never,
}

impl Default for FsyncPolicy {
    fn default() -> Self {
        FsyncPolicy::IntervalMs(1_000)
    }
}

/// What happens when an append would exceed the spool's size bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Delete the oldest segment, counting its unforwarded records as dropped (default).
    #[default]
    DropOldest,
    /// Refuse the append. Messages stay in the memory queue; when it is full too, callers
    /// are told so.
    RejectNew,
}

/// Spool configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolConfig {
    /// Directory of the journal; created if missing. One journal per directory.
    pub dir: PathBuf,
    /// Bound on the bytes the journal may occupy on disk.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    /// Size at which a segment is closed and a new one started.
    #[serde(default = "default_segment_bytes")]
    pub segment_bytes: u64,
    /// Largest record body accepted, in bytes.
    #[serde(default = "default_max_record")]
    pub max_record_bytes: u32,
    /// Records older than this are dropped instead of replayed, in seconds (0 = never).
    /// Keep it below the stream's deduplication window if replays must stay exactly-once.
    #[serde(default = "default_max_age")]
    pub max_age_secs: u64,
    /// Flush policy.
    #[serde(default)]
    pub fsync: FsyncPolicy,
    /// Overflow policy.
    #[serde(default)]
    pub on_full: OverflowPolicy,
}

fn default_max_bytes() -> u64 {
    256 * 1024 * 1024
}
fn default_segment_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_max_record() -> u32 {
    1024 * 1024 + 64 * 1024
}
fn default_max_age() -> u64 {
    86_400
}

impl SpoolConfig {
    /// Defaults for `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_bytes: default_max_bytes(),
            segment_bytes: default_segment_bytes(),
            max_record_bytes: default_max_record(),
            max_age_secs: default_max_age(),
            fsync: FsyncPolicy::default(),
            on_full: OverflowPolicy::default(),
        }
    }

    /// Largest encoded record (header and body).
    pub fn max_record_total(&self) -> u64 {
        u64::from(self.max_record_bytes).saturating_add(RECORD_HEADER_LEN as u64)
    }

    /// Checks that a maximum-size record fits in a segment and that at least two segments
    /// fit in the size bound.
    pub fn validate(&self) -> Result<(), BusError> {
        let min_segment = self
            .max_record_total()
            .saturating_add(SEGMENT_HEADER_LEN as u64);
        if self.segment_bytes < min_segment {
            return Err(BusError::InvalidConfig(format!(
                "spool segment_bytes must be at least {min_segment}"
            )));
        }
        if self.max_bytes < self.segment_bytes.saturating_mul(2) {
            return Err(BusError::InvalidConfig(
                "spool max_bytes must be at least twice segment_bytes".into(),
            ));
        }
        Ok(())
    }
}

/// A position in the journal: the record at `offset` in segment `segment`, which is the
/// `index`-th record of that segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// Segment number.
    pub segment: u64,
    /// Byte offset in the segment.
    pub offset: u64,
    /// Ordinal of the record in the segment.
    pub index: u64,
}

impl Position {
    fn start(segment: u64) -> Self {
        Self {
            segment,
            offset: SEGMENT_HEADER_LEN as u64,
            index: 0,
        }
    }
}

struct Segment {
    index: u64,
    /// Bytes on disk.
    disk_bytes: u64,
    /// End of the readable prefix.
    valid_len: u64,
    /// Records in the readable prefix.
    records: u64,
    /// Newest `enqueued_unix_ms` in the segment.
    newest_ms: u64,
}

/// What [`Journal::open`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Records waiting to be forwarded.
    pub pending_records: u64,
    /// Bytes cut off the active segment (a torn final record).
    pub truncated_bytes: u64,
    /// Segments with unreadable data before their end.
    pub corrupt_segments: u64,
}

/// Records dropped by an operation, by reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drops {
    /// Dropped because the spool was full.
    pub oldest: u64,
    /// Dropped because they were too old.
    pub expired: u64,
    /// Lost to corruption.
    pub corrupt: u64,
}

/// Result of an append.
#[derive(Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    /// Appended; `dropped` older records were discarded to make room.
    Appended {
        /// Records discarded.
        dropped: u64,
    },
    /// Refused: the spool is full and the policy is [`OverflowPolicy::RejectNew`].
    Full,
}

/// The journal.
pub struct Journal {
    cfg: SpoolConfig,
    env: Arc<dyn Env>,
    segments: VecDeque<Segment>,
    writer: Option<File>,
    /// The active segment is not appendable (read-time corruption); roll before appending.
    sealed: bool,
    cursor: Position,
    next_index: u64,
    last_sync: Duration,
    dirty: bool,
    corrupt_pending: u64,
    _lock: File,
}

fn seg_path(dir: &Path, index: u64) -> PathBuf {
    dir.join(format!("{index:020}.seg"))
}

fn sync_dir(dir: &Path) {
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        tracing::warn!(error = %e, "rsh-bus spool: directory fsync failed");
    }
}

const CURSOR_MAGIC: &[u8; 8] = b"RSHCURS1";

fn encode_cursor(p: Position) -> [u8; 36] {
    let mut out = [0u8; 36];
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(CURSOR_MAGIC);
    body.extend_from_slice(&p.segment.to_le_bytes());
    body.extend_from_slice(&p.offset.to_le_bytes());
    body.extend_from_slice(&p.index.to_le_bytes());
    let crc = crc32fast::hash(&body);
    body.extend_from_slice(&crc.to_le_bytes());
    for (o, b) in out.iter_mut().zip(body) {
        *o = b;
    }
    out
}

fn decode_cursor(buf: &[u8]) -> Option<Position> {
    if buf.len() != 36 || buf.get(..8)? != CURSOR_MAGIC {
        return None;
    }
    let u64_at = |i: usize| {
        buf.get(i..i.checked_add(8)?)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_le_bytes)
    };
    let crc = buf
        .get(32..36)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)?;
    if crc32fast::hash(buf.get(..32)?) != crc {
        return None;
    }
    Some(Position {
        segment: u64_at(8)?,
        offset: u64_at(16)?,
        index: u64_at(24)?,
    })
}

impl Journal {
    /// Opens (or creates) the journal in `cfg.dir` and recovers it.
    pub fn open(cfg: SpoolConfig, env: Arc<dyn Env>) -> Result<(Self, RecoveryReport), BusError> {
        cfg.validate()?;
        fs::create_dir_all(&cfg.dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.dir.join("LOCK"))?;
        if lock.try_lock().is_err() {
            return Err(BusError::Spool(format!(
                "spool directory {} is in use",
                cfg.dir.display()
            )));
        }
        let mut indices: Vec<u64> = Vec::new();
        for entry in fs::read_dir(&cfg.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(stem) = name.strip_suffix(".seg")
                && stem.len() == 20
                && let Ok(i) = stem.parse::<u64>()
            {
                indices.push(i);
            }
        }
        indices.sort_unstable();
        let max_body = cfg.max_record_bytes as usize;
        let mut report = RecoveryReport::default();
        let mut segments = VecDeque::new();
        let last = indices.last().copied();
        for &index in &indices {
            let path = seg_path(&cfg.dir, index);
            let mut buf = Vec::new();
            File::open(&path)?.read_to_end(&mut buf)?;
            let parsed = codec::parse_segment(&buf, max_body);
            let disk = buf.len() as u64;
            let is_last = Some(index) == last;
            if parsed.stop != StopReason::Clean {
                if is_last && parsed.stop.is_torn_tail() {
                    report.truncated_bytes = disk.saturating_sub(parsed.valid_len);
                } else if is_last {
                    report.truncated_bytes = disk.saturating_sub(parsed.valid_len);
                    report.corrupt_segments = report.corrupt_segments.saturating_add(1);
                } else {
                    report.corrupt_segments = report.corrupt_segments.saturating_add(1);
                }
            }
            if parsed.valid_len < SEGMENT_HEADER_LEN as u64 {
                // Not even a header: remove it.
                drop(buf);
                fs::remove_file(&path)?;
                continue;
            }
            let mut disk_bytes = disk;
            if is_last && parsed.valid_len < disk {
                let f = OpenOptions::new().write(true).open(&path)?;
                f.set_len(parsed.valid_len)?;
                f.sync_all()?;
                disk_bytes = parsed.valid_len;
            }
            segments.push_back(Segment {
                index,
                disk_bytes,
                valid_len: parsed.valid_len,
                records: parsed.records.len() as u64,
                newest_ms: parsed
                    .records
                    .iter()
                    .map(|r| r.record.enqueued_unix_ms)
                    .max()
                    .unwrap_or(0),
            });
        }
        let next_index = last.map_or(1, |l| l.saturating_add(1));
        let stored = fs::read(cfg.dir.join("cursor"))
            .ok()
            .and_then(|b| decode_cursor(&b));
        let now = env.monotonic();
        let mut j = Self {
            cfg,
            env,
            segments,
            writer: None,
            sealed: true,
            cursor: Position::start(next_index),
            next_index,
            last_sync: now,
            dirty: false,
            corrupt_pending: 0,
            _lock: lock,
        };
        j.cursor = j.resolve_cursor(stored);
        // Segments wholly before the cursor were consumed before a crash.
        while j
            .segments
            .front()
            .is_some_and(|s| s.index < j.cursor.segment)
        {
            if let Some(s) = j.segments.pop_front() {
                let _ = fs::remove_file(seg_path(&j.cfg.dir, s.index));
            }
        }
        // Reopen the last segment for appending if it is clean.
        if let Some(lastseg) = j.segments.back() {
            let clean = lastseg.valid_len == lastseg.disk_bytes;
            if clean && lastseg.disk_bytes < j.cfg.segment_bytes {
                let f = OpenOptions::new()
                    .append(true)
                    .open(seg_path(&j.cfg.dir, lastseg.index))?;
                j.writer = Some(f);
                j.sealed = false;
            }
        }
        report.pending_records = j.pending_records();
        Ok((j, report))
    }

    fn resolve_cursor(&self, stored: Option<Position>) -> Position {
        let first = match self.segments.front() {
            Some(s) => s,
            None => return stored.unwrap_or(Position::start(self.next_index)),
        };
        let Some(p) = stored else {
            return Position::start(first.index);
        };
        if p.segment < first.index {
            return Position::start(first.index);
        }
        match self.segments.iter().find(|s| s.index == p.segment) {
            Some(s) if p.offset <= s.valid_len && p.index <= s.records => {
                // Check the offset is a record boundary.
                if self.is_boundary(s, p) {
                    p
                } else {
                    Position::start(s.index)
                }
            }
            Some(s) => Position::start(s.index),
            None => {
                // Points past the segments we have: everything before is consumed.
                match self.segments.iter().find(|s| s.index > p.segment) {
                    Some(s) => Position::start(s.index),
                    None => Position::start(self.next_index),
                }
            }
        }
    }

    fn is_boundary(&self, s: &Segment, p: Position) -> bool {
        let Ok(buf) = fs::read(seg_path(&self.cfg.dir, s.index)) else {
            return false;
        };
        let parsed = codec::parse_segment(&buf, self.cfg.max_record_bytes as usize);
        if p.index == 0 {
            return p.offset == SEGMENT_HEADER_LEN as u64;
        }
        let Some(prev) = usize::try_from(p.index)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| parsed.records.get(i))
        else {
            return false;
        };
        prev.offset.saturating_add(prev.len) == p.offset
    }

    /// The configuration.
    pub fn config(&self) -> &SpoolConfig {
        &self.cfg
    }

    /// Records not yet forwarded.
    pub fn pending_records(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| {
                if s.index < self.cursor.segment {
                    0
                } else if s.index == self.cursor.segment {
                    s.records.saturating_sub(self.cursor.index)
                } else {
                    s.records
                }
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Bytes on disk.
    pub fn disk_bytes(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.disk_bytes)
            .fold(0u64, u64::saturating_add)
    }

    /// Number of segment files.
    pub fn segment_count(&self) -> u64 {
        self.segments.len() as u64
    }

    /// The read cursor.
    pub fn cursor(&self) -> Position {
        self.cursor
    }

    fn unread_in(&self, s: &Segment) -> u64 {
        if s.index < self.cursor.segment {
            0
        } else if s.index == self.cursor.segment {
            s.records.saturating_sub(self.cursor.index)
        } else {
            s.records
        }
    }

    fn drop_front_segment(&mut self) -> Result<u64, BusError> {
        let is_active = self.segments.len() == 1;
        if is_active {
            self.writer = None;
            self.sealed = true;
        }
        let Some(seg) = self.segments.pop_front() else {
            return Ok(0);
        };
        let lost = self.unread_in(&seg);
        fs::remove_file(seg_path(&self.cfg.dir, seg.index))?;
        if self.cursor.segment <= seg.index {
            self.cursor = match self.segments.front() {
                Some(n) => Position::start(n.index),
                None => Position::start(self.next_index),
            };
            self.write_cursor(false)?;
        }
        Ok(lost)
    }

    fn roll(&mut self) -> Result<(), BusError> {
        if let Some(w) = self.writer.take()
            && self.cfg.fsync != FsyncPolicy::Never
        {
            w.sync_data()?;
        }
        let index = self.next_index;
        self.next_index = index.saturating_add(1);
        let path = seg_path(&self.cfg.dir, index);
        let mut f = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)?;
        f.write_all(&codec::segment_header())?;
        if self.cfg.fsync == FsyncPolicy::Always {
            f.sync_data()?;
            sync_dir(&self.cfg.dir);
        }
        self.segments.push_back(Segment {
            index,
            disk_bytes: SEGMENT_HEADER_LEN as u64,
            valid_len: SEGMENT_HEADER_LEN as u64,
            records: 0,
            newest_ms: 0,
        });
        self.writer = Some(f);
        self.sealed = false;
        Ok(())
    }

    /// Appends one record. Does not flush; call [`Journal::sync_if_due`] after a batch.
    pub fn append(&mut self, rec: &SpoolRecord) -> Result<AppendOutcome, BusError> {
        let bytes = codec::encode_record(rec)?;
        let len = bytes.len() as u64;
        if len > self.cfg.max_record_total() {
            return Err(BusError::TooLarge {
                size: bytes.len(),
                limit: self.cfg.max_record_bytes as usize,
            });
        }
        let needs_roll = self.sealed
            || self.writer.is_none()
            || self
                .segments
                .back()
                .is_none_or(|s| s.disk_bytes.saturating_add(len) > self.cfg.segment_bytes);
        // Conservatively reserve room for a segment header: dropping the active segment
        // forces a roll.
        let extra = len.saturating_add(SEGMENT_HEADER_LEN as u64);
        let mut dropped = 0u64;
        while self.disk_bytes().saturating_add(extra) > self.cfg.max_bytes {
            if self.cfg.on_full == OverflowPolicy::RejectNew || self.segments.is_empty() {
                return Ok(AppendOutcome::Full);
            }
            dropped = dropped.saturating_add(self.drop_front_segment()?);
        }
        if needs_roll || self.writer.is_none() {
            self.roll()?;
        }
        let Some(w) = self.writer.as_mut() else {
            return Err(BusError::Spool("no active segment".into()));
        };
        if let Err(e) = w.write_all(&bytes) {
            // Undo a partial write so later records stay readable.
            let restored = self
                .segments
                .back()
                .map(|s| s.disk_bytes)
                .and_then(|old| w.set_len(old).ok());
            if restored.is_none() {
                self.sealed = true;
            }
            return Err(BusError::Io(e));
        }
        if let Some(s) = self.segments.back_mut() {
            s.disk_bytes = s.disk_bytes.saturating_add(len);
            s.valid_len = s.valid_len.saturating_add(len);
            s.records = s.records.saturating_add(1);
            s.newest_ms = s.newest_ms.max(rec.enqueued_unix_ms);
        }
        self.dirty = true;
        Ok(AppendOutcome::Appended { dropped })
    }

    /// Flushes appended data according to the policy (`force` flushes unless the policy is
    /// [`FsyncPolicy::Never`]).
    pub fn sync_if_due(&mut self, force: bool) -> Result<(), BusError> {
        if !self.dirty {
            return Ok(());
        }
        let now = self.env.monotonic();
        let due = match self.cfg.fsync {
            FsyncPolicy::Always => true,
            FsyncPolicy::IntervalMs(ms) => {
                force || now.saturating_sub(self.last_sync) >= Duration::from_millis(ms)
            }
            FsyncPolicy::Never => false,
        };
        if due {
            if let Some(w) = &self.writer {
                w.sync_data()?;
            }
            self.last_sync = now;
            self.dirty = false;
        }
        Ok(())
    }

    /// Reads up to `max_records` records (and roughly `max_bytes` bytes) from the cursor,
    /// without moving it. Each record comes with the position just after it, to pass to
    /// [`Journal::commit`].
    pub fn read_batch(
        &mut self,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Vec<(Position, SpoolRecord)>, BusError> {
        let mut out = Vec::new();
        let mut cur = self.cursor;
        let mut total = 0usize;
        let max_body = self.cfg.max_record_bytes as usize;
        let chunk_target = max_bytes.max(max_body.saturating_add(RECORD_HEADER_LEN));
        while out.len() < max_records && total < max_bytes {
            let Some(pos) = self.segments.iter().position(|s| s.index >= cur.segment) else {
                break;
            };
            let Some(seg) = self.segments.get(pos) else {
                break;
            };
            if seg.index > cur.segment {
                cur = Position::start(seg.index);
            }
            if cur.offset >= seg.valid_len {
                match self.segments.get(pos.saturating_add(1)) {
                    Some(next) => {
                        cur = Position::start(next.index);
                        continue;
                    }
                    None => break,
                }
            }
            let remaining = seg.valid_len.saturating_sub(cur.offset);
            let want = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(chunk_target);
            let mut buf = vec![0u8; want];
            {
                let mut f = File::open(seg_path(&self.cfg.dir, seg.index))?;
                f.seek(SeekFrom::Start(cur.offset))?;
                f.read_exact(&mut buf)?;
            }
            let whole_rest = want as u64 == remaining;
            let mut off = 0usize;
            let mut corrupt = false;
            while out.len() < max_records && total < max_bytes {
                match codec::read_record(buf.get(off..).unwrap_or_default(), max_body) {
                    RecordRead::Record(rec, len) => {
                        off = off.saturating_add(len);
                        total = total.saturating_add(len);
                        cur.offset = cur.offset.saturating_add(len as u64);
                        cur.index = cur.index.saturating_add(1);
                        out.push((cur, rec));
                    }
                    RecordRead::Stop(StopReason::Clean) => break,
                    RecordRead::Stop(StopReason::Truncated) if !whole_rest && off > 0 => break,
                    RecordRead::Stop(_) => {
                        corrupt = true;
                        break;
                    }
                }
            }
            if corrupt {
                // Damage found after recovery: cut the segment here.
                if let Some(s) = self.segments.get_mut(pos) {
                    let lost = s.records.saturating_sub(cur.index);
                    self.corrupt_pending = self.corrupt_pending.saturating_add(lost);
                    s.records = cur.index;
                    s.valid_len = cur.offset;
                    if pos.saturating_add(1) == self.segments.len() {
                        self.sealed = true;
                        self.writer = None;
                    }
                }
            }
        }
        Ok(out)
    }

    /// Moves the cursor to `pos` (a position returned by [`Journal::read_batch`]), deletes
    /// fully forwarded segments and persists the cursor.
    pub fn commit(&mut self, pos: Position) -> Result<(), BusError> {
        if pos <= self.cursor {
            return Ok(());
        }
        self.cursor = pos;
        // Delete segments entirely before the cursor, and the cursor's own segment when it
        // is finished and not the active one.
        while let Some(front) = self.segments.front() {
            let finished = front.index < self.cursor.segment
                || (front.index == self.cursor.segment
                    && self.cursor.offset >= front.valid_len
                    && self.segments.len() > 1);
            if !finished {
                break;
            }
            if let Some(s) = self.segments.pop_front() {
                fs::remove_file(seg_path(&self.cfg.dir, s.index))?;
                if self.cursor.segment == s.index
                    && let Some(n) = self.segments.front()
                {
                    self.cursor = Position::start(n.index);
                }
            }
        }
        // Everything forwarded: start afresh to reclaim the active segment.
        if self.pending_records() == 0
            && let Some(last) = self.segments.back()
            && last.disk_bytes > SEGMENT_HEADER_LEN as u64
        {
            self.writer = None;
            self.sealed = true;
            while let Some(s) = self.segments.pop_front() {
                fs::remove_file(seg_path(&self.cfg.dir, s.index))?;
            }
            self.cursor = Position::start(self.next_index);
        }
        self.write_cursor(false)
    }

    /// Drops whole segments whose newest record is older than the age bound. Returns the
    /// number of unforwarded records dropped.
    pub fn drop_expired_segments(&mut self, now_unix_ms: u64) -> Result<u64, BusError> {
        if self.cfg.max_age_secs == 0 {
            return Ok(0);
        }
        let max_age_ms = self.cfg.max_age_secs.saturating_mul(1000);
        let mut dropped = 0u64;
        while let Some(front) = self.segments.front() {
            let expired =
                front.records > 0 && now_unix_ms.saturating_sub(front.newest_ms) > max_age_ms;
            if !expired {
                break;
            }
            dropped = dropped.saturating_add(self.drop_front_segment()?);
        }
        Ok(dropped)
    }

    /// Records lost to corruption found while reading, since the last call.
    pub fn take_corrupt_drops(&mut self) -> u64 {
        std::mem::take(&mut self.corrupt_pending)
    }

    fn write_cursor(&mut self, force_sync: bool) -> Result<(), BusError> {
        let sync = force_sync || self.cfg.fsync == FsyncPolicy::Always;
        let tmp = self.cfg.dir.join("cursor.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&encode_cursor(self.cursor))?;
            if sync {
                f.sync_data()?;
            }
        }
        fs::rename(&tmp, self.cfg.dir.join("cursor"))?;
        if sync {
            sync_dir(&self.cfg.dir);
        }
        Ok(())
    }

    /// Flushes data and the cursor regardless of the interval (not with
    /// [`FsyncPolicy::Never`]).
    pub fn flush(&mut self) -> Result<(), BusError> {
        self.sync_if_due(true)?;
        let sync = self.cfg.fsync != FsyncPolicy::Never;
        self.write_cursor(sync)
    }

    /// Current wall-clock time in Unix milliseconds, from the environment.
    pub fn now_unix_ms(&self) -> u64 {
        self.env
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_codec() {
        let p = Position {
            segment: 7,
            offset: 1234,
            index: 9,
        };
        assert_eq!(decode_cursor(&encode_cursor(p)), Some(p));
        let mut b = encode_cursor(p);
        b[10] ^= 1;
        assert_eq!(decode_cursor(&b), None);
        assert_eq!(decode_cursor(b"short"), None);
    }
}
