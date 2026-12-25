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
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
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
    /// Largest journal file, both read at open and written (bytes).
    pub max_file_bytes: u64,
    /// Longest journal line, without its newline (bytes).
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
    /// Lines in the journal.
    journal_lines: usize,
    /// Length of the journal.
    bytes: u64,
    /// Journal length, in lines, below which a failed compaction is not tried again.
    retry_compaction_after: usize,
    /// Part of a line may be at the end of the journal: nothing may follow it, so the next
    /// change rewrites the file.
    torn: bool,
    /// The journal, locked like the lock file.
    file: Locked,
}

/// What [`FileRegistry`] found in a journal.
struct Replay {
    records: BTreeMap<String, RegistryRecord>,
    lines: usize,
    /// Bytes up to the end of the last usable line.
    usable: u64,
    /// The last usable line lacks its newline.
    unterminated: bool,
}

/// A store backed by a JSON-lines journal: every change appends one line (`put` with the
/// record, or `remove` with the id) and is flushed to disk before the call returns; the
/// journal is replayed at open and rewritten (to a temporary file, then renamed over the
/// original) when it grows past [`FileRegistryLimits::compact_ratio`] times the live records
/// or would pass [`FileRegistryLimits::max_file_bytes`].
///
/// A torn last line (a crash mid-append) is cut off at open; any other malformed line is an
/// error and the file is left as it is.
///
/// A journal has one owner at a time: `open` takes an exclusive advisory lock on
/// `<journal>.lock` and, on Unix, on the journal itself (so that removing the lock file does
/// not let a second owner in), held until the registry is dropped, and fails while another
/// registry, in this process or another, holds it. A change is refused once the journal or the
/// lock file is no longer the file that was locked. The empty lock file is left in place.
///
/// On Unix both files are created with mode `0600`, and `open` accepts them only as regular
/// files of the process's own user; it takes back any access that others have, and removes a
/// `<journal>.compact.tmp` an interrupted compaction left. It does not wait on a pipe or a
/// device planted in their place.
#[derive(Debug)]
pub struct FileRegistry {
    path: PathBuf,
    /// `path` with symbolic links resolved: what is locked and rewritten.
    journal: PathBuf,
    limits: FileRegistryLimits,
    state: Mutex<FileState>,
    /// Holds `<journal>.lock` while open.
    lock_file: Locked,
}

/// A file this process has locked, or a handle to be locked. Closing alone does not release a
/// lock while a child process, between its fork and its exec, holds a duplicate of the
/// descriptor.
#[derive(Debug)]
struct Locked(File);

impl Drop for Locked {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl Locked {
    /// Takes the exclusive lock on `file`, opened at `path` for the journal at `journal`.
    fn new(file: File, path: &Path, journal: &Path) -> Result<Self> {
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => HoneytokenError::Storage(format!(
                "{} is in use: another registry holds {}",
                journal.display(),
                path.display()
            )),
            TryLockError::Error(e) => io_err(path, "locking", e),
        })?;
        Ok(Self(file))
    }
}

fn io_err(path: &Path, what: &str, e: std::io::Error) -> HoneytokenError {
    HoneytokenError::Storage(format!("{what} {}: {e}", path.display()))
}

/// Options creating files only their owner can read, and never waiting: a pipe or a device
/// in the place of a file opens, or fails, at once.
fn private() -> OpenOptions {
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    o
}

fn open_append(path: &Path) -> Result<File> {
    open_own(private().create(true).append(true).read(true), path)
}

/// Opens one of the registry's files, which must be a regular file and, on Unix, this user's;
/// access that others have to it is taken back.
fn open_own(options: &OpenOptions, path: &Path) -> Result<File> {
    let file = options.open(path).map_err(|e| io_err(path, "opening", e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_err(path, "reading metadata of", e))?;
    if !meta.is_file() {
        return Err(HoneytokenError::Storage(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        check_owner(path, meta.uid(), rustix::process::geteuid().as_raw())?;
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                file = %path.display(),
                mode = format_args!("{mode:o}"),
                "others had access to a registry file; taking it back"
            );
            file.set_permissions(fs::Permissions::from_mode(mode & 0o600))
                .map_err(|e| io_err(path, "restricting", e))?;
        }
    }
    Ok(file)
}

/// Checks the directory that holds the journal at `journal`: whoever can write in it can
/// remove the journal or put another in its place, whatever the mode of the file.
///
/// Refused: a directory of another user than this one and root, and one that everybody can
/// write to without the sticky bit. A directory its group can write to is reported in the
/// log and used (a common `umask` makes them).
#[cfg(unix)]
fn check_directory(journal: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let directory = match journal.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let meta = fs::metadata(directory).map_err(|e| io_err(directory, "reading metadata of", e))?;
    let mode = meta.mode() & 0o7777;
    match directory_fault(meta.uid(), rustix::process::geteuid().as_raw(), mode) {
        Some(DirectoryFault::Refused(why)) => Err(HoneytokenError::Storage(format!(
            "the directory {} of the registry {why} (user {}, mode {mode:o})",
            directory.display(),
            meta.uid()
        ))),
        Some(DirectoryFault::Reported(why)) => {
            tracing::warn!(
                directory = %directory.display(),
                mode = format_args!("{mode:o}"),
                "the directory of the registry {why}"
            );
            Ok(())
        }
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn check_directory(_journal: &Path) -> Result<()> {
    Ok(())
}

/// Checks the directory that a journal at `path` would be created in, before anything is
/// created: an open that is refused leaves nothing behind. A journal that exists is checked
/// where it is, after it was resolved.
fn check_before_creating(path: &Path) -> Result<()> {
    let mut target = path.to_path_buf();
    // A link to a file that is not there yet creates that file where the link points. The
    // system follows at most 40.
    for _ in 0..40 {
        let Ok(link) = fs::read_link(&target) else {
            break;
        };
        let base = target.parent().map(Path::to_path_buf).unwrap_or_default();
        target = base.join(link);
    }
    let directory = target.parent().filter(|d| !d.as_os_str().is_empty());
    // A missing directory is what the open itself reports.
    if target.exists() || directory.is_some_and(|d| !d.is_dir()) {
        return Ok(());
    }
    check_directory(&target)
}

/// What is wrong with a directory of `owner` and `mode` for a process of `user`.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum DirectoryFault {
    Refused(&'static str),
    Reported(&'static str),
}

#[cfg(unix)]
fn directory_fault(owner: u32, user: u32, mode: u32) -> Option<DirectoryFault> {
    const STICKY: u32 = 0o1000;
    if owner != user && owner != 0 {
        return Some(DirectoryFault::Refused("belongs to another user"));
    }
    // With the sticky bit only the owner of a file may remove or rename it.
    if mode & STICKY != 0 {
        return None;
    }
    if mode & 0o002 != 0 {
        return Some(DirectoryFault::Refused("can be written to by anybody"));
    }
    (mode & 0o020 != 0).then_some(DirectoryFault::Reported("can be written to by its group"))
}

#[cfg(unix)]
fn check_owner(path: &Path, owner: u32, user: u32) -> Result<()> {
    if owner == user {
        return Ok(());
    }
    Err(HoneytokenError::Storage(format!(
        "{} belongs to user {owner}, not to the user of this process ({user})",
        path.display()
    )))
}

/// Whether `path` still names the file `file` is open on. Always true where that cannot be
/// asked.
fn same_file(path: &Path, file: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::symlink_metadata(path), file.metadata()) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, file);
        true
    }
}

/// `path` with `suffix` added to its file name.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Cuts `file` back to `len` bytes and moves the descriptor to the new end. Appends go to the
/// end wherever the descriptor is, but macOS holds a write against the file size limit from
/// the descriptor's position: left past the cut, it can refuse a line that fits.
fn cut(mut file: &File, len: u64) -> std::io::Result<()> {
    file.set_len(len)?;
    file.seek(SeekFrom::Start(len))?;
    Ok(())
}

/// Makes a creation or a rename in the directory of `path` durable, as far as the platform
/// allows.
fn sync_directory(path: &Path) {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
            tracing::warn!(directory = %dir.display(), error = %e, "cannot sync the registry directory");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn encode(line: &JournalLine) -> Result<Vec<u8>> {
    let mut text = serde_json::to_vec(line)
        .map_err(|e| HoneytokenError::Storage(format!("encoding record: {e}")))?;
    text.push(b'\n');
    Ok(text)
}

fn length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

impl FileRegistry {
    /// Opens (creating if missing) the journal at `path` with default limits.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with(path, FileRegistryLimits::default())
    }

    /// Opens (creating if missing) the journal at `path`.
    pub fn open_with(path: impl Into<PathBuf>, limits: FileRegistryLimits) -> Result<Self> {
        let path = path.into();
        check_before_creating(&path)?;
        open_append(&path)?;
        let journal = fs::canonicalize(&path).map_err(|e| io_err(&path, "resolving", e))?;
        check_directory(&journal)?;

        let lock_path = sibling(&journal, ".lock");
        let mut options = private();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // A link planted as the lock file would have another file locked and restricted.
            let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW;
            options.custom_flags(flags.bits().cast_signed());
        }
        let lock_file = Locked::new(open_own(&options, &lock_path)?, &lock_path, &path)?;

        // Opened under the lock: the previous owner may just have replaced the file.
        let file = open_append(&journal)?;
        // The journal is locked too: whoever removes the lock file and locks a new one must
        // not get the journal. On other systems a lock would forbid replacing the file.
        #[cfg(unix)]
        let file = Locked::new(file, &journal, &path)?;
        #[cfg(not(unix))]
        let file = Locked(file);
        if !same_file(&journal, &file.0) {
            return Err(HoneytokenError::Storage(format!(
                "{} was replaced while it was being opened",
                path.display()
            )));
        }
        // What an interrupted compaction left holds secrets, under whatever mode it has.
        let tmp = sibling(&journal, ".compact.tmp");
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(file = %tmp.display(), error = %e, "cannot remove a leftover");
            }
            _ => {}
        }
        let len = file
            .0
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
        let replay = Self::replay(&file.0, &journal, &limits)?;

        // What a crash left behind would be glued to the next append.
        let mut bytes = replay.usable;
        if bytes < len {
            tracing::warn!(
                journal = %path.display(),
                dropped = len - bytes,
                "cutting off a torn last line"
            );
            cut(&file.0, bytes)
                .and_then(|()| file.0.sync_all())
                .map_err(|e| io_err(&path, "truncating", e))?;
        }
        if replay.unterminated {
            (&file.0)
                .write_all(b"\n")
                .and_then(|()| file.0.sync_data())
                .map_err(|e| io_err(&path, "appending to", e))?;
            bytes = bytes.saturating_add(1);
        }
        sync_directory(&journal);

        Ok(Self {
            path,
            journal,
            limits,
            state: Mutex::new(FileState {
                records: replay.records,
                journal_lines: replay.lines,
                bytes,
                retry_compaction_after: 0,
                torn: false,
                file,
            }),
            lock_file,
        })
    }

    /// Reads the journal from `file`, which has just been opened at `path`.
    fn replay(file: &File, path: &Path, limits: &FileRegistryLimits) -> Result<Replay> {
        let mut reader = BufReader::new(file.take(limits.max_file_bytes));
        let mut out = Replay {
            records: BTreeMap::new(),
            lines: 0,
            usable: 0,
            unterminated: false,
        };
        let mut number = 0usize;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = (&mut reader)
                .take(length(limits.max_line_bytes).saturating_add(1))
                .read_until(b'\n', &mut buf)
                .map_err(|e| io_err(path, "reading", e))?;
            if n == 0 {
                break;
            }
            number = number.saturating_add(1);
            let complete = buf.last() == Some(&b'\n');
            let text = buf.strip_suffix(b"\n").unwrap_or(&buf);
            if text.len() > limits.max_line_bytes {
                return Err(HoneytokenError::Storage(format!(
                    "{}: journal line {number} longer than {} bytes",
                    path.display(),
                    limits.max_line_bytes
                )));
            }
            if text.iter().all(u8::is_ascii_whitespace) {
                if complete {
                    out.usable = out.usable.saturating_add(length(n));
                }
                continue;
            }
            match serde_json::from_slice::<JournalLine>(text) {
                Ok(JournalLine::Put { record }) => {
                    check_record(&record)?;
                    out.records.insert(record.token_id.clone(), record);
                    if out.records.len() > limits.max_records {
                        return Err(HoneytokenError::Storage(format!(
                            "{}: more than {} records",
                            path.display(),
                            limits.max_records
                        )));
                    }
                }
                Ok(JournalLine::Remove { token_id }) => {
                    out.records.remove(&token_id);
                }
                Err(_) if !complete => break,
                Err(e) => {
                    return Err(HoneytokenError::Storage(format!(
                        "{}: journal line {number}: {e}",
                        path.display()
                    )));
                }
            }
            out.lines = out.lines.saturating_add(1);
            out.usable = out.usable.saturating_add(length(n));
            out.unterminated = !complete;
        }
        Ok(out)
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

    /// Fails once what is on disk is no longer what this registry locked: a change written
    /// there would be lost, or would cross another owner's.
    fn still_ours(&self, journal: &File) -> Result<()> {
        let lock_path = sibling(&self.journal, ".lock");
        for (path, file) in [(&self.journal, journal), (&lock_path, &self.lock_file.0)] {
            if !same_file(path, file) {
                return Err(HoneytokenError::Storage(format!(
                    "{} was removed or replaced while the registry was open; open it again",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Records one change, already applied to `st.records`, on disk. On error the caller takes
    /// the change back, and nothing of it is in the journal, unless removing a partial line
    /// failed too: then the next change rewrites the journal.
    fn append(&self, st: &mut FileState, line: &JournalLine) -> Result<()> {
        self.still_ours(&st.file.0)?;
        if st.torn {
            return self.rewrite(st);
        }
        let text = encode(line)?;
        let line_bytes = text.len().saturating_sub(1);
        if line_bytes > self.limits.max_line_bytes {
            return Err(HoneytokenError::Storage(format!(
                "record encodes to {line_bytes} bytes, above the {}-byte line limit",
                self.limits.max_line_bytes
            )));
        }
        let end = st.bytes.saturating_add(length(text.len()));
        if end > self.limits.max_file_bytes {
            // No room to append: the rewritten journal holds the change, if it fits.
            return self.rewrite(st);
        }
        let mut file = &st.file.0;
        if let Err(e) = file
            .write_all(&text)
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_data())
        {
            // Part of the line may be there; the next one must not follow it.
            if let Err(left) = cut(&st.file.0, st.bytes) {
                tracing::error!(journal = %self.path.display(), error = %left, "cannot remove a partial line");
                st.torn = true;
            }
            return Err(io_err(&self.path, "appending to", e));
        }
        st.bytes = end;
        st.journal_lines = st.journal_lines.saturating_add(1);
        let threshold = st
            .records
            .len()
            .saturating_mul(self.limits.compact_ratio.max(1))
            .saturating_add(1024);
        if st.journal_lines > threshold.max(st.retry_compaction_after) {
            // The change is on disk whatever becomes of the compaction.
            if let Err(e) = self.rewrite(st) {
                tracing::warn!(journal = %self.path.display(), error = %e, "compaction failed");
                st.retry_compaction_after = st.journal_lines.saturating_add(1024);
            }
        }
        Ok(())
    }

    fn rewrite(&self, st: &mut FileState) -> Result<()> {
        self.still_ours(&st.file.0)?;
        let tmp = sibling(&self.journal, ".compact.tmp");
        // A file left by an interrupted compaction may have any mode: start from nothing.
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(io_err(&tmp, "removing", e));
            }
            _ => {}
        }
        let written = self.write_compacted(&tmp, &st.records).and_then(|done| {
            fs::rename(&tmp, &self.journal)
                .map_err(|e| io_err(&self.path, "replacing", e))
                .map(|()| done)
        });
        let (file, bytes) = match written {
            Ok(done) => done,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        sync_directory(&self.journal);
        // The handle follows the file through the rename.
        st.file = file;
        st.bytes = bytes;
        st.journal_lines = st.records.len();
        st.retry_compaction_after = 0;
        st.torn = false;
        Ok(())
    }

    fn write_compacted(
        &self,
        tmp: &Path,
        records: &BTreeMap<String, RegistryRecord>,
    ) -> Result<(Locked, u64)> {
        let f = private()
            .create_new(true)
            .append(true)
            .read(true)
            .open(tmp)
            .map_err(|e| io_err(tmp, "creating", e))?;
        // Locked before it takes the journal's name.
        #[cfg(unix)]
        let f = Locked::new(f, tmp, &self.path)?;
        #[cfg(not(unix))]
        let f = Locked(f);
        let mut writer = &f.0;
        let mut bytes = 0u64;
        for r in records.values() {
            let text = encode(&JournalLine::Put { record: r.clone() })?;
            bytes = bytes.saturating_add(length(text.len()));
            if bytes > self.limits.max_file_bytes {
                return Err(HoneytokenError::Storage(format!(
                    "registry full: {} would pass {} bytes",
                    self.path.display(),
                    self.limits.max_file_bytes
                )));
            }
            writer
                .write_all(&text)
                .map_err(|e| io_err(tmp, "writing", e))?;
        }
        f.0.sync_all().map_err(|e| io_err(tmp, "syncing", e))?;
        Ok((f, bytes))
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::keys::KeyId;
    use crate::types::KindClass;

    fn record(id: &str) -> RegistryRecord {
        RegistryRecord {
            token_id: id.to_owned(),
            kind: "illustrative-kind".to_owned(),
            class: KindClass::Password,
            placement: PlacementId(7),
            key_id: KeyId(1),
            issued_week: 3,
            minted_at: 1_000,
            expires_at: None,
            parts: Vec::new(),
            exact_values: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_is_judged_by_its_owner_and_who_can_write_in_it() {
        use DirectoryFault::{Refused, Reported};
        let fault = |owner, mode| directory_fault(owner, 1000, mode);
        for mode in [0o700, 0o750, 0o755, 0o1777, 0o1770] {
            assert_eq!(fault(1000, mode), None, "{mode:o}");
            assert_eq!(fault(0, mode), None, "{mode:o}");
            assert!(matches!(fault(1001, mode), Some(Refused(_))), "{mode:o}");
        }
        for mode in [0o770, 0o775, 0o2770] {
            assert!(matches!(fault(1000, mode), Some(Reported(_))), "{mode:o}");
            assert!(matches!(fault(0, mode), Some(Reported(_))), "{mode:o}");
        }
        for mode in [0o777, 0o703, 0o2777] {
            assert!(matches!(fault(1000, mode), Some(Refused(_))), "{mode:o}");
            assert!(matches!(fault(0, mode), Some(Refused(_))), "{mode:o}");
        }
    }

    /// A child process holds duplicates of every descriptor between its fork and its exec.
    #[test]
    fn a_duplicate_of_a_locked_descriptor_does_not_outlive_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.jsonl");
        let first = FileRegistry::open(&path).unwrap();
        // The journal handle of a compaction, too.
        first.put(record("a")).unwrap();
        let replaced = first.lock().unwrap().file.0.try_clone().unwrap();
        first.compact().unwrap();
        let held = (
            replaced,
            first.lock_file.0.try_clone().unwrap(),
            first.lock().unwrap().file.0.try_clone().unwrap(),
        );
        drop(first);
        assert_eq!(FileRegistry::open(&path).unwrap().len().unwrap(), 1);
        drop(held);
    }

    #[test]
    fn a_failed_append_whose_undo_fails_too_does_not_glue_the_next_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.jsonl");
        let reg = FileRegistry::open(&path).unwrap();
        reg.put(record("a")).unwrap();
        // What a write that failed half way leaves behind, and a handle that can neither
        // write nor truncate in the place of the failing disk.
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"op\":\"pu")
            .unwrap();
        let broken = Locked(File::open(&path).unwrap());
        let working = std::mem::replace(&mut reg.lock().unwrap().file, broken);
        assert!(reg.put(record("b")).is_err());
        assert_eq!(reg.get("b").unwrap(), None);
        reg.lock().unwrap().file = working;
        // The disk works again.
        reg.put(record("c")).unwrap();
        reg.put(record("d")).unwrap();
        drop(reg);
        let reg = FileRegistry::open(&path).unwrap();
        let ids: Vec<String> = reg
            .records()
            .unwrap()
            .into_iter()
            .map(|r| r.token_id)
            .collect();
        assert_eq!(ids, ["a", "c", "d"]);
    }

    #[test]
    fn a_file_of_another_user_is_refused() {
        let path = Path::new("registry.jsonl");
        assert!(check_owner(path, 1000, 1000).is_ok());
        let e = check_owner(path, 0, 1000).unwrap_err().to_string();
        assert!(e.contains("belongs to user 0"), "{e}");
    }
}
