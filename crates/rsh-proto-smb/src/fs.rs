//! The virtual filesystem behind a disk share.
//!
//! The engine never touches the host filesystem: every directory listing, metadata query, read
//! and write goes through [`SmbFilesystem`], supplied by the caller. [`MemFs`] is an in-memory
//! implementation for tests and simple decoys.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

/// `FILE_ATTRIBUTE_READONLY`.
pub const ATTR_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_HIDDEN`.
pub const ATTR_HIDDEN: u32 = 0x0000_0002;
/// `FILE_ATTRIBUTE_SYSTEM`.
pub const ATTR_SYSTEM: u32 = 0x0000_0004;
/// `FILE_ATTRIBUTE_DIRECTORY`.
pub const ATTR_DIRECTORY: u32 = 0x0000_0010;
/// `FILE_ATTRIBUTE_ARCHIVE`.
pub const ATTR_ARCHIVE: u32 = 0x0000_0020;
/// `FILE_ATTRIBUTE_NORMAL`.
pub const ATTR_NORMAL: u32 = 0x0000_0080;

/// A path inside a share: case-preserving components, no separators, no `.` or `..`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SmbPath(Vec<String>);

impl SmbPath {
    /// The root of the share.
    pub fn root() -> Self {
        Self(Vec::new())
    }

    /// Builds a path from components that the engine has already validated.
    pub fn from_components(components: Vec<String>) -> Self {
        Self(components)
    }

    /// Parses `a\b\c` or `a/b/c` (test and builder convenience; the engine validates network
    /// paths itself). Empty components are dropped.
    pub fn parse(s: &str) -> Self {
        Self(
            s.split(['\\', '/'])
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect(),
        )
    }

    pub fn components(&self) -> &[String] {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The last component, or an empty string for the root.
    pub fn name(&self) -> &str {
        self.0.last().map(String::as_str).unwrap_or("")
    }

    /// The parent path; the root is its own parent.
    pub fn parent(&self) -> SmbPath {
        let mut v = self.0.clone();
        v.pop();
        SmbPath(v)
    }

    /// `self\name`.
    pub fn join(&self, name: &str) -> SmbPath {
        let mut v = self.0.clone();
        v.push(name.to_owned());
        SmbPath(v)
    }
}

impl fmt::Display for SmbPath {
    /// Backslash-separated, with a leading backslash (`\` for the root).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("\\");
        }
        for c in &self.0 {
            write!(f, "\\{c}")?;
        }
        Ok(())
    }
}

/// Metadata of a file or directory. Times are FILETIME values (100 ns since 1601).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Name of the entry as listed (last path component, case preserved).
    pub name: String,
    pub is_directory: bool,
    /// `EndOfFile`.
    pub size: u64,
    pub allocation_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    /// `FILE_ATTRIBUTE_*` bits.
    pub attributes: u32,
    /// Stable file index (`IndexNumber`, `FileId` of listings).
    pub file_id: u64,
    /// 8.3 name, when the volume generates one.
    pub short_name: Option<String>,
    pub ea_size: u32,
    /// Self-relative security descriptor; `None` uses the share default.
    pub security_descriptor: Option<Vec<u8>>,
}

/// Why the engine opens an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenIntent {
    /// `DesiredAccess` after generic mapping.
    pub access: u32,
    pub directory_required: bool,
    pub non_directory_required: bool,
}

/// `FileBasicInformation` set by a client: each `Some` replaces the stored value, `None` keeps
/// it. The engine has already applied the protocol rules (0 and -1 mean "unchanged"; attribute
/// bits limited to the settable set, `FILE_ATTRIBUTE_DIRECTORY` kept on directories,
/// `FILE_ATTRIBUTE_NORMAL` alone on a file with no other attribute).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicInfo {
    pub creation_time: Option<u64>,
    pub last_access_time: Option<u64>,
    pub last_write_time: Option<u64>,
    pub change_time: Option<u64>,
    pub attributes: Option<u32>,
}

/// Filesystem failure, mapped to an NT status through the persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FsError {
    #[error("object not found")]
    NotFound,
    #[error("path not found")]
    PathNotFound,
    #[error("not a directory")]
    NotADirectory,
    #[error("is a directory")]
    IsADirectory,
    #[error("already exists")]
    AlreadyExists,
    #[error("directory not empty")]
    NotEmpty,
    #[error("access denied")]
    AccessDenied,
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("size limit reached")]
    NoSpace,
    #[error("filesystem error: {0}")]
    Other(String),
}

/// Names one open of a connection, so that a filesystem can keep state for it (a handle of its
/// own) instead of finding it again by path. Never reused, and unique among the opens of the
/// connection's caching scope (of the connection, without one).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct OpenId(pub u64);

/// A named alternate data stream of a file or directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamInfo {
    /// The stream's name alone (no `:` and no `:$DATA`).
    pub name: String,
    pub size: u64,
    pub allocation_size: u64,
}

/// A virtual filesystem behind one disk share. All paths are relative to the share root.
///
/// Lookups are case-insensitive and case-preserving, as on NTFS. Write operations are optional:
/// their default implementations return [`FsError::ReadOnly`].
pub trait SmbFilesystem: Send + Sync + 'static {
    /// Metadata of `path`.
    fn stat<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<FileMeta, FsError>>;

    /// Opens `path`; the default is [`stat`](Self::stat). Lets an implementation refuse or log.
    fn open<'a>(
        &'a self,
        path: &'a SmbPath,
        intent: OpenIntent,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let _ = intent;
        self.stat(path)
    }

    /// Entries of the directory `path` (without `.` and `..`), at most `limit` of them.
    fn list<'a>(
        &'a self,
        path: &'a SmbPath,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<FileMeta>, FsError>>;

    /// Up to `len` bytes of `path` from `offset`; empty at or past the end.
    fn read<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>>;

    /// Whether the write operations below are implemented.
    fn writable(&self) -> bool {
        false
    }

    /// Creates a file or directory; `now` is the FILETIME to stamp.
    fn create<'a>(
        &'a self,
        path: &'a SmbPath,
        directory: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let _ = (path, directory, now);
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// Writes `data` at `offset`; returns the number of bytes written.
    fn write<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        data: &'a [u8],
        now: u64,
    ) -> BoxFuture<'a, Result<u32, FsError>> {
        let _ = (path, offset, data, now);
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// Sets the end of file.
    fn set_len<'a>(
        &'a self,
        path: &'a SmbPath,
        len: u64,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = (path, len, now);
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// Deletes a file or an empty directory.
    fn delete<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// Renames `from` to `to`.
    fn rename<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = (from, to, replace);
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// [`delete`](Self::delete) at FILETIME `now`, for filesystems that stamp the parent
    /// directory. The default ignores `now`.
    fn delete_at<'a>(&'a self, path: &'a SmbPath, now: u64) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = now;
        self.delete(path)
    }

    /// [`rename`](Self::rename) at FILETIME `now`, for filesystems that stamp the parent
    /// directories. The default ignores `now`.
    fn rename_at<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = now;
        self.rename(from, to, replace)
    }

    /// Stores times and attributes set through `FileBasicInformation` (only called on a
    /// writable share). `now` is the FILETIME of the change. The default accepts the change
    /// without storing it.
    fn set_basic<'a>(
        &'a self,
        path: &'a SmbPath,
        info: BasicInfo,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = (path, info, now);
        Box::pin(async { Ok(()) })
    }

    // Alternate data streams.

    /// Whether the filesystem keeps named alternate data streams. When true, the engine passes
    /// a `CREATE` of a name with a stream to the other methods as a path whose last component
    /// is `file:stream` (never `:$DATA`), and asks [`streams`](Self::streams) for the list.
    /// When false (the default) such names are refused and only the unnamed stream is listed.
    fn has_streams(&self) -> bool {
        false
    }

    /// The named streams of the file or directory `path`, which names no stream.
    fn streams<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<Vec<StreamInfo>, FsError>> {
        let _ = path;
        Box::pin(async { Ok(Vec::new()) })
    }

    // Operations on an open. The engine calls these, not the path forms above, when it acts
    // for an open; each default does what the path form does and ignores the id.

    /// [`open`](Self::open) for the `CREATE` that makes `open`. Every call is followed, sooner
    /// or later, by exactly one [`close`](Self::close) of the same id, whether the `CREATE`
    /// succeeds or not.
    fn open_as<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        intent: OpenIntent,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let _ = open;
        self.open(path, intent)
    }

    /// [`create`](Self::create) for the `CREATE` that makes `open`.
    fn create_as<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        directory: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let _ = open;
        self.create(path, directory, now)
    }

    /// [`stat`](Self::stat) of an open.
    fn stat_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let _ = open;
        self.stat(path)
    }

    /// [`list`](Self::list) of an open directory.
    fn list_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<FileMeta>, FsError>> {
        let _ = open;
        self.list(path, limit)
    }

    /// [`read`](Self::read) of an open.
    fn read_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        let _ = open;
        self.read(path, offset, len)
    }

    /// [`write`](Self::write) to an open.
    fn write_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        offset: u64,
        data: &'a [u8],
        now: u64,
    ) -> BoxFuture<'a, Result<u32, FsError>> {
        let _ = open;
        self.write(path, offset, data, now)
    }

    /// [`set_len`](Self::set_len) of an open.
    fn set_len_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        len: u64,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = open;
        self.set_len(path, len, now)
    }

    /// [`set_basic`](Self::set_basic) through an open.
    fn set_basic_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        info: BasicInfo,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = open;
        self.set_basic(path, info, now)
    }

    /// [`rename_at`](Self::rename_at) through an open.
    fn rename_open<'a>(
        &'a self,
        open: OpenId,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = open;
        self.rename_at(from, to, replace, now)
    }

    /// [`delete_at`](Self::delete_at) when an open that asked for deletion closes.
    fn delete_open<'a>(
        &'a self,
        open: OpenId,
        path: &'a SmbPath,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = open;
        self.delete_at(path, now)
    }

    // Hard links.

    /// Whether the filesystem can give a file a second name. When false (the default) the
    /// engine refuses `FileLinkInformation`.
    fn has_hard_links(&self) -> bool {
        false
    }

    /// Gives the file `from` the further name `to` at FILETIME `now`, taking the place of a
    /// file there when `replace`. Both names then stand for one file: its content, attributes,
    /// times and `IndexNumber`.
    fn hard_link<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let _ = (from, to, replace, now);
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// The number of names of the file `path` names.
    fn link_count<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<u32, FsError>> {
        let _ = path;
        Box::pin(async { Ok(1) })
    }

    /// `open` is over: the `CREATE` failed, the open was closed (after its `FileClose` event),
    /// or the connection ended. Must not block.
    fn close(&self, open: OpenId) {
        let _ = open;
    }
}

/// Timestamps for [`MemFs`] builders, FILETIME values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileTimes {
    pub created: u64,
    pub accessed: u64,
    pub written: u64,
    pub changed: u64,
}

impl FileTimes {
    /// All four times equal to `t`.
    pub fn all(t: u64) -> Self {
        Self {
            created: t,
            accessed: t,
            written: t,
            changed: t,
        }
    }
}

/// The file or directory behind a name. The names of a hard-linked file share one.
#[derive(Debug)]
struct Inode {
    /// Everything but the name, which belongs to the [`MemNode`].
    meta: FileMeta,
    content: Vec<u8>,
    /// Named data streams by folded name: (name, content).
    streams: BTreeMap<String, (String, Vec<u8>)>,
}

#[derive(Debug)]
struct MemNode {
    name: String,
    inode: Arc<RwLock<Inode>>,
    children: BTreeMap<String, MemNode>,
    /// Creation order, for [`MemFs::with_insertion_order`].
    seq: u64,
}

impl MemNode {
    fn new(meta: FileMeta, content: Vec<u8>, seq: u64) -> Self {
        Self {
            name: meta.name.clone(),
            inode: Arc::new(RwLock::new(Inode {
                meta,
                content,
                streams: BTreeMap::new(),
            })),
            children: BTreeMap::new(),
            seq,
        }
    }

    /// The metadata as seen through this name.
    fn meta(&self) -> FileMeta {
        let mut m = self.inode.read().meta.clone();
        m.name = self.name.clone();
        m
    }

    fn is_directory(&self) -> bool {
        self.inode.read().meta.is_directory
    }
}

/// A client makes directories as deep as names may be long: a tree is not dropped by
/// recursion.
impl Drop for MemNode {
    fn drop(&mut self) {
        let mut below: Vec<MemNode> = std::mem::take(&mut self.children).into_values().collect();
        while let Some(mut node) = below.pop() {
            below.extend(std::mem::take(&mut node.children).into_values());
        }
    }
}

/// In-memory [`SmbFilesystem`]. Writes, when enabled, change the in-memory tree only.
pub struct MemFs {
    root: RwLock<MemNode>,
    writable: bool,
    next_id: AtomicU64,
    cluster: u64,
    max_file_size: u64,
    insertion_order: bool,
    next_seq: AtomicU64,
    streams: bool,
}

impl fmt::Debug for MemFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemFs")
            .field("writable", &self.writable)
            .finish_non_exhaustive()
    }
}

fn key(name: &str) -> String {
    name.to_uppercase()
}

/// Whether `path` names something inside `dir`, whatever the case of the names.
pub(crate) fn is_below(path: &SmbPath, dir: &SmbPath) -> bool {
    path.components().len() > dir.components().len()
        && dir
            .components()
            .iter()
            .zip(path.components())
            .all(|(a, b)| key(a) == key(b))
}

fn round_up(size: u64, cluster: u64) -> u64 {
    if cluster == 0 {
        return size;
    }
    size.div_ceil(cluster).saturating_mul(cluster)
}

impl MemFs {
    /// An empty, read-only filesystem whose root directory has `root_times`.
    /// Allocation sizes are rounded to 4096-byte clusters; file ids start at `first_file_id`.
    pub fn new(root_times: FileTimes, first_file_id: u64) -> Self {
        let meta = FileMeta {
            name: String::new(),
            is_directory: true,
            size: 0,
            allocation_size: 0,
            creation_time: root_times.created,
            last_access_time: root_times.accessed,
            last_write_time: root_times.written,
            change_time: root_times.changed,
            attributes: ATTR_DIRECTORY,
            file_id: first_file_id,
            short_name: None,
            ea_size: 0,
            security_descriptor: None,
        };
        Self {
            root: RwLock::new(MemNode::new(meta, Vec::new(), 0)),
            writable: false,
            next_id: AtomicU64::new(first_file_id.saturating_add(1)),
            cluster: 4096,
            max_file_size: 64 * 1024 * 1024,
            insertion_order: false,
            next_seq: AtomicU64::new(1),
            streams: false,
        }
    }

    /// Lists directories in the order entries were added or created instead of by name (a
    /// server that returns its disk's directory order; add entries in the order it listed them).
    pub fn with_insertion_order(mut self) -> Self {
        self.insertion_order = true;
        self
    }

    fn seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Enables writes (into memory), with `max_file_size` bytes per file.
    pub fn with_writes(mut self, max_file_size: u64) -> Self {
        self.writable = true;
        self.max_file_size = max_file_size;
        self
    }

    /// Keeps named alternate data streams (`file:stream`), at most `max_file_size` bytes each.
    pub fn with_streams(mut self) -> Self {
        self.streams = true;
        self
    }

    /// The file and the folded stream name `path` names, when streams are kept.
    fn split(&self, path: &SmbPath) -> (SmbPath, Option<String>) {
        match path.name().split_once(':') {
            Some((file, stream)) if self.streams => {
                (path.parent().join(file), Some(stream.to_owned()))
            }
            _ => (path.clone(), None),
        }
    }

    /// The metadata of a stream of `node` with `size` bytes.
    fn stream_meta(&self, meta: &FileMeta, size: u64) -> FileMeta {
        let mut m = meta.clone();
        m.is_directory = false;
        m.attributes &= !ATTR_DIRECTORY;
        if m.attributes == 0 {
            m.attributes = ATTR_NORMAL;
        }
        m.size = size;
        m.allocation_size = round_up(size, self.cluster);
        m
    }

    /// Changes the content of the file or stream `path` names and stamps the file.
    fn change(
        &self,
        path: &SmbPath,
        now: Option<u64>,
        f: impl FnOnce(&mut Vec<u8>) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        let (file, stream) = self.split(path);
        let mut root = self.root.write();
        let node = Self::find_mut(&mut root, &file)?;
        let inode = &mut *node.inode.write();
        match stream {
            Some(s) => f(&mut inode.streams.get_mut(&key(&s)).ok_or(FsError::NotFound)?.1)?,
            None if inode.meta.is_directory => return Err(FsError::IsADirectory),
            None => {
                f(&mut inode.content)?;
                inode.meta.size = inode.content.len() as u64;
                inode.meta.allocation_size = round_up(inode.meta.size, self.cluster);
            }
        }
        if let Some(now) = now {
            Self::touch(&mut inode.meta, now);
        }
        Ok(())
    }

    /// Creates the stream `name` of the file `file`, and the file first when it is missing.
    fn create_stream(&self, file: &SmbPath, name: &str, now: u64) -> Result<FileMeta, FsError> {
        let missing = matches!(Self::find(&self.root.read(), file), Err(FsError::NotFound));
        if missing {
            self.create_node(file, false, now)?;
        }
        let mut root = self.root.write();
        let node = Self::find_mut(&mut root, file)?;
        let mut inode = node.inode.write();
        if inode.streams.contains_key(&key(name)) {
            return Err(FsError::AlreadyExists);
        }
        inode
            .streams
            .insert(key(name), (name.to_owned(), Vec::new()));
        inode.meta.change_time = now;
        let mut meta = inode.meta.clone();
        meta.name = node.name.clone();
        Ok(self.stream_meta(&meta, 0))
    }

    fn create_node(&self, path: &SmbPath, directory: bool, now: u64) -> Result<FileMeta, FsError> {
        let Some((name, _)) = path.components().split_last() else {
            return Err(FsError::AlreadyExists);
        };
        let meta = self.new_meta(name, directory, 0, FileTimes::all(now));
        let mut root = self.root.write();
        let parent = Self::find_mut(&mut root, &path.parent()).map_err(|e| match e {
            FsError::NotFound => FsError::PathNotFound,
            e => e,
        })?;
        if !parent.is_directory() {
            return Err(FsError::PathNotFound);
        }
        if parent.children.contains_key(&key(name)) {
            return Err(FsError::AlreadyExists);
        }
        Self::touch_dir(&mut parent.inode.write().meta, now);
        let seq = self.seq();
        parent
            .children
            .insert(key(name), MemNode::new(meta.clone(), Vec::new(), seq));
        Ok(meta)
    }

    /// Sets the cluster size used for allocation sizes.
    pub fn with_cluster_size(mut self, cluster: u64) -> Self {
        self.cluster = cluster;
        self
    }

    fn new_meta(&self, name: &str, directory: bool, size: u64, times: FileTimes) -> FileMeta {
        FileMeta {
            name: name.to_owned(),
            is_directory: directory,
            size,
            allocation_size: if directory {
                0
            } else {
                round_up(size, self.cluster)
            },
            creation_time: times.created,
            last_access_time: times.accessed,
            last_write_time: times.written,
            change_time: times.changed,
            attributes: if directory {
                ATTR_DIRECTORY
            } else {
                ATTR_ARCHIVE
            },
            file_id: self.next_id.fetch_add(1, Ordering::Relaxed),
            short_name: None,
            ea_size: 0,
            security_descriptor: None,
        }
    }

    /// Adds a directory (and missing parents) at `path` (`a\b` or `a/b`).
    pub fn add_dir(&self, path: &str, times: FileTimes) -> Result<(), FsError> {
        self.add_dir_with(path, times, |_| {})
    }

    /// Like [`add_dir`](Self::add_dir), letting `edit` adjust the metadata of the directory
    /// that `path` names, when it did not exist.
    pub fn add_dir_with(
        &self,
        path: &str,
        times: FileTimes,
        edit: impl FnOnce(&mut FileMeta),
    ) -> Result<(), FsError> {
        let p = SmbPath::parse(path);
        let mut edit = Some(edit);
        let last = p.components().len();
        let mut root = self.root.write();
        let mut node = &mut *root;
        for (at, c) in p.components().iter().enumerate() {
            if !node.is_directory() {
                return Err(FsError::NotADirectory);
            }
            let mut meta = self.new_meta(c, true, 0, times);
            if at + 1 == last
                && let Some(edit) = edit.take()
            {
                edit(&mut meta);
            }
            let seq = self.seq();
            node = node
                .children
                .entry(key(c))
                .or_insert_with(|| MemNode::new(meta, Vec::new(), seq));
        }
        Ok(())
    }

    /// Adds or replaces a file at `path`, creating missing parent directories with `times`.
    pub fn add_file(
        &self,
        path: &str,
        content: impl Into<Vec<u8>>,
        times: FileTimes,
    ) -> Result<(), FsError> {
        self.add_file_with(path, content, times, |_| {})
    }

    /// Like [`add_file`](Self::add_file), letting `edit` adjust the generated metadata
    /// (attributes, short name, security descriptor…).
    pub fn add_file_with(
        &self,
        path: &str,
        content: impl Into<Vec<u8>>,
        times: FileTimes,
        edit: impl FnOnce(&mut FileMeta),
    ) -> Result<(), FsError> {
        let p = SmbPath::parse(path);
        let Some((name, parents)) = p.components().split_last() else {
            return Err(FsError::IsADirectory);
        };
        let content = content.into();
        let mut meta = self.new_meta(name, false, content.len() as u64, times);
        edit(&mut meta);
        let mut root = self.root.write();
        let mut node = &mut *root;
        for c in parents {
            let dmeta = self.new_meta(c, true, 0, times);
            let seq = self.seq();
            node = node
                .children
                .entry(key(c))
                .or_insert_with(|| MemNode::new(dmeta, Vec::new(), seq));
            if !node.is_directory() {
                return Err(FsError::NotADirectory);
            }
        }
        let seq = self.seq();
        node.children
            .insert(key(name), MemNode::new(meta, content, seq));
        Ok(())
    }

    /// Content of the file at `path`, for assertions in tests.
    pub fn content(&self, path: &str) -> Option<Vec<u8>> {
        let p = SmbPath::parse(path);
        let root = self.root.read();
        let node = Self::find(&root, &p).ok()?;
        let inode = node.inode.read();
        (!inode.meta.is_directory).then(|| inode.content.clone())
    }

    fn find<'n>(root: &'n MemNode, path: &SmbPath) -> Result<&'n MemNode, FsError> {
        let mut node = root;
        let n = path.components().len();
        for (i, c) in path.components().iter().enumerate() {
            if !node.is_directory() {
                return Err(FsError::PathNotFound);
            }
            node = match node.children.get(&key(c)) {
                Some(child) => child,
                None if i + 1 == n => return Err(FsError::NotFound),
                None => return Err(FsError::PathNotFound),
            };
        }
        Ok(node)
    }

    fn find_mut<'n>(root: &'n mut MemNode, path: &SmbPath) -> Result<&'n mut MemNode, FsError> {
        let mut node = root;
        let n = path.components().len();
        for (i, c) in path.components().iter().enumerate() {
            if !node.is_directory() {
                return Err(FsError::PathNotFound);
            }
            node = match node.children.get_mut(&key(c)) {
                Some(child) => child,
                None if i + 1 == n => return Err(FsError::NotFound),
                None => return Err(FsError::PathNotFound),
            };
        }
        Ok(node)
    }

    fn touch(meta: &mut FileMeta, now: u64) {
        meta.last_write_time = now;
        meta.change_time = now;
        meta.last_access_time = now;
    }

    /// A directory whose entries changed: write and change times move, access time does not.
    fn touch_dir(meta: &mut FileMeta, now: u64) {
        meta.last_write_time = now;
        meta.change_time = now;
    }

    fn delete_inner(&self, path: &SmbPath, now: Option<u64>) -> Result<(), FsError> {
        if !self.writable {
            return Err(FsError::ReadOnly);
        }
        if let (file, Some(stream)) = self.split(path) {
            let mut root = self.root.write();
            let node = Self::find_mut(&mut root, &file)?;
            let mut inode = node.inode.write();
            inode
                .streams
                .remove(&key(&stream))
                .ok_or(FsError::NotFound)?;
            if let Some(now) = now {
                inode.meta.change_time = now;
            }
            return Ok(());
        }
        let Some((name, _)) = path.components().split_last() else {
            return Err(FsError::AccessDenied);
        };
        let mut root = self.root.write();
        let parent = Self::find_mut(&mut root, &path.parent())?;
        match parent.children.get(&key(name)) {
            None => Err(FsError::NotFound),
            Some(n) if n.is_directory() && !n.children.is_empty() => Err(FsError::NotEmpty),
            Some(_) => {
                parent.children.remove(&key(name));
                if let Some(now) = now {
                    Self::touch_dir(&mut parent.inode.write().meta, now);
                }
                Ok(())
            }
        }
    }

    fn rename_inner(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        now: Option<u64>,
    ) -> Result<(), FsError> {
        if !self.writable {
            return Err(FsError::ReadOnly);
        }
        match (self.split(from), self.split(to)) {
            ((_, None), (_, None)) => {}
            // A stream renamed within its file.
            ((file, Some(old)), (to_file, Some(new))) if file == to_file => {
                let mut root = self.root.write();
                let node = Self::find_mut(&mut root, &file)?;
                let mut inode = node.inode.write();
                if key(&old) != key(&new) && inode.streams.contains_key(&key(&new)) && !replace {
                    return Err(FsError::AlreadyExists);
                }
                let (_, content) = inode.streams.remove(&key(&old)).ok_or(FsError::NotFound)?;
                inode.streams.insert(key(&new), (new, content));
                if let Some(now) = now {
                    inode.meta.change_time = now;
                }
                return Ok(());
            }
            _ => return Err(FsError::AccessDenied),
        }
        let (Some((from_name, _)), Some((to_name, _))) =
            (from.components().split_last(), to.components().split_last())
        else {
            return Err(FsError::AccessDenied);
        };
        let mut root = self.root.write();
        // Everything that can refuse the move is looked at before anything is taken out of
        // the tree: a node removed and not put back is lost, with all it holds.
        if is_below(to, from) {
            return Err(if Self::find(&root, from)?.is_directory() {
                FsError::AccessDenied
            } else {
                FsError::PathNotFound
            });
        }
        if !Self::find(&root, &to.parent()).is_ok_and(MemNode::is_directory) {
            return Err(FsError::PathNotFound);
        }
        // The target may be the file itself: its own name, or the same name in another case.
        let same = from.components().len() == to.components().len()
            && from
                .components()
                .iter()
                .zip(to.components())
                .all(|(a, b)| key(a) == key(b));
        if same && from == to {
            return Self::find(&root, from).map(|_| ());
        }
        if !same && let Ok(there) = Self::find(&root, to) {
            if !replace {
                return Err(FsError::AlreadyExists);
            }
            // A directory is not replaced, nor is a file replaced by one.
            if there.is_directory() || Self::find(&root, from)?.is_directory() {
                return Err(FsError::AccessDenied);
            }
        }
        let parent = Self::find_mut(&mut root, &from.parent())?;
        let mut node = parent
            .children
            .remove(&key(from_name))
            .ok_or(FsError::NotFound)?;
        if let Some(now) = now {
            Self::touch_dir(&mut parent.inode.write().meta, now);
            node.inode.write().meta.change_time = now;
        }
        node.name = to_name.clone();
        let dest = Self::find_mut(&mut root, &to.parent())?;
        if let Some(now) = now {
            Self::touch_dir(&mut dest.inode.write().meta, now);
        }
        dest.children.insert(key(to_name), node);
        Ok(())
    }

    fn link_inner(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        now: u64,
    ) -> Result<(), FsError> {
        if !self.writable {
            return Err(FsError::ReadOnly);
        }
        if self.split(from).1.is_some() || self.split(to).1.is_some() {
            return Err(FsError::AccessDenied);
        }
        let Some((name, _)) = to.components().split_last() else {
            return Err(FsError::AlreadyExists);
        };
        let mut root = self.root.write();
        let inode = {
            let node = Self::find(&root, from)?;
            if node.is_directory() {
                return Err(FsError::IsADirectory);
            }
            node.inode.clone()
        };
        let parent = Self::find_mut(&mut root, &to.parent()).map_err(|e| match e {
            FsError::NotFound => FsError::PathNotFound,
            e => e,
        })?;
        if !parent.is_directory() {
            return Err(FsError::PathNotFound);
        }
        if let Some(there) = parent.children.get(&key(name)) {
            if !replace {
                return Err(FsError::AlreadyExists);
            }
            if there.is_directory() {
                return Err(FsError::IsADirectory);
            }
        }
        Self::touch_dir(&mut parent.inode.write().meta, now);
        inode.write().meta.change_time = now;
        let seq = self.seq();
        parent.children.insert(
            key(name),
            MemNode {
                name: name.clone(),
                inode,
                children: BTreeMap::new(),
                seq,
            },
        );
        Ok(())
    }
}

impl SmbFilesystem for MemFs {
    fn stat<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let (file, stream) = self.split(path);
        let r = Self::find(&self.root.read(), &file).and_then(|n| match &stream {
            None => Ok(n.meta()),
            Some(s) => {
                let size = n
                    .inode
                    .read()
                    .streams
                    .get(&key(s))
                    .ok_or(FsError::NotFound)?
                    .1
                    .len();
                Ok(self.stream_meta(&n.meta(), size as u64))
            }
        });
        Box::pin(async move { r })
    }

    fn list<'a>(
        &'a self,
        path: &'a SmbPath,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<FileMeta>, FsError>> {
        let r = Self::find(&self.root.read(), path).and_then(|n| {
            if n.is_directory() && self.split(path).1.is_none() {
                let mut nodes: Vec<&MemNode> = n.children.values().collect();
                if self.insertion_order {
                    nodes.sort_by_key(|c| c.seq);
                }
                Ok(nodes.into_iter().take(limit).map(MemNode::meta).collect())
            } else {
                Err(FsError::NotADirectory)
            }
        });
        Box::pin(async move { r })
    }

    fn read<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        let (file, stream) = self.split(path);
        let r = Self::find(&self.root.read(), &file).and_then(|n| {
            let inode = n.inode.read();
            let content = match &stream {
                Some(s) => &inode.streams.get(&key(s)).ok_or(FsError::NotFound)?.1,
                None if inode.meta.is_directory => return Err(FsError::IsADirectory),
                None => &inode.content,
            };
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let Some(tail) = content.get(start..) else {
                return Ok(Bytes::new());
            };
            let take = tail.len().min(len as usize);
            Ok(Bytes::copy_from_slice(tail.get(..take).unwrap_or(&[])))
        });
        Box::pin(async move { r })
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn create<'a>(
        &'a self,
        path: &'a SmbPath,
        directory: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        let r = match self.split(path) {
            _ if !self.writable => Err(FsError::ReadOnly),
            (_, Some(_)) if directory => Err(FsError::NotADirectory),
            (file, Some(stream)) => self.create_stream(&file, &stream, now),
            (file, None) => self.create_node(&file, directory, now),
        };
        Box::pin(async move { r })
    }

    fn write<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        data: &'a [u8],
        now: u64,
    ) -> BoxFuture<'a, Result<u32, FsError>> {
        let r = (|| {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            // A write of nothing succeeds wherever it points and leaves the file as it is.
            if data.is_empty() {
                return self.change(path, None, |_| Ok(())).map(|()| 0);
            }
            let end = offset
                .checked_add(data.len() as u64)
                .filter(|e| *e <= self.max_file_size)
                .ok_or(FsError::NoSpace)?;
            let start = usize::try_from(offset).map_err(|_| FsError::NoSpace)?;
            let end = usize::try_from(end).map_err(|_| FsError::NoSpace)?;
            self.change(path, Some(now), |content| {
                if content.len() < end {
                    content.resize(end, 0);
                }
                if let Some(dst) = content.get_mut(start..end) {
                    dst.copy_from_slice(data);
                }
                Ok(())
            })?;
            u32::try_from(data.len()).map_err(|_| FsError::NoSpace)
        })();
        Box::pin(async move { r })
    }

    fn set_len<'a>(
        &'a self,
        path: &'a SmbPath,
        len: u64,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let r = (|| {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if len > self.max_file_size {
                return Err(FsError::NoSpace);
            }
            let l = usize::try_from(len).map_err(|_| FsError::NoSpace)?;
            self.change(path, Some(now), |content| {
                content.resize(l, 0);
                Ok(())
            })
        })();
        Box::pin(async move { r })
    }

    fn has_streams(&self) -> bool {
        self.streams
    }

    fn streams<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<Vec<StreamInfo>, FsError>> {
        let r = Self::find(&self.root.read(), path).map(|n| {
            n.inode
                .read()
                .streams
                .values()
                .map(|(name, content)| StreamInfo {
                    name: name.clone(),
                    size: content.len() as u64,
                    allocation_size: round_up(content.len() as u64, self.cluster),
                })
                .collect()
        });
        Box::pin(async move { r })
    }

    fn has_hard_links(&self) -> bool {
        true
    }

    fn hard_link<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let r = self.link_inner(from, to, replace, now);
        Box::pin(async move { r })
    }

    fn link_count<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<u32, FsError>> {
        let (file, _) = self.split(path);
        let r = Self::find(&self.root.read(), &file)
            .map(|n| u32::try_from(Arc::strong_count(&n.inode)).unwrap_or(u32::MAX));
        Box::pin(async move { r })
    }

    fn delete<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<(), FsError>> {
        let r = self.delete_inner(path, None);
        Box::pin(async move { r })
    }

    fn rename<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let r = self.rename_inner(from, to, replace, None);
        Box::pin(async move { r })
    }

    fn delete_at<'a>(&'a self, path: &'a SmbPath, now: u64) -> BoxFuture<'a, Result<(), FsError>> {
        let r = self.delete_inner(path, Some(now));
        Box::pin(async move { r })
    }

    fn rename_at<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let r = self.rename_inner(from, to, replace, Some(now));
        Box::pin(async move { r })
    }

    fn set_basic<'a>(
        &'a self,
        path: &'a SmbPath,
        info: BasicInfo,
        now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let r = (|| {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            // Times and attributes are the file's, whichever stream was opened.
            let (file, _) = self.split(path);
            let mut root = self.root.write();
            let node = Self::find_mut(&mut root, &file)?;
            let m = &mut node.inode.write().meta;
            if let Some(t) = info.creation_time {
                m.creation_time = t;
            }
            if let Some(t) = info.last_access_time {
                m.last_access_time = t;
            }
            if let Some(t) = info.last_write_time {
                m.last_write_time = t;
            }
            if let Some(a) = info.attributes {
                m.attributes = a;
            }
            // A change of attributes or times is itself a change (MS-FSA 2.1.5.14.2), unless
            // the client set the change time explicitly.
            match info.change_time {
                Some(t) => m.change_time = t,
                None if info != BasicInfo::default() => m.change_time = now,
                None => {}
            }
            Ok(())
        })();
        Box::pin(async move { r })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block<T>(f: BoxFuture<'_, T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .map(|rt| rt.block_on(f))
            .unwrap_or_else(|e| panic!("runtime: {e}"))
    }

    #[test]
    fn a_deep_tree_is_dropped_without_recursion() {
        let fs = MemFs::new(FileTimes::all(0), 1);
        fs.add_dir(&"a\\".repeat(100_000), FileTimes::all(0))
            .unwrap();
        // Far deeper than the stack of this thread would take, one frame a level.
        drop(fs);
    }

    #[test]
    fn a_rename_that_cannot_be_done_leaves_the_tree_as_it_was() {
        let fs = MemFs::new(FileTimes::all(1), 100).with_writes(1 << 20);
        for dir in ["a", "a\\b", "c"] {
            fs.add_dir(dir, FileTimes::all(1))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        fs.add_file("a\\b\\f.txt", b"kept".to_vec(), FileTimes::all(1))
            .unwrap_or_else(|e| panic!("{e}"));
        let path = SmbPath::parse;
        for (from, to, replace) in [
            // Into itself, at any depth and in another case.
            ("a", "a\\inside", false),
            ("a", "a\\b\\inside", true),
            ("a", "A\\B\\inside", false),
            // Under a file, under nothing, and onto a directory.
            ("c", "a\\b\\f.txt\\c", true),
            ("c", "missing\\c", false),
            ("a", "c", true),
            ("a\\b\\f.txt", "a\\b\\f.txt\\g", false),
        ] {
            let renamed = block(fs.rename(&path(from), &path(to), replace));
            assert!(renamed.is_err(), "{from} -> {to}");
            for kept in ["a", "a\\b", "a\\b\\f.txt", "c"] {
                assert!(
                    block(fs.stat(&path(kept))).is_ok(),
                    "{from} -> {to}: {kept}"
                );
            }
        }
    }

    #[test]
    fn memfs_lookup_is_case_insensitive() {
        let fs = MemFs::new(FileTimes::all(1), 100);
        fs.add_file(
            "Finance\\Budget 2026.xlsx",
            b"PK".to_vec(),
            FileTimes::all(2),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let m = block(fs.stat(&SmbPath::parse("FINANCE\\budget 2026.XLSX")))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.name, "Budget 2026.xlsx");
        assert_eq!(m.size, 2);
        assert_eq!(m.allocation_size, 4096);
        assert_eq!(
            block(fs.stat(&SmbPath::parse("nope\\x"))),
            Err(FsError::PathNotFound)
        );
        assert_eq!(
            block(fs.stat(&SmbPath::parse("Finance\\x"))),
            Err(FsError::NotFound)
        );
        let list = block(fs.list(&SmbPath::root(), 10)).unwrap_or_default();
        assert_eq!(list.len(), 1);
        assert!(list[0].is_directory);
    }

    #[test]
    fn memfs_read_bounds() {
        let fs = MemFs::new(FileTimes::all(1), 1);
        fs.add_file("a.txt", b"hello".to_vec(), FileTimes::all(2))
            .unwrap_or_else(|e| panic!("{e}"));
        let p = SmbPath::parse("a.txt");
        assert_eq!(
            block(fs.read(&p, 1, 3)).ok(),
            Some(Bytes::from_static(b"ell"))
        );
        assert_eq!(block(fs.read(&p, 99, 3)).ok(), Some(Bytes::new()));
        assert_eq!(block(fs.read(&p, u64::MAX, 3)).ok(), Some(Bytes::new()));
    }

    #[test]
    fn memfs_writes_only_when_enabled() {
        let ro = MemFs::new(FileTimes::all(1), 1);
        assert_eq!(
            block(ro.create(&SmbPath::parse("x"), false, 5)),
            Err(FsError::ReadOnly)
        );
        let rw = MemFs::new(FileTimes::all(1), 1).with_writes(16);
        let p = SmbPath::parse("x.bin");
        assert!(block(rw.create(&p, false, 5)).is_ok());
        assert_eq!(block(rw.write(&p, 2, b"ab", 6)), Ok(2));
        assert_eq!(rw.content("x.bin"), Some(vec![0, 0, b'a', b'b']));
        assert_eq!(block(rw.write(&p, 15, b"ab", 6)), Err(FsError::NoSpace));
        assert_eq!(
            block(rw.write(&p, u64::MAX, b"ab", 6)),
            Err(FsError::NoSpace)
        );
        assert!(block(rw.rename(&p, &SmbPath::parse("y.bin"), false)).is_ok());
        assert!(rw.content("y.bin").is_some());
        assert!(block(rw.delete(&SmbPath::parse("y.bin"))).is_ok());
        assert_eq!(rw.content("y.bin"), None);
    }

    #[test]
    fn memfs_insertion_order_and_parent_times() {
        let fs = MemFs::new(FileTimes::all(100), 1)
            .with_insertion_order()
            .with_writes(1024);
        let _ = fs.add_file("zeta.txt", b"z".to_vec(), FileTimes::all(100));
        let _ = fs.add_dir("alpha", FileTimes::all(100));
        let names: Vec<String> = block(fs.list(&SmbPath::root(), 10))
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, ["zeta.txt", "alpha"], "added order, not name order");
        let sorted = MemFs::new(FileTimes::all(100), 1);
        let _ = sorted.add_file("zeta.txt", b"z".to_vec(), FileTimes::all(100));
        let _ = sorted.add_dir("alpha", FileTimes::all(100));
        let names: Vec<String> = block(sorted.list(&SmbPath::root(), 10))
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, ["alpha", "zeta.txt"]);

        // Creating, deleting and renaming stamp the parent directory's write and change times.
        let _ = block(fs.create(&SmbPath::parse("alpha\\new.txt"), false, 200));
        let dir = block(fs.stat(&SmbPath::parse("alpha"))).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (dir.last_write_time, dir.change_time, dir.last_access_time),
            (200, 200, 100)
        );
        assert!(block(fs.delete_at(&SmbPath::parse("alpha\\new.txt"), 300)).is_ok());
        let dir = block(fs.stat(&SmbPath::parse("alpha"))).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dir.last_write_time, 300);
        assert!(
            block(fs.rename_at(
                &SmbPath::parse("zeta.txt"),
                &SmbPath::parse("alpha\\zeta.txt"),
                false,
                400
            ))
            .is_ok()
        );
        let root = block(fs.stat(&SmbPath::root())).unwrap_or_else(|e| panic!("{e}"));
        let dir = block(fs.stat(&SmbPath::parse("alpha"))).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((root.last_write_time, dir.last_write_time), (400, 400));
    }
}
