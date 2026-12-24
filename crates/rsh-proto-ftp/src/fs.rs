//! The filesystem the engine serves: a small async trait, an immutable seeded tree in memory,
//! and a bounded per-principal copy-on-write overlay.
//!
//! The engine resolves every path itself (see [`crate::path`]) and passes absolute
//! [`FtpPath`]s, so an adapter to a fuller virtual filesystem only has to map paths and
//! errors. Nothing here touches the host filesystem.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::ready;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::path::FtpPath;

/// Kind of a filesystem node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link; `target` as stored (relative to the link's directory or absolute).
    Symlink {
        /// The link target.
        target: Vec<u8>,
    },
}

/// Metadata of a node, everything a listing can show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Kind.
    pub kind: FileKind,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, Unix seconds.
    pub mtime: i64,
    /// Permission bits (`0o7777` mask).
    pub mode: u32,
    /// Link count.
    pub nlink: u32,
    /// Owner name.
    pub owner: String,
    /// Group name.
    pub group: String,
    /// Owner id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

impl FileMeta {
    /// Whether this is a directory.
    pub fn is_dir(&self) -> bool {
        self.kind == FileKind::Dir
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Name, as bytes.
    pub name: Vec<u8>,
    /// Metadata (links are not followed).
    pub meta: FileMeta,
}

/// Filesystem errors. The engine maps each to the persona's reply for the command.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsError {
    /// No such file or directory.
    #[error("not found")]
    NotFound,
    /// A path component is not a directory.
    #[error("not a directory")]
    NotADirectory,
    /// The operation needs a file.
    #[error("is a directory")]
    IsADirectory,
    /// Refused.
    #[error("permission denied")]
    PermissionDenied,
    /// The target exists.
    #[error("already exists")]
    AlreadyExists,
    /// The directory is not empty.
    #[error("directory not empty")]
    NotEmpty,
    /// A quota was reached.
    #[error("no space")]
    NoSpace,
    /// The filesystem does not change.
    #[error("read-only filesystem")]
    ReadOnly,
    /// Not supported by this filesystem.
    #[error("unsupported")]
    Unsupported,
    /// The node is in use (the root directory cannot be removed or renamed).
    #[error("busy")]
    Busy,
    /// The operation makes no sense for this node (copying a device).
    #[error("invalid argument")]
    InvalidArgument,
    /// A name longer than [`NAME_MAX`] bytes.
    #[error("name too long")]
    NameTooLong,
    /// Anything else.
    #[error("{0}")]
    Other(String),
}

/// The longest name of a node, in bytes, as on Linux filesystems.
pub const NAME_MAX: usize = 255;

/// Symbolic links followed in one path before it is given up.
const MAX_LINKS: usize = 8;
/// Names a path may have once its links are followed.
const MAX_LINK_DEPTH: usize = 256;

/// What walking a path once found ([`FtpFileSystem::walk`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk {
    /// What the walk went through to reach the last name, in order from `/`: what a session
    /// needs search permission on. A link followed adds what is on the way to its target.
    pub passed: Vec<FileMeta>,
    /// Why the walk did not reach the last name: a directory that is not there or is not
    /// one, or links that lead nowhere.
    pub stopped: Option<FsError>,
    /// The node at the last name; the reason when there is none or the walk stopped.
    pub node: Result<FileMeta, FsError>,
    /// The path walked, with the links followed.
    pub path: FtpPath,
}

impl Walk {
    fn stopped(passed: Vec<FileMeta>, path: FtpPath, why: FsError) -> Self {
        Self {
            passed,
            node: Err(why.clone()),
            stopped: Some(why),
            path,
        }
    }

    /// Nothing is at a name: the last one, or one on the way to it.
    fn missing(passed: Vec<FileMeta>, path: FtpPath, last: bool) -> Self {
        Self {
            passed,
            node: Err(FsError::NotFound),
            stopped: (!last).then_some(FsError::NotFound),
            path,
        }
    }
}

fn check_names(path: &FtpPath) -> Result<(), FsError> {
    if path.components().iter().any(|c| c.len() > NAME_MAX) {
        Err(FsError::NameTooLong)
    } else {
        Ok(())
    }
}

/// How an upload opens its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// `STOR`: create or replace, keeping the first `offset` bytes after `REST` (zeros where
    /// the file was shorter).
    Store,
    /// `APPE`: append.
    Append,
    /// `STOU`: the file must not exist.
    Unique,
}

/// Writes one upload into the filesystem.
pub trait FileWriter: Send {
    /// Appends a chunk.
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), FsError>>;
    /// Commits the file.
    fn finish(self: Box<Self>) -> BoxFuture<'static, Result<(), FsError>>;
}

/// The filesystem as the FTP engine sees it. Paths are absolute and already resolved.
///
/// `stat` follows symbolic links; `list` reports them as links. Mutating operations default
/// to [`FsError::ReadOnly`].
pub trait FtpFileSystem: Send + Sync + 'static {
    /// Metadata of `path`, following links.
    fn stat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>>;
    /// Metadata of `path` itself: a symbolic link named last is not followed. Default:
    /// [`FtpFileSystem::stat`], unless listing the parent shows a link there.
    fn lstat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move {
            if let Some(name) = path.name() {
                let parent = path.parent();
                if let Ok(entries) = self.list(&parent, usize::MAX).await
                    && let Some(e) = entries
                        .into_iter()
                        .find(|e| e.name == name && matches!(e.meta.kind, FileKind::Symlink { .. }))
                {
                    return Ok(e.meta);
                }
            }
            self.stat(path).await
        })
    }
    /// Walks `path` once, for a caller that checks every directory on the way. Without
    /// `follow_last` a link named last is the node. Default: one
    /// [`FtpFileSystem::stat`] per name; a filesystem that resolves paths itself does
    /// better with one pass.
    fn walk<'a>(&'a self, path: &'a FtpPath, follow_last: bool) -> BoxFuture<'a, Walk> {
        Box::pin(async move {
            let mut passed = Vec::new();
            let mut at = FtpPath::root();
            for name in path.components() {
                let why = match self.stat(&at).await {
                    Ok(m) => {
                        let dir = m.is_dir();
                        passed.push(m);
                        (!dir).then_some(FsError::NotADirectory)
                    }
                    Err(e) => Some(e),
                };
                if let Some(e) = why {
                    return Walk::stopped(passed, path.clone(), e);
                }
                at = at.join(name);
            }
            let node = if follow_last {
                self.stat(path).await
            } else {
                self.lstat(path).await
            };
            Walk {
                passed,
                stopped: None,
                node,
                path: path.clone(),
            }
        })
    }
    /// Entries of the directory `dir`, at most `max`.
    fn list<'a>(
        &'a self,
        dir: &'a FtpPath,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>>;
    /// The names of `dir` in the order `readdir` returns them, `.` and `..` included, when
    /// the filesystem keeps one. Default: none (ties in time-sorted listings then follow
    /// [`FtpFileSystem::list`]'s order, `.` and `..` last).
    fn directory_order<'a>(&'a self, _dir: &'a FtpPath) -> BoxFuture<'a, Option<Vec<Vec<u8>>>> {
        Box::pin(ready(None))
    }
    /// Up to `len` bytes of the file `path` from `offset` (empty at or past the end).
    fn read<'a>(
        &'a self,
        path: &'a FtpPath,
        offset: u64,
        len: usize,
    ) -> BoxFuture<'a, Result<Bytes, FsError>>;
    /// Creates a directory.
    fn mkdir<'a>(&'a self, _path: &'a FtpPath, _now: i64) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
    /// Removes a file or link.
    fn remove_file<'a>(&'a self, _path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
    /// Removes an empty directory.
    fn remove_dir<'a>(&'a self, _path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
    /// Renames a node.
    fn rename<'a>(
        &'a self,
        _from: &'a FtpPath,
        _to: &'a FtpPath,
        _now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
    /// Opens a file for an upload.
    fn open_write<'a>(
        &'a self,
        _path: &'a FtpPath,
        _mode: WriteMode,
        _offset: u64,
        _now: i64,
    ) -> BoxFuture<'a, Result<Box<dyn FileWriter>, FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
    /// Creates a symbolic link at `path` to `target`.
    fn symlink<'a>(
        &'a self,
        _path: &'a FtpPath,
        _target: &'a [u8],
        _now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::Unsupported)))
    }
    /// Gives a node the session has just created to an owner and group (`unix_writes`).
    /// Default: not kept.
    fn set_owner<'a>(
        &'a self,
        _path: &'a FtpPath,
        _uid: u32,
        _gid: u32,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::Unsupported)))
    }
    /// Gives the symbolic link at `path` itself, not what it names, to an owner and group
    /// (`unix_writes`). Default: not kept.
    fn set_link_owner<'a>(
        &'a self,
        _path: &'a FtpPath,
        _uid: u32,
        _gid: u32,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::Unsupported)))
    }
    /// Sets the modification time of a directory an entry was made in, removed from or
    /// renamed in (`unix_writes`). Default: not kept.
    fn set_mtime<'a>(
        &'a self,
        _path: &'a FtpPath,
        _mtime: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::Unsupported)))
    }
    /// Sets the permission bits (`0o7777`) of `path` (`SITE CHMOD`).
    fn set_mode<'a>(
        &'a self,
        _path: &'a FtpPath,
        _mode: u32,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(ready(Err(FsError::ReadOnly)))
    }
}

// ---------------------------------------------------------------------------------------------
// Seeded in-memory tree
// ---------------------------------------------------------------------------------------------

/// Content of a seeded file.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Content {
    Data(Bytes),
    /// `size` bytes of a repeating pattern, generated on read (large decoy files cost
    /// nothing).
    Synthetic {
        size: u64,
        pattern: Bytes,
    },
}

#[derive(Clone, Debug)]
struct Node {
    name: Vec<u8>,
    meta: FileMeta,
    content: Option<Content>,
}

/// An immutable in-memory tree, the seeded filesystem of a decoy.
#[derive(Clone, Debug)]
pub struct MemoryFs {
    nodes: BTreeMap<FtpPath, Node>,
    children: BTreeMap<FtpPath, BTreeSet<Vec<u8>>>,
    case_insensitive: bool,
    orders: BTreeMap<FtpPath, Vec<Vec<u8>>>,
}

/// Defaults applied to seeded entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedDefaults {
    /// Owner name.
    pub owner: String,
    /// Group name.
    pub group: String,
    /// Owner id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// Mode of directories (octal string such as `"0755"`, or a number).
    pub dir_mode: Mode,
    /// Mode of files.
    pub file_mode: Mode,
    /// Modification time.
    pub mtime: SeedTime,
}

/// Permission bits as an octal string (`"0755"`) or a number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Mode {
    /// Numeric value.
    Number(u32),
    /// Octal text.
    Octal(String),
}

impl Mode {
    fn bits(&self) -> Result<u32, String> {
        let v = match self {
            Mode::Number(n) => *n,
            Mode::Octal(s) => {
                u32::from_str_radix(s.trim_start_matches("0o"), 8).map_err(|e| e.to_string())?
            }
        };
        if v > 0o7777 {
            return Err(format!("mode {v:o} above 7777"));
        }
        Ok(v)
    }
}

/// A time as Unix seconds or RFC 3339 text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SeedTime {
    /// Unix seconds.
    Unix(i64),
    /// RFC 3339, e.g. `2025-11-02T10:00:00Z`.
    Text(String),
}

impl SeedTime {
    fn secs(&self) -> Result<i64, String> {
        match self {
            SeedTime::Unix(s) => Ok(*s),
            SeedTime::Text(t) => {
                time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
                    .map(time::OffsetDateTime::unix_timestamp)
                    .map_err(|e| format!("bad time {t:?}: {e}"))
            }
        }
    }
}

/// Kind of a seeded entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedKind {
    /// Regular file.
    #[default]
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
}

/// One seeded entry. Parent directories are created with the defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedEntry {
    /// Absolute path.
    pub path: String,
    /// Kind (default `file`).
    #[serde(default, rename = "type")]
    pub kind: SeedKind,
    /// Text content of a file.
    #[serde(default)]
    pub content: Option<String>,
    /// Hexadecimal content of a file.
    #[serde(default)]
    pub content_hex: Option<String>,
    /// Size of a synthetic file (content generated from `pattern`, default zero bytes), or
    /// the size a directory reports (default 4096).
    #[serde(default)]
    pub size: Option<u64>,
    /// Pattern of a synthetic file.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Target of a link.
    #[serde(default)]
    pub target: Option<String>,
    /// Overrides.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// Overrides.
    #[serde(default)]
    pub owner: Option<String>,
    /// Overrides.
    #[serde(default)]
    pub group: Option<String>,
    /// Overrides.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Overrides.
    #[serde(default)]
    pub gid: Option<u32>,
    /// Overrides.
    #[serde(default)]
    pub mtime: Option<SeedTime>,
    /// Overrides the link count (default 1 for files, 2 + subdirectories for directories).
    #[serde(default)]
    pub nlink: Option<u32>,
    /// Directories: the names `readdir` returns, in its order, `.` and `..` included, for
    /// listings that keep it (`ls -t` ties). Names left out follow, by name.
    #[serde(default)]
    pub order: Option<Vec<String>>,
}

/// A seeded tree, as YAML or JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsSeed {
    /// Names are compared ASCII-case-insensitively (Windows-like products).
    #[serde(default)]
    pub case_insensitive: bool,
    /// Defaults.
    pub defaults: SeedDefaults,
    /// Entries.
    pub entries: Vec<SeedEntry>,
}

impl MemoryFs {
    /// Builds the tree from a seed.
    pub fn from_seed(seed: &FsSeed) -> Result<Self, String> {
        let d = &seed.defaults;
        let base = FileMeta {
            kind: FileKind::Dir,
            size: 4096,
            mtime: d.mtime.secs()?,
            mode: d.dir_mode.bits()?,
            nlink: 2,
            owner: d.owner.clone(),
            group: d.group.clone(),
            uid: d.uid,
            gid: d.gid,
        };
        let file_mode = d.file_mode.bits()?;
        let mut fs = MemoryFs::new(seed.case_insensitive, base.clone());
        for e in &seed.entries {
            let path = FtpPath::parse(&e.path);
            let mut meta = base.clone();
            if let Some(m) = &e.mode {
                meta.mode = m.bits()?;
            } else if e.kind != SeedKind::Dir {
                meta.mode = if e.kind == SeedKind::Symlink {
                    0o777
                } else {
                    file_mode
                };
            }
            if let Some(o) = &e.owner {
                meta.owner.clone_from(o);
            }
            if let Some(g) = &e.group {
                meta.group.clone_from(g);
            }
            meta.uid = e.uid.unwrap_or(meta.uid);
            meta.gid = e.gid.unwrap_or(meta.gid);
            if let Some(t) = &e.mtime {
                meta.mtime = t.secs()?;
            }
            let content = match e.kind {
                SeedKind::Dir => {
                    if let Some(size) = e.size {
                        meta.size = size;
                    }
                    None
                }
                SeedKind::Symlink => {
                    let t = e
                        .target
                        .as_ref()
                        .ok_or_else(|| format!("link {:?} needs a target", e.path))?;
                    meta.kind = FileKind::Symlink {
                        target: t.as_bytes().to_vec(),
                    };
                    meta.size = t.len() as u64;
                    meta.nlink = 1;
                    None
                }
                SeedKind::File => {
                    meta.kind = FileKind::File;
                    meta.nlink = 1;
                    let c = match (&e.content, &e.content_hex, e.size) {
                        (Some(t), None, None) => Content::Data(Bytes::from(t.clone().into_bytes())),
                        (None, Some(h), None) => Content::Data(Bytes::from(
                            hex::decode(h.replace([' ', '\n'], ""))
                                .map_err(|x| format!("{:?}: bad hex: {x}", e.path))?,
                        )),
                        (None, None, Some(size)) => {
                            let p = e.pattern.clone().unwrap_or_default().into_bytes();
                            Content::Synthetic {
                                size,
                                pattern: if p.is_empty() {
                                    Bytes::from_static(&[0])
                                } else {
                                    Bytes::from(p)
                                },
                            }
                        }
                        (None, None, None) => Content::Data(Bytes::new()),
                        _ => {
                            return Err(format!(
                                "{:?}: give one of content, content_hex, size",
                                e.path
                            ));
                        }
                    };
                    meta.size = match &c {
                        Content::Data(b) => b.len() as u64,
                        Content::Synthetic { size, .. } => *size,
                    };
                    Some(c)
                }
            };
            if let Some(n) = e.nlink {
                meta.nlink = n;
            }
            if let Some(order) = &e.order {
                if e.kind != SeedKind::Dir {
                    return Err(format!(
                        "entry {:?}: only directories have an order",
                        e.path
                    ));
                }
                let key = fs.key(&path);
                fs.orders
                    .insert(key, order.iter().map(|n| n.as_bytes().to_vec()).collect());
            }
            if path.is_root() {
                // An entry for `/` sets the root's own metadata.
                if e.kind != SeedKind::Dir {
                    return Err(format!("entry {:?}: / must be a directory", e.path));
                }
                if let Some(root) = fs.nodes.get_mut(&FtpPath::root()) {
                    root.meta = meta;
                }
                continue;
            }
            fs.insert(&path, meta, content, &base)?;
        }
        fs.fix_dir_links(
            seed.entries
                .iter()
                .filter(|e| e.nlink.is_some())
                .map(|e| FtpPath::parse(&e.path))
                .collect(),
        );
        Ok(fs)
    }

    /// An empty tree whose root has `root_meta`.
    pub fn new(case_insensitive: bool, root_meta: FileMeta) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            FtpPath::root(),
            Node {
                name: Vec::new(),
                meta: FileMeta {
                    kind: FileKind::Dir,
                    ..root_meta
                },
                content: None,
            },
        );
        let mut children = BTreeMap::new();
        children.insert(FtpPath::root(), BTreeSet::new());
        Self {
            nodes,
            children,
            case_insensitive,
            orders: BTreeMap::new(),
        }
    }

    /// Adds a directory (missing parents get the same metadata). Directory link counts are
    /// recomputed (2 + subdirectories).
    pub fn add_dir(&mut self, path: &FtpPath, meta: FileMeta) -> Result<(), String> {
        let parent_meta = meta.clone();
        self.insert(
            path,
            FileMeta {
                kind: FileKind::Dir,
                ..meta
            },
            None,
            &parent_meta,
        )?;
        self.fix_dir_links(Vec::new());
        Ok(())
    }

    /// Adds a file with `data` (size taken from it; missing parents get the root's metadata).
    /// Directory link counts are recomputed.
    pub fn add_file(&mut self, path: &FtpPath, meta: FileMeta, data: Bytes) -> Result<(), String> {
        let parent_meta = self
            .nodes
            .get(&FtpPath::root())
            .map(|n| n.meta.clone())
            .unwrap_or_else(|| meta.clone());
        self.insert(
            path,
            FileMeta {
                kind: FileKind::File,
                size: data.len() as u64,
                ..meta
            },
            Some(Content::Data(data)),
            &parent_meta,
        )?;
        self.fix_dir_links(Vec::new());
        Ok(())
    }

    fn key(&self, path: &FtpPath) -> FtpPath {
        if self.case_insensitive {
            FtpPath::from_components(
                path.components()
                    .iter()
                    .map(|c| c.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            path.clone()
        }
    }

    fn insert(
        &mut self,
        path: &FtpPath,
        meta: FileMeta,
        content: Option<Content>,
        parent_meta: &FileMeta,
    ) -> Result<(), String> {
        // Create missing parents.
        let comps = path.components();
        let mut cur = FtpPath::root();
        for c in comps.iter().take(comps.len().saturating_sub(1)) {
            let next = cur.join(c);
            let key = self.key(&next);
            match self.nodes.get(&key) {
                Some(n) if n.meta.is_dir() => {}
                Some(_) => return Err(format!("{next} is not a directory")),
                None => {
                    self.link_child(&cur, c);
                    self.nodes.insert(
                        key.clone(),
                        Node {
                            name: c.clone(),
                            meta: FileMeta {
                                kind: FileKind::Dir,
                                ..parent_meta.clone()
                            },
                            content: None,
                        },
                    );
                    self.children.entry(key).or_default();
                }
            }
            cur = next;
        }
        let name = path.name().unwrap_or_default().to_vec();
        let key = self.key(path);
        let is_dir = meta.is_dir();
        self.link_child(&cur, &name);
        self.nodes.insert(
            key.clone(),
            Node {
                name,
                meta,
                content,
            },
        );
        if is_dir {
            self.children.entry(key).or_default();
        }
        Ok(())
    }

    fn link_child(&mut self, parent: &FtpPath, name: &[u8]) {
        let pk = self.key(parent);
        let ck = if self.case_insensitive {
            name.to_ascii_lowercase()
        } else {
            name.to_vec()
        };
        self.children.entry(pk).or_default().insert(ck);
    }

    /// Sets directory link counts to 2 + subdirectories, as Unix does, except where the
    /// seed gave one.
    fn fix_dir_links(&mut self, explicit: Vec<FtpPath>) {
        let explicit: BTreeSet<FtpPath> = explicit.iter().map(|p| self.key(p)).collect();
        let counts: Vec<(FtpPath, u32)> = self
            .children
            .iter()
            .map(|(dir, names)| {
                let subdirs = names
                    .iter()
                    .filter(|n| {
                        self.nodes
                            .get(&dir.join(n))
                            .is_some_and(|node| node.meta.is_dir())
                    })
                    .count();
                (
                    dir.clone(),
                    2u32.saturating_add(u32::try_from(subdirs).unwrap_or(u32::MAX)),
                )
            })
            .collect();
        for (dir, n) in counts {
            if explicit.contains(&dir) {
                continue;
            }
            if let Some(node) = self.nodes.get_mut(&dir) {
                node.meta.nlink = n;
            }
        }
    }

    /// Follows links, in any component of the path (at most [`MAX_LINKS`] of them), and
    /// returns the final node and its key.
    fn lookup(&self, path: &FtpPath) -> Result<(FtpPath, &Node), FsError> {
        let mut key = self.key(path);
        'follow: for _ in 0..=MAX_LINKS {
            if let Some(n) = self.nodes.get(&key)
                && !matches!(n.meta.kind, FileKind::Symlink { .. })
            {
                return Ok((key, n));
            }
            // Walk from the root to the first link, or to what stops the walk.
            let names = key.components();
            let mut at = FtpPath::root();
            for (i, name) in names.iter().enumerate() {
                if name.len() > NAME_MAX {
                    return Err(FsError::NameTooLong);
                }
                at = at.join(name);
                let after = names.get(i.saturating_add(1)..).unwrap_or_default();
                let Some(n) = self.nodes.get(&at) else {
                    return Err(FsError::NotFound);
                };
                let FileKind::Symlink { target } = &n.meta.kind else {
                    // A component that is a file makes the rest "not a directory".
                    if !after.is_empty() && !n.meta.is_dir() {
                        return Err(FsError::NotADirectory);
                    }
                    continue;
                };
                let next = linked(at.components(), target, after)?;
                key = self.key(&next);
                continue 'follow;
            }
            // Only the root has no component to walk.
            return self
                .nodes
                .get(&key)
                .map(|n| (key, n))
                .ok_or(FsError::NotFound);
        }
        Err(FsError::NotFound)
    }
}

impl MemoryFs {
    /// One pass over `path`, links followed as they are met.
    fn walk_nodes(&self, path: &FtpPath, follow_last: bool) -> Walk {
        let mut current = self.key(path);
        let mut passed = Vec::new();
        let mut links = 0usize;
        'follow: loop {
            let names = current.components();
            for i in 0..=names.len() {
                let at = names.get(..i).unwrap_or_default();
                let last = i == names.len();
                if at.last().is_some_and(|n| n.len() > NAME_MAX) {
                    return Walk::stopped(passed, current, FsError::NameTooLong);
                }
                let Some(n) = self.nodes.get(at) else {
                    return Walk::missing(passed, current, last);
                };
                if let FileKind::Symlink { target } = &n.meta.kind
                    && (follow_last || !last)
                {
                    links = links.saturating_add(1);
                    let next = if links > MAX_LINKS {
                        Err(FsError::NotFound)
                    } else {
                        linked(at, target, names.get(i..).unwrap_or_default())
                    };
                    match next {
                        Ok(next) => current = self.key(&next),
                        Err(e) => return Walk::stopped(passed, current, e),
                    }
                    continue 'follow;
                }
                if last {
                    let node = Ok(n.meta.clone());
                    return Walk {
                        passed,
                        stopped: None,
                        node,
                        path: current,
                    };
                }
                passed.push(n.meta.clone());
                if !n.meta.is_dir() {
                    return Walk::stopped(passed, current, FsError::NotADirectory);
                }
            }
            // The last name returns above.
            return Walk::missing(passed, current, true);
        }
    }
}

/// Where the link leads with the names `after` it; `at` is the path of the link.
fn linked(at: &[Vec<u8>], target: &[u8], after: &[Vec<u8>]) -> Result<FtpPath, FsError> {
    let mut next = if target.first() == Some(&b'/') {
        FtpPath::root()
    } else {
        let dir = at.get(..at.len().saturating_sub(1)).unwrap_or_default();
        FtpPath::from_components(dir.to_vec())
    };
    for part in target.split(|&b| b == b'/') {
        next = match part {
            b"" | b"." => next,
            b".." => next.parent(),
            _ => next.join(part),
        };
    }
    for name in after {
        next = next.join(name);
    }
    if next.components().len() > MAX_LINK_DEPTH {
        return Err(FsError::NameTooLong);
    }
    Ok(next)
}

impl FtpFileSystem for MemoryFs {
    fn directory_order<'a>(&'a self, dir: &'a FtpPath) -> BoxFuture<'a, Option<Vec<Vec<u8>>>> {
        let order = self
            .lookup(dir)
            .ok()
            .and_then(|(key, _)| self.orders.get(&key).cloned());
        Box::pin(ready(order))
    }

    fn stat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(ready(self.lookup(path).map(|(_, n)| n.meta.clone())))
    }

    fn lstat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(ready(self.walk_nodes(path, false).node))
    }

    fn walk<'a>(&'a self, path: &'a FtpPath, follow_last: bool) -> BoxFuture<'a, Walk> {
        Box::pin(ready(self.walk_nodes(path, follow_last)))
    }

    fn list<'a>(
        &'a self,
        dir: &'a FtpPath,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        let r = (|| {
            let (key, node) = self.lookup(dir)?;
            if !node.meta.is_dir() {
                return Err(FsError::NotADirectory);
            }
            let mut out = Vec::new();
            if let Some(names) = self.children.get(&key) {
                for n in names.iter().take(max) {
                    if let Some(child) = self.nodes.get(&key.join(n)) {
                        out.push(DirEntry {
                            name: child.name.clone(),
                            meta: child.meta.clone(),
                        });
                    }
                }
            }
            Ok(out)
        })();
        Box::pin(ready(r))
    }

    fn read<'a>(
        &'a self,
        path: &'a FtpPath,
        offset: u64,
        len: usize,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        let r = (|| {
            let (_, node) = self.lookup(path)?;
            match &node.content {
                None => Err(FsError::IsADirectory),
                Some(Content::Data(b)) => Ok(slice_bytes(b, offset, len)),
                Some(Content::Synthetic { size, pattern }) => {
                    if offset >= *size || pattern.is_empty() {
                        return Ok(Bytes::new());
                    }
                    let n = usize::try_from((*size - offset).min(len as u64)).unwrap_or(len);
                    let plen = pattern.len() as u64;
                    let start = usize::try_from(offset % plen).unwrap_or(0);
                    let out: Vec<u8> = pattern
                        .iter()
                        .copied()
                        .cycle()
                        .skip(start)
                        .take(n)
                        .collect();
                    Ok(Bytes::from(out))
                }
            }
        })();
        Box::pin(ready(r))
    }
}

fn slice_bytes(b: &Bytes, offset: u64, len: usize) -> Bytes {
    let Ok(start) = usize::try_from(offset) else {
        return Bytes::new();
    };
    if start >= b.len() {
        return Bytes::new();
    }
    let end = start.saturating_add(len).min(b.len());
    b.slice(start..end)
}

// ---------------------------------------------------------------------------------------------
// Overlay
// ---------------------------------------------------------------------------------------------

/// Bounds of one principal's overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayLimits {
    /// Overlay entries (created, replaced or deleted paths).
    pub max_entries: usize,
    /// Bytes of file content kept in total.
    pub max_bytes: u64,
    /// Bytes of content kept per file (larger uploads keep their size, not their tail).
    pub max_file_bytes: u64,
    /// Names a path may have for anything to be made there; deeper is
    /// [`FsError::NameTooLong`]. It bounds what walking a tree the session built costs.
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
}

fn default_max_depth() -> usize {
    128
}

impl Default for OverlayLimits {
    fn default() -> Self {
        Self {
            max_entries: 1024,
            max_bytes: 16 << 20,
            max_file_bytes: 4 << 20,
            max_depth: default_max_depth(),
        }
    }
}

/// What stands under an overlay directory.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Under {
    /// The base tree, as under the directory above it: a directory of the base whose
    /// metadata changed.
    Same,
    /// Nothing: a directory made here.
    Nothing,
    /// The base tree at another path: a directory renamed here.
    At(FtpPath),
}

#[derive(Clone, Debug)]
enum OvNode {
    /// Whiteout: hides the base node and everything below it.
    Deleted,
    /// A directory.
    Dir { meta: FileMeta, under: Under },
    /// A file with (possibly truncated) content, or a symbolic link.
    File { meta: FileMeta, content: Bytes },
    /// A base file renamed here: content read from `from` in the base.
    Moved { meta: FileMeta, from: FtpPath },
}

impl OvNode {
    fn bytes(&self) -> u64 {
        match self {
            OvNode::File { content, .. } => content.len() as u64,
            _ => 0,
        }
    }
}

#[derive(Debug, Default)]
struct OverlayState {
    nodes: BTreeMap<FtpPath, OvNode>,
    bytes: u64,
}

impl OverlayState {
    /// The entries strictly below `dir`.
    fn below<'a>(&'a self, dir: &'a FtpPath) -> impl Iterator<Item = (&'a FtpPath, &'a OvNode)> {
        self.nodes
            .range::<FtpPath, _>(dir..)
            .take_while(move |(p, _)| p.starts_with(dir))
            .filter(move |(p, _)| *p != dir)
    }

    fn remove(&mut self, path: &FtpPath) -> Option<OvNode> {
        let old = self.nodes.remove(path);
        if let Some(n) = &old {
            self.bytes = self.bytes.saturating_sub(n.bytes());
        }
        old
    }

    fn insert(&mut self, path: FtpPath, node: OvNode) {
        self.remove(&path);
        self.bytes = self.bytes.saturating_add(node.bytes());
        self.nodes.insert(path, node);
    }

    /// Drops what is recorded below `dir`, which nothing can reach any more.
    fn forget_below(&mut self, dir: &FtpPath) {
        let gone: Vec<FtpPath> = self.below(dir).map(|(p, _)| p.clone()).collect();
        for p in gone {
            self.remove(&p);
        }
    }
}

/// A copy-on-write view of a base filesystem for one principal. The base is never altered;
/// changes are bounded by [`OverlayLimits`].
pub struct OverlayFs {
    base: Arc<dyn FtpFileSystem>,
    state: Arc<Mutex<OverlayState>>,
    limits: OverlayLimits,
}

impl std::fmt::Debug for OverlayFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayFs")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn lock(m: &Mutex<OverlayState>) -> MutexGuard<'_, OverlayState> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A walk of the overlay over the base.
struct Walked {
    walk: Walk,
    /// Where the node at the end is in the base tree, when the base shows there.
    base: Option<FtpPath>,
}

impl From<Walk> for Walked {
    fn from(walk: Walk) -> Self {
        Self { walk, base: None }
    }
}

impl OverlayFs {
    /// An overlay over `base`.
    pub fn new(base: Arc<dyn FtpFileSystem>, limits: OverlayLimits) -> Self {
        Self {
            base,
            state: Arc::new(Mutex::new(OverlayState::default())),
            limits,
        }
    }

    /// Number of overlay entries and bytes of content kept.
    pub fn usage(&self) -> (usize, u64) {
        let s = lock(&self.state);
        (s.nodes.len(), s.bytes)
    }

    fn node_at(&self, names: &[Vec<u8>]) -> Option<OvNode> {
        lock(&self.state).nodes.get(names).cloned()
    }

    /// One pass over `path`: at each level what the overlay holds, else what the base has
    /// there, the links of both followed in the merged tree. The base is asked about a
    /// level only while it has the ones above.
    async fn walked(&self, path: &FtpPath, follow_last: bool) -> Walked {
        let mut current = path.clone();
        let mut passed = Vec::new();
        let mut links = 0usize;
        'follow: loop {
            let names = current.components();
            let mut base: Option<FtpPath> = None;
            for i in 0..=names.len() {
                let at = names.get(..i).unwrap_or_default();
                let last = i == names.len();
                // A name longer than the filesystem takes is not looked up.
                if at.last().is_some_and(|n| n.len() > NAME_MAX) {
                    return Walk::stopped(passed, current, FsError::NameTooLong).into();
                }
                base = match names.get(i.wrapping_sub(1)) {
                    Some(name) if i > 0 => base.map(|b| b.join(name)),
                    _ => Some(FtpPath::root()),
                };
                let meta = match self.node_at(at) {
                    Some(OvNode::Deleted) => None,
                    Some(OvNode::Dir { meta, under }) => {
                        match under {
                            Under::Same => {}
                            Under::Nothing => base = None,
                            Under::At(b) => base = Some(b),
                        }
                        Some(meta)
                    }
                    Some(OvNode::File { meta, .. } | OvNode::Moved { meta, .. }) => {
                        base = None;
                        Some(meta)
                    }
                    None => match &base {
                        Some(b) => self.base.lstat(b).await.ok(),
                        None => None,
                    },
                };
                let Some(meta) = meta else {
                    return Walk::missing(passed, current, last).into();
                };
                if let FileKind::Symlink { target } = &meta.kind
                    && (follow_last || !last)
                {
                    links = links.saturating_add(1);
                    let next = if links > MAX_LINKS {
                        Err(FsError::NotFound)
                    } else {
                        linked(at, target, names.get(i..).unwrap_or_default())
                    };
                    match next {
                        Ok(next) => current = next,
                        Err(e) => return Walk::stopped(passed, current, e).into(),
                    }
                    continue 'follow;
                }
                if last {
                    let walk = Walk {
                        passed,
                        stopped: None,
                        node: Ok(meta),
                        path: current,
                    };
                    return Walked { walk, base };
                }
                let dir = meta.is_dir();
                passed.push(meta);
                if !dir {
                    return Walk::stopped(passed, current, FsError::NotADirectory).into();
                }
            }
            // The last name returns above.
            return Walk::missing(passed, current, true).into();
        }
    }

    /// The overlay holds `path` in no more entries and no more names than it may.
    fn check_new(&self, path: &FtpPath) -> Result<(), FsError> {
        check_names(path)?;
        if path.components().len() > self.limits.max_depth {
            return Err(FsError::NameTooLong);
        }
        Ok(())
    }

    fn check_room(&self, s: &OverlayState, path: &FtpPath) -> Result<(), FsError> {
        if !s.nodes.contains_key(path) && s.nodes.len() >= self.limits.max_entries {
            return Err(FsError::NoSpace);
        }
        Ok(())
    }

    fn put(&self, path: FtpPath, node: OvNode) -> Result<(), FsError> {
        let mut s = lock(&self.state);
        self.check_room(&s, &path)?;
        let old = s.nodes.get(&path).map_or(0, OvNode::bytes);
        let total = s.bytes.saturating_sub(old).saturating_add(node.bytes());
        if total > self.limits.max_bytes {
            return Err(FsError::NoSpace);
        }
        s.insert(path, node);
        Ok(())
    }

    /// Records `path` with its metadata changed; without `follow` a link named last is
    /// what changes.
    async fn change_meta(
        &self,
        path: &FtpPath,
        follow: bool,
        change: impl FnOnce(&mut FileMeta) + Send,
    ) -> Result<(), FsError> {
        let found = self.walked(path, follow).await;
        let mut meta = found.walk.node?;
        let path = found.walk.path;
        change(&mut meta);
        let node = match self.node_at(path.components()) {
            Some(OvNode::File { content, .. }) => OvNode::File { meta, content },
            Some(OvNode::Moved { from, .. }) => OvNode::Moved { meta, from },
            Some(OvNode::Dir { under, .. }) => OvNode::Dir { meta, under },
            Some(OvNode::Deleted) => return Err(FsError::NotFound),
            None if meta.is_dir() => OvNode::Dir {
                meta,
                under: Under::Same,
            },
            None => OvNode::Moved {
                meta,
                from: found.base.ok_or(FsError::NotFound)?,
            },
        };
        self.put(path, node)
    }

    /// The names of the directory `found`, at most `max`.
    async fn entries(&self, found: &Walked, max: usize) -> Result<Vec<DirEntry>, FsError> {
        let dir = &found.walk.path;
        let depth = dir.components().len().saturating_add(1);
        let here: Vec<(Vec<u8>, Option<FileMeta>)> = lock(&self.state)
            .below(dir)
            .filter(|(p, _)| p.components().len() == depth)
            .filter_map(|(p, n)| {
                let meta = match n {
                    OvNode::Deleted => None,
                    OvNode::Dir { meta, .. }
                    | OvNode::File { meta, .. }
                    | OvNode::Moved { meta, .. } => Some(meta.clone()),
                };
                Some((p.name()?.to_vec(), meta))
            })
            .collect();
        let mut entries: BTreeMap<Vec<u8>, DirEntry> = BTreeMap::new();
        let mut order: Vec<Vec<u8>> = Vec::new();
        if let Some(base) = &found.base {
            // What the overlay removed must not push the rest out of the first `max`.
            let removed = here.iter().filter(|(_, m)| m.is_none()).count();
            for e in self.base.list(base, max.saturating_add(removed)).await? {
                order.push(e.name.clone());
                entries.insert(e.name.clone(), e);
            }
        }
        for (name, meta) in here {
            let Some(meta) = meta else {
                entries.remove(&name);
                continue;
            };
            if !entries.contains_key(&name) {
                order.push(name.clone());
            }
            entries.insert(name.clone(), DirEntry { name, meta });
        }
        Ok(order
            .into_iter()
            .filter_map(|name| entries.remove(&name))
            .take(max)
            .collect())
    }

    /// The directory at `path`, links followed.
    async fn directory(&self, path: &FtpPath) -> Result<Walked, FsError> {
        let found = self.walked(path, true).await;
        match &found.walk.node {
            Ok(m) if m.is_dir() => Ok(found),
            Ok(_) => Err(FsError::NotADirectory),
            Err(e) => Err(e.clone()),
        }
    }
}

/// Where `path` of a walk would be made: the directory above it was there, nothing is at it.
fn vacant(found: &Walked) -> Result<(FtpPath, FileMeta), FsError> {
    if let Some(e) = &found.walk.stopped {
        return Err(e.clone());
    }
    if found.walk.node.is_ok() {
        return Err(FsError::AlreadyExists);
    }
    let parent = found.walk.passed.last().ok_or(FsError::PermissionDenied)?;
    Ok((found.walk.path.clone(), parent.clone()))
}

impl FtpFileSystem for OverlayFs {
    fn directory_order<'a>(&'a self, dir: &'a FtpPath) -> BoxFuture<'a, Option<Vec<Vec<u8>>>> {
        Box::pin(async move {
            let base = self.directory(dir).await.ok()?.base?;
            self.base.directory_order(&base).await
        })
    }

    fn stat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move { self.walked(path, true).await.walk.node })
    }

    fn lstat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move { self.walked(path, false).await.walk.node })
    }

    fn walk<'a>(&'a self, path: &'a FtpPath, follow_last: bool) -> BoxFuture<'a, Walk> {
        Box::pin(async move { self.walked(path, follow_last).await.walk })
    }

    fn list<'a>(
        &'a self,
        dir: &'a FtpPath,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        Box::pin(async move {
            let found = self.directory(dir).await?;
            self.entries(&found, max).await
        })
    }

    fn read<'a>(
        &'a self,
        path: &'a FtpPath,
        offset: u64,
        len: usize,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async move {
            let found = self.walked(path, true).await;
            if found.walk.node?.is_dir() {
                return Err(FsError::IsADirectory);
            }
            match self.node_at(found.walk.path.components()) {
                Some(OvNode::File { content, .. }) => Ok(slice_bytes(&content, offset, len)),
                Some(OvNode::Moved { from, .. }) => self.base.read(&from, offset, len).await,
                Some(OvNode::Dir { .. }) => Err(FsError::IsADirectory),
                Some(OvNode::Deleted) => Err(FsError::NotFound),
                None => {
                    let base = found.base.ok_or(FsError::NotFound)?;
                    self.base.read(&base, offset, len).await
                }
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FtpPath, now: i64) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (path, parent) = vacant(&self.walked(path, false).await)?;
            self.check_new(&path)?;
            let meta = FileMeta {
                kind: FileKind::Dir,
                size: 4096,
                mtime: now,
                nlink: 2,
                ..parent
            };
            let under = Under::Nothing;
            self.put(path, OvNode::Dir { meta, under })
        })
    }

    fn symlink<'a>(
        &'a self,
        path: &'a FtpPath,
        target: &'a [u8],
        now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (path, parent) = vacant(&self.walked(path, false).await)?;
            self.check_new(&path)?;
            // As long as a path may be on Linux (`PATH_MAX` with its NUL).
            if target.len() > 4095 {
                return Err(FsError::NameTooLong);
            }
            let meta = FileMeta {
                kind: FileKind::Symlink {
                    target: target.to_vec(),
                },
                size: target.len() as u64,
                mtime: now,
                mode: 0o777,
                nlink: 1,
                ..parent
            };
            let content = Bytes::new();
            self.put(path, OvNode::File { meta, content })
        })
    }

    fn remove_file<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let found = self.walked(path, false).await.walk;
            if found.node?.is_dir() {
                return Err(FsError::IsADirectory);
            }
            self.put(found.path, OvNode::Deleted)
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let found = self.walked(path, false).await;
            if found.walk.path.is_root() {
                return Err(FsError::Busy);
            }
            if !found.walk.node.clone()?.is_dir() {
                return Err(FsError::NotADirectory);
            }
            if !self.entries(&found, 1).await?.is_empty() {
                return Err(FsError::NotEmpty);
            }
            let path = found.walk.path;
            self.put(path.clone(), OvNode::Deleted)?;
            lock(&self.state).forget_below(&path);
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FtpPath,
        to: &'a FtpPath,
        now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            // A rename keeps the modification time, as on Unix.
            let _ = now;
            let source = self.walked(from, false).await;
            let dest = self.walked(to, false).await;
            let from = &source.walk.path;
            let to = &dest.walk.path;
            if from.is_root() || to.is_root() {
                return Err(FsError::Busy);
            }
            check_names(to)?;
            let meta = source.walk.node.clone()?;
            if let Some(e) = &dest.walk.stopped {
                return Err(e.clone());
            }
            // rename(2) of a file onto itself does nothing and succeeds.
            if to == from {
                return Ok(());
            }
            if to.starts_with(from) {
                return Err(FsError::InvalidArgument);
            }
            // rename(2) puts a directory over an empty one only, and nothing else over a
            // directory at all.
            if let Ok(existing) = &dest.walk.node {
                if existing.is_dir() {
                    if from.starts_with(to) {
                        return Err(FsError::NotEmpty);
                    }
                    if !meta.is_dir() {
                        return Err(FsError::IsADirectory);
                    }
                    if !self.entries(&dest, 1).await?.is_empty() {
                        return Err(FsError::NotEmpty);
                    }
                } else if meta.is_dir() {
                    return Err(FsError::NotADirectory);
                }
            }
            if to.components().len() > self.limits.max_depth {
                return Err(FsError::NameTooLong);
            }
            let node = match self.node_at(from.components()) {
                Some(n @ (OvNode::File { .. } | OvNode::Moved { .. })) => n,
                Some(OvNode::Dir { meta, under }) => {
                    let under = match under {
                        Under::Same => source.base.map_or(Under::Nothing, Under::At),
                        other => other,
                    };
                    OvNode::Dir { meta, under }
                }
                None => {
                    let base = source.base.ok_or(FsError::NotFound)?;
                    if meta.is_dir() {
                        OvNode::Dir {
                            meta,
                            under: Under::At(base),
                        }
                    } else {
                        OvNode::Moved { meta, from: base }
                    }
                }
                Some(OvNode::Deleted) => return Err(FsError::NotFound),
            };
            let mut s = lock(&self.state);
            // What was recorded below a directory goes with it; below an empty one in the
            // way there are only names it had removed.
            let moving: Vec<FtpPath> = s.below(from).map(|(p, _)| p.clone()).collect();
            let dropped = s.below(to).count();
            let added = usize::from(!s.nodes.contains_key(to))
                .saturating_add(usize::from(!s.nodes.contains_key(from)));
            if s.nodes.len().saturating_add(added).saturating_sub(dropped) > self.limits.max_entries
            {
                return Err(FsError::NoSpace);
            }
            let depth = |p: &FtpPath| {
                p.components()
                    .len()
                    .saturating_sub(from.components().len())
                    .saturating_add(to.components().len())
            };
            if moving.iter().any(|p| depth(p) > self.limits.max_depth) {
                return Err(FsError::NameTooLong);
            }
            s.forget_below(to);
            for p in moving {
                let Some(n) = s.remove(&p) else { continue };
                let mut new = to.components().to_vec();
                new.extend(p.components().iter().skip(from.components().len()).cloned());
                s.insert(FtpPath::from_components(new), n);
            }
            s.insert(to.clone(), node);
            s.insert(from.clone(), OvNode::Deleted);
            Ok(())
        })
    }

    fn set_mode<'a>(&'a self, path: &'a FtpPath, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, true, move |m| {
            m.mode = (m.mode & !0o7777) | (mode & 0o7777);
        }))
    }

    fn set_mtime<'a>(
        &'a self,
        path: &'a FtpPath,
        mtime: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, true, move |m| m.mtime = mtime))
    }

    fn set_owner<'a>(
        &'a self,
        path: &'a FtpPath,
        uid: u32,
        gid: u32,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, true, move |m| {
            m.uid = uid;
            m.gid = gid;
            name.clone_into(&mut m.owner);
            name.clone_into(&mut m.group);
        }))
    }

    fn set_link_owner<'a>(
        &'a self,
        path: &'a FtpPath,
        uid: u32,
        gid: u32,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if !matches!(self.lstat(path).await?.kind, FileKind::Symlink { .. }) {
                return Err(FsError::InvalidArgument);
            }
            self.change_meta(path, false, move |m| {
                m.uid = uid;
                m.gid = gid;
                name.clone_into(&mut m.owner);
                name.clone_into(&mut m.group);
            })
            .await
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a FtpPath,
        mode: WriteMode,
        offset: u64,
        now: i64,
    ) -> BoxFuture<'a, Result<Box<dyn FileWriter>, FsError>> {
        Box::pin(async move {
            // A name that must be new is taken even by a link that leads nowhere.
            let found = self.walked(path, mode != WriteMode::Unique).await.walk;
            if let Some(e) = found.stopped {
                return Err(e);
            }
            let path = found.path;
            if path.is_root() {
                return Err(FsError::PermissionDenied);
            }
            let existing = found.node.ok();
            self.check_new(&path)?;
            if let Some(m) = &existing {
                if m.is_dir() {
                    return Err(FsError::IsADirectory);
                }
                if mode == WriteMode::Unique {
                    return Err(FsError::AlreadyExists);
                }
            }
            {
                let s = lock(&self.state);
                self.check_room(&s, &path)?;
            }
            let parent = found
                .passed
                .last()
                .cloned()
                .ok_or(FsError::PermissionDenied)?;
            let keep = match (mode, &existing) {
                (WriteMode::Append, Some(m)) => m.size,
                (WriteMode::Store, _) => offset,
                _ => 0,
            };
            let mut content = Vec::new();
            let cap = self.limits.max_file_bytes;
            let mut pos = 0u64;
            while pos < keep.min(cap) {
                let want = usize::try_from((keep.min(cap) - pos).min(64 * 1024)).unwrap_or(0);
                let chunk = self.read(&path, pos, want).await.unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                pos = pos.saturating_add(chunk.len() as u64);
                content.extend_from_slice(&chunk);
            }
            // `REST` past the end leaves a hole, which reads as zeros.
            content.resize(usize::try_from(keep.min(cap)).unwrap_or(0), 0);
            // A file written over keeps its mode and owner; a new one takes the directory's.
            let mode = existing.as_ref().map_or(parent.mode & 0o666, |m| m.mode);
            let owned = existing.unwrap_or(parent);
            let meta = FileMeta {
                kind: FileKind::File,
                size: keep,
                mtime: now,
                mode,
                nlink: 1,
                ..owned
            };
            Ok(Box::new(OverlayWriter {
                state: Arc::clone(&self.state),
                limits: self.limits,
                path,
                meta,
                content,
            }) as Box<dyn FileWriter>)
        })
    }
}

struct OverlayWriter {
    state: Arc<Mutex<OverlayState>>,
    limits: OverlayLimits,
    path: FtpPath,
    meta: FileMeta,
    content: Vec<u8>,
}

impl FileWriter for OverlayWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), FsError>> {
        self.meta.size = self.meta.size.saturating_add(chunk.len() as u64);
        let room = self
            .limits
            .max_file_bytes
            .saturating_sub(self.content.len() as u64);
        let take = usize::try_from(room.min(chunk.len() as u64)).unwrap_or(0);
        self.content
            .extend_from_slice(chunk.get(..take).unwrap_or(&[]));
        Box::pin(ready(Ok(())))
    }

    fn finish(self: Box<Self>) -> BoxFuture<'static, Result<(), FsError>> {
        let this = *self;
        Box::pin(async move {
            let mut s = lock(&this.state);
            if !s.nodes.contains_key(&this.path) && s.nodes.len() >= this.limits.max_entries {
                return Err(FsError::NoSpace);
            }
            let old = s.nodes.get(&this.path).map_or(0, OvNode::bytes);
            let room = this
                .limits
                .max_bytes
                .saturating_sub(s.bytes.saturating_sub(old));
            let mut content = this.content;
            content.truncate(usize::try_from(room).unwrap_or(usize::MAX));
            let content = Bytes::from(content);
            s.insert(
                this.path,
                OvNode::File {
                    meta: this.meta,
                    content,
                },
            );
            Ok(())
        })
    }
}

/// One overlay per principal, so a returning attacker finds what they changed. Bounded: the
/// oldest principal is forgotten when `max_principals` is exceeded.
pub struct OverlayRegistry {
    base: Arc<dyn FtpFileSystem>,
    limits: OverlayLimits,
    max_principals: usize,
    overlays: Mutex<VecDeque<(String, Arc<OverlayFs>)>>,
}

impl std::fmt::Debug for OverlayRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayRegistry")
            .field("limits", &self.limits)
            .field("max_principals", &self.max_principals)
            .finish_non_exhaustive()
    }
}

impl OverlayRegistry {
    /// A registry over `base`.
    pub fn new(base: Arc<dyn FtpFileSystem>, limits: OverlayLimits, max_principals: usize) -> Self {
        Self {
            base,
            limits,
            max_principals: max_principals.max(1),
            overlays: Mutex::new(VecDeque::new()),
        }
    }

    /// The overlay of `principal`, created on first use.
    pub fn get(&self, principal: &str) -> Arc<OverlayFs> {
        let mut g = self
            .overlays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, o)) = g.iter().find(|(p, _)| p == principal) {
            return Arc::clone(o);
        }
        let o = Arc::new(OverlayFs::new(Arc::clone(&self.base), self.limits));
        g.push_back((principal.to_owned(), Arc::clone(&o)));
        while g.len() > self.max_principals {
            g.pop_front();
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(kind: FileKind) -> FileMeta {
        FileMeta {
            kind,
            size: 0,
            mtime: 1_700_000_000,
            mode: 0o755,
            nlink: 1,
            owner: "root".into(),
            group: "root".into(),
            uid: 0,
            gid: 0,
        }
    }

    fn base() -> Arc<MemoryFs> {
        let mut fs = MemoryFs::new(false, meta(FileKind::Dir));
        fs.add_dir(&FtpPath::parse("/pub"), meta(FileKind::Dir))
            .unwrap();
        fs.add_file(
            &FtpPath::parse("/pub/a.txt"),
            meta(FileKind::File),
            Bytes::from_static(b"hello world"),
        )
        .unwrap();
        fs.add_file(
            &FtpPath::parse("/etc/passwd"),
            meta(FileKind::File),
            Bytes::from_static(b"root:x:0:0\n"),
        )
        .unwrap();
        Arc::new(fs)
    }

    fn names(v: &[DirEntry]) -> Vec<String> {
        v.iter()
            .map(|e| String::from_utf8_lossy(&e.name).into_owned())
            .collect()
    }

    #[tokio::test]
    async fn memory_fs_basics() {
        let fs = base();
        let p = FtpPath::parse("/pub/a.txt");
        assert_eq!(fs.stat(&p).await.unwrap().size, 11);
        assert_eq!(&fs.read(&p, 6, 100).await.unwrap()[..], b"world");
        assert!(fs.read(&p, 100, 10).await.unwrap().is_empty());
        assert_eq!(
            names(&fs.list(&FtpPath::root(), 10).await.unwrap()),
            ["etc", "pub"]
        );
        assert_eq!(
            fs.stat(&FtpPath::parse("/pub/a.txt/x")).await,
            Err(FsError::NotADirectory)
        );
        assert_eq!(
            fs.stat(&FtpPath::parse("/nope")).await,
            Err(FsError::NotFound)
        );
        assert_eq!(
            fs.mkdir(&FtpPath::parse("/x"), 0).await,
            Err(FsError::ReadOnly)
        );
        // Implicit /etc got a link count of 2, the root 2 + 2 subdirectories.
        assert_eq!(fs.stat(&FtpPath::root()).await.unwrap().nlink, 4);
    }

    #[tokio::test]
    async fn seed_parses() {
        let yaml = r#"
case_insensitive: true
defaults: { owner: ftp, group: ftp, uid: 21, gid: 21, dir_mode: "0755", file_mode: "0644", mtime: "2025-06-01T08:00:00Z" }
entries:
  - { path: /Pub/ReadMe.txt, content: "hi\n" }
  - { path: /pub/fw.bin, size: 10, pattern: "AB" }
  - { path: /pub/link, type: symlink, target: ReadMe.txt }
  - { path: /pub/empty, type: dir, mode: 0o700 }
"#;
        let yaml = yaml.replace("0o700", "448");
        let seed: FsSeed = serde_yaml_ng::from_str(&yaml).unwrap();
        let fs = MemoryFs::from_seed(&seed).unwrap();
        let m = fs.stat(&FtpPath::parse("/PUB/readme.TXT")).await.unwrap();
        assert_eq!((m.size, m.mode, m.owner.as_str()), (3, 0o644, "ftp"));
        assert_eq!(
            &fs.read(&FtpPath::parse("/pub/fw.bin"), 3, 4).await.unwrap()[..],
            b"BABA"
        );
        assert_eq!(
            &fs.read(&FtpPath::parse("/pub/link"), 0, 10).await.unwrap()[..],
            b"hi\n"
        );
        let list = fs.list(&FtpPath::parse("/pub"), 10).await.unwrap();
        assert_eq!(names(&list), ["empty", "fw.bin", "link", "ReadMe.txt"]);
        assert!(matches!(list[2].meta.kind, FileKind::Symlink { .. }));
        assert_eq!(list[0].meta.mode, 0o700);
    }

    #[tokio::test]
    async fn overlay_never_changes_base() {
        let b = base();
        let o = OverlayFs::new(b.clone(), OverlayLimits::default());
        let p = FtpPath::parse("/pub/a.txt");
        o.remove_file(&p).await.unwrap();
        assert_eq!(o.stat(&p).await, Err(FsError::NotFound));
        assert!(b.stat(&p).await.is_ok());
        o.mkdir(&FtpPath::parse("/pub/new"), 5).await.unwrap();
        let mut w = o
            .open_write(&FtpPath::parse("/pub/new/up.bin"), WriteMode::Store, 0, 9)
            .await
            .unwrap();
        w.write(b"abc").await.unwrap();
        w.write(b"def").await.unwrap();
        w.finish().await.unwrap();
        assert_eq!(
            &o.read(&FtpPath::parse("/pub/new/up.bin"), 0, 99)
                .await
                .unwrap()[..],
            b"abcdef"
        );
        assert_eq!(
            names(&o.list(&FtpPath::parse("/pub"), 10).await.unwrap()),
            ["new"]
        );
        assert_eq!(
            names(&b.list(&FtpPath::parse("/pub"), 10).await.unwrap()),
            ["a.txt"]
        );
        // Deleting and re-creating a base directory hides its old children.
        o.remove_file(&FtpPath::parse("/etc/passwd")).await.unwrap();
        o.remove_dir(&FtpPath::parse("/etc")).await.unwrap();
        o.mkdir(&FtpPath::parse("/etc"), 1).await.unwrap();
        assert!(
            o.list(&FtpPath::parse("/etc"), 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            o.stat(&FtpPath::parse("/etc/passwd")).await,
            Err(FsError::NotFound)
        );
    }

    #[tokio::test]
    async fn overlay_rename_append_and_restart() {
        let o = OverlayFs::new(base(), OverlayLimits::default());
        let a = FtpPath::parse("/pub/a.txt");
        let b = FtpPath::parse("/pub/b.txt");
        o.rename(&a, &b, 7).await.unwrap();
        assert_eq!(&o.read(&b, 0, 99).await.unwrap()[..], b"hello world");
        assert_eq!(o.stat(&a).await, Err(FsError::NotFound));
        let mut w = o.open_write(&b, WriteMode::Append, 0, 8).await.unwrap();
        w.write(b"!").await.unwrap();
        w.finish().await.unwrap();
        assert_eq!(&o.read(&b, 0, 99).await.unwrap()[..], b"hello world!");
        let mut w = o.open_write(&b, WriteMode::Store, 5, 8).await.unwrap();
        w.write(b"XY").await.unwrap();
        w.finish().await.unwrap();
        assert_eq!(&o.read(&b, 0, 99).await.unwrap()[..], b"helloXY");
        assert!(matches!(
            o.open_write(&b, WriteMode::Unique, 0, 8).await,
            Err(FsError::AlreadyExists)
        ));
    }

    #[tokio::test]
    async fn overlay_keeps_base_entries_of_a_directory_whose_metadata_changed() {
        let o = OverlayFs::new(base(), OverlayLimits::default());
        let dir = FtpPath::parse("/pub");
        o.mkdir(&FtpPath::parse("/pub/new"), 7).await.unwrap();
        o.set_mtime(&dir, 7).await.unwrap();
        assert_eq!(names(&o.list(&dir, 10).await.unwrap()), ["a.txt", "new"]);
        assert_eq!(o.remove_dir(&dir).await, Err(FsError::NotEmpty));
        // A directory that exists only in the overlay lists what was made in it.
        let new = FtpPath::parse("/pub/new");
        assert!(o.list(&new, 10).await.unwrap().is_empty());
        o.mkdir(&FtpPath::parse("/pub/new/deeper"), 8)
            .await
            .unwrap();
        assert_eq!(names(&o.list(&new, 10).await.unwrap()), ["deeper"]);
        // Renaming a file onto itself changes nothing.
        let a = FtpPath::parse("/pub/a.txt");
        o.rename(&a, &a, 9).await.unwrap();
        assert_eq!(&o.read(&a, 0, 99).await.unwrap()[..], b"hello world");
    }

    #[tokio::test]
    async fn overlay_is_bounded() {
        let limits = OverlayLimits {
            max_entries: 2,
            max_bytes: 4,
            max_file_bytes: 3,
            ..OverlayLimits::default()
        };
        let o = OverlayFs::new(base(), limits);
        let mut w = o
            .open_write(&FtpPath::parse("/pub/x"), WriteMode::Store, 0, 1)
            .await
            .unwrap();
        w.write(b"123456").await.unwrap();
        w.finish().await.unwrap();
        let m = o.stat(&FtpPath::parse("/pub/x")).await.unwrap();
        assert_eq!(m.size, 6);
        assert_eq!(
            &o.read(&FtpPath::parse("/pub/x"), 0, 99).await.unwrap()[..],
            b"123"
        );
        o.mkdir(&FtpPath::parse("/d1"), 1).await.unwrap();
        assert_eq!(
            o.mkdir(&FtpPath::parse("/d2"), 1).await,
            Err(FsError::NoSpace)
        );
        assert_eq!(o.usage(), (2, 3));
    }

    fn path(p: &str) -> FtpPath {
        FtpPath::parse(p)
    }

    #[tokio::test]
    async fn overlay_renames_a_directory_with_what_is_in_it() {
        let o = OverlayFs::new(base(), OverlayLimits::default());
        o.mkdir(&path("/pub/new"), 1).await.unwrap();
        o.rename(&path("/pub/a.txt"), &path("/pub/new/a.txt"), 2)
            .await
            .unwrap();
        o.rename(&path("/etc"), &path("/pub/etc"), 3).await.unwrap();
        o.rename(&path("/pub"), &path("/srv"), 4).await.unwrap();
        assert_eq!(o.stat(&path("/pub")).await, Err(FsError::NotFound));
        assert_eq!(o.stat(&path("/etc/passwd")).await, Err(FsError::NotFound));
        assert_eq!(
            names(&o.list(&path("/srv"), 10).await.unwrap()),
            ["etc", "new"]
        );
        for moved in ["/srv/etc/passwd", "/srv/new/a.txt"] {
            assert!(o.read(&path(moved), 0, 99).await.is_ok(), "{moved}");
        }
        // What was renamed changes like anything else, under its new name.
        o.set_mode(&path("/srv/etc/passwd"), 0o600).await.unwrap();
        o.remove_file(&path("/srv/etc/passwd")).await.unwrap();
        assert!(o.list(&path("/srv/etc"), 10).await.unwrap().is_empty());
        o.remove_dir(&path("/srv/etc")).await.unwrap();
        // Over an empty directory, and never into itself.
        o.mkdir(&path("/empty"), 5).await.unwrap();
        assert_eq!(
            o.rename(&path("/srv"), &path("/srv/new/x"), 6).await,
            Err(FsError::InvalidArgument)
        );
        o.rename(&path("/srv"), &path("/empty"), 6).await.unwrap();
        assert_eq!(names(&o.list(&path("/empty"), 10).await.unwrap()), ["new"]);
        assert_eq!(
            names(&o.list(&FtpPath::root(), 10).await.unwrap()),
            ["empty"]
        );
    }

    #[tokio::test]
    async fn overlay_keeps_a_directory_that_still_has_entries() {
        let mut fs = MemoryFs::new(false, meta(FileKind::Dir));
        for name in ["/d/a", "/d/b"] {
            fs.add_file(&path(name), meta(FileKind::File), Bytes::new())
                .unwrap();
        }
        let o = OverlayFs::new(Arc::new(fs), OverlayLimits::default());
        o.remove_file(&path("/d/a")).await.unwrap();
        // One removed name at the head of the listing hides none of the others.
        assert_eq!(names(&o.list(&path("/d"), 1).await.unwrap()), ["b"]);
        assert_eq!(o.remove_dir(&path("/d")).await, Err(FsError::NotEmpty));
    }

    #[tokio::test]
    async fn overlay_owns_a_link_and_not_what_it_names() {
        let o = OverlayFs::new(base(), OverlayLimits::default());
        let (link, target) = (path("/pub/l"), path("/etc/passwd"));
        o.symlink(&link, b"/etc/passwd", 1).await.unwrap();
        o.set_link_owner(&link, 7, 8, "u").await.unwrap();
        assert_eq!(o.stat(&target).await.unwrap().uid, 0);
        assert_eq!(o.stat(&link).await.unwrap().uid, 0);
        let own = o.lstat(&link).await.unwrap();
        assert_eq!((own.uid, own.gid, own.owner.as_str()), (7, 8, "u"));
        assert_eq!(
            o.set_link_owner(&target, 7, 8, "u").await,
            Err(FsError::InvalidArgument)
        );
        // A walk through a link passes what is on the way to its target.
        o.symlink(&path("/pub/e"), b"../etc", 1).await.unwrap();
        let walk = o.walk(&path("/pub/e/passwd"), true).await;
        assert_eq!(walk.path, target);
        assert_eq!(walk.passed.len(), 4, "/, /pub, /, /etc");
        // A link of the base tree leads where the overlay now is.
        o.symlink(&path("/pub/loop"), b"loop", 1).await.unwrap();
        assert_eq!(o.stat(&path("/pub/loop")).await, Err(FsError::NotFound));
        assert!(o.lstat(&path("/pub/loop")).await.is_ok());
    }

    #[tokio::test]
    async fn overlay_bounds_the_depth() {
        let limits = OverlayLimits {
            max_depth: 3,
            ..OverlayLimits::default()
        };
        let o = OverlayFs::new(base(), limits);
        o.mkdir(&path("/pub/b"), 1).await.unwrap();
        o.mkdir(&path("/pub/b/c"), 1).await.unwrap();
        let deep = path("/pub/b/c/d");
        assert_eq!(o.mkdir(&deep, 1).await, Err(FsError::NameTooLong));
        assert_eq!(o.symlink(&deep, b"x", 1).await, Err(FsError::NameTooLong));
        assert!(matches!(
            o.open_write(&deep, WriteMode::Store, 0, 1).await,
            Err(FsError::NameTooLong)
        ));
        // Nor by moving a tree further down.
        o.mkdir(&path("/x"), 1).await.unwrap();
        o.mkdir(&path("/x/y"), 1).await.unwrap();
        assert_eq!(
            o.rename(&path("/x"), &path("/pub/b/x"), 1).await,
            Err(FsError::NameTooLong)
        );
        assert!(o.stat(&path("/x/y")).await.is_ok());
    }

    #[tokio::test]
    async fn overwriting_a_file_keeps_its_owner() {
        let o = OverlayFs::new(base(), OverlayLimits::default());
        let dir = path("/pub");
        let file = path("/pub/a.txt");
        o.set_owner(&file, 5, 5, "u").await.unwrap();
        o.set_owner(&dir, 9, 9, "d").await.unwrap();
        let mut w = o.open_write(&file, WriteMode::Store, 0, 2).await.unwrap();
        w.write(b"new").await.unwrap();
        w.finish().await.unwrap();
        assert_eq!(o.stat(&file).await.unwrap().uid, 5);
    }

    #[test]
    fn registry_is_bounded() {
        let r = OverlayRegistry::new(base(), OverlayLimits::default(), 2);
        let a = r.get("a");
        assert!(Arc::ptr_eq(&a, &r.get("a")));
        r.get("b");
        r.get("c");
        assert!(!Arc::ptr_eq(&a, &r.get("a")));
    }
}
