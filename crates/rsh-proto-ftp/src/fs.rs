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
                let next = linked(&at, target, after)?;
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

/// Where the link at `at` with `target` leads, with the names `after` it.
fn linked(at: &FtpPath, target: &[u8], after: &[Vec<u8>]) -> Result<FtpPath, FsError> {
    let mut next = if target.first() == Some(&b'/') {
        FtpPath::root()
    } else {
        at.parent()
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
}

impl Default for OverlayLimits {
    fn default() -> Self {
        Self {
            max_entries: 1024,
            max_bytes: 16 << 20,
            max_file_bytes: 4 << 20,
        }
    }
}

#[derive(Clone, Debug)]
enum OvNode {
    /// Whiteout: hides the base node and everything below it.
    Deleted,
    /// A directory; `opaque` hides base children (re-created after deletion).
    Dir { meta: FileMeta, opaque: bool },
    /// A file with (possibly truncated) content.
    File { meta: FileMeta, content: Bytes },
    /// A base file renamed here: content read from `from` in the base.
    Moved { meta: FileMeta, from: FtpPath },
}

#[derive(Debug, Default)]
struct OverlayState {
    nodes: BTreeMap<FtpPath, OvNode>,
    bytes: u64,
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

/// What the overlay says about a path.
enum View {
    /// Decided by the overlay.
    Node(OvNode),
    /// Hidden by a whiteout or an opaque directory above it.
    Hidden,
    /// Not in the overlay: ask the base.
    Base,
}

impl OverlayFs {
    /// Records `path` with its metadata changed.
    async fn change_meta(
        &self,
        path: &FtpPath,
        change: impl FnOnce(&mut FileMeta) + Send,
    ) -> Result<(), FsError> {
        let path = &self.through_links(path, true)?;
        let meta = self.stat_inner(path).await?;
        let changed = |mut m: FileMeta| {
            change(&mut m);
            m
        };
        let node = match self.view(path) {
            View::Node(OvNode::File { meta, content }) => OvNode::File {
                meta: changed(meta),
                content,
            },
            View::Node(OvNode::Moved { meta, from }) => OvNode::Moved {
                meta: changed(meta),
                from,
            },
            View::Node(OvNode::Dir { meta, opaque }) => OvNode::Dir {
                meta: changed(meta),
                opaque,
            },
            View::Base if meta.is_dir() => OvNode::Dir {
                meta: changed(meta),
                opaque: false,
            },
            View::Base => OvNode::Moved {
                meta: changed(meta),
                from: path.clone(),
            },
            View::Node(OvNode::Deleted) | View::Hidden => return Err(FsError::NotFound),
        };
        let mut s = lock(&self.state);
        if !s.nodes.contains_key(path) && s.nodes.len() >= self.limits.max_entries {
            return Err(FsError::NoSpace);
        }
        s.nodes.insert(path.clone(), node);
        Ok(())
    }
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

    fn view(&self, path: &FtpPath) -> View {
        let s = lock(&self.state);
        let mut p = FtpPath::root();
        let mut opaque_above = false;
        for c in path.components() {
            match s.nodes.get(&p) {
                Some(OvNode::Deleted | OvNode::File { .. } | OvNode::Moved { .. }) => {
                    return View::Hidden;
                }
                Some(OvNode::Dir { opaque: true, .. }) => opaque_above = true,
                Some(OvNode::Dir { .. }) => {}
                None if opaque_above => return View::Hidden,
                None => {}
            }
            p = p.join(c);
        }
        match s.nodes.get(path) {
            Some(OvNode::Deleted) => View::Hidden,
            Some(n) => View::Node(n.clone()),
            None if opaque_above => View::Hidden,
            None => View::Base,
        }
    }

    /// `path` with the symbolic links the overlay holds followed, at most [`MAX_LINKS`] of
    /// them; the base tree follows its own. Without `last` the final name is left as it is.
    fn through_links(&self, path: &FtpPath, last: bool) -> Result<FtpPath, FsError> {
        let mut current = path.clone();
        'follow: for _ in 0..=MAX_LINKS {
            let names = current.components();
            let mut at = FtpPath::root();
            for (i, name) in names.iter().enumerate() {
                at = at.join(name);
                let after = names.get(i.saturating_add(1)..).unwrap_or_default();
                if after.is_empty() && !last {
                    break;
                }
                let View::Node(OvNode::File { meta, .. }) = self.view(&at) else {
                    continue;
                };
                let FileKind::Symlink { target } = meta.kind else {
                    continue;
                };
                let next = linked(&at, &target, after)?;
                current = next;
                continue 'follow;
            }
            return Ok(current);
        }
        // A loop of links leads nowhere.
        Err(FsError::NotFound)
    }

    async fn stat_followed(&self, path: &FtpPath) -> Result<FileMeta, FsError> {
        let path = self.through_links(path, true)?;
        self.stat_inner(&path).await
    }

    async fn stat_inner(&self, path: &FtpPath) -> Result<FileMeta, FsError> {
        match self.view(path) {
            View::Node(OvNode::Dir { meta, .. })
            | View::Node(OvNode::File { meta, .. })
            | View::Node(OvNode::Moved { meta, .. }) => Ok(meta),
            View::Node(OvNode::Deleted) | View::Hidden => Err(FsError::NotFound),
            View::Base => self.base.stat(path).await,
        }
    }

    /// Whether children of `dir` come only from the overlay (a directory created or
    /// re-created there).
    /// Whether nothing of the base tree shows through at `dir`: an overlay directory made
    /// where something was removed or renamed away. (An overlay directory that only records
    /// new metadata of a base directory is not one.)
    fn overlay_only(&self, dir: &FtpPath) -> bool {
        matches!(self.view(dir), View::Node(OvNode::Dir { opaque: true, .. }))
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
        let add = match &node {
            OvNode::File { content, .. } => content.len() as u64,
            _ => 0,
        };
        let old = match s.nodes.get(&path) {
            Some(OvNode::File { content, .. }) => content.len() as u64,
            _ => 0,
        };
        let total = s.bytes.saturating_sub(old).saturating_add(add);
        if total > self.limits.max_bytes {
            return Err(FsError::NoSpace);
        }
        s.bytes = total;
        s.nodes.insert(path, node);
        Ok(())
    }

    async fn parent_is_dir(&self, path: &FtpPath) -> Result<(), FsError> {
        if path.is_root() {
            return Err(FsError::PermissionDenied);
        }
        match self.stat_inner(&path.parent()).await {
            Ok(m) if m.is_dir() => Ok(()),
            Ok(_) => Err(FsError::NotADirectory),
            Err(e) => Err(e),
        }
    }
}

impl FtpFileSystem for OverlayFs {
    fn directory_order<'a>(&'a self, dir: &'a FtpPath) -> BoxFuture<'a, Option<Vec<Vec<u8>>>> {
        Box::pin(async move {
            let dir = self.through_links(dir, true).ok()?;
            if self.overlay_only(&dir) {
                return None;
            }
            self.base.directory_order(&dir).await
        })
    }

    fn stat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(self.stat_followed(path))
    }

    fn list<'a>(
        &'a self,
        dir: &'a FtpPath,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        Box::pin(async move {
            let dir = &self.through_links(dir, true)?;
            let meta = self.stat_inner(dir).await?;
            if !meta.is_dir() {
                return Err(FsError::NotADirectory);
            }
            let mut entries: BTreeMap<Vec<u8>, DirEntry> = BTreeMap::new();
            let mut order: Vec<Vec<u8>> = Vec::new();
            if !self.overlay_only(dir) {
                let base = match self.base.list(dir, max).await {
                    // A directory made in the overlay has nothing under it in the base.
                    Err(FsError::NotFound | FsError::NotADirectory)
                        if matches!(self.view(dir), View::Node(OvNode::Dir { .. })) =>
                    {
                        Vec::new()
                    }
                    other => other?,
                };
                for e in base {
                    order.push(e.name.clone());
                    entries.insert(e.name.clone(), e);
                }
            }
            {
                let s = lock(&self.state);
                let depth = dir.components().len().saturating_add(1);
                for (p, n) in s.nodes.range(dir.clone()..) {
                    if !p.starts_with(dir) {
                        break;
                    }
                    if p.components().len() != depth {
                        continue;
                    }
                    let Some(name) = p.name() else { continue };
                    let name = name.to_vec();
                    match n {
                        OvNode::Deleted => {
                            entries.remove(&name);
                        }
                        OvNode::Dir { meta, .. }
                        | OvNode::File { meta, .. }
                        | OvNode::Moved { meta, .. } => {
                            if !entries.contains_key(&name) {
                                order.push(name.clone());
                            }
                            entries.insert(
                                name.clone(),
                                DirEntry {
                                    name,
                                    meta: meta.clone(),
                                },
                            );
                        }
                    }
                }
            }
            let mut out = Vec::new();
            for name in order {
                if out.len() >= max {
                    break;
                }
                if let Some(e) = entries.remove(&name) {
                    out.push(e);
                }
            }
            Ok(out)
        })
    }

    fn read<'a>(
        &'a self,
        path: &'a FtpPath,
        offset: u64,
        len: usize,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, true)?;
            match self.view(path) {
                View::Node(OvNode::File { content, .. }) => Ok(slice_bytes(&content, offset, len)),
                View::Node(OvNode::Moved { from, .. }) => self.base.read(&from, offset, len).await,
                View::Node(OvNode::Dir { .. }) => Err(FsError::IsADirectory),
                View::Node(OvNode::Deleted) | View::Hidden => Err(FsError::NotFound),
                View::Base => self.base.read(path, offset, len).await,
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FtpPath, now: i64) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, false)?;
            check_names(path)?;
            self.parent_is_dir(path).await?;
            if self.stat_inner(path).await.is_ok() {
                return Err(FsError::AlreadyExists);
            }
            let parent = self.stat_inner(&path.parent()).await?;
            let opaque = matches!(lock(&self.state).nodes.get(path), Some(OvNode::Deleted));
            self.put(
                path.clone(),
                OvNode::Dir {
                    meta: FileMeta {
                        kind: FileKind::Dir,
                        size: 4096,
                        mtime: now,
                        nlink: 2,
                        ..parent
                    },
                    opaque,
                },
            )
        })
    }

    fn symlink<'a>(
        &'a self,
        path: &'a FtpPath,
        target: &'a [u8],
        now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, false)?;
            check_names(path)?;
            self.parent_is_dir(path).await?;
            if self.stat_inner(path).await.is_ok() {
                return Err(FsError::AlreadyExists);
            }
            let parent = self.stat_inner(&path.parent()).await?;
            self.put(
                path.clone(),
                OvNode::File {
                    meta: FileMeta {
                        kind: FileKind::Symlink {
                            target: target.to_vec(),
                        },
                        size: target.len() as u64,
                        mtime: now,
                        mode: 0o777,
                        nlink: 1,
                        ..parent
                    },
                    content: Bytes::new(),
                },
            )
        })
    }

    fn remove_file<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, false)?;
            let meta = self.stat_inner(path).await?;
            if meta.is_dir() {
                return Err(FsError::IsADirectory);
            }
            self.put(path.clone(), OvNode::Deleted)
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, false)?;
            if path.is_root() {
                return Err(FsError::Busy);
            }
            let meta = self.stat_inner(path).await?;
            if !meta.is_dir() {
                return Err(FsError::NotADirectory);
            }
            if !self.list(path, 1).await?.is_empty() {
                return Err(FsError::NotEmpty);
            }
            self.put(path.clone(), OvNode::Deleted)
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FtpPath,
        to: &'a FtpPath,
        now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let from = &self.through_links(from, false)?;
            let to = &self.through_links(to, false)?;
            if from.is_root() || to.is_root() {
                return Err(FsError::Busy);
            }
            check_names(to)?;
            let meta = self.stat_inner(from).await?;
            self.parent_is_dir(to).await?;
            // rename(2) of a file onto itself does nothing and succeeds.
            if to == from {
                return Ok(());
            }
            if to.starts_with(from) {
                return Err(FsError::InvalidArgument);
            }
            // rename(2) puts a directory over an empty one only, and nothing else over a
            // directory at all.
            if let Ok(existing) = self.stat_inner(to).await {
                if existing.is_dir() {
                    if from.starts_with(to) {
                        return Err(FsError::NotEmpty);
                    }
                    if !meta.is_dir() {
                        return Err(FsError::IsADirectory);
                    }
                    if !self.list(to, 1).await?.is_empty() {
                        return Err(FsError::NotEmpty);
                    }
                } else if meta.is_dir() {
                    return Err(FsError::NotADirectory);
                }
            }
            let node = match self.view(from) {
                View::Node(OvNode::File { meta, content }) => OvNode::File { meta, content },
                View::Node(OvNode::Moved { meta, from }) => OvNode::Moved { meta, from },
                View::Node(OvNode::Dir { meta, .. }) => {
                    if !self.list(from, 1).await?.is_empty() {
                        return Err(FsError::Unsupported);
                    }
                    OvNode::Dir { meta, opaque: true }
                }
                View::Base if meta.is_dir() => {
                    if !self.list(from, 1).await?.is_empty() {
                        return Err(FsError::Unsupported);
                    }
                    OvNode::Dir { meta, opaque: true }
                }
                View::Base => OvNode::Moved {
                    meta: meta.clone(),
                    from: from.clone(),
                },
                View::Node(OvNode::Deleted) | View::Hidden => return Err(FsError::NotFound),
            };
            // A rename keeps the modification time, as on Unix.
            let _ = now;
            {
                let s = lock(&self.state);
                let new_entries = usize::from(!s.nodes.contains_key(to))
                    .saturating_add(usize::from(!s.nodes.contains_key(from)));
                if s.nodes.len().saturating_add(new_entries) > self.limits.max_entries {
                    return Err(FsError::NoSpace);
                }
            }
            let moved_bytes = match &node {
                OvNode::File { content, .. } => content.len() as u64,
                _ => 0,
            };
            let mut s = lock(&self.state);
            if let Some(OvNode::File { content, .. }) = s.nodes.get(to) {
                let n = content.len() as u64;
                s.bytes = s.bytes.saturating_sub(n);
            }
            if let Some(OvNode::File { content, .. }) = s.nodes.get(from) {
                let n = content.len() as u64;
                s.bytes = s.bytes.saturating_sub(n);
            }
            s.bytes = s.bytes.saturating_add(moved_bytes);
            s.nodes.insert(to.clone(), node);
            s.nodes.insert(from.clone(), OvNode::Deleted);
            Ok(())
        })
    }

    fn set_mode<'a>(&'a self, path: &'a FtpPath, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, move |m| {
            m.mode = (m.mode & !0o7777) | (mode & 0o7777);
        }))
    }

    fn set_mtime<'a>(
        &'a self,
        path: &'a FtpPath,
        mtime: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, move |m| m.mtime = mtime))
    }

    fn set_owner<'a>(
        &'a self,
        path: &'a FtpPath,
        uid: u32,
        gid: u32,
        name: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.change_meta(path, move |m| {
            m.uid = uid;
            m.gid = gid;
            name.clone_into(&mut m.owner);
            name.clone_into(&mut m.group);
        }))
    }

    fn open_write<'a>(
        &'a self,
        path: &'a FtpPath,
        mode: WriteMode,
        offset: u64,
        now: i64,
    ) -> BoxFuture<'a, Result<Box<dyn FileWriter>, FsError>> {
        Box::pin(async move {
            let path = &self.through_links(path, true)?;
            check_names(path)?;
            self.parent_is_dir(path).await?;
            let existing = self.stat_inner(path).await.ok();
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
                self.check_room(&s, path)?;
            }
            let parent = self.stat_inner(&path.parent()).await?;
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
                let chunk = self.read(path, pos, want).await.unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                pos = pos.saturating_add(chunk.len() as u64);
                content.extend_from_slice(&chunk);
            }
            // `REST` past the end leaves a hole, which reads as zeros.
            content.resize(usize::try_from(keep.min(cap)).unwrap_or(0), 0);
            let meta = FileMeta {
                kind: FileKind::File,
                size: keep,
                mtime: now,
                mode: existing.as_ref().map_or(parent.mode & 0o666, |m| m.mode),
                nlink: 1,
                ..parent
            };
            Ok(Box::new(OverlayWriter {
                state: Arc::clone(&self.state),
                limits: self.limits,
                path: path.clone(),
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
            let old = match s.nodes.get(&this.path) {
                Some(OvNode::File { content, .. }) => content.len() as u64,
                _ => 0,
            };
            let base = s.bytes.saturating_sub(old);
            let room = this.limits.max_bytes.saturating_sub(base);
            let mut content = this.content;
            content.truncate(usize::try_from(room).unwrap_or(usize::MAX));
            s.bytes = base.saturating_add(content.len() as u64);
            s.nodes.insert(
                this.path,
                OvNode::File {
                    meta: this.meta,
                    content: Bytes::from(content),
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
