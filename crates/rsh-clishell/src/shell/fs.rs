//! The virtual filesystem seen by the shell emulator.
//!
//! [`ShellFs`] is the trait the emulator works against; the virtual filesystem crate adapts
//! its per-actor overlay to it. [`MemFs`] is a complete in-memory implementation used by
//! tests and small personas, serialisable so a caller can persist an actor's state.
//!
//! Paths are [`VPath`]s: normalised, absolute, component lists. `..` at the root stays at the
//! root, so no sequence of path tricks can name anything outside the virtual tree — and the
//! tree is data in memory anyway: the host filesystem is never touched.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::error::DialectError;

/// A normalised absolute virtual path.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VPath(Vec<String>);

/// A path that cannot be represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path too deep")]
    TooDeep,
    #[error("name too long")]
    NameTooLong,
    #[error("empty path")]
    Empty,
}

impl VPath {
    /// `/`.
    pub fn root() -> Self {
        Self(Vec::new())
    }

    /// Resolves `input` against `base` lexically (`.` and `..` handled, `..` at the root
    /// ignored). `NUL` bytes are kept as part of names: the virtual tree has no C strings.
    pub fn resolve(
        base: &VPath,
        input: &str,
        max_depth: usize,
        max_name: usize,
    ) -> Result<VPath, PathError> {
        if input.is_empty() {
            return Err(PathError::Empty);
        }
        let mut parts = if input.starts_with('/') {
            Vec::new()
        } else {
            base.0.clone()
        };
        for c in input.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                name => {
                    if name.len() > max_name {
                        return Err(PathError::NameTooLong);
                    }
                    if parts.len() >= max_depth {
                        return Err(PathError::TooDeep);
                    }
                    parts.push(name.to_owned());
                }
            }
        }
        Ok(VPath(parts))
    }

    /// Parses an absolute path with generous limits (persona files, tests).
    pub fn parse(abs: &str) -> Result<VPath, PathError> {
        Self::resolve(&Self::root(), abs, 256, 1024)
    }

    /// Components.
    pub fn components(&self) -> &[String] {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The parent (`/` for `/`).
    pub fn parent(&self) -> VPath {
        let mut v = self.0.clone();
        v.pop();
        VPath(v)
    }

    /// Last component, `None` for `/`.
    pub fn file_name(&self) -> Option<&str> {
        self.0.last().map(String::as_str)
    }

    /// `self/name`.
    pub fn join(&self, name: &str) -> VPath {
        let mut v = self.0.clone();
        v.push(name.to_owned());
        VPath(v)
    }

    /// Whether `self` is `other` or below it.
    pub fn starts_with(&self, other: &VPath) -> bool {
        self.0.starts_with(&other.0)
    }
}

impl fmt::Display for VPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("/");
        }
        for c in &self.0 {
            write!(f, "/{c}")?;
        }
        Ok(())
    }
}

/// Kind of a filesystem object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

/// Metadata of a filesystem object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub kind: FileKind,
    /// Permission bits including set-id and sticky (`0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Modification time, Unix seconds.
    pub mtime: i64,
    pub nlink: u32,
    /// Allocated 1 KiB blocks, as `ls -s` and `total` count them.
    pub blocks: u64,
    /// Target of a symbolic link.
    pub target: Option<String>,
    /// Device numbers of a device node.
    pub rdev: Option<(u32, u32)>,
    pub inode: u64,
    /// Windows file attributes (`FILE_ATTRIBUTE_*` bits, see [`attribute`]), when the
    /// filesystem stores them for this object. The Unix shell ignores them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<u32>,
}

/// The Windows attribute bits the `cmd` flavour knows.
pub mod attribute {
    pub const READONLY: u32 = 0x01;
    pub const HIDDEN: u32 = 0x02;
    pub const SYSTEM: u32 = 0x04;
    pub const ARCHIVE: u32 = 0x20;
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    /// Metadata of the entry itself (symbolic links not followed).
    pub meta: FileMeta,
}

/// Filesystem errors, mapped by the shell to the dialect's error texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FsError {
    #[error("no such file or directory")]
    NotFound,
    #[error("not a directory")]
    NotADirectory,
    #[error("is a directory")]
    IsADirectory,
    #[error("permission denied")]
    PermissionDenied,
    #[error("file exists")]
    Exists,
    #[error("directory not empty")]
    NotEmpty,
    #[error("no space left on device")]
    NoSpace,
    #[error("too many levels of symbolic links")]
    Loop,
    #[error("file too large")]
    TooLarge,
    #[error("invalid argument")]
    Invalid,
    #[error("read-only file system")]
    ReadOnly,
}

impl FsError {
    /// Key used to look up the dialect's text for this error.
    pub fn key(self) -> &'static str {
        match self {
            Self::NotFound => "no_such_file",
            Self::NotADirectory => "not_a_directory",
            Self::IsADirectory => "is_a_directory",
            Self::PermissionDenied => "permission_denied",
            Self::Exists => "file_exists",
            Self::NotEmpty => "directory_not_empty",
            Self::NoSpace => "no_space",
            Self::Loop => "symlink_loop",
            Self::TooLarge => "file_too_large",
            Self::Invalid => "invalid_argument",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Ownership and time of an object being created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Creator {
    pub uid: u32,
    pub gid: u32,
    /// Permission bits after the umask.
    pub mode: u32,
    pub now: i64,
}

/// A file after [`ShellFs::append`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Appended {
    /// Its length in bytes.
    pub size: u64,
    /// SHA-256 of its content; `None` when the content could not be read back.
    pub sha256: Option<[u8; 32]>,
}

/// The filesystem interface of the shell emulator. Synchronous: implementations hold the
/// actor's tree in memory for the session (an overlay loaded before, persisted after).
pub trait ShellFs: Send + Sync {
    /// Metadata, following symbolic links.
    fn stat(&self, path: &VPath) -> Result<FileMeta, FsError>;
    /// Metadata of the object itself.
    fn lstat(&self, path: &VPath) -> Result<FileMeta, FsError>;
    /// Path with every symbolic link resolved.
    fn canonicalize(&self, path: &VPath) -> Result<VPath, FsError>;
    /// File content (following links). `TooLarge` above `max` bytes.
    fn read(&self, path: &VPath, max: usize) -> Result<Vec<u8>, FsError>;
    /// Entries of a directory (following links), without `.` and `..`, in name order.
    fn read_dir(&self, path: &VPath) -> Result<Vec<DirEntry>, FsError>;
    /// Writes a regular file, creating it with `who` if needed.
    fn write(
        &mut self,
        path: &VPath,
        data: &[u8],
        append: bool,
        who: Creator,
    ) -> Result<(), FsError>;
    /// Appends to a regular file, creating it with `who` if needed, and reports the file
    /// as it then is. A file that would grow beyond `max` bytes is left alone
    /// ([`FsError::TooLarge`]). The default reads the file back to hash it; an
    /// implementation that keeps a running hash need not.
    fn append(
        &mut self,
        path: &VPath,
        data: &[u8],
        max: usize,
        who: Creator,
    ) -> Result<Appended, FsError> {
        let old = match self.stat(path) {
            Ok(m) if m.kind == FileKind::File => m.size,
            Ok(_) | Err(FsError::NotFound) => 0,
            Err(e) => return Err(e),
        };
        let new = old.saturating_add(data.len() as u64);
        if new > max as u64 {
            return Err(FsError::TooLarge);
        }
        self.write(path, data, true, who)?;
        Ok(match self.read(path, max) {
            Ok(full) => Appended {
                size: full.len() as u64,
                sha256: Some(Sha256::digest(&full).into()),
            },
            Err(_) => Appended {
                size: self.stat(path).map_or(new, |m| m.size),
                sha256: None,
            },
        })
    }
    fn mkdir(&mut self, path: &VPath, who: Creator) -> Result<(), FsError>;
    /// Removes a non-directory, or a directory tree when `recursive`.
    fn remove(&mut self, path: &VPath, recursive: bool) -> Result<(), FsError>;
    /// Removes an empty directory.
    fn remove_dir(&mut self, path: &VPath) -> Result<(), FsError>;
    fn rename(&mut self, from: &VPath, to: &VPath) -> Result<(), FsError>;
    fn set_mode(&mut self, path: &VPath, mode: u32) -> Result<(), FsError>;
    fn set_owner(&mut self, path: &VPath, uid: u32, gid: u32) -> Result<(), FsError>;
    fn set_mtime(&mut self, path: &VPath, mtime: i64) -> Result<(), FsError>;
    fn symlink(&mut self, target: &str, link: &VPath, who: Creator) -> Result<(), FsError>;

    /// Stores Windows attributes ([`FileMeta::attributes`]). The default refuses with
    /// [`FsError::Invalid`].
    fn set_attributes(&mut self, path: &VPath, attributes: u32) -> Result<(), FsError> {
        let _ = (path, attributes);
        Err(FsError::Invalid)
    }

    /// Whether [`ShellFs::link`] creates hard links. When `false` (the default), `ln`
    /// without `-s` is reported as a miss instead of being emulated.
    fn supports_links(&self) -> bool {
        false
    }

    /// Creates a hard link: `new` becomes another name of the object `existing` names (a
    /// symbolic link in the last position is linked itself, not followed). Directories
    /// cannot be linked ([`FsError::PermissionDenied`]). The default refuses with
    /// [`FsError::Invalid`]; implementations that link also return `true` from
    /// [`ShellFs::supports_links`].
    fn link(&mut self, existing: &VPath, new: &VPath) -> Result<(), FsError> {
        let _ = (existing, new);
        Err(FsError::Invalid)
    }
}

// ---------------------------------------------------------------------------------------------
// In-memory implementation
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Content {
    data: Vec<u8>,
    /// Zero bytes logically following `data` (placeholders for large binaries).
    pad: u64,
    /// The hash of the content so far, once something has been appended.
    #[serde(skip)]
    hash: RunningHash,
}

/// A cache, not part of the content: two files with the same bytes are equal whether or not
/// either has been hashed.
#[derive(Clone, Debug, Default)]
struct RunningHash(Option<Sha256>);

impl PartialEq for RunningHash {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RunningHash {}

impl Content {
    fn len(&self) -> u64 {
        (self.data.len() as u64).saturating_add(self.pad)
    }
}

/// Levels a [`MemFs`] tree may have.
const MAX_TREE_DEPTH: usize = 256;

/// Levels below `node`.
fn height(node: &Node) -> usize {
    let mut deepest = 0;
    let mut todo = vec![(node, 0usize)];
    while let Some((n, level)) = todo.pop() {
        deepest = deepest.max(level);
        todo.extend(n.children.values().map(|c| (c, level + 1)));
    }
    deepest
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Node {
    meta: FileMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content: Option<Content>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    children: BTreeMap<String, Node>,
    /// A name of a shared object (hard link): its metadata and content are in
    /// [`MemFs::shared`]; `meta` keeps the kind and link target for path resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<u64>,
}

/// An object with several names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SharedObj {
    meta: FileMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content: Option<Content>,
    /// Names in the tree. Kept apart from `meta.nlink`, which a persona may set to any
    /// displayed value: the object is freed when its last name goes, whatever `nlink` says.
    #[serde(default)]
    names: u32,
}

/// An in-memory [`ShellFs`] with size limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemFs {
    root: Node,
    used_bytes: u64,
    nodes: u64,
    next_inode: u64,
    max_bytes: u64,
    max_nodes: u64,
    /// Objects with several names (hard links), by identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    shared: BTreeMap<u64, SharedObj>,
    #[serde(default)]
    next_shared: u64,
}

const MAX_HOPS: usize = 16;

fn blocks_for(size: u64) -> u64 {
    size.div_ceil(4096).saturating_mul(4)
}

impl MemFs {
    /// An empty tree (just `/`, `drwxr-xr-x root root`) with limits.
    pub fn new(max_bytes: u64, max_nodes: u64) -> Self {
        Self {
            root: Node {
                meta: FileMeta {
                    kind: FileKind::Dir,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    size: 4096,
                    mtime: 0,
                    nlink: 2,
                    blocks: 4,
                    target: None,
                    rdev: None,
                    inode: 2,
                    attributes: None,
                },
                content: None,
                children: BTreeMap::new(),
                link: None,
            },
            used_bytes: 0,
            nodes: 1,
            next_inode: 3,
            max_bytes,
            max_nodes,
            shared: BTreeMap::new(),
            next_shared: 1,
        }
    }

    /// Builds a tree from a persona description.
    pub fn from_spec(spec: &FsSpec, max_bytes: u64, max_nodes: u64) -> Result<Self, DialectError> {
        let mut fs = Self::new(max_bytes, max_nodes);
        fs.root.meta.mtime = spec.root_mtime.unwrap_or(spec.default_mtime);
        for (i, e) in spec.entries.iter().enumerate() {
            let loc = format!("fs.entries[{i}]");
            let path =
                VPath::parse(&e.path).map_err(|err| DialectError::new(&loc, err.to_string()))?;
            if path.is_root() {
                if let Some(m) = e.mode {
                    fs.root.meta.mode = m;
                }
                continue;
            }
            let mtime = e.mtime.unwrap_or(spec.default_mtime);
            // Parents.
            let mut cur = VPath::root();
            for c in path.parent().components() {
                cur = cur.join(c);
                if fs.lookup(&cur).is_none() {
                    let who = Creator {
                        uid: 0,
                        gid: 0,
                        mode: spec.default_dir_mode,
                        now: mtime,
                    };
                    fs.mkdir(&cur, who)
                        .map_err(|err| DialectError::new(&loc, err.to_string()))?;
                }
            }
            if let Some(t) = &e.link {
                let target =
                    VPath::parse(t).map_err(|err| DialectError::new(&loc, err.to_string()))?;
                fs.link(&target, &path)
                    .map_err(|err| DialectError::new(&loc, err.to_string()))?;
                continue;
            }
            let kind = e.kind.unwrap_or(if e.target.is_some() {
                FileKind::Symlink
            } else if e.content.is_some() || e.content_b64.is_some() || e.size.is_some() {
                FileKind::File
            } else {
                FileKind::Dir
            });
            let who = Creator {
                uid: e.uid.unwrap_or(0),
                gid: e.gid.unwrap_or(0),
                mode: e.mode.unwrap_or(match kind {
                    FileKind::Dir => spec.default_dir_mode,
                    FileKind::Symlink => 0o777,
                    _ => spec.default_file_mode,
                }),
                now: mtime,
            };
            let res = match kind {
                FileKind::Dir => {
                    if fs.lookup(&path).is_some() {
                        fs.set_mode(&path, who.mode)
                            .and_then(|_| fs.set_owner(&path, who.uid, who.gid))
                            .and_then(|_| fs.set_mtime(&path, mtime))
                    } else {
                        fs.mkdir(&path, who)
                    }
                }
                FileKind::Symlink => {
                    fs.symlink(e.target.as_deref().unwrap_or_default(), &path, who)
                }
                FileKind::File => {
                    let data = match (&e.content, &e.content_b64) {
                        (_, Some(b)) => base64::engine::general_purpose::STANDARD
                            .decode(b)
                            .map_err(|err| DialectError::new(&loc, err.to_string()))?,
                        (Some(t), None) => t.as_bytes().to_vec(),
                        (None, None) => Vec::new(),
                    };
                    let pad = e.size.unwrap_or(0).saturating_sub(data.len() as u64);
                    fs.write(&path, &data, false, who)
                        .and_then(|_| fs.set_pad(&path, pad))
                }
                other => fs.mknod(&path, other, e.rdev, who),
            };
            res.map_err(|err| DialectError::new(&loc, err.to_string()))?;
            if let Some(letters) = &e.attributes {
                let mut bits = 0;
                for c in letters.chars() {
                    bits |= match c.to_ascii_lowercase() {
                        'r' => attribute::READONLY,
                        'h' => attribute::HIDDEN,
                        's' => attribute::SYSTEM,
                        'a' => attribute::ARCHIVE,
                        other => {
                            return Err(DialectError::new(
                                &loc,
                                format!("unknown attribute {other:?}"),
                            ));
                        }
                    };
                }
                fs.set_attributes(&path, bits)
                    .map_err(|err| DialectError::new(&loc, err.to_string()))?;
            }
            if let Some(n) = e.nlink
                && let Ok((meta, _)) = fs.obj_mut(&path)
            {
                meta.nlink = n;
            }
            if kind == FileKind::Dir
                && let Some(n) = e.size
                && let Ok((meta, _)) = fs.obj_mut(&path)
            {
                meta.size = n;
            }
        }
        Ok(fs)
    }

    /// Bytes of file content stored.
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    fn lookup(&self, path: &VPath) -> Option<&Node> {
        let mut cur = &self.root;
        for c in path.components() {
            cur = cur.children.get(c)?;
        }
        Some(cur)
    }

    fn lookup_mut(&mut self, path: &VPath) -> Option<&mut Node> {
        let mut cur = &mut self.root;
        for c in path.components() {
            cur = cur.children.get_mut(c)?;
        }
        Some(cur)
    }

    /// Metadata of an entry (of its shared object, for a hard link).
    fn meta_of<'a>(&'a self, n: &'a Node) -> &'a FileMeta {
        match n.link.and_then(|id| self.shared.get(&id)) {
            Some(s) => &s.meta,
            None => &n.meta,
        }
    }

    /// Content of an entry (of its shared object, for a hard link).
    fn content_of<'a>(&'a self, n: &'a Node) -> Option<&'a Content> {
        match n.link {
            Some(id) => self.shared.get(&id).and_then(|s| s.content.as_ref()),
            None => n.content.as_ref(),
        }
    }

    /// Mutable metadata and content of the object at the resolved path `real`.
    fn obj_mut(&mut self, real: &VPath) -> Result<(&mut FileMeta, &mut Option<Content>), FsError> {
        let link = self.lookup(real).ok_or(FsError::NotFound)?.link;
        match link {
            Some(id) => {
                let s = self.shared.get_mut(&id).ok_or(FsError::Invalid)?;
                Ok((&mut s.meta, &mut s.content))
            }
            None => {
                let n = self.lookup_mut(real).ok_or(FsError::NotFound)?;
                Ok((&mut n.meta, &mut n.content))
            }
        }
    }

    /// Shared objects named in the tree at `node`, once per name.
    fn links_in(node: &Node, out: &mut Vec<u64>) {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if let Some(id) = n.link {
                out.push(id);
            }
            stack.extend(n.children.values());
        }
    }

    /// One name of each object in `ids` is gone: an object left without names is freed.
    fn unref(&mut self, ids: Vec<u64>) {
        for id in ids {
            let gone = match self.shared.get_mut(&id) {
                Some(s) => {
                    s.meta.nlink = s.meta.nlink.saturating_sub(1);
                    s.names = s.names.saturating_sub(1);
                    s.names == 0
                }
                None => false,
            };
            if gone && let Some(s) = self.shared.remove(&id) {
                let b = s.content.map_or(0, |c| c.data.len() as u64);
                self.used_bytes = self.used_bytes.saturating_sub(b);
            }
        }
    }

    /// Resolves symbolic links. With `follow_last`, a link in the last position is followed
    /// too. Missing last components are allowed (the returned path names where it would be).
    fn real(&self, path: &VPath, follow_last: bool) -> Result<VPath, FsError> {
        let mut todo: std::collections::VecDeque<String> =
            path.components().iter().cloned().collect();
        let mut cur = VPath::root();
        let mut hops = 0usize;
        while let Some(c) = todo.pop_front() {
            match c.as_str() {
                "" | "." => continue,
                ".." => {
                    cur = cur.parent();
                    continue;
                }
                _ => {}
            }
            let cand = cur.join(&c);
            let Some(node) = self.lookup(&cand) else {
                if todo.iter().any(|s| !s.is_empty() && s != ".") {
                    return Err(FsError::NotFound);
                }
                return Ok(cand);
            };
            let last = todo.is_empty();
            match node.meta.kind {
                FileKind::Symlink if !last || follow_last => {
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Err(FsError::Loop);
                    }
                    let target = node.meta.target.clone().unwrap_or_default();
                    if target.starts_with('/') {
                        cur = VPath::root();
                    }
                    for (i, t) in target.split('/').enumerate() {
                        todo.insert(i, t.to_owned());
                    }
                    if todo.len() > 4096 {
                        return Err(FsError::Loop);
                    }
                }
                FileKind::Dir => cur = cand,
                _ if !last => return Err(FsError::NotADirectory),
                _ => cur = cand,
            }
        }
        Ok(cur)
    }

    fn node(&self, path: &VPath, follow: bool) -> Result<&Node, FsError> {
        let real = self.real(path, follow)?;
        self.lookup(&real).ok_or(FsError::NotFound)
    }

    fn alloc_inode(&mut self) -> u64 {
        let i = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        i
    }

    fn insert_node(&mut self, path: &VPath, node: Node) -> Result<(), FsError> {
        if self.nodes >= self.max_nodes {
            return Err(FsError::NoSpace);
        }
        let parent_path = self.real(&path.parent(), true)?;
        if parent_path.components().len() >= MAX_TREE_DEPTH {
            return Err(FsError::Invalid);
        }
        let name = path.file_name().ok_or(FsError::Exists)?.to_owned();
        let is_dir = node.meta.kind == FileKind::Dir;
        let parent = self.lookup_mut(&parent_path).ok_or(FsError::NotFound)?;
        if parent.meta.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if parent.children.contains_key(&name) {
            return Err(FsError::Exists);
        }
        parent.children.insert(name, node);
        if is_dir {
            parent.meta.nlink = parent.meta.nlink.saturating_add(1);
        }
        self.nodes += 1;
        Ok(())
    }

    fn set_pad(&mut self, path: &VPath, pad: u64) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        let (meta, content) = self.obj_mut(&real)?;
        if let Some(c) = content {
            c.pad = pad;
            meta.size = c.len();
            meta.blocks = blocks_for(meta.size);
        }
        Ok(())
    }

    fn mknod(
        &mut self,
        path: &VPath,
        kind: FileKind,
        rdev: Option<(u32, u32)>,
        who: Creator,
    ) -> Result<(), FsError> {
        let inode = self.alloc_inode();
        self.insert_node(
            path,
            Node {
                meta: FileMeta {
                    kind,
                    mode: who.mode & 0o7777,
                    uid: who.uid,
                    gid: who.gid,
                    size: 0,
                    mtime: who.now,
                    nlink: 1,
                    blocks: 0,
                    target: None,
                    rdev,
                    inode,
                    attributes: None,
                },
                content: None,
                children: BTreeMap::new(),
                link: None,
            },
        )
    }

    fn count_tree(node: &Node) -> (u64, u64) {
        let mut nodes = 1u64;
        let mut bytes = node.content.as_ref().map_or(0, |c| c.data.len() as u64);
        for c in node.children.values() {
            let (n, b) = Self::count_tree(c);
            nodes = nodes.saturating_add(n);
            bytes = bytes.saturating_add(b);
        }
        (nodes, bytes)
    }
}

impl ShellFs for MemFs {
    fn stat(&self, path: &VPath) -> Result<FileMeta, FsError> {
        self.node(path, true).map(|n| self.meta_of(n).clone())
    }

    fn lstat(&self, path: &VPath) -> Result<FileMeta, FsError> {
        self.node(path, false).map(|n| self.meta_of(n).clone())
    }

    fn canonicalize(&self, path: &VPath) -> Result<VPath, FsError> {
        let real = self.real(path, true)?;
        self.lookup(&real).map(|_| real).ok_or(FsError::NotFound)
    }

    fn read(&self, path: &VPath, max: usize) -> Result<Vec<u8>, FsError> {
        let n = self.node(path, true)?;
        match n.meta.kind {
            FileKind::Dir => Err(FsError::IsADirectory),
            FileKind::File => {
                let c = self.content_of(n).ok_or(FsError::Invalid)?;
                if c.len() > max as u64 {
                    return Err(FsError::TooLarge);
                }
                let mut v = c.data.clone();
                v.resize(usize::try_from(c.len()).map_err(|_| FsError::TooLarge)?, 0);
                Ok(v)
            }
            _ => Ok(Vec::new()),
        }
    }

    fn read_dir(&self, path: &VPath) -> Result<Vec<DirEntry>, FsError> {
        let n = self.node(path, true)?;
        if n.meta.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        Ok(n.children
            .iter()
            .map(|(name, c)| DirEntry {
                name: name.clone(),
                meta: self.meta_of(c).clone(),
            })
            .collect())
    }

    fn write(
        &mut self,
        path: &VPath,
        data: &[u8],
        append: bool,
        who: Creator,
    ) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        if real.is_root() {
            return Err(FsError::IsADirectory);
        }
        let exists = self.lookup(&real).is_some();
        if !exists {
            let inode = self.alloc_inode();
            self.insert_node(
                &real,
                Node {
                    meta: FileMeta {
                        kind: FileKind::File,
                        mode: who.mode & 0o7777,
                        uid: who.uid,
                        gid: who.gid,
                        size: 0,
                        mtime: who.now,
                        nlink: 1,
                        blocks: 0,
                        target: None,
                        rdev: None,
                        inode,
                        attributes: None,
                    },
                    content: Some(Content {
                        data: Vec::new(),
                        pad: 0,
                        hash: RunningHash::default(),
                    }),
                    children: BTreeMap::new(),
                    link: None,
                },
            )?;
        }
        let max_bytes = self.max_bytes;
        let used = self.used_bytes;
        let (meta, content) = self.obj_mut(&real)?;
        match meta.kind {
            FileKind::Dir => return Err(FsError::IsADirectory),
            FileKind::File => {}
            // Writes to devices and pipes vanish.
            _ => return Ok(()),
        }
        let content = content.get_or_insert(Content {
            data: Vec::new(),
            pad: 0,
            hash: RunningHash::default(),
        });
        let old = content.data.len() as u64;
        let new_len = if append {
            old.saturating_add(content.pad)
                .saturating_add(data.len() as u64)
        } else {
            data.len() as u64
        };
        let new_used = used.saturating_sub(old).saturating_add(new_len);
        if new_used > max_bytes {
            return Err(FsError::NoSpace);
        }
        if append {
            if content.pad > 0 {
                let pad = usize::try_from(content.pad).map_err(|_| FsError::TooLarge)?;
                content
                    .data
                    .resize(content.data.len().saturating_add(pad), 0);
                content.pad = 0;
            }
            content.data.extend_from_slice(data);
            if let Some(h) = &mut content.hash.0 {
                h.update(data);
            }
        } else {
            content.data = data.to_vec();
            content.pad = 0;
            content.hash = RunningHash::default();
        }
        meta.size = content.len();
        meta.blocks = blocks_for(meta.size);
        meta.mtime = who.now;
        self.used_bytes = new_used;
        Ok(())
    }

    fn append(
        &mut self,
        path: &VPath,
        data: &[u8],
        max: usize,
        who: Creator,
    ) -> Result<Appended, FsError> {
        let old = match self.node(path, true) {
            Ok(n) => self.content_of(n).map_or(0, Content::len),
            Err(FsError::NotFound) => 0,
            Err(e) => return Err(e),
        };
        if old.saturating_add(data.len() as u64) > max as u64 {
            return Err(FsError::TooLarge);
        }
        self.write(path, data, true, who)?;
        let real = self.real(path, true)?;
        let (meta, content) = self.obj_mut(&real)?;
        if meta.kind != FileKind::File {
            // What a device or pipe swallowed is all there is to describe.
            return Ok(Appended {
                size: data.len() as u64,
                sha256: Some(Sha256::digest(data).into()),
            });
        }
        let Some(content) = content else {
            return Err(FsError::Invalid);
        };
        // Hashed once from the start, then only what each append adds.
        let hasher = content.hash.0.get_or_insert_with(|| {
            let mut h = Sha256::new();
            h.update(&content.data);
            h
        });
        Ok(Appended {
            size: content.data.len() as u64,
            sha256: Some(hasher.clone().finalize().into()),
        })
    }

    fn mkdir(&mut self, path: &VPath, who: Creator) -> Result<(), FsError> {
        let inode = self.alloc_inode();
        self.insert_node(
            path,
            Node {
                meta: FileMeta {
                    kind: FileKind::Dir,
                    mode: who.mode & 0o7777,
                    uid: who.uid,
                    gid: who.gid,
                    size: 4096,
                    mtime: who.now,
                    nlink: 2,
                    blocks: 4,
                    target: None,
                    rdev: None,
                    inode,
                    attributes: None,
                },
                content: None,
                children: BTreeMap::new(),
                link: None,
            },
        )
    }

    fn remove(&mut self, path: &VPath, recursive: bool) -> Result<(), FsError> {
        let real_parent = self.real(&path.parent(), true)?;
        let name = path
            .file_name()
            .ok_or(FsError::PermissionDenied)?
            .to_owned();
        let parent = self.lookup_mut(&real_parent).ok_or(FsError::NotFound)?;
        let node = parent.children.get(&name).ok_or(FsError::NotFound)?;
        let is_dir = node.meta.kind == FileKind::Dir;
        if is_dir && !recursive {
            return Err(FsError::IsADirectory);
        }
        let removed = parent.children.remove(&name).ok_or(FsError::NotFound)?;
        if is_dir {
            parent.meta.nlink = parent.meta.nlink.saturating_sub(1);
        }
        let (n, b) = Self::count_tree(&removed);
        self.nodes = self.nodes.saturating_sub(n);
        self.used_bytes = self.used_bytes.saturating_sub(b);
        let mut ids = Vec::new();
        Self::links_in(&removed, &mut ids);
        self.unref(ids);
        Ok(())
    }

    fn remove_dir(&mut self, path: &VPath) -> Result<(), FsError> {
        let n = self.node(path, false)?;
        if n.meta.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if !n.children.is_empty() {
            return Err(FsError::NotEmpty);
        }
        self.remove(path, true)
    }

    fn rename(&mut self, from: &VPath, to: &VPath) -> Result<(), FsError> {
        let from_parent = self.real(&from.parent(), true)?;
        let from_name = from.file_name().ok_or(FsError::Invalid)?.to_owned();
        let to_real = self.real(to, true)?;
        let src_real = from_parent.join(&from_name);
        if to_real.starts_with(&src_real) && to_real != src_real {
            return Err(FsError::Invalid);
        }
        if to_real == src_real {
            return Ok(());
        }
        let to_parent = to_real.parent();
        let to_name = to_real.file_name().ok_or(FsError::Invalid)?.to_owned();
        match self.lookup(&to_parent) {
            Some(p) if p.meta.kind == FileKind::Dir => {}
            Some(_) => return Err(FsError::NotADirectory),
            None => return Err(FsError::NotFound),
        }
        if let Some(existing) = self.lookup(&to_real) {
            if existing.meta.kind == FileKind::Dir {
                return Err(FsError::IsADirectory);
            }
            // Two names of one object: nothing to do (POSIX `rename`).
            let src_link = self.lookup(&src_real).and_then(|n| n.link);
            if src_link.is_some() && src_link == existing.link {
                return Ok(());
            }
        }
        // Moving one deep tree into another must not add up without end: walks over the
        // tree, its copy and its drop are recursive.
        let height = self.lookup(&src_real).map_or(0, height);
        if to_real.components().len().saturating_add(height) > MAX_TREE_DEPTH {
            return Err(FsError::Invalid);
        }
        let parent = self.lookup_mut(&from_parent).ok_or(FsError::NotFound)?;
        let node = parent
            .children
            .remove(&from_name)
            .ok_or(FsError::NotFound)?;
        let is_dir = node.meta.kind == FileKind::Dir;
        if is_dir {
            parent.meta.nlink = parent.meta.nlink.saturating_sub(1);
        }
        let dest = self.lookup_mut(&to_parent).ok_or(FsError::NotFound)?;
        if let Some(old) = dest.children.insert(to_name, node) {
            let (n, b) = Self::count_tree(&old);
            self.nodes = self.nodes.saturating_sub(n);
            self.used_bytes = self.used_bytes.saturating_sub(b);
            let mut ids = Vec::new();
            Self::links_in(&old, &mut ids);
            self.unref(ids);
        }
        if is_dir && let Some(dest) = self.lookup_mut(&to_parent) {
            dest.meta.nlink = dest.meta.nlink.saturating_add(1);
        }
        Ok(())
    }

    fn set_mode(&mut self, path: &VPath, mode: u32) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        let (meta, _) = self.obj_mut(&real)?;
        meta.mode = mode & 0o7777;
        Ok(())
    }

    fn set_owner(&mut self, path: &VPath, uid: u32, gid: u32) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        let (meta, _) = self.obj_mut(&real)?;
        meta.uid = uid;
        meta.gid = gid;
        Ok(())
    }

    fn set_mtime(&mut self, path: &VPath, mtime: i64) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        let (meta, _) = self.obj_mut(&real)?;
        meta.mtime = mtime;
        Ok(())
    }

    fn set_attributes(&mut self, path: &VPath, attributes: u32) -> Result<(), FsError> {
        let real = self.real(path, true)?;
        let (meta, _) = self.obj_mut(&real)?;
        meta.attributes = Some(attributes);
        Ok(())
    }

    fn symlink(&mut self, target: &str, link: &VPath, who: Creator) -> Result<(), FsError> {
        let inode = self.alloc_inode();
        self.insert_node(
            link,
            Node {
                meta: FileMeta {
                    kind: FileKind::Symlink,
                    mode: 0o777,
                    uid: who.uid,
                    gid: who.gid,
                    size: target.len() as u64,
                    mtime: who.now,
                    nlink: 1,
                    blocks: 0,
                    target: Some(target.to_owned()),
                    rdev: None,
                    inode,
                    attributes: None,
                },
                content: None,
                children: BTreeMap::new(),
                link: None,
            },
        )
    }

    fn supports_links(&self) -> bool {
        true
    }

    fn link(&mut self, existing: &VPath, new: &VPath) -> Result<(), FsError> {
        // The source: a symbolic link in the last position is linked itself.
        let src = self.real(existing, false)?;
        let src_node = self.lookup(&src).ok_or(FsError::NotFound)?;
        if src_node.meta.kind == FileKind::Dir {
            return Err(FsError::PermissionDenied);
        }
        let src_link = src_node.link;
        // The destination: checked in full before anything changes.
        let name = new.file_name().ok_or(FsError::Exists)?.to_owned();
        let dst_parent = self.real(&new.parent(), true)?;
        match self.lookup(&dst_parent) {
            Some(p) if p.meta.kind != FileKind::Dir => return Err(FsError::NotADirectory),
            Some(p) if p.children.contains_key(&name) => return Err(FsError::Exists),
            Some(_) => {}
            None => return Err(FsError::NotFound),
        }
        if self.nodes >= self.max_nodes {
            return Err(FsError::NoSpace);
        }
        // A first extra name turns the object into a shared one; its content moves, so the
        // byte count does not change.
        let id = match src_link {
            Some(id) if self.shared.contains_key(&id) => id,
            Some(_) => return Err(FsError::Invalid),
            None => {
                let id = self.next_shared;
                if self.shared.contains_key(&id) {
                    return Err(FsError::Invalid);
                }
                self.next_shared = self.next_shared.checked_add(1).ok_or(FsError::NoSpace)?;
                let node = self.lookup_mut(&src).ok_or(FsError::NotFound)?;
                let obj = SharedObj {
                    meta: node.meta.clone(),
                    content: node.content.take(),
                    names: 1,
                };
                node.link = Some(id);
                self.shared.insert(id, obj);
                id
            }
        };
        let obj = self.shared.get_mut(&id).ok_or(FsError::Invalid)?;
        obj.names = obj.names.checked_add(1).ok_or(FsError::NoSpace)?;
        obj.meta.nlink = obj.meta.nlink.saturating_add(1);
        // The new name keeps a copy of the kind and link target for path resolution.
        let meta = obj.meta.clone();
        let res = self.insert_node(
            &dst_parent.join(&name),
            Node {
                meta,
                content: None,
                children: BTreeMap::new(),
                link: Some(id),
            },
        );
        if res.is_err() {
            // Not reachable after the checks above; keeps the counts right regardless.
            self.unref(vec![id]);
        }
        res
    }
}

// ---------------------------------------------------------------------------------------------
// Persona description
// ---------------------------------------------------------------------------------------------

/// A filesystem as a persona describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsSpec {
    /// Modification time of entries that give none.
    #[serde(default)]
    pub default_mtime: i64,
    /// Modification time of `/` (default: `default_mtime`).
    #[serde(default)]
    pub root_mtime: Option<i64>,
    /// Mode of directories created implicitly or without one.
    #[serde(default = "dir_mode", deserialize_with = "de_mode")]
    pub default_dir_mode: u32,
    #[serde(default = "file_mode", deserialize_with = "de_mode")]
    pub default_file_mode: u32,
    pub entries: Vec<FsEntrySpec>,
}

fn dir_mode() -> u32 {
    0o755
}

fn file_mode() -> u32 {
    0o644
}

/// One object of a persona filesystem.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsEntrySpec {
    pub path: String,
    /// Inferred when absent: `target` → symlink, content or size → file, otherwise dir.
    #[serde(default)]
    pub kind: Option<FileKind>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_b64: Option<String>,
    /// Logical size; content is padded with zero bytes up to it. For a directory, the size
    /// it reports.
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub target: Option<String>,
    /// Octal string (`"0755"`) or integer.
    #[serde(default, deserialize_with = "de_mode_opt")]
    pub mode: Option<u32>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub mtime: Option<i64>,
    #[serde(default)]
    pub nlink: Option<u32>,
    #[serde(default)]
    pub rdev: Option<(u32, u32)>,
    /// Windows attributes as letters: `r` read-only, `h` hidden, `s` system, `a` archive.
    #[serde(default)]
    pub attributes: Option<String>,
    /// Makes this entry a hard link to the earlier entry at this absolute path (it shares
    /// that entry's metadata and content; other fields are ignored).
    #[serde(default)]
    pub link: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ModeRepr {
    Int(u32),
    Str(String),
}

fn parse_mode(r: ModeRepr) -> Result<u32, String> {
    match r {
        ModeRepr::Int(i) => Ok(i),
        ModeRepr::Str(s) => u32::from_str_radix(s.trim_start_matches("0o"), 8)
            .map_err(|e| format!("mode {s:?}: {e}")),
    }
}

fn de_mode<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    parse_mode(ModeRepr::deserialize(d)?).map_err(serde::de::Error::custom)
}

fn de_mode_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    match Option::<ModeRepr>::deserialize(d)? {
        Some(r) => parse_mode(r).map(Some).map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who() -> Creator {
        Creator {
            uid: 0,
            gid: 0,
            mode: 0o644,
            now: 100,
        }
    }

    #[test]
    fn resolve_never_escapes_root() {
        let base = VPath::parse("/home/user").unwrap();
        for p in [
            "../../../../etc/passwd",
            "/../../etc/passwd",
            "..//..//.//etc/passwd",
        ] {
            let r = VPath::resolve(&base, p, 64, 255).unwrap();
            assert_eq!(r.to_string(), "/etc/passwd");
        }
        assert_eq!(
            VPath::resolve(&base, "..", 64, 255).unwrap().to_string(),
            "/home"
        );
        assert_eq!(
            VPath::resolve(&base, "/", 64, 255).unwrap().to_string(),
            "/"
        );
        assert!(VPath::resolve(&base, &"a/".repeat(100), 64, 255).is_err());
        assert!(VPath::resolve(&base, &"x".repeat(300), 64, 255).is_err());
    }

    #[test]
    fn memfs_basic_ops_and_symlinks() {
        let mut fs = MemFs::new(1 << 20, 1000);
        let p = |s: &str| VPath::parse(s).unwrap();
        fs.mkdir(&p("/bin"), who()).unwrap();
        fs.write(&p("/bin/busybox"), b"\x7fELF", false, who())
            .unwrap();
        fs.symlink("busybox", &p("/bin/sh"), who()).unwrap();
        fs.symlink("/bin", &p("/sbin"), who()).unwrap();
        assert_eq!(fs.read(&p("/sbin/sh"), 100).unwrap(), b"\x7fELF");
        assert_eq!(fs.lstat(&p("/bin/sh")).unwrap().kind, FileKind::Symlink);
        assert_eq!(fs.canonicalize(&p("/sbin/sh")).unwrap(), p("/bin/busybox"));
        fs.symlink("loop2", &p("/loop1"), who()).unwrap();
        fs.symlink("loop1", &p("/loop2"), who()).unwrap();
        assert_eq!(fs.read(&p("/loop1"), 10), Err(FsError::Loop));
        // Links pointing above the root stay inside.
        fs.symlink("../../../../../bin", &p("/up"), who()).unwrap();
        assert_eq!(
            fs.canonicalize(&p("/up/busybox")).unwrap(),
            p("/bin/busybox")
        );
        fs.write(&p("/tmp"), b"x", false, who()).unwrap();
        assert_eq!(
            fs.write(&p("/tmp/x"), b"x", false, who()),
            Err(FsError::NotADirectory)
        );
        fs.write(&p("/f"), b"ab", true, who()).unwrap();
        fs.write(&p("/f"), b"cd", true, who()).unwrap();
        assert_eq!(fs.read(&p("/f"), 10).unwrap(), b"abcd");
        assert_eq!(fs.read(&p("/f"), 3), Err(FsError::TooLarge));
        fs.rename(&p("/f"), &p("/bin/g")).unwrap();
        assert_eq!(fs.read(&p("/bin/g"), 10).unwrap(), b"abcd");
        assert_eq!(fs.remove(&p("/bin"), false), Err(FsError::IsADirectory));
        let before = fs.used_bytes();
        fs.remove(&p("/bin"), true).unwrap();
        assert!(fs.used_bytes() < before);
        assert_eq!(fs.stat(&p("/bin/g")), Err(FsError::NotFound));
    }

    #[test]
    fn memfs_limits() {
        let mut fs = MemFs::new(10, 3);
        let p = |s: &str| VPath::parse(s).unwrap();
        assert_eq!(
            fs.write(&p("/a"), &[0; 11], false, who()),
            Err(FsError::NoSpace)
        );
        fs.write(&p("/a"), &[0; 5], false, who()).unwrap();
        fs.write(&p("/b"), &[0; 5], false, who()).unwrap();
        assert_eq!(fs.write(&p("/c"), b"", false, who()), Err(FsError::NoSpace));
    }

    #[test]
    fn spec_loading() {
        let yaml = r#"
default_mtime: 1700000000
entries:
  - { path: /etc/passwd, content: "root:x:0:0:root:/root:/bin/sh\n", mode: "0644" }
  - { path: /bin/busybox, content_b64: "f0VMRg==", size: 1000, mode: "0755" }
  - { path: /bin/sh, target: busybox }
  - { path: /tmp, mode: "1777" }
  - { path: /dev/null, kind: char_device, rdev: [1, 3], mode: "0666" }
"#;
        let spec: FsSpec = serde_yaml_ng::from_str(yaml).unwrap();
        let fs = MemFs::from_spec(&spec, 1 << 20, 1000).unwrap();
        let p = |s: &str| VPath::parse(s).unwrap();
        assert_eq!(fs.stat(&p("/bin/sh")).unwrap().size, 1000);
        assert_eq!(fs.stat(&p("/tmp")).unwrap().mode, 0o1777);
        assert_eq!(fs.read(&p("/bin/busybox"), 2000).unwrap().len(), 1000);
        assert_eq!(fs.stat(&p("/etc")).unwrap().kind, FileKind::Dir);
        assert_eq!(fs.stat(&p("/dev/null")).unwrap().kind, FileKind::CharDevice);
    }
}
