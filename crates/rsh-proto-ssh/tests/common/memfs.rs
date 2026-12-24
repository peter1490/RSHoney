//! An in-memory [`SshFileSystem`] that also takes the uploads, so that what a client puts can
//! be read back.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_proto_ssh::files::{
    DirEntry, FileAttributes, FileContext, FileSink, FsError, FsStats, IdNames, OpenFlags,
    SshFileSystem, UploadedFile, mode,
};

const NOW: u32 = 1_767_225_600;
/// Symbolic links followed in one lookup.
const MAX_LINKS: usize = 16;
/// Longest file.
const MAX_FILE: usize = 64 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(Vec<u8>),
    Link(String),
    /// A character device.
    Device,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub node: Node,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub atime: u32,
    /// Owner and group name.
    pub owner: &'static str,
    /// Link count, when it is not what the tree gives.
    pub nlink: Option<u32>,
}

impl Entry {
    pub fn new(node: Node, mode: u32) -> Entry {
        Entry {
            node,
            mode,
            uid: 0,
            gid: 0,
            mtime: NOW,
            atime: NOW,
            owner: "root",
            nlink: None,
        }
    }

    fn attributes(&self) -> FileAttributes {
        let (kind, size) = match &self.node {
            Node::Dir => (mode::S_IFDIR, 4096),
            Node::File(data) => (mode::S_IFREG, data.len()),
            Node::Link(target) => (mode::S_IFLNK, target.len()),
            Node::Device => (mode::S_IFCHR, 0),
        };
        FileAttributes {
            size: Some(size as u64),
            uid: Some(self.uid),
            gid: Some(self.gid),
            permissions: Some(kind | self.mode),
            atime: Some(self.atime),
            mtime: Some(self.mtime),
            owner: Some(self.owner.into()),
            group: Some(self.owner.into()),
            nlink: Some(self.nlink.unwrap_or(1)),
            extended: Vec::new(),
        }
    }
}

/// The tree, keyed by absolute path.
pub struct MemFs {
    entries: Mutex<BTreeMap<String, Entry>>,
    pub uploads: Mutex<Vec<UploadedFile>>,
    /// How each path was last opened for writing: `(append, truncate)`.
    pub opens: Mutex<BTreeMap<String, (bool, bool)>>,
    pub host: Host,
    /// Whether it has no names for user and group ids.
    pub nameless: std::sync::atomic::AtomicBool,
    /// For each directory listing: the names it returned, and `ticks` at the time.
    pub listings: Mutex<Vec<(usize, usize)>>,
    /// A count a test may advance from another task, to see that one got to run.
    pub ticks: std::sync::atomic::AtomicUsize,
    /// `ticks` at each `stat`.
    pub stats: Mutex<Vec<usize>>,
}

/// Who the tree belongs to and how it behaves.
pub struct Host {
    pub home: String,
    /// The time of everything that happens.
    pub now: u32,
    /// Owner and ids of what is created.
    pub user: (&'static str, u32),
    /// Trees that refuse changes, and files that refuse reads.
    pub read_only: Vec<String>,
    pub unreadable: Vec<String>,
    /// As a Linux file system does it: a file exists from the moment it is opened, reading
    /// touches the access time, and directories count their sub-directories.
    pub posix: bool,
    /// The account's umask: what a file or directory made without a mode lacks.
    pub umask: u32,
}

fn parent(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => path[..i].to_owned(),
    }
}

/// The file system `path` is on: `/dev` and `/proc` are mounted apart, as on Linux.
fn device_of(path: &str) -> u64 {
    match path.split('/').find(|part| !part.is_empty()) {
        Some("dev") => 8,
        Some("proc") => 9,
        _ => 7,
    }
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

impl MemFs {
    /// `/`, `/root` (the home), `/root/notes.txt`, `/root/docs/` and `/etc/hostname`;
    /// `/locked` refuses changes.
    pub fn new() -> MemFs {
        let mut entries = BTreeMap::new();
        for dir in ["/", "/root", "/root/docs", "/etc", "/locked", "/tmp"] {
            entries.insert(dir.to_owned(), Entry::new(Node::Dir, 0o755));
        }
        for (path, data) in [
            ("/root/notes.txt", "first line\nsecond line\n"),
            ("/root/docs/a.txt", "A"),
            ("/root/docs/b.log", "BB"),
            ("/etc/hostname", "decoy\n"),
        ] {
            entries.insert(
                path.to_owned(),
                Entry::new(Node::File(data.as_bytes().to_vec()), 0o644),
            );
        }
        MemFs::with(
            entries,
            Host {
                home: "/root".to_owned(),
                now: NOW,
                user: ("root", 0),
                read_only: vec!["/locked".to_owned()],
                unreadable: Vec::new(),
                posix: false,
                umask: 0o022,
            },
        )
    }

    pub fn with(entries: BTreeMap<String, Entry>, host: Host) -> MemFs {
        MemFs {
            entries: Mutex::new(entries),
            uploads: Mutex::new(Vec::new()),
            opens: Mutex::new(BTreeMap::new()),
            host,
            nameless: Default::default(),
            listings: Mutex::new(Vec::new()),
            ticks: Default::default(),
            stats: Default::default(),
        }
    }

    /// Puts an entry of root's at `path`.
    pub fn put(&self, path: &str, node: Node) {
        let entry = Entry::new(node, 0o644);
        self.entries.lock().unwrap().insert(path.to_owned(), entry);
    }

    /// Puts `entry` as it is at `path`.
    pub fn insert(&self, path: &str, entry: Entry) {
        self.entries.lock().unwrap().insert(path.to_owned(), entry);
    }

    /// Removes `path` and everything under it.
    pub fn forget(&self, path: &str) {
        let below = format!("{path}/");
        self.entries
            .lock()
            .unwrap()
            .retain(|p, _| p != path && !p.starts_with(&below));
    }

    /// The entry at the real path `path` as `stat` shows it.
    fn shown(&self, path: &str, entry: &Entry) -> FileAttributes {
        let mut attributes = entry.attributes();
        if self.host.posix && entry.nlink.is_none() && matches!(entry.node, Node::Dir) {
            let below = self.children(path);
            let dirs = below.iter().filter(|(_, e)| matches!(e.node, Node::Dir));
            attributes.nlink = Some(2 + dirs.count() as u32);
        }
        attributes
    }

    /// Notes that the entry at `path` was read (`relatime`).
    fn touch(&self, path: &str) {
        if !self.host.posix {
            return;
        }
        if let Some(e) = self.entries.lock().unwrap().get_mut(path) {
            let stale = e.atime <= e.mtime || e.atime.saturating_add(86_400) < self.host.now;
            if stale {
                e.atime = self.host.now;
            }
        }
    }

    /// A new entry of the session's user, made now.
    fn made(&self, node: Node, mode: u32) -> Entry {
        let mut e = Entry::new(node, mode);
        (e.owner, e.uid) = self.host.user;
        e.gid = e.uid;
        (e.atime, e.mtime) = (self.host.now, self.host.now);
        e
    }

    pub fn get(&self, path: &str) -> Option<Entry> {
        self.entries.lock().unwrap().get(path).cloned()
    }

    pub fn data(&self, path: &str) -> Option<Vec<u8>> {
        match self.get(path)?.node {
            Node::File(data) => Some(data),
            _ => None,
        }
    }

    /// `path` with every symbolic link in it replaced; the last component only if `follow`.
    fn resolve(&self, path: &str, follow: bool) -> Result<String, FsError> {
        if path.split('/').any(|part| part.len() > 255) {
            return Err(FsError::InvalidPath);
        }
        let entries = self.entries.lock().unwrap();
        let mut current = path.to_owned();
        let mut followed = Vec::new();
        'restart: for _ in 0..MAX_LINKS {
            let parts: Vec<&str> = current.split('/').filter(|p| !p.is_empty()).collect();
            let mut prefix = String::new();
            for (i, part) in parts.iter().enumerate() {
                prefix = format!("{prefix}/{part}");
                let last = i + 1 == parts.len();
                if !last && matches!(entries.get(&prefix).map(|e| &e.node), Some(Node::File(_))) {
                    return Err(FsError::NotADirectory);
                }
                if let Some(Entry {
                    node: Node::Link(target),
                    ..
                }) = entries.get(&prefix)
                    && (follow || !last)
                {
                    let mut next = if target.starts_with('/') {
                        target.clone()
                    } else {
                        join(&parent(&prefix), target)
                    };
                    for rest in &parts[i + 1..] {
                        next = join(&next, rest);
                    }
                    current = next;
                    followed.push(prefix.clone());
                    continue 'restart;
                }
            }
            drop(entries);
            for link in followed {
                self.touch(&link);
            }
            return Ok(if current.is_empty() {
                "/".to_owned()
            } else {
                current
            });
        }
        Err(FsError::Failure)
    }

    fn lookup(&self, path: &str, follow: bool) -> Result<Entry, FsError> {
        let real = self.resolve(path, follow)?;
        self.get(&real).ok_or(FsError::NotFound)
    }

    fn writable(&self, path: &str) -> Result<(), FsError> {
        if self
            .host
            .read_only
            .iter()
            .any(|p| path.starts_with(p.as_str()))
        {
            Err(FsError::PermissionDenied)
        } else {
            Ok(())
        }
    }

    /// Makes a socket file, as `bind` on Linux does: the directory is there and the user can
    /// write to it, and nothing is at the path. It stays behind (a plain file here).
    fn bind(&self, path: &str) -> Result<(), FsError> {
        let at = self.resolve(&parent(path), true)?;
        let dir = self.get(&at).ok_or(FsError::NotFound)?;
        if !matches!(dir.node, Node::Dir) {
            return Err(FsError::NotADirectory);
        }
        let (_, uid) = self.host.user;
        if !(uid == 0 || (dir.uid == uid && dir.mode & 0o200 != 0) || dir.mode & 0o002 != 0) {
            return Err(FsError::PermissionDenied);
        }
        let name = path.rsplit('/').next().unwrap_or_default();
        let at = join(&at, name);
        if name.is_empty() || self.get(&at).is_some() {
            return Err(FsError::AlreadyExists);
        }
        let socket = self.made(Node::File(Vec::new()), 0o600);
        self.insert(&at, socket);
        Ok(())
    }

    fn children(&self, dir: &str) -> Vec<(String, Entry)> {
        let prefix = if dir == "/" {
            "/".to_owned()
        } else {
            format!("{dir}/")
        };
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| {
                p.len() > prefix.len() && p.starts_with(&prefix) && !p[prefix.len()..].contains('/')
            })
            .map(|(p, e)| (p[prefix.len()..].to_owned(), e.clone()))
            .collect()
    }

    fn add(&self, path: &str, entry: Entry) -> Result<(), FsError> {
        self.writable(path)?;
        if !matches!(self.lookup(&parent(path), true)?.node, Node::Dir) {
            return Err(FsError::NotADirectory);
        }
        let real = self.resolve(path, false)?;
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(&real) {
            return Err(FsError::AlreadyExists);
        }
        entries.insert(real, entry);
        Ok(())
    }

    fn remove(&self, path: &str, directory: bool) -> Result<(), FsError> {
        self.writable(path)?;
        let real = self.resolve(path, false)?;
        let entry = self.get(&real).ok_or(FsError::NotFound)?;
        match (&entry.node, directory) {
            (Node::Dir, false) => return Err(FsError::IsADirectory),
            (Node::File(_) | Node::Link(_) | Node::Device, true) => {
                return Err(FsError::NotADirectory);
            }
            _ => {}
        }
        if directory && !self.children(&real).is_empty() {
            return Err(FsError::NotEmpty);
        }
        self.entries.lock().unwrap().remove(&real);
        Ok(())
    }

    fn move_entry(&self, from: &str, to: &str, overwrite: bool) -> Result<(), FsError> {
        self.writable(from)?;
        self.writable(to)?;
        let from = self.resolve(from, false)?;
        let to = self.resolve(to, false)?;
        if self.get(&from).is_none() {
            return Err(FsError::NotFound);
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(FsError::InvalidPath);
        }
        if !overwrite && self.get(&to).is_some() {
            return Err(FsError::AlreadyExists);
        }
        let mut entries = self.entries.lock().unwrap();
        let moved: Vec<(String, Entry)> = entries
            .iter()
            .filter(|(p, _)| **p == from || p.starts_with(&format!("{from}/")))
            .map(|(p, e)| (p.clone(), e.clone()))
            .collect();
        for (p, e) in moved {
            entries.remove(&p);
            entries.insert(format!("{to}{}", &p[from.len()..]), e);
        }
        Ok(())
    }

    fn change(&self, path: &str, attributes: &FileAttributes) -> Result<(), FsError> {
        self.writable(path)?;
        let real = self.resolve(path, true)?;
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.get_mut(&real).ok_or(FsError::NotFound)?;
        if let Some(p) = attributes.permissions {
            entry.mode = p & 0o7777;
        }
        if let Some(uid) = attributes.uid {
            entry.uid = uid;
        }
        if let Some(gid) = attributes.gid {
            entry.gid = gid;
        }
        if let Some(mtime) = attributes.mtime {
            entry.mtime = mtime;
        }
        if let (Some(size), Node::File(data)) = (attributes.size, &mut entry.node) {
            let size = usize::try_from(size).ok().filter(|n| *n <= MAX_FILE);
            data.resize(size.ok_or(FsError::NoSpace)?, 0);
        }
        Ok(())
    }
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(async move { value })
}

impl SshFileSystem for MemFs {
    fn bind_socket<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.bind(path))
    }

    fn create<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        flags: OpenFlags,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.writable(path)?;
            if !matches!(self.lookup(&parent(path), true)?.node, Node::Dir) {
                return Err(FsError::NotADirectory);
            }
            match self.lookup(path, true) {
                Ok(e) if matches!(e.node, Node::Dir) => return Err(FsError::IsADirectory),
                Ok(_) if flags.exclusive => return Err(FsError::AlreadyExists),
                Ok(_) => {}
                Err(FsError::NotFound) if flags.create => {}
                Err(e) => return Err(e),
            }
            self.opens
                .lock()
                .unwrap()
                .insert(path.to_owned(), (flags.append, flags.truncate));
            if self.host.posix {
                let real = self.resolve(path, true)?;
                let mode = attributes
                    .permissions
                    .map_or(0o666 & !self.host.umask, |m| m & 0o7777);
                let new = self.made(Node::File(Vec::new()), mode);
                self.entries.lock().unwrap().entry(real).or_insert(new);
            }
            Ok(())
        })
    }

    fn home<'a>(&'a self, _: &'a FileContext) -> BoxFuture<'a, String> {
        ready(self.host.home.clone())
    }

    fn stat<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        follow: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        let ticks = self.ticks.load(std::sync::atomic::Ordering::Relaxed);
        self.stats.lock().unwrap().push(ticks);
        ready(self.resolve(path, follow).and_then(|real| {
            let entry = self.get(&real).ok_or(FsError::NotFound)?;
            Ok(self.shown(&real, &entry))
        }))
    }

    fn read_dir<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        let result = self.resolve(path, true).and_then(|real| {
            match self.get(&real).ok_or(FsError::NotFound)?.node {
                Node::Dir => {
                    self.touch(&real);
                    let children = self.children(&real);
                    let ticks = self.ticks.load(std::sync::atomic::Ordering::Relaxed);
                    self.listings.lock().unwrap().push((children.len(), ticks));
                    Ok(children
                        .into_iter()
                        .map(|(name, e)| DirEntry {
                            attributes: self.shown(&join(&real, &name), &e),
                            name,
                        })
                        .collect())
                }
                _ => Err(FsError::NotADirectory),
            }
        });
        ready(result)
    }

    fn read<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        let result = self.lookup(path, true).and_then(|e| match e.node {
            _ if self.host.unreadable.iter().any(|p| p == path) => Err(FsError::PermissionDenied),
            Node::File(data) => {
                if len > 0 {
                    self.touch(&self.resolve(path, true)?);
                }
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(data.len());
                let end = start.saturating_add(len as usize).min(data.len());
                Ok(Bytes::copy_from_slice(&data[start..end]))
            }
            Node::Dir => Err(FsError::IsADirectory),
            Node::Link(_) | Node::Device => Err(FsError::Failure),
        });
        ready(result)
    }

    fn canonicalize<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        // As `realpath(3)`: all but the last component must lead to a directory.
        let result = self.resolve(path, true).and_then(|real| {
            match self.get(&parent(&real)).map(|e| e.node) {
                Some(Node::Dir) => Ok(real),
                Some(_) => Err(FsError::NotADirectory),
                None => Err(FsError::NotFound),
            }
        });
        ready(result)
    }

    fn read_link<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        ready(self.resolve(path, false).and_then(|real| {
            match self.get(&real).ok_or(FsError::NotFound)?.node {
                Node::Link(target) => {
                    self.touch(&real);
                    Ok(target)
                }
                _ => Err(FsError::InvalidPath),
            }
        }))
    }

    fn make_dir<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mode = attributes
            .permissions
            .map_or(0o777 & !self.host.umask, |p| p & 0o7777);
        ready(self.add(path, self.made(Node::Dir, mode)))
    }

    fn remove_dir<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.remove(path, true))
    }

    fn remove_file<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.remove(path, false))
    }

    fn rename<'a>(
        &'a self,
        _: &'a FileContext,
        from: &'a str,
        to: &'a str,
        overwrite: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.move_entry(from, to, overwrite))
    }

    fn symlink<'a>(
        &'a self,
        _: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.add(link, self.made(Node::Link(target.to_owned()), 0o777)))
    }

    fn hard_link<'a>(
        &'a self,
        _: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(if device_of(target) == device_of(link) {
            self.lookup(target, false).and_then(|e| self.add(link, e))
        } else {
            // EXDEV, which SFTP has no status of its own for.
            Err(FsError::Failure)
        })
    }

    fn set_attributes<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        ready(self.change(path, attributes))
    }

    fn supports_names_by_id(&self) -> bool {
        !self.nameless.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn names_by_id<'a>(
        &'a self,
        _: &'a FileContext,
        users: &'a [u32],
        groups: &'a [u32],
    ) -> BoxFuture<'a, Result<IdNames, FsError>> {
        let name = |id: &u32| match *id {
            0 => "root".to_owned(),
            id if id == self.host.user.1 => self.host.user.0.to_owned(),
            _ => String::new(),
        };
        ready(Ok(IdNames {
            users: users.iter().map(name).collect(),
            groups: groups.iter().map(name).collect(),
        }))
    }

    fn statvfs<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<FsStats, FsError>> {
        ready(self.lookup(path, true).map(|_| FsStats {
            bsize: 4096,
            frsize: 4096,
            blocks: 1000,
            bfree: 500,
            bavail: 400,
            files: 100,
            ffree: 60,
            favail: 60,
            fsid: device_of(path),
            flag: 0,
            namemax: 255,
        }))
    }
}

impl FileSink for MemFs {
    /// Composes the upload with what was there, by how the file was opened: the sink is
    /// handed only what the client wrote.
    fn store(&self, _: &FileContext, file: &UploadedFile) {
        self.uploads.lock().unwrap().push(file.clone());
        if file.unlinked {
            return;
        }
        let Ok(real) = self.resolve(&file.path, true) else {
            return;
        };
        let (append, truncate) = self
            .opens
            .lock()
            .unwrap()
            .get(&file.path)
            .copied()
            .unwrap_or((false, true));
        let old = self.data(&real).unwrap_or_default();
        let data = if append {
            [old, file.data.to_vec()].concat()
        } else {
            file.over(if truncate { Vec::new() } else { old }, MAX_FILE)
        };
        let mut entry = match self.get(&real) {
            Some(mut kept) if self.host.posix => {
                kept.node = Node::File(data);
                kept.mtime = self.host.now;
                kept
            }
            _ => self.made(Node::File(data), 0o666 & !self.host.umask),
        };
        if let Some(m) = file.mode {
            entry.mode = m & 0o7777;
        }
        if let Some(t) = file.mtime {
            entry.mtime = t;
        }
        self.entries.lock().unwrap().insert(real, entry);
    }
}
