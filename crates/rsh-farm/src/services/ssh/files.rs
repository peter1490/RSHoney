//! SFTP and SCP served by the engine over the connection's copy of the actor's world.
//!
//! [`ActorFiles`] is the engine's [`SshFileSystem`] and [`FileSink`] for one connection. It
//! works on the same in-memory copy as the channels' command lines ([`SharedFs`]), so a file
//! uploaded over SFTP is visible to `ls` in a shell of the same connection, and every change
//! is saved into the actor's world when the connection ends (`ConnRuntime::finish`), like
//! the shell's.
//!
//! Accounts and permissions come from the world itself: the user name the client
//! authenticated as goes through the descriptor's `logins` / `fallback_login` to a login of
//! the virtual `/etc/passwd` (uid, gid, home), supplementary groups from `/etc/group`, and
//! every call checks the POSIX mode bits of the objects it touches (search permission on the
//! directories above, read, write; root bypasses them). A user the world does not know gets
//! "permission denied" for everything. Nothing touches the host.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_clishell::shell::fs::{Creator, FileKind, FileMeta, FsError as ShellError, ShellFs, VPath};
use rsh_proto_ssh::files::mode;
use rsh_proto_ssh::{
    DirEntry, FileAttributes, FileContext, FileSink, FsError, OpenFlags, SshFileSystem,
    UploadedFile,
};

use super::actorfs::SharedFs;
use super::shell::ConnRuntime;
use super::telemetry::Note;

/// Largest `/etc/passwd` or `/etc/group` read for account lookups.
const MAX_ACCOUNT_FILE: usize = 1024 * 1024;
/// Most account lines considered.
const MAX_ACCOUNTS: usize = 10_000;
/// User names resolved per connection (one per authenticated user, in practice).
const MAX_USERS_CACHED: usize = 8;
/// Files opened for writing whose upload has not been handed over yet.
const MAX_PENDING_OPENS: usize = 64;

const R: u32 = 4;
const W: u32 = 2;
const X: u32 = 1;

/// A login of the virtual `/etc/passwd`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct User {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    home: String,
    /// What the files and directories it creates lose.
    umask: u32,
}

impl User {
    fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }
}

/// uid → login and gid → group names, for long listings.
#[derive(Debug, Default)]
struct Names {
    users: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

/// The content of the file read last (SFTP reads a file in many small requests).
struct Cached {
    path: String,
    inode: u64,
    size: u64,
    mtime: i64,
    data: Arc<Vec<u8>>,
}

/// How a file was opened for writing, until its upload is handed over.
#[derive(Clone, Copy, Debug)]
struct Open {
    append: bool,
    truncate: bool,
    created: bool,
}

/// The engine's file system and upload sink for one connection.
pub struct ActorFiles {
    rt: Arc<ConnRuntime>,
    max_bytes: u64,
    users: Mutex<BTreeMap<String, Option<User>>>,
    names: Mutex<Option<Arc<Names>>>,
    last_read: Mutex<Option<Cached>>,
    opens: Mutex<BTreeMap<(u32, String), Open>>,
}

impl std::fmt::Debug for ActorFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorFiles").finish_non_exhaustive()
    }
}

/// The account name of a principal (`DOMAIN\user` → `user`), as the shell uses it.
fn account(ctx: &FileContext) -> String {
    super::account(&ctx.principal, &ctx.username)
}

fn conv(e: ShellError) -> FsError {
    match e {
        ShellError::NotFound => FsError::NotFound,
        ShellError::NotADirectory => FsError::NotADirectory,
        ShellError::IsADirectory => FsError::IsADirectory,
        ShellError::PermissionDenied | ShellError::ReadOnly => FsError::PermissionDenied,
        ShellError::Exists => FsError::AlreadyExists,
        ShellError::NotEmpty => FsError::NotEmpty,
        ShellError::NoSpace => FsError::NoSpace,
        ShellError::Invalid => FsError::InvalidPath,
        ShellError::Loop | ShellError::TooLarge => FsError::Failure,
    }
}

fn vpath(path: &str) -> Result<VPath, FsError> {
    VPath::parse(path).map_err(|_| FsError::InvalidPath)
}

fn read_text(fs: &SharedFs, path: &str) -> Option<String> {
    let p = VPath::parse(path).ok()?;
    let data = fs.read(&p, MAX_ACCOUNT_FILE).ok()?;
    Some(String::from_utf8_lossy(&data).into_owned())
}

/// `(name, uid, gid, home)` of each well-formed `/etc/passwd` line.
fn passwd_entries(text: &str) -> impl Iterator<Item = (&str, u32, u32, &str)> {
    text.lines().take(MAX_ACCOUNTS).filter_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        let _password = f.next()?;
        let uid = f.next()?.parse().ok()?;
        let gid = f.next()?.parse().ok()?;
        let _gecos = f.next();
        let home = f.next().unwrap_or("/");
        Some((name, uid, gid, home))
    })
}

/// `(name, gid, members)` of each well-formed `/etc/group` line.
fn group_entries(text: &str) -> impl Iterator<Item = (&str, u32, &str)> {
    text.lines().take(MAX_ACCOUNTS).filter_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        let _password = f.next()?;
        let gid = f.next()?.parse().ok()?;
        Some((name, gid, f.next().unwrap_or("")))
    })
}

/// Whether `user` has the `want` bits (`R`, `W`, `X`) on `meta`.
fn permits(meta: &FileMeta, user: &User, want: u32) -> bool {
    if user.uid == 0 {
        // Root reads and writes everything, and executes what anyone may execute.
        return want & X == 0 || meta.kind == FileKind::Dir || meta.mode & 0o111 != 0;
    }
    let bits = if meta.uid == user.uid {
        meta.mode >> 6
    } else if user.in_group(meta.gid) {
        meta.mode >> 3
    } else {
        meta.mode
    } & 7;
    bits & want == want
}

/// Search permission on every directory above `path`.
fn search(fs: &SharedFs, path: &VPath, user: &User) -> Result<(), FsError> {
    let Some((_, parents)) = path.components().split_last() else {
        return Ok(());
    };
    let check = |dir: &VPath| -> Result<(), FsError> {
        let m = fs.stat(dir).map_err(conv)?;
        if m.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if !permits(&m, user, X) {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    };
    let mut dir = VPath::root();
    check(&dir)?;
    for c in parents {
        dir = dir.join(c);
        check(&dir)?;
    }
    Ok(())
}

/// Write and search permission on the directory holding `path` (creating, removing or
/// renaming an entry).
fn may_change_entry(fs: &SharedFs, path: &VPath, user: &User) -> Result<FileMeta, FsError> {
    let parent = fs.stat(&path.parent()).map_err(conv)?;
    if parent.kind != FileKind::Dir {
        return Err(FsError::NotADirectory);
    }
    if !permits(&parent, user, W | X) {
        return Err(FsError::PermissionDenied);
    }
    Ok(parent)
}

/// The sticky bit of `dir` keeps others' entries: only their owner, the directory's owner or
/// root may remove or rename them.
fn sticky_allows(dir: &FileMeta, entry: &FileMeta, user: &User) -> bool {
    dir.mode & 0o1000 == 0 || user.uid == 0 || entry.uid == user.uid || dir.uid == user.uid
}

fn type_bits(kind: FileKind) -> u32 {
    match kind {
        FileKind::File => mode::S_IFREG,
        FileKind::Dir => mode::S_IFDIR,
        FileKind::Symlink => mode::S_IFLNK,
        FileKind::CharDevice => mode::S_IFCHR,
        FileKind::BlockDevice => mode::S_IFBLK,
        FileKind::Fifo => mode::S_IFIFO,
        FileKind::Socket => mode::S_IFSOCK,
    }
}

fn attributes(meta: &FileMeta, names: &Names) -> FileAttributes {
    let t = u32::try_from(meta.mtime.max(0)).unwrap_or(u32::MAX);
    FileAttributes {
        size: Some(meta.size),
        uid: Some(meta.uid),
        gid: Some(meta.gid),
        permissions: Some(type_bits(meta.kind) | (meta.mode & 0o7777)),
        atime: Some(t),
        mtime: Some(t),
        owner: names.users.get(&meta.uid).cloned(),
        group: names.groups.get(&meta.gid).cloned(),
        nlink: Some(meta.nlink),
        extended: Vec::new(),
    }
}

impl ActorFiles {
    /// The file system of one connection, when its command line works on a filesystem.
    pub fn new(rt: Arc<ConnRuntime>) -> Option<Self> {
        let cmd = rt.command_line();
        // Only the shell engine has a world with accounts and a umask.
        if !cmd.has_filesystem() || cmd.umask_of("").is_none() {
            return None;
        }
        let max_bytes = cmd.max_file_bytes();
        Some(Self {
            rt,
            max_bytes,
            users: Mutex::new(BTreeMap::new()),
            names: Mutex::new(None),
            last_read: Mutex::new(None),
            opens: Mutex::new(BTreeMap::new()),
        })
    }

    fn now(&self) -> i64 {
        i64::try_from(rsh_base::unix_seconds(self.rt.env().as_ref())).unwrap_or(i64::MAX)
    }

    fn creator(&self, user: &User, mode: u32) -> Creator {
        Creator {
            uid: user.uid,
            gid: user.gid,
            mode: mode & 0o7777 & !user.umask,
            now: self.now(),
        }
    }

    async fn fs(&self) -> Result<SharedFs, FsError> {
        match self.rt.files().await {
            Some(Ok(fs)) => Ok(fs),
            _ => Err(FsError::Failure),
        }
    }

    fn resolve(&self, fs: &SharedFs, username: &str) -> Option<User> {
        let passwd = read_text(fs, "/etc/passwd")?;
        let group = read_text(fs, "/etc/group").unwrap_or_default();
        for login in self.rt.command_line().login_candidates(username) {
            if let Some((_, uid, gid, home)) = passwd_entries(&passwd).find(|e| e.0 == login) {
                let groups = group_entries(&group)
                    .filter(|(_, _, members)| members.split(',').any(|m| m.trim() == login))
                    .map(|(_, g, _)| g)
                    .take(64)
                    .collect();
                return Some(User {
                    uid,
                    gid,
                    groups,
                    home: home.to_owned(),
                    umask: self.rt.command_line().umask_of(&login)?,
                });
            }
        }
        None
    }

    fn user(&self, fs: &SharedFs, ctx: &FileContext) -> Result<User, FsError> {
        let name = account(ctx);
        if let Some(u) = self.users.lock().get(&name) {
            return u.clone().ok_or(FsError::PermissionDenied);
        }
        let resolved = self.resolve(fs, &name);
        let mut g = self.users.lock();
        if g.len() < MAX_USERS_CACHED {
            g.insert(name, resolved.clone());
        }
        resolved.ok_or(FsError::PermissionDenied)
    }

    fn names(&self, fs: &SharedFs) -> Arc<Names> {
        if let Some(n) = self.names.lock().as_ref() {
            return n.clone();
        }
        let mut names = Names::default();
        if let Some(text) = read_text(fs, "/etc/passwd") {
            for (name, uid, _, _) in passwd_entries(&text) {
                names.users.entry(uid).or_insert_with(|| name.to_owned());
            }
        }
        if let Some(text) = read_text(fs, "/etc/group") {
            for (name, gid, _) in group_entries(&text) {
                names.groups.entry(gid).or_insert_with(|| name.to_owned());
            }
        }
        let names = Arc::new(names);
        *self.names.lock() = Some(names.clone());
        names
    }

    fn invalidate(&self) {
        *self.last_read.lock() = None;
    }

    /// The file system, the caller and the path, with search permission checked.
    async fn enter(
        &self,
        ctx: &FileContext,
        path: &str,
    ) -> Result<(SharedFs, User, VPath), FsError> {
        let fs = self.fs().await?;
        let user = self.user(&fs, ctx)?;
        let p = vpath(path)?;
        search(&fs, &p, &user)?;
        Ok((fs, user, p))
    }

    /// Content of a regular file, from the cache when it has not changed.
    fn content(
        &self,
        fs: &SharedFs,
        path: &str,
        p: &VPath,
        meta: &FileMeta,
    ) -> Result<Arc<Vec<u8>>, FsError> {
        if let Some(c) = self.last_read.lock().as_ref()
            && c.path == path
            && c.inode == meta.inode
            && c.size == meta.size
            && c.mtime == meta.mtime
        {
            return Ok(c.data.clone());
        }
        let max = usize::try_from(meta.size).unwrap_or(usize::MAX);
        let data = Arc::new(fs.read(p, max).map_err(conv)?);
        *self.last_read.lock() = Some(Cached {
            path: path.to_owned(),
            inode: meta.inode,
            size: meta.size,
            mtime: meta.mtime,
            data: data.clone(),
        });
        Ok(data)
    }

    fn remember_open(&self, ctx: &FileContext, path: &str, open: Open) {
        let mut g = self.opens.lock();
        let key = (ctx.channel, path.to_owned());
        if g.len() >= MAX_PENDING_OPENS && !g.contains_key(&key) {
            // The oldest entry goes: its upload is then kept as a whole-file replacement.
            if let Some(first) = g.keys().next().cloned() {
                g.remove(&first);
            }
        }
        g.insert(key, open);
    }

    fn take_open(&self, ctx: &FileContext, path: &str) -> Option<Open> {
        self.opens.lock().remove(&(ctx.channel, path.to_owned()))
    }

    /// Writes an upload into the copy; the error text is for the anomaly event.
    fn keep_upload(&self, ctx: &FileContext, file: &UploadedFile) -> Result<(), String> {
        let fs = self
            .rt
            .loaded_files()
            .ok_or("the actor's world is not loaded")?;
        let user = self
            .user(&fs, ctx)
            .map_err(|_| "the user is not in the virtual /etc/passwd".to_owned())?;
        let p = VPath::parse(&file.path).map_err(|e| e.to_string())?;
        let open = self.take_open(ctx, &file.path).unwrap_or(Open {
            append: false,
            truncate: true,
            created: false,
        });
        let existing = match fs.stat(&p) {
            Ok(m) if m.kind == FileKind::File => {
                let max = usize::try_from(m.size).unwrap_or(usize::MAX);
                fs.read(&p, max).ok()
            }
            _ => None,
        };
        let data: Vec<u8> = match existing {
            Some(mut old) if open.append => {
                old.extend_from_slice(&file.data);
                old
            }
            Some(mut old) if !open.truncate && old.len() > file.data.len() => {
                // Written over the start of the existing content; the rest stays.
                if let Some(head) = old.get_mut(..file.data.len()) {
                    head.copy_from_slice(&file.data);
                }
                old
            }
            _ => file.data.to_vec(),
        };
        let mut w = fs.clone();
        let who = self.creator(&user, file.mode.unwrap_or(0o666));
        w.write(&p, &data, false, who).map_err(|e| e.to_string())?;
        if open.created
            && let Some(m) = file.mode
        {
            let _ = w.set_mode(&p, m & 0o7777 & !user.umask);
        }
        if let Some(t) = file.mtime {
            let _ = w.set_mtime(&p, i64::from(t));
        }
        self.invalidate();
        Ok(())
    }
}

impl SshFileSystem for ActorFiles {
    fn home<'a>(&'a self, ctx: &'a FileContext) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let Ok(fs) = self.fs().await else {
                return "/".to_owned();
            };
            match self.user(&fs, ctx) {
                Ok(u) if u.home.starts_with('/') => u.home,
                _ => "/".to_owned(),
            }
        })
    }

    fn stat<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        follow: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        Box::pin(async move {
            let (fs, _, p) = self.enter(ctx, path).await?;
            let m = if follow { fs.stat(&p) } else { fs.lstat(&p) }.map_err(conv)?;
            Ok(attributes(&m, &self.names(&fs)))
        })
    }

    fn read_dir<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            let m = fs.stat(&p).map_err(conv)?;
            if m.kind != FileKind::Dir {
                return Err(FsError::NotADirectory);
            }
            if !permits(&m, &user, R | X) {
                return Err(FsError::PermissionDenied);
            }
            let names = self.names(&fs);
            let entries = fs.read_dir(&p).map_err(conv)?;
            Ok(entries
                .into_iter()
                .map(|e| DirEntry {
                    attributes: attributes(&e.meta, &names),
                    name: e.name,
                })
                .collect())
        })
    }

    fn read<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            let m = fs.stat(&p).map_err(conv)?;
            match m.kind {
                FileKind::Dir => return Err(FsError::IsADirectory),
                FileKind::File => {}
                _ => return Err(FsError::PermissionDenied),
            }
            if !permits(&m, &user, R) {
                return Err(FsError::PermissionDenied);
            }
            let data = self.content(&fs, path, &p, &m)?;
            let total = data.len();
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
            let end = start
                .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                .min(total);
            Ok(Bytes::copy_from_slice(
                data.get(start..end).unwrap_or_default(),
            ))
        })
    }

    fn canonicalize<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            let fs = self.fs().await?;
            let user = self.user(&fs, ctx)?;
            let p = vpath(path)?;
            match search(&fs, &p, &user) {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(e) => return Err(e),
            }
            match fs.canonicalize(&p) {
                Ok(c) => Ok(c.to_string()),
                // A missing last component keeps its name under the resolved parent; the
                // persona's `realpath_must_exist` decides whether that is an error.
                Err(ShellError::NotFound) if !p.is_root() => {
                    let parent = fs.canonicalize(&p.parent()).map_err(conv)?;
                    let name = p.file_name().unwrap_or_default();
                    Ok(parent.join(name).to_string())
                }
                Err(e) => Err(conv(e)),
            }
        })
    }

    fn read_link<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            let (fs, _, p) = self.enter(ctx, path).await?;
            let m = fs.lstat(&p).map_err(conv)?;
            match (m.kind, m.target) {
                (FileKind::Symlink, Some(t)) => Ok(t),
                _ => Err(FsError::Failure),
            }
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        flags: OpenFlags,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            let mut w = fs.clone();
            let created = match fs.stat(&p) {
                Ok(m) if m.kind == FileKind::Dir => return Err(FsError::IsADirectory),
                Ok(_) if flags.exclusive => return Err(FsError::AlreadyExists),
                Ok(m) => {
                    if !permits(&m, &user, W) {
                        return Err(FsError::PermissionDenied);
                    }
                    if flags.truncate && !flags.append {
                        w.write(&p, &[], false, self.creator(&user, m.mode))
                            .map_err(conv)?;
                    }
                    false
                }
                Err(ShellError::NotFound) if flags.create => {
                    may_change_entry(&fs, &p, &user)?;
                    let mode = attributes.permissions.unwrap_or(0o666);
                    w.write(&p, &[], false, self.creator(&user, mode))
                        .map_err(conv)?;
                    true
                }
                Err(e) => return Err(conv(e)),
            };
            self.invalidate();
            self.remember_open(
                ctx,
                path,
                Open {
                    append: flags.append,
                    truncate: flags.truncate || created,
                    created,
                },
            );
            Ok(())
        })
    }

    fn make_dir<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            may_change_entry(&fs, &p, &user)?;
            let mode = attributes.permissions.unwrap_or(0o777);
            let mut w = fs.clone();
            w.mkdir(&p, self.creator(&user, mode)).map_err(conv)
        })
    }

    fn remove_dir<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            if p.is_root() {
                return Err(FsError::PermissionDenied);
            }
            let m = fs.lstat(&p).map_err(conv)?;
            if m.kind != FileKind::Dir {
                return Err(FsError::NotADirectory);
            }
            let dir = may_change_entry(&fs, &p, &user)?;
            if !sticky_allows(&dir, &m, &user) {
                return Err(FsError::PermissionDenied);
            }
            let mut w = fs.clone();
            w.remove_dir(&p).map_err(conv)?;
            self.invalidate();
            Ok(())
        })
    }

    fn remove_file<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            let m = fs.lstat(&p).map_err(conv)?;
            if m.kind == FileKind::Dir {
                return Err(FsError::IsADirectory);
            }
            let dir = may_change_entry(&fs, &p, &user)?;
            if !sticky_allows(&dir, &m, &user) {
                return Err(FsError::PermissionDenied);
            }
            let mut w = fs.clone();
            w.remove(&p, false).map_err(conv)?;
            self.invalidate();
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        ctx: &'a FileContext,
        from: &'a str,
        to: &'a str,
        overwrite: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, src) = self.enter(ctx, from).await?;
            let dst = vpath(to)?;
            search(&fs, &dst, &user)?;
            if src.is_root() || dst.is_root() || dst.starts_with(&src) {
                return Err(FsError::InvalidPath);
            }
            let m = fs.lstat(&src).map_err(conv)?;
            let from_dir = may_change_entry(&fs, &src, &user)?;
            if !sticky_allows(&from_dir, &m, &user) {
                return Err(FsError::PermissionDenied);
            }
            let to_dir = may_change_entry(&fs, &dst, &user)?;
            match fs.lstat(&dst) {
                Ok(_) if !overwrite => return Err(FsError::AlreadyExists),
                Ok(existing) => {
                    if !sticky_allows(&to_dir, &existing, &user) {
                        return Err(FsError::PermissionDenied);
                    }
                    if existing.kind == FileKind::Dir && m.kind != FileKind::Dir {
                        return Err(FsError::IsADirectory);
                    }
                    if existing.kind != FileKind::Dir && m.kind == FileKind::Dir {
                        return Err(FsError::NotADirectory);
                    }
                }
                Err(ShellError::NotFound) => {}
                Err(e) => return Err(conv(e)),
            }
            let mut w = fs.clone();
            w.rename(&src, &dst).map_err(conv)?;
            self.invalidate();
            Ok(())
        })
    }

    fn symlink<'a>(
        &'a self,
        ctx: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, link).await?;
            may_change_entry(&fs, &p, &user)?;
            let mut w = fs.clone();
            let who = Creator {
                uid: user.uid,
                gid: user.gid,
                mode: 0o777,
                now: self.now(),
            };
            w.symlink(target, &p, who).map_err(conv)
        })
    }

    fn hard_link<'a>(
        &'a self,
        ctx: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, existing) = self.enter(ctx, target).await?;
            let new = vpath(link)?;
            search(&fs, &new, &user)?;
            if new.is_root() {
                return Err(FsError::InvalidPath);
            }
            // A directory takes no second name (link(2): EPERM).
            if fs.lstat(&existing).map_err(conv)?.kind == FileKind::Dir {
                return Err(FsError::PermissionDenied);
            }
            may_change_entry(&fs, &new, &user)?;
            let mut w = fs.clone();
            w.link(&existing, &new).map_err(conv)?;
            self.invalidate();
            Ok(())
        })
    }

    fn set_attributes<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (fs, user, p) = self.enter(ctx, path).await?;
            let m = fs.stat(&p).map_err(conv)?;
            let owner = user.uid == 0 || m.uid == user.uid;
            // Check everything first, then apply.
            if attributes.size.is_some() && (m.kind != FileKind::File || !permits(&m, &user, W)) {
                return Err(if m.kind == FileKind::Dir {
                    FsError::IsADirectory
                } else {
                    FsError::PermissionDenied
                });
            }
            if (attributes.permissions.is_some() || attributes.mtime.is_some()) && !owner {
                return Err(FsError::PermissionDenied);
            }
            let uid = attributes.uid.unwrap_or(m.uid);
            let gid = attributes.gid.unwrap_or(m.gid);
            let chown = uid != m.uid || gid != m.gid;
            if chown && user.uid != 0 && (uid != m.uid || !owner || !user.in_group(gid)) {
                return Err(FsError::PermissionDenied);
            }
            let mut w = fs.clone();
            if let Some(size) = attributes.size {
                let data = self.content(&fs, path, &p, &m)?;
                let new_len = usize::try_from(size).map_err(|_| FsError::NoSpace)?;
                let mut resized = data.as_ref().clone();
                // Growing a file is bounded by the copy's byte limit before anything is
                // allocated (the copy would refuse the write anyway).
                if size > self.max_bytes {
                    return Err(FsError::NoSpace);
                }
                resized.resize(new_len, 0);
                w.write(&p, &resized, false, self.creator(&user, m.mode))
                    .map_err(conv)?;
            }
            if let Some(perm) = attributes.permissions {
                w.set_mode(&p, perm & 0o7777).map_err(conv)?;
            }
            if chown {
                w.set_owner(&p, uid, gid).map_err(conv)?;
            }
            if let Some(t) = attributes.mtime {
                w.set_mtime(&p, i64::from(t)).map_err(conv)?;
            }
            self.invalidate();
            Ok(())
        })
    }
}

impl FileSink for ActorFiles {
    fn store(&self, ctx: &FileContext, file: &UploadedFile) {
        // The captured bytes become a stored body (the file event of the upload references
        // it), then the file joins the actor's world.
        self.rt
            .telemetry()
            .send_written(file.path.clone(), file.data.to_vec(), file.truncated);
        if let Err(detail) = self.keep_upload(ctx, file) {
            self.rt.telemetry().send(Note::Anomaly {
                protocol: "service",
                code: "upload_not_kept".into(),
                detail: format!("{}: {detail}", file.path),
            });
        }
    }
}
