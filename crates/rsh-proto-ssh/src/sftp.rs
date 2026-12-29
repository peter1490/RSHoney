//! SFTP served by the engine (draft-ietf-secsh-filexfer-02, protocol version 3 wire format)
//! over a session channel's byte streams, against the caller's [`SshFileSystem`].
//!
//! Requests are handled one at a time, in order. Reads, listings and attributes come from the
//! file system; uploads are captured (bounded) and handed to the [`crate::files::FileSink`]
//! when their handle closes, or when the subsystem ends with the handle still open. Every
//! text, code, handle form, listing format and limit comes from the [`SftpPersona`].

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::UploadReservation;
use crate::backend::{ChannelReader, ChannelWriter, ExitStatus, SessionIo};
use crate::files::{
    FileAttributes, FileEvent, FileProtocol, FsError, OpenFlags, mode, name_from_wire,
    name_to_wire, parent_of, resolve_named,
};
use crate::persona::{HandleEncoding, SftpPersona, SftpStatusReply};
use crate::transfer::{Capture, FileService, Upload, Work, expand, longname};
use crate::wire::{Reader, Writer};

mod fx {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const FSTAT: u8 = 8;
    pub const SETSTAT: u8 = 9;
    pub const FSETSTAT: u8 = 10;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    pub const REALPATH: u8 = 16;
    pub const STAT: u8 = 17;
    pub const RENAME: u8 = 18;
    pub const READLINK: u8 = 19;
    pub const SYMLINK: u8 = 20;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
    pub const EXTENDED_REPLY: u8 = 201;
}

const STATUS_OK: u32 = 0;
const STATUS_EOF: u32 = 1;

const ATTR_SIZE: u32 = 0x1;
const ATTR_UIDGID: u32 = 0x2;
const ATTR_PERMISSIONS: u32 = 0x4;
const ATTR_ACMODTIME: u32 = 0x8;
const ATTR_EXTENDED: u32 = 0x8000_0000;

const PF_READ: u32 = 0x1;
const PF_WRITE: u32 = 0x2;
const PF_APPEND: u32 = 0x4;
const PF_CREAT: u32 = 0x8;
const PF_TRUNC: u32 = 0x10;
const PF_EXCL: u32 = 0x20;

/// Extended attributes kept per attribute set.
const MAX_EXTENDED_ATTRS: u32 = 64;
/// `.` and `..` components of one path that are followed one at a time.
const MAX_DOTS: usize = 32;
/// How much of `/etc/passwd` is read to find a user's home.
const MAX_PASSWD: u32 = 64 * 1024;
/// How much a `copy-data` moves at a time when the persona says nothing about it.
const COPY_PIECE: u64 = 64 * 1024;
/// Names of a path followed one by one between two yields to the runtime's other tasks.
const COMPONENTS_PER_YIELD: usize = 64;

/// Status code for a file-system failure: the persona's, else the protocol's natural one.
pub(crate) fn error_code(p: &SftpPersona, e: FsError) -> u32 {
    p.error_status.get(&e).copied().unwrap_or(match e {
        FsError::NotFound => 2,
        FsError::PermissionDenied => 3,
        FsError::Unsupported => 8,
        _ => 4,
    })
}

enum Handle {
    File {
        path: String,
        readable: bool,
        append: bool,
        capture: Option<Capture>,
        read_bytes: u64,
        /// Set when the file lost its name while the handle was open.
        gone: Option<Arc<Gone>>,
    },
    Dir {
        path: String,
        /// `None` until the first READDIR reads the directory.
        pending: Option<Listing>,
    },
}

/// What is left to send of a directory's entries.
struct Listing {
    entries: VecDeque<(String, FileAttributes)>,
    /// Their share of `limits.max_buffered_listings`, given back when the last is sent or
    /// the handle closes.
    held: UploadReservation,
}

/// What an entry waiting to be sent takes in memory.
fn listing_cost(name: &str, a: &FileAttributes) -> usize {
    let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
    let extended = a.extended.iter().map(|(n, d)| {
        size_of::<(String, Vec<u8>)>()
            .saturating_add(n.len())
            .saturating_add(d.len())
    });
    extended.fold(
        size_of::<(String, FileAttributes)>()
            .saturating_add(name.len())
            .saturating_add(text(&a.owner))
            .saturating_add(text(&a.group)),
        usize::saturating_add,
    )
}

/// A file that has no name any more, as it was when it lost it.
struct Gone {
    data: Bytes,
    attributes: FileAttributes,
    /// Its part of the connection's budget.
    _held: UploadReservation,
}

/// How `.` and `..` are followed in a path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rules {
    /// As the operating system does for a file.
    System,
    /// As the server's own `realpath` does: `.` means nothing and `..` drops a name,
    /// whatever it named.
    Realpath,
}

/// What the open handles need to know about a name that is about to go.
enum Lost {
    /// The file behind them.
    File(Arc<Gone>),
    /// A link they were opened through: they are on what it leads to.
    Link(String),
}

/// Why a request cannot be answered normally.
enum Fail {
    /// Answer with this status code.
    Status(u32),
    /// The request does not parse.
    Malformed(&'static str),
}

impl From<crate::wire::WireError> for Fail {
    fn from(_: crate::wire::WireError) -> Self {
        Fail::Malformed("truncated request")
    }
}

struct Sftp {
    p: SftpPersona,
    svc: Arc<FileService>,
    home: String,
    version: u32,
    handles: HashMap<Vec<u8>, Handle>,
    next_handle: u32,
    /// Numbers of closed handles, the last closed last.
    free_handles: Vec<u32>,
    /// Filled, copied and hashed since the last turn given to the rest of the connection.
    work: Work,
}

impl Drop for Sftp {
    fn drop(&mut self) {
        self.finish_handles();
    }
}

/// Why no further packet can be read.
enum PacketError {
    /// The length is more than the server takes.
    Oversized(u32),
    /// Anything else.
    Broken(String),
}

/// Reads one length-prefixed packet. `Ok(None)` at a clean end of input.
async fn read_packet(stdin: &mut ChannelReader, max: u32) -> Result<Option<Vec<u8>>, PacketError> {
    let ended = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Ok(None),
        _ => Err(PacketError::Broken(e.to_string())),
    };
    let mut len = [0u8; 4];
    if let Err(e) = stdin.read_exact(&mut len).await {
        return ended(e);
    }
    let n = u32::from_be_bytes(len);
    if n == 0 || n > max {
        // A length is judged once something follows it.
        if let Err(e) = stdin.read_exact(&mut [0u8; 1]).await {
            return ended(e);
        }
        return Err(if n == 0 {
            PacketError::Broken("packet length 0".to_owned())
        } else {
            PacketError::Oversized(n)
        });
    }
    let size = usize::try_from(n).map_err(|_| PacketError::Oversized(n))?;
    let mut body = vec![0u8; size];
    match stdin.read_exact(&mut body).await {
        Ok(_) => Ok(Some(body)),
        Err(e) => ended(e),
    }
}

async fn write_packet(stdout: &mut ChannelWriter, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut framed = Vec::with_capacity(payload.len().saturating_add(4));
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    stdout.write_all(&framed).await
}

fn read_attrs(r: &mut Reader<'_>) -> Result<FileAttributes, Fail> {
    let flags = r.u32()?;
    let mut a = FileAttributes::default();
    if flags & ATTR_SIZE != 0 {
        a.size = Some(r.u64()?);
    }
    if flags & ATTR_UIDGID != 0 {
        a.uid = Some(r.u32()?);
        a.gid = Some(r.u32()?);
    }
    if flags & ATTR_PERMISSIONS != 0 {
        a.permissions = Some(r.u32()?);
    }
    if flags & ATTR_ACMODTIME != 0 {
        a.atime = Some(r.u32()?);
        a.mtime = Some(r.u32()?);
    }
    if flags & ATTR_EXTENDED != 0 {
        let count = r.u32()?;
        if count > MAX_EXTENDED_ATTRS {
            return Err(Fail::Malformed("too many extended attributes"));
        }
        for _ in 0..count {
            let t = r.string_lossy()?;
            let d = r.string()?.to_vec();
            a.extended.push((t, d));
        }
    }
    Ok(a)
}

const NAMES_BY_ID: &str = "users-groups-by-id@openssh.com";

fn write_attrs(w: &mut Writer, a: &FileAttributes) {
    let mut flags = 0u32;
    if a.size.is_some() {
        flags |= ATTR_SIZE;
    }
    if a.uid.is_some() || a.gid.is_some() {
        flags |= ATTR_UIDGID;
    }
    if a.permissions.is_some() {
        flags |= ATTR_PERMISSIONS;
    }
    if a.atime.is_some() || a.mtime.is_some() {
        flags |= ATTR_ACMODTIME;
    }
    if !a.extended.is_empty() {
        flags |= ATTR_EXTENDED;
    }
    w.u32(flags);
    if let Some(s) = a.size {
        w.u64(s);
    }
    if flags & ATTR_UIDGID != 0 {
        w.u32(a.uid.unwrap_or(0)).u32(a.gid.unwrap_or(0));
    }
    if let Some(p) = a.permissions {
        w.u32(p);
    }
    if flags & ATTR_ACMODTIME != 0 {
        w.u32(a.atime.or(a.mtime).unwrap_or(0))
            .u32(a.mtime.or(a.atime).unwrap_or(0));
    }
    if !a.extended.is_empty() {
        w.u32(u32::try_from(a.extended.len()).unwrap_or(0));
        for (t, d) in &a.extended {
            w.str(t).string(d);
        }
    }
}

/// Serves one SFTP subsystem until the client ends it.
pub(crate) async fn serve(
    persona: SftpPersona,
    svc: Arc<FileService>,
    io: SessionIo,
) -> ExitStatus {
    let SessionIo {
        mut stdin,
        mut stdout,
        ..
    } = io;
    let home = svc.home(persona.limits.max_path).await;
    let exit = persona.exit_status;
    let malformed_exit = persona.malformed_exit_status.or(exit);
    let oversized_exit = persona.oversized_exit_status.or(malformed_exit);
    let mut ended_badly = None;
    let mut s = Sftp {
        next_handle: persona.handles.first,
        free_handles: Vec::new(),
        p: persona,
        svc,
        home,
        version: 0,
        handles: HashMap::new(),
        work: Work::default(),
    };
    // Set once a reply cannot be sent: what the client had sent is still taken.
    let mut muted = false;
    loop {
        let packet = match read_packet(&mut stdin, s.p.limits.max_packet).await {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(PacketError::Oversized(n)) => {
                s.svc.protocol_error(format!("packet length {n}"));
                ended_badly = Some(oversized_exit);
                break;
            }
            Err(PacketError::Broken(detail)) => {
                s.svc.protocol_error(detail);
                ended_badly = Some(malformed_exit);
                break;
            }
        };
        // Nothing is read for a client that will never get it.
        if stdout.is_closing() && matches!(packet.first(), Some(&fx::READ | &fx::READDIR)) {
            continue;
        }
        let reply = s.request(&packet).await;
        match reply {
            Ok(Some(payload)) => {
                muted = muted || write_packet(&mut stdout, &payload).await.is_err();
            }
            Ok(None) => {}
            Err(()) => {
                ended_badly = Some(malformed_exit);
                break;
            }
        }
    }
    // One at a time, hashed in slices; dropped meanwhile, the rest goes as `drop` has it.
    while let Some(key) = s.handles.keys().next().cloned() {
        if let Some(upload) = s
            .handles
            .remove(&key)
            .and_then(|h| closed(&s.svc, h, false))
        {
            s.svc.record(upload, &mut s.work).await;
        }
    }
    let _ = stdout.shutdown().await;
    let exit = ended_badly.unwrap_or(exit);
    exit.map_or(ExitStatus::None, |code| ExitStatus::Code { code })
}

impl Sftp {
    fn status(&self, id: u32, code: u32) -> Vec<u8> {
        let mut w = Writer::message(fx::STATUS);
        let text = self
            .p
            .status_messages
            .get(&code)
            .cloned()
            .unwrap_or_default();
        w.u32(id).u32(code).str(&text).str(&self.p.status_language);
        w.into_vec()
    }

    fn code(&self, e: FsError) -> u32 {
        error_code(&self.p, e)
    }

    /// See `SftpPersona::bad_descriptor_status`.
    fn bad_descriptor(&self) -> u32 {
        self.p
            .bad_descriptor_status
            .unwrap_or_else(|| self.code(FsError::BadHandle))
    }

    async fn path(&self, raw: &[u8]) -> Result<String, Fail> {
        if self.p.posix_paths && raw.is_empty() {
            return Err(Fail::Status(self.code(FsError::NotFound)));
        }
        self.resolved(raw, Rules::System).await
    }

    /// `raw` as the given rules follow it; an empty path is the home directory.
    async fn resolved(&self, raw: &[u8], rules: Rules) -> Result<String, Fail> {
        if self.p.posix_paths && raw.contains(&0) {
            return Err(Fail::Malformed("NUL in a path"));
        }
        let text = name_from_wire(raw);
        let invalid = || Fail::Status(error_code(&self.p, FsError::InvalidPath));
        let lexical =
            resolve_named(&self.home, &text, self.p.limits.max_path).ok_or_else(invalid)?;
        let dots = text.split('/').filter(|c| matches!(*c, "." | ".."));
        if !self.p.posix_paths || !(1..=MAX_DOTS).contains(&dots.count()) {
            return Ok(lexical);
        }
        // `..` leaves the directory a link leads to, not the one that holds the link.
        let mut current = if text.starts_with('/') {
            "/".to_owned()
        } else {
            self.home.clone()
        };
        let mut components = text.split('/').peekable();
        let mut walked = 0usize;
        while let Some(component) = components.next() {
            // A long path asks the file system once for each of its names: other tasks
            // get a turn, though it may answer at once.
            walked = walked.wrapping_add(1);
            if walked.is_multiple_of(COMPONENTS_PER_YIELD) {
                tokio::task::yield_now().await;
            }
            match (component, rules) {
                ("", _) | (".", Rules::Realpath) => {}
                // The operating system takes `.` and `..` of directories only.
                (".", Rules::System) => current = self.real(&current, true).await?,
                ("..", Rules::System) => current = parent_of(&self.real(&current, true).await?),
                ("..", Rules::Realpath) => current = parent_of(&current),
                (name, _) => {
                    if !current.ends_with('/') {
                        current.push('/');
                    }
                    current.push_str(name);
                    // `realpath` looks up each name as it gets to it.
                    if rules == Rules::Realpath && components.peek().is_some() {
                        current = self.real(&current, false).await?;
                    }
                }
            }
        }
        resolve_named("/", &current, self.p.limits.max_path).ok_or_else(invalid)
    }

    /// The real path of what `path` leads to, which must be there.
    async fn real(&self, path: &str, directory: bool) -> Result<String, Fail> {
        let found = match self.look(path, true).await {
            Ok(a) if a.is_dir() || !directory => self.canonical(path).await,
            Ok(_) => Err(FsError::NotADirectory),
            Err(e) => Err(e),
        };
        match found {
            Ok(real) => Ok(real),
            Err(e) => self.fail("resolve", path, None, e),
        }
    }

    /// What the file system says of `path`, unreported.
    async fn look(&self, path: &str, follow: bool) -> Result<FileAttributes, FsError> {
        self.svc
            .call(self.svc.fs.stat(&self.svc.ctx, path, follow))
            .await
    }

    /// Linux `fs.protected_hardlinks`: an account other than root links only what it owns,
    /// or a regular file without set-id bits that it may read and write; nobody links a
    /// directory. What fails for another reason first (no such target or directory, a name
    /// already there, another file system) is left to the file system to say. The account's
    /// ids are those of its home directory.
    async fn linkable(&self, target: &str, link: &str) -> Result<(), FsError> {
        let Ok(a) = self.look(target, false).await else {
            return Ok(());
        };
        let directory = parent_of(link);
        if self.look(link, false).await.is_ok()
            || !self.look(&directory, true).await.is_ok_and(|d| d.is_dir())
        {
            return Ok(());
        }
        let device = |path: String| async move {
            let stats = self.svc.fs.statvfs(&self.svc.ctx, &path);
            self.svc.call(stats).await.map(|s| s.fsid)
        };
        if let (Ok(from), Ok(to)) = (device(parent_of(target)).await, device(directory).await)
            && from != to
        {
            return Ok(());
        }
        if a.is_dir() {
            return Err(FsError::PermissionDenied);
        }
        let home = self.svc.home(self.p.limits.max_path).await;
        let Ok(account) = self.look(&home, true).await else {
            return Ok(());
        };
        let (Some(uid), Some(owner)) = (account.uid, a.uid) else {
            return Ok(());
        };
        if uid == 0 || uid == owner {
            return Ok(());
        }
        let bits = a.permissions.unwrap_or(0);
        let shift = if a.gid.is_some() && a.gid == account.gid {
            3
        } else {
            0
        };
        let safe = bits & mode::S_IFMT == mode::S_IFREG
            && bits & 0o4000 == 0
            && bits & 0o2010 != 0o2010
            && (bits >> shift) & 0o6 == 0o6;
        if safe {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    /// `path` with its links resolved, as the file system gives it.
    async fn canonical(&self, path: &str) -> Result<String, FsError> {
        let real = self
            .svc
            .call(self.svc.fs.canonicalize(&self.svc.ctx, path))
            .await?;
        Ok(resolve_named("/", &real, self.p.limits.max_path).unwrap_or_else(|| path.to_owned()))
    }

    /// Fails unless `path` leads to a directory, when the client wrote it with a `/` after it.
    async fn require_directory(&self, op: &str, raw: &[u8], path: &str) -> Result<(), Fail> {
        if !self.names_directory(raw) {
            return Ok(());
        }
        match self.look(path, true).await {
            Ok(a) if a.is_dir() => Ok(()),
            Ok(_) => self.fail(op, path, None, FsError::NotADirectory),
            Err(e) => self.fail(op, path, None, e),
        }
    }

    /// What `open(2)` answers when a name with a `/` after it is to be created: the
    /// directory that would hold it is looked up first.
    async fn creating_a_directory(&self, path: &str) -> FsError {
        match self.look(&parent_of(path), true).await {
            Ok(a) if a.is_dir() => FsError::IsADirectory,
            Ok(_) => FsError::NotADirectory,
            Err(e) => e,
        }
    }

    /// Whether the path can only name a directory: it ends in `/`.
    fn names_directory(&self, raw: &[u8]) -> bool {
        self.p.posix_paths && raw.ends_with(b"/")
    }

    /// Refuses what reaches beyond the largest signed offset.
    fn check_offset(&self, offset: u64, len: usize) -> Result<(), Fail> {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        match self.p.offset_overflow_status {
            Some(code) if i64::try_from(offset.saturating_add(len)).is_err() => {
                Err(Fail::Status(code))
            }
            _ => Ok(()),
        }
    }

    fn new_handle(&mut self, h: Handle) -> Result<Vec<u8>, Fail> {
        let max = usize::try_from(self.p.limits.max_handles).unwrap_or(usize::MAX);
        if self.handles.len() >= max {
            return Err(Fail::Status(self.code(FsError::Failure)));
        }
        for _ in 0..max.saturating_add(1) {
            let n = self.free_handles.pop().unwrap_or_else(|| {
                let n = self.next_handle;
                self.next_handle = self.next_handle.wrapping_add(1);
                n
            });
            let key = match self.p.handles.encoding {
                HandleEncoding::U32Be => n.to_be_bytes().to_vec(),
                HandleEncoding::Decimal => n.to_string().into_bytes(),
            };
            if let std::collections::hash_map::Entry::Vacant(v) = self.handles.entry(key.clone()) {
                v.insert(h);
                return Ok(key);
            }
        }
        Err(Fail::Status(self.code(FsError::Failure)))
    }

    /// The upload in progress to the file at `path`.
    fn writer(&self, path: &str) -> Option<&Capture> {
        if !self.p.posix_files {
            return None;
        }
        self.handles
            .values()
            .filter_map(|h| match h {
                Handle::File {
                    path: p,
                    capture: Some(c),
                    gone: None,
                    ..
                } if p == path => Some(c),
                _ => None,
            })
            .max_by_key(|c| c.length())
    }

    /// The upload that reads through handle `key` see: its own, else another to the file.
    fn seen_by(&self, key: &[u8]) -> Option<&Capture> {
        match self.handles.get(key) {
            Some(Handle::File {
                capture: Some(c), ..
            }) => Some(c),
            Some(Handle::File {
                path, gone: None, ..
            }) => self.writer(path),
            _ => None,
        }
    }

    fn gone(&self, key: &[u8]) -> Option<&Gone> {
        match self.handles.get(key) {
            Some(Handle::File { gone, .. }) => gone.as_deref(),
            _ => None,
        }
    }

    /// The upload [`Sftp::writer`] finds for each path that has one, looked up once: a
    /// listing asks for every name, and there may be a thousand handles.
    fn writers(&self) -> HashMap<&str, &Capture> {
        let mut writers: HashMap<&str, &Capture> = HashMap::new();
        if !self.p.posix_files {
            return writers;
        }
        for h in self.handles.values() {
            if let Handle::File {
                path,
                capture: Some(c),
                gone: None,
                ..
            } = h
                && writers
                    .get(path.as_str())
                    .is_none_or(|other| other.length() <= c.length())
            {
                writers.insert(path, c);
            }
        }
        writers
    }

    /// `a`, the attributes of `path`, with the size an upload in progress has given it.
    fn with_pending(&self, path: &str, a: FileAttributes) -> FileAttributes {
        shown_while_written(self.writer(path), a)
    }

    /// What a read through handle `key` finds: the file (as it was, if it lost its name),
    /// with what is being uploaded to it on top.
    async fn contents(
        &self,
        key: &[u8],
        path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Bytes, FsError> {
        let kept = self.seen_by(key).map(Capture::kept);
        let mut data = if kept.is_some_and(|kept| kept <= offset) {
            Bytes::new()
        } else if let Some(g) = self.gone(key) {
            let from = usize::try_from(offset).unwrap_or(usize::MAX);
            let from = from.min(g.data.len());
            let to = from.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
            g.data.slice(from..to.min(g.data.len()))
        } else {
            self.svc
                .call(self.svc.fs.read(&self.svc.ctx, path, offset, len))
                .await?
        };
        if let Some(c) = self.seen_by(key) {
            data = c.read_at(offset, len, &data);
        }
        Ok(data.slice(..data.len().min(usize::try_from(len).unwrap_or(usize::MAX))))
    }

    /// How long what a read through handle `key` finds is.
    async fn length_of(&self, key: &[u8], path: &str) -> u64 {
        if let Some(c) = self.seen_by(key) {
            return c.length();
        }
        if let Some(g) = self.gone(key) {
            return u64::try_from(g.data.len()).unwrap_or(u64::MAX);
        }
        let found = self.look(path, true).await.ok();
        found.and_then(|a| a.size).unwrap_or(0)
    }

    /// What the handles on `path` must keep before it loses its name.
    async fn losing(&mut self, path: &str) -> Option<Lost> {
        let open = |h: &Handle| matches!(h, Handle::File { path: p, gone: None, .. } if p == path);
        if !self.p.posix_files || !self.handles.values().any(open) {
            return None;
        }
        let attributes = self.look(path, false).await.ok()?;
        if attributes.is_symlink() {
            return self.canonical(path).await.ok().map(Lost::Link);
        }
        if !attributes.is_regular() {
            return None;
        }
        let limit = self.p.limits.max_buffered_capture;
        let size = usize::try_from(attributes.size.unwrap_or(0)).unwrap_or(limit);
        let mut held = self.svc.uploads.reservation();
        let mut room = held.grow_to(size.min(limit));
        // The client sent none of it: past the allowance, nothing is kept.
        if !self.svc.allowance.take(room) {
            held.shrink_to(0);
            room = 0;
        }
        let mut data = Vec::new();
        while data.len() < room {
            let left = u32::try_from(room.saturating_sub(data.len())).unwrap_or(u32::MAX);
            let want = left.min(self.p.limits.max_read);
            let at = u64::try_from(data.len()).unwrap_or(u64::MAX);
            let read = self.svc.fs.read(&self.svc.ctx, path, at, want);
            match self.svc.call(read).await {
                Ok(part) if !part.is_empty() => {
                    let take = part.len().min(usize::try_from(want).unwrap_or(0));
                    data.extend_from_slice(part.get(..take).unwrap_or(&[]));
                    self.work.spent(take).await;
                }
                _ => break,
            }
        }
        self.svc
            .allowance
            .give_back(room.saturating_sub(data.len()));
        held.shrink_to(data.len());
        Some(Lost::File(Arc::new(Gone {
            data: Bytes::from(data),
            attributes,
            _held: held,
        })))
    }

    /// `path` has lost its name.
    fn lost(&mut self, path: &str, lost: Option<Lost>) {
        match lost {
            None => {}
            Some(Lost::Link(target)) => self.follow(path, &target),
            Some(Lost::File(file)) => {
                for h in self.handles.values_mut() {
                    if let Handle::File { path: p, gone, .. } = h
                        && p == path
                        && gone.is_none()
                    {
                        *gone = Some(Arc::clone(&file));
                    }
                }
            }
        }
    }

    /// The open handles go where what was at `from` has gone.
    fn follow(&mut self, from: &str, to: &str) {
        if !self.p.posix_files || from == to {
            return;
        }
        let longest = self.p.limits.max_path.saturating_mul(8);
        for h in self.handles.values_mut() {
            let (path, capture) = match h {
                Handle::File {
                    path,
                    capture,
                    gone: None,
                    ..
                } => (path, capture.as_mut()),
                Handle::Dir { path, .. } => (path, None),
                Handle::File { .. } => continue,
            };
            let Some(rest) = path.strip_prefix(from) else {
                continue;
            };
            if !(rest.is_empty() || rest.starts_with('/')) {
                continue;
            }
            let moved = format!("{to}{rest}");
            if moved.len() > longest {
                continue;
            }
            if let Some(c) = capture {
                c.path.clone_from(&moved);
            }
            *path = moved;
        }
    }

    /// Finalises every open upload, none of which the client closed, without giving a turn.
    fn finish_handles(&mut self) {
        for (_, h) in self.handles.drain() {
            if let Some(upload) = closed(&self.svc, h, false) {
                self.svc.record_now(upload);
            }
        }
    }

    /// Handles one request: `Ok(Some(reply))`, `Ok(None)` (no reply), `Err(())` to end.
    async fn request(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        let mut r = Reader::new(packet);
        let Ok(t) = r.u8() else {
            self.svc.protocol_error("empty packet");
            return Err(());
        };
        if t == fx::INIT {
            return self.init(&mut r);
        }
        if self.version == 0 {
            self.svc.protocol_error(format!("request {t} before INIT"));
            return Err(());
        }
        if self.p.ignore_unknown_requests && !Self::serves(t) {
            self.svc.protocol_error(format!("unknown request type {t}"));
            return Ok(None);
        }
        let Ok(id) = r.u32() else {
            self.svc.protocol_error(format!("request {t} without id"));
            return if self.p.close_on_malformed {
                Err(())
            } else {
                Ok(None)
            };
        };
        match self.dispatch(t, id, &mut r).await {
            Ok(reply) => Ok(Some(reply)),
            Err(Fail::Status(code)) => Ok(Some(self.status(id, code))),
            Err(Fail::Malformed(detail)) => {
                self.svc.protocol_error(format!("request {t}: {detail}"));
                if self.p.close_on_malformed {
                    Err(())
                } else {
                    Ok(Some(self.status(id, self.p.malformed_status)))
                }
            }
        }
    }

    fn init(&mut self, r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, ()> {
        let Ok(client_version) = r.u32() else {
            self.svc.protocol_error("INIT without version");
            return if self.p.close_on_malformed {
                Err(())
            } else {
                Ok(None)
            };
        };
        let mut client_extensions = Vec::new();
        while !r.is_empty() && client_extensions.len() < 64 {
            let (Ok(n), Ok(d)) = (r.string_lossy(), r.string_lossy()) else {
                break;
            };
            client_extensions.push((n, d));
        }
        if self.version != 0 {
            self.svc.protocol_error("second INIT");
            if !self.p.answer_second_init {
                return Ok(None);
            }
        }
        let server_version = if self.p.answer_lower_client_version {
            self.p.version.min(client_version.max(1))
        } else {
            self.p.version
        };
        self.version = server_version.min(client_version.max(1)).max(1);
        self.svc.emit(FileEvent::SftpStarted {
            channel: self.svc.ctx.channel,
            client_version,
            server_version,
            client_extensions,
        });
        let mut w = Writer::message(fx::VERSION);
        w.u32(server_version);
        for e in &self.p.extensions {
            if self.provided(&e.name) {
                w.str(&e.name).str(&e.value);
            }
        }
        Ok(Some(w.into_vec()))
    }

    /// Whether the file system behind us can serve this extension.
    fn provided(&self, name: &str) -> bool {
        name != NAMES_BY_ID || self.svc.fs.supports_names_by_id()
    }

    fn advertised(&self, name: &str) -> bool {
        self.provided(name) && self.p.extensions.iter().any(|e| e.name == name)
    }

    async fn dispatch(&mut self, t: u8, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let unsupported = self.code(FsError::Unsupported);
        if self.version < 3 && matches!(t, fx::READLINK | fx::SYMLINK | fx::EXTENDED) {
            return Err(Fail::Status(unsupported));
        }
        match t {
            fx::OPEN => self.open(id, r).await,
            fx::CLOSE => self.close(id, r).await,
            fx::READ => self.read(id, r).await,
            fx::WRITE => self.write(id, r).await,
            fx::LSTAT | fx::STAT => {
                let raw = r.string()?;
                let path = self.path(raw).await?;
                let op = if t == fx::STAT { "stat" } else { "lstat" };
                let directory = self.names_directory(raw);
                let a = self.stat(op, &path, t == fx::STAT || directory).await?;
                if directory && !a.is_dir() {
                    return self.fail(op, &path, None, FsError::NotADirectory);
                }
                let a = self.with_pending(&path, a);
                Ok(self.attrs_reply(id, &a))
            }
            fx::FSTAT => {
                let h = r.string()?.to_vec();
                let a = self.fstat(&h).await?;
                Ok(self.attrs_reply(id, &a))
            }
            fx::SETSTAT => self.setstat(id, r).await,
            fx::FSETSTAT => self.fsetstat(id, r).await,
            fx::OPENDIR => self.opendir(id, r).await,
            fx::READDIR => self.readdir(id, r).await,
            fx::REMOVE => self.remove(id, r).await,
            fx::MKDIR => {
                let path = self.path(r.string()?).await?;
                let a = read_attrs(r)?;
                let res = self
                    .svc
                    .call(self.svc.fs.make_dir(&self.svc.ctx, &path, &a))
                    .await;
                self.done("mkdir", &path, None, id, res)
            }
            fx::RMDIR => {
                let raw = r.string()?;
                let path = self.path(raw).await?;
                let end = raw.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
                let name = raw.get(..end).unwrap_or(raw);
                // `rmdir(2)` refuses a path whose last component is `.`.
                if self.p.posix_paths && (name == b"." || name.ends_with(b"/.")) {
                    return self.fail("rmdir", &path, None, FsError::InvalidPath);
                }
                let res = self
                    .svc
                    .call(self.svc.fs.remove_dir(&self.svc.ctx, &path))
                    .await;
                self.done("rmdir", &path, None, id, res)
            }
            fx::REALPATH => {
                let raw = r.string()?.to_vec();
                self.realpath(id, &raw, "realpath").await
            }
            fx::RENAME => {
                let from_raw = r.string()?;
                let from = self.path(from_raw).await?;
                let to = self.path(r.string()?).await?;
                self.require_directory("rename", from_raw, &from).await?;
                self.rename("rename", id, &from, &to, false).await
            }
            fx::READLINK => self.readlink(id, r).await,
            fx::SYMLINK => {
                let first = r.string()?;
                let second = r.string()?;
                let (link_raw, target_raw) = if self.p.symlink_target_first {
                    (second, first)
                } else {
                    (first, second)
                };
                let link = self.path(link_raw).await?;
                if target_raw.len() > self.p.limits.max_path {
                    return Err(Fail::Status(self.code(FsError::InvalidPath)));
                }
                let target = name_from_wire(target_raw);
                if self.p.posix_paths && target.is_empty() {
                    return self.fail("symlink", &link, Some(&target), FsError::NotFound);
                }
                let res = self
                    .svc
                    .call(self.svc.fs.symlink(&self.svc.ctx, &link, &target))
                    .await;
                self.done("symlink", &link, Some(&target), id, res)
            }
            fx::EXTENDED => self.extended(id, r).await,
            _ => {
                self.svc.protocol_error(format!("unknown request type {t}"));
                Err(Fail::Status(unsupported))
            }
        }
    }

    async fn setstat(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let raw = r.string()?;
        let path = self.path(raw).await?;
        let a = read_attrs(r)?;
        self.check_offset(a.size.unwrap_or(0), 0)?;
        // Asked to set nothing, the server does nothing, whatever the path names.
        if self.p.posix_paths && changes_nothing(&a) {
            return self.done("setstat", &path, None, id, Ok(()));
        }
        self.require_directory("setstat", raw, &path).await?;
        let res = self
            .svc
            .call(self.svc.fs.set_attributes(&self.svc.ctx, &path, &a))
            .await;
        if res.is_ok() && self.p.posix_files {
            // An upload in progress is to the same file.
            for h in self.handles.values_mut() {
                if let Handle::File {
                    path: p,
                    capture: Some(c),
                    gone: None,
                    ..
                } = h
                    && *p == path
                {
                    apply(c, &a);
                }
            }
        }
        self.done("setstat", &path, None, id, res)
    }

    async fn remove(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let raw = r.string()?;
        let path = self.path(raw).await?;
        if self.names_directory(raw) {
            // `unlink(2)` of a name with a slash after it never succeeds.
            let error = match self.look(&path, false).await {
                Ok(a) if a.is_dir() => FsError::IsADirectory,
                Ok(_) => FsError::NotADirectory,
                Err(e) => e,
            };
            return self.fail("remove", &path, None, error);
        }
        let lost = self.losing(&path).await;
        let res = self
            .svc
            .call(self.svc.fs.remove_file(&self.svc.ctx, &path))
            .await;
        if res.is_ok() {
            self.lost(&path, lost);
        }
        self.done("remove", &path, None, id, res)
    }

    async fn rename(
        &mut self,
        op: &str,
        id: u32,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> Result<Vec<u8>, Fail> {
        let lost = if overwrite && from != to {
            self.losing(to).await
        } else {
            None
        };
        let res = self
            .svc
            .call(self.svc.fs.rename(&self.svc.ctx, from, to, overwrite))
            .await;
        if res.is_ok() {
            self.lost(to, lost);
            self.follow(from, to);
        }
        self.done(op, from, Some(to), id, res)
    }

    async fn readlink(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let raw = r.string()?;
        let path = self.path(raw).await?;
        if self.names_directory(raw) {
            // The slash follows the link: what is named is no link any more.
            let error = match self.look(&path, true).await {
                Ok(a) if a.is_dir() => FsError::InvalidPath,
                Ok(_) => FsError::NotADirectory,
                Err(e) => e,
            };
            return self.fail("readlink", &path, None, error);
        }
        let res = self
            .svc
            .call(self.svc.fs.read_link(&self.svc.ctx, &path))
            .await;
        match res {
            Ok(target) => {
                self.svc
                    .operation("readlink", &path, Some(&target), None, None);
                let long = self.realpath_long(&target);
                Ok(self.name_reply(id, &[(target, long, FileAttributes::default())]))
            }
            Err(e) => self.fail("readlink", &path, None, e),
        }
    }

    /// Whether `t` is a request type of protocol version 3.
    fn serves(t: u8) -> bool {
        (fx::OPEN..=fx::SYMLINK).contains(&t) || t == fx::EXTENDED
    }

    /// Reports an operation and answers with its status.
    fn done(
        &self,
        op: &str,
        path: &str,
        target: Option<&str>,
        id: u32,
        res: Result<(), FsError>,
    ) -> Result<Vec<u8>, Fail> {
        match res {
            Ok(()) => {
                self.svc.operation(op, path, target, None, Some(STATUS_OK));
                Ok(self.status(id, STATUS_OK))
            }
            Err(e) => self.fail(op, path, target, e),
        }
    }

    fn fail<T>(&self, op: &str, path: &str, target: Option<&str>, e: FsError) -> Result<T, Fail> {
        let code = self.code(e);
        self.svc.operation(op, path, target, Some(e), Some(code));
        Err(Fail::Status(code))
    }

    async fn stat(&self, op: &str, path: &str, follow: bool) -> Result<FileAttributes, Fail> {
        match self
            .svc
            .call(self.svc.fs.stat(&self.svc.ctx, path, follow))
            .await
        {
            Ok(a) => {
                self.svc.operation(op, path, None, None, None);
                Ok(a)
            }
            Err(e) => self.fail(op, path, None, e),
        }
    }

    fn attrs_reply(&self, id: u32, a: &FileAttributes) -> Vec<u8> {
        let mut w = Writer::message(fx::ATTRS);
        w.u32(id);
        write_attrs(&mut w, a);
        w.into_vec()
    }

    fn name_reply(&self, id: u32, entries: &[(String, String, FileAttributes)]) -> Vec<u8> {
        let mut w = Writer::message(fx::NAME);
        w.u32(id).u32(u32::try_from(entries.len()).unwrap_or(0));
        for (name, long, a) in entries {
            w.string(&name_to_wire(name)).string(&name_to_wire(long));
            write_attrs(&mut w, a);
        }
        w.into_vec()
    }

    fn realpath_long(&self, path: &str) -> String {
        let value = |k: &str| (k == "path").then(|| path.to_owned());
        expand(&self.p.realpath_longname, &value)
    }

    async fn realpath(&mut self, id: u32, raw: &[u8], op: &str) -> Result<Vec<u8>, Fail> {
        let path = self.resolved(raw, Rules::Realpath).await?;
        // A name with a slash after it must be there; what it is does not matter.
        if self.names_directory(raw)
            && let Err(e) = self.look(&path, true).await
        {
            return self.fail(op, &path, None, e);
        }
        let canonical = match self.canonical(&path).await {
            Ok(c) => c,
            Err(e) => return self.fail(op, &path, None, e),
        };
        let attrs = if self.p.realpath_must_exist || self.p.realpath_attributes {
            match self
                .svc
                .call(self.svc.fs.stat(&self.svc.ctx, &canonical, true))
                .await
            {
                Ok(a) if self.p.realpath_attributes => a,
                Ok(_) => FileAttributes::default(),
                Err(e) if self.p.realpath_must_exist => {
                    return self.fail(op, &canonical, None, e);
                }
                Err(_) => FileAttributes::default(),
            }
        } else {
            FileAttributes::default()
        };
        self.svc.operation(op, &path, Some(&canonical), None, None);
        let long = self.realpath_long(&canonical);
        Ok(self.name_reply(id, &[(canonical, long, attrs)]))
    }

    /// Whether the file system lets the file be read (a read of no bytes).
    async fn readable(&self, path: &str) -> Result<(), FsError> {
        self.svc
            .call(self.svc.fs.read(&self.svc.ctx, path, 0, 0))
            .await
            .map(drop)
    }

    async fn open(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let raw = r.string()?;
        let path = self.path(raw).await?;
        let directory = self.names_directory(raw);
        let pflags = r.u32()?;
        let attrs = read_attrs(r)?;
        let flags = OpenFlags {
            read: pflags & PF_READ != 0 || pflags & PF_WRITE == 0,
            append: pflags & PF_APPEND != 0,
            create: pflags & PF_CREAT != 0,
            truncate: pflags & PF_TRUNC != 0,
            // Meaningless without CREAT, as for `open(2)`.
            exclusive: pflags & PF_EXCL != 0 && pflags & PF_CREAT != 0,
        };
        let handle = if pflags & PF_WRITE == 0 {
            if let Err(e) = self.open_read(&path, directory, flags, &attrs).await {
                return self.fail("open", &path, None, e);
            }
            Handle::File {
                path: path.clone(),
                readable: true,
                append: false,
                capture: None,
                read_bytes: 0,
                gone: None,
            }
        } else {
            if directory {
                let error = if flags.create {
                    self.creating_a_directory(&path).await
                } else {
                    match self.look(&path, true).await {
                        Ok(a) if a.is_dir() => FsError::IsADirectory,
                        Ok(_) => FsError::NotADirectory,
                        Err(e) => e,
                    }
                };
                return self.fail("open", &path, None, error);
            }
            // What the file holds and keeps: the rest of it is not replaced by the upload.
            let kept = if flags.truncate {
                0
            } else {
                self.look(&path, true)
                    .await
                    .ok()
                    .and_then(|a| a.size)
                    .unwrap_or(0)
            };
            match self
                .svc
                .call(self.svc.fs.create(&self.svc.ctx, &path, flags, &attrs))
                .await
            {
                Ok(()) => Handle::File {
                    path: path.clone(),
                    readable: pflags & PF_READ != 0,
                    append: flags.append,
                    capture: Some(
                        Capture::new(
                            path.clone(),
                            self.p.limits.max_upload_capture,
                            attrs.permissions,
                        )
                        .within(&self.svc.uploads)
                        .onto(kept, flags.append),
                    ),
                    read_bytes: 0,
                    gone: None,
                },
                Err(e) => return self.fail("open", &path, None, e),
            }
        };
        let key = match self.new_handle(handle) {
            Ok(k) => k,
            Err(f) => {
                self.svc
                    .operation("open", &path, None, Some(FsError::Failure), None);
                return Err(f);
            }
        };
        self.svc.operation(
            if pflags & PF_WRITE != 0 {
                "open:write"
            } else {
                "open:read"
            },
            &path,
            None,
            None,
            None,
        );
        let mut w = Writer::message(fx::HANDLE);
        w.u32(id).string(&key);
        Ok(w.into_vec())
    }

    /// An open for reading only. With CREAT or TRUNC it changes the file system all the
    /// same, as `open(2)` does: what it makes or empties is stored there and then.
    async fn open_read(
        &self,
        path: &str,
        directory: bool,
        flags: OpenFlags,
        attributes: &FileAttributes,
    ) -> Result<(), FsError> {
        let changes = self.p.posix_paths && (flags.create || flags.truncate);
        if changes && directory && flags.create {
            return Err(self.creating_a_directory(path).await);
        }
        let found = self.look(path, true).await;
        let make = match &found {
            Ok(_) if changes && flags.exclusive => return Err(FsError::AlreadyExists),
            Ok(a) if directory && !a.is_dir() => return Err(FsError::NotADirectory),
            Ok(a) if changes && a.is_dir() => return Err(FsError::IsADirectory),
            Ok(a) => changes && flags.truncate && a.is_regular(),
            Err(FsError::NotFound) if changes && flags.create => true,
            Err(e) => return Err(*e),
        };
        if make {
            let made = self.svc.fs.create(&self.svc.ctx, path, flags, attributes);
            self.svc.call(made).await?;
            let empty = Capture::new(path.to_owned(), 0, attributes.permissions);
            self.svc.store(&empty.finish(FileProtocol::Sftp, true));
        }
        match found {
            Ok(a) if a.is_regular() => self.readable(path).await,
            _ => Ok(()),
        }
    }

    async fn close(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?;
        let Some(h) = self.handles.remove(key) else {
            return Err(Fail::Status(self.bad_descriptor()));
        };
        if self.p.handles.reuse_last_closed {
            let number = match self.p.handles.encoding {
                HandleEncoding::U32Be => key.try_into().ok().map(u32::from_be_bytes),
                HandleEncoding::Decimal => {
                    std::str::from_utf8(key).ok().and_then(|k| k.parse().ok())
                }
            };
            self.free_handles.extend(number);
        }
        if let Some(upload) = closed(&self.svc, h, true) {
            self.svc.record(upload, &mut self.work).await;
        }
        Ok(self.status(id, STATUS_OK))
    }

    async fn read(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let offset = r.u64()?;
        let len = r.u32()?.min(self.p.limits.max_read);
        let bad = self.code(FsError::BadHandle);
        let path = match self.handles.get(&key) {
            Some(Handle::File {
                path,
                readable: true,
                ..
            }) => path.clone(),
            Some(Handle::File {
                readable: false, ..
            }) => return Err(Fail::Status(self.bad_descriptor())),
            _ => return Err(Fail::Status(bad)),
        };
        if len == 0 && self.p.empty_read_is_data {
            let mut w = Writer::message(fx::DATA);
            w.u32(id).string(&[]);
            return Ok(w.into_vec());
        }
        self.check_offset(offset, usize::try_from(len).unwrap_or(usize::MAX))?;
        let data = match self.contents(&key, &path, offset, len).await {
            Ok(d) => d,
            Err(e) => return self.fail("read", &path, None, e),
        };
        if data.is_empty() {
            return Ok(self.status(id, STATUS_EOF));
        }
        if let Some(Handle::File { read_bytes, .. }) = self.handles.get_mut(&key) {
            *read_bytes = read_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(0));
        }
        let mut w = Writer::message(fx::DATA);
        w.u32(id).string(&data);
        Ok(w.into_vec())
    }

    /// What the capture of handle `key` may hold, given what the other open ones do.
    fn capture_room(&self, key: &[u8]) -> usize {
        let others: usize = self
            .handles
            .iter()
            .filter(|(k, _)| k.as_slice() != key)
            .filter_map(|(_, h)| match h {
                Handle::File { capture, .. } => capture.as_ref().map(Capture::held),
                Handle::Dir { .. } => None,
            })
            .sum();
        self.p.limits.max_buffered_capture.saturating_sub(others)
    }

    async fn write(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let offset = r.u64()?;
        let data = r.string()?;
        let bad = self.code(FsError::BadHandle);
        let fits = self.check_offset(offset, data.len());
        let room = self.capture_room(&key);
        let (path, at) = match self.handles.get_mut(&key) {
            Some(Handle::File {
                capture: Some(c),
                append,
                ..
            }) => {
                fits?;
                let at = if *append { c.size } else { offset };
                let allowance = &self.svc.allowance;
                c.fill_to(at, data.len(), room, allowance, &mut self.work)
                    .await;
                c.write_within(at, data, room);
                (c.path.clone(), at)
            }
            Some(Handle::File { .. }) => return Err(Fail::Status(self.bad_descriptor())),
            _ => return Err(Fail::Status(bad)),
        };
        let written = self
            .svc
            .call(self.svc.fs.write(&self.svc.ctx, &path, at, data))
            .await;
        match written {
            Ok(()) => Ok(self.status(id, STATUS_OK)),
            Err(e) => self.fail("write", &path, None, e),
        }
    }

    async fn fstat(&self, key: &[u8]) -> Result<FileAttributes, Fail> {
        let bad = self.code(FsError::BadHandle);
        let (path, upload) = match self.handles.get(key) {
            Some(Handle::File { path, capture, .. }) => (
                path.clone(),
                capture
                    .as_ref()
                    .map(|c| (c.length(), c.mode, c.mtime, c.chmod)),
            ),
            Some(Handle::Dir { path, .. }) if !self.p.fstat_needs_file_handle => {
                (path.clone(), None)
            }
            _ => return Err(Fail::Status(bad)),
        };
        let stat = match self.gone(key) {
            Some(g) => Ok(g.attributes.clone()),
            None => self.look(&path, true).await,
        };
        match (stat, upload) {
            (Ok(mut a), Some((size, _, mtime, chmod))) => {
                a.size = Some(size);
                if mtime.is_some() {
                    a.mtime = mtime;
                }
                if self.p.posix_files {
                    change_mode(&mut a, chmod);
                }
                Ok(a)
            }
            (Ok(a), None) if self.gone(key).is_none() => Ok(self.with_pending(&path, a)),
            (Ok(a), None) => Ok(a),
            (Err(_), Some((size, mode, mtime, _))) => Ok(FileAttributes {
                size: Some(size),
                permissions: Some(mode.map_or(self.p.created_mode, |m| {
                    (m & 0o7777) | crate::files::mode::S_IFREG
                })),
                atime: mtime,
                mtime,
                ..FileAttributes::default()
            }),
            (Err(e), None) => self.fail("fstat", &path, None, e),
        }
    }

    async fn fsetstat(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let mut a = read_attrs(r)?;
        let bad = self.code(FsError::BadHandle);
        let fits = self.check_offset(a.size.unwrap_or(0), 0);
        let (path, gone) = match self.handles.get_mut(&key) {
            Some(Handle::File {
                capture: Some(c), ..
            }) => {
                fits?;
                apply(c, &a);
                let path = c.path.clone();
                self.svc
                    .operation("fsetstat", &path, None, None, Some(STATUS_OK));
                return Ok(self.status(id, STATUS_OK));
            }
            Some(Handle::File { path, gone, .. }) => (path.clone(), gone.is_some()),
            Some(Handle::Dir { path, .. }) if !self.p.fstat_needs_file_handle => {
                (path.clone(), false)
            }
            _ => return Err(Fail::Status(bad)),
        };
        // `ftruncate(2)` needs a handle open for writing; the rest is applied all the same.
        let cut = a.size.take().is_some();
        // A file without a name is not the one that may have its old name by now.
        let res = if gone || (self.p.posix_paths && changes_nothing(&a)) {
            Ok(())
        } else {
            self.svc
                .call(self.svc.fs.set_attributes(&self.svc.ctx, &path, &a))
                .await
        };
        if cut {
            return self.fail("fsetstat", &path, None, FsError::InvalidPath);
        }
        self.done("fsetstat", &path, None, id, res)
    }

    async fn opendir(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let path = self.path(r.string()?).await?;
        match self.look(&path, true).await {
            Ok(a) if a.is_dir() => {}
            Ok(_) => return self.fail("opendir", &path, None, FsError::NotADirectory),
            Err(e) => return self.fail("opendir", &path, None, e),
        }
        let key = self.new_handle(Handle::Dir {
            path: path.clone(),
            pending: None,
        })?;
        self.svc.operation("opendir", &path, None, None, None);
        let mut w = Writer::message(fx::HANDLE);
        w.u32(id).string(&key);
        Ok(w.into_vec())
    }

    async fn readdir(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let bad = self.code(FsError::BadHandle);
        let (path, loaded) = match self.handles.get(&key) {
            Some(Handle::Dir { path, pending }) => (path.clone(), pending.is_some()),
            _ => return Err(Fail::Status(bad)),
        };
        if !loaded {
            // Each load gets a poll of its own: a directory may hold thousands of names,
            // and a client may ask for any number of listings at once.
            tokio::task::yield_now().await;
            let mut entries = VecDeque::new();
            let list = match self
                .svc
                .call(self.svc.fs.read_dir(&self.svc.ctx, &path))
                .await
            {
                Ok(list) => list,
                Err(e) => return self.fail("readdir", &path, None, e),
            };
            // After the listing: reading a directory may change its own times.
            if self.p.readdir_dot_entries {
                // `.` and `..` of a directory reached through a link are the real ones.
                let real = match self.p.posix_paths {
                    true => self.canonical(&path).await.unwrap_or_else(|_| path.clone()),
                    false => path.clone(),
                };
                for (name, p) in [(".", real.clone()), ("..", parent_of(&real))] {
                    if let Ok(a) = self.look(&p, false).await {
                        entries.push_back((name.to_owned(), a));
                    }
                }
            }
            let writers = self.writers();
            for e in list.into_iter().take(self.p.limits.max_dir_entries) {
                if !e.name.is_empty() && !e.name.contains('/') {
                    let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
                    let writer = writers.get(child.as_str()).copied();
                    let attributes = shown_while_written(writer, e.attributes);
                    entries.push_back((e.name, attributes));
                }
            }
            let cost = entries
                .iter()
                .map(|(name, a)| listing_cost(name, a))
                .fold(0, usize::saturating_add);
            let mut held = self.svc.listings.reservation();
            if held.grow_to(cost) < cost {
                let failure = FsError::Failure;
                return self.fail("readdir:listing-limit", &path, None, failure);
            }
            self.svc.operation("readdir", &path, None, None, None);
            entries.shrink_to_fit();
            if let Some(Handle::Dir { pending, .. }) = self.handles.get_mut(&key) {
                *pending = Some(Listing { entries, held });
            }
        }
        let batch = usize::try_from(self.p.readdir_batch).unwrap_or(1).max(1);
        let now = i64::try_from(rsh_base::unix_seconds(self.svc.env.as_ref())).unwrap_or(0);
        let mut out = Vec::new();
        if let Some(Handle::Dir {
            pending: Some(listing),
            ..
        }) = self.handles.get_mut(&key)
        {
            while out.len() < batch {
                let Some((name, a)) = listing.entries.pop_front() else {
                    break;
                };
                out.push((name, a));
            }
            if listing.entries.is_empty() {
                // The emptied queue's memory goes back too.
                listing.entries = VecDeque::new();
                listing.held.shrink_to(0);
            }
        }
        if out.is_empty() {
            return Ok(self.status(id, STATUS_EOF));
        }
        let entries: Vec<(String, String, FileAttributes)> = out
            .into_iter()
            .map(|(name, a)| {
                let long = longname(&self.p.longname, &name, &a, now);
                (name, long, a)
            })
            .collect();
        Ok(self.name_reply(id, &entries))
    }

    async fn extended(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let name = r.string_lossy()?;
        let unsupported = self.code(FsError::Unsupported);
        let op = format!("extended:{name}");
        if !self.advertised(&name) {
            self.svc
                .operation(&op, "", None, Some(FsError::Unsupported), Some(unsupported));
            return Err(Fail::Status(unsupported));
        }
        match name.as_str() {
            "posix-rename@openssh.com" => {
                let from_raw = r.string()?;
                let from = self.path(from_raw).await?;
                let to = self.path(r.string()?).await?;
                self.require_directory(&op, from_raw, &from).await?;
                self.rename(&op, id, &from, &to, true).await
            }
            "hardlink@openssh.com" => {
                let target = self.path(r.string()?).await?;
                let link = self.path(r.string()?).await?;
                if self.p.protected_hardlinks
                    && let Err(e) = self.linkable(&target, &link).await
                {
                    return self.fail(&op, &link, Some(&target), e);
                }
                let res = self
                    .svc
                    .call(self.svc.fs.hard_link(&self.svc.ctx, &link, &target))
                    .await;
                self.done(&op, &link, Some(&target), id, res)
            }
            "lsetstat@openssh.com" => {
                let path = self.path(r.string()?).await?;
                let a = read_attrs(r)?;
                if a.size.is_some() {
                    // A link has no size to set, and its target must not be cut instead.
                    return self.fail(&op, &path, None, FsError::InvalidPath);
                }
                if self.p.posix_paths && changes_nothing(&a) {
                    return self.done(&op, &path, None, id, Ok(()));
                }
                if self.look(&path, false).await.is_ok_and(|a| a.is_symlink()) {
                    // The file system can only change what a link leads to, so nothing is
                    // changed. Linux has no mode to set on a link.
                    return if self.p.posix_paths && a.permissions.is_some() {
                        self.fail(&op, &path, None, FsError::Failure)
                    } else {
                        self.done(&op, &path, None, id, Ok(()))
                    };
                }
                let res = self
                    .svc
                    .call(self.svc.fs.set_attributes(&self.svc.ctx, &path, &a))
                    .await;
                self.done(&op, &path, None, id, res)
            }
            "fsync@openssh.com" => {
                let key = r.string()?;
                match self.handles.get(key) {
                    Some(Handle::File { path, .. }) => {
                        self.svc.operation(&op, path, None, None, Some(STATUS_OK));
                        Ok(self.status(id, STATUS_OK))
                    }
                    _ => Err(Fail::Status(self.bad_descriptor())),
                }
            }
            "statvfs@openssh.com" | "fstatvfs@openssh.com" => {
                let path = if name == "statvfs@openssh.com" {
                    self.path(r.string()?).await?
                } else {
                    match self.handles.get(r.string()?) {
                        Some(Handle::File {
                            path,
                            gone: Some(_),
                            ..
                        }) => parent_of(path),
                        Some(Handle::File { path, .. }) | Some(Handle::Dir { path, .. }) => {
                            path.clone()
                        }
                        None => return Err(Fail::Status(self.code(FsError::BadHandle))),
                    }
                };
                match self
                    .svc
                    .call(self.svc.fs.statvfs(&self.svc.ctx, &path))
                    .await
                {
                    Ok(st) => {
                        self.svc.operation(&op, &path, None, None, None);
                        let mut w = Writer::message(fx::EXTENDED_REPLY);
                        w.u32(id)
                            .u64(st.bsize)
                            .u64(st.frsize)
                            .u64(st.blocks)
                            .u64(st.bfree)
                            .u64(st.bavail)
                            .u64(st.files)
                            .u64(st.ffree)
                            .u64(st.favail)
                            .u64(st.fsid)
                            .u64(st.flag)
                            .u64(st.namemax);
                        Ok(w.into_vec())
                    }
                    Err(e) => self.fail(&op, &path, None, e),
                }
            }
            "limits@openssh.com" => {
                let l = self.p.limits;
                let v = self
                    .p
                    .limits_reply
                    .unwrap_or(crate::persona::SftpLimitsReply {
                        max_packet_length: u64::from(l.max_packet),
                        max_read_length: u64::from(l.max_read),
                        max_write_length: u64::from(l.max_packet.saturating_sub(1024)),
                        max_open_handles: u64::from(l.max_handles),
                    });
                self.svc.operation(&op, "", None, None, None);
                let mut w = Writer::message(fx::EXTENDED_REPLY);
                w.u32(id)
                    .u64(v.max_packet_length)
                    .u64(v.max_read_length)
                    .u64(v.max_write_length)
                    .u64(v.max_open_handles);
                Ok(w.into_vec())
            }
            "expand-path@openssh.com" => {
                let raw = r.string()?.to_vec();
                let expanded = if raw == b"~" {
                    name_to_wire(&self.home).into_owned()
                } else if let Some(rest) = raw.strip_prefix(b"~/") {
                    [&name_to_wire(&self.home)[..], b"/", rest].concat()
                } else if let (Some(homes), Some(rest)) =
                    (self.p.user_homes.clone(), raw.strip_prefix(b"~"))
                {
                    let end = rest.iter().position(|b| *b == b'/').unwrap_or(rest.len());
                    let (user, below) = rest.split_at(end);
                    let user = name_from_wire(user);
                    match self.home_of(&user).await {
                        Some(home) => [&name_to_wire(&home)[..], below].concat(),
                        None => return Ok(self.refused(id, &op, &user, &homes.expand_unknown)),
                    }
                } else {
                    raw
                };
                self.realpath(id, &expanded, &op).await
            }
            "home-directory" => {
                let user = name_from_wire(r.string()?);
                let home = if user.is_empty() || user == self.svc.ctx.username {
                    self.home.clone()
                } else if let Some(homes) = self.p.user_homes.clone() {
                    match self.home_of(&user).await {
                        Some(home) => home,
                        None => {
                            return Ok(self.refused(id, &op, &user, &homes.directory_unknown));
                        }
                    }
                } else {
                    return self.fail(&op, &user, None, FsError::NotFound);
                };
                self.svc.operation(&op, &home, None, None, None);
                let long = self.realpath_long(&home);
                Ok(self.name_reply(id, &[(home, long, FileAttributes::default())]))
            }
            NAMES_BY_ID => {
                let ids = |raw: &[u8]| -> Result<Vec<u32>, Fail> {
                    let (ids, rest) = raw.as_chunks::<4>();
                    if rest.is_empty() {
                        Ok(ids.iter().map(|id| u32::from_be_bytes(*id)).collect())
                    } else {
                        Err(Fail::Malformed("list of ids"))
                    }
                };
                let users = ids(r.string()?)?;
                let groups = ids(r.string()?)?;
                match self
                    .svc
                    .call(self.svc.fs.names_by_id(&self.svc.ctx, &users, &groups))
                    .await
                {
                    Ok(mut found) => {
                        // One name for each id, whatever the file system returned.
                        found.users.resize(users.len(), String::new());
                        found.groups.resize(groups.len(), String::new());
                        let mut w = Writer::message(fx::EXTENDED_REPLY);
                        w.u32(id);
                        for names in [&found.users, &found.groups] {
                            let mut list = Writer::new();
                            for name in names {
                                list.string(&name_to_wire(name));
                            }
                            w.string(list.as_slice());
                        }
                        let longest = usize::try_from(self.p.limits.max_packet).unwrap_or(0);
                        if w.as_slice().len() > longest {
                            return self.fail(&op, "", None, FsError::Failure);
                        }
                        self.svc.operation(&op, "", None, None, None);
                        Ok(w.into_vec())
                    }
                    Err(e) => self.fail(&op, "", None, e),
                }
            }
            "copy-data" => self.copy_data(id, r, &op).await,
            _ => {
                self.svc
                    .operation(&op, "", None, Some(FsError::Unsupported), Some(unsupported));
                Err(Fail::Status(unsupported))
            }
        }
    }

    /// The home the decoy's `/etc/passwd` gives `user`.
    async fn home_of(&self, user: &str) -> Option<String> {
        let read = self
            .svc
            .fs
            .read(&self.svc.ctx, "/etc/passwd", 0, MAX_PASSWD);
        let passwd = self.svc.call(read).await.ok()?;
        passwd.split(|b| *b == b'\n').find_map(|line| {
            let mut fields = line.split(|b| *b == b':');
            if fields.next()? != &name_to_wire(user)[..] {
                return None;
            }
            let home = name_from_wire(fields.nth(4)?);
            resolve_named("/", &home, self.p.limits.max_path)
        })
    }

    /// A status of the persona's for what it has a wording of its own for.
    fn refused(&self, id: u32, op: &str, path: &str, reply: &SftpStatusReply) -> Vec<u8> {
        self.svc
            .operation(op, path, None, Some(FsError::NotFound), Some(reply.code));
        match &reply.message {
            None => self.status(id, reply.code),
            Some(message) => {
                let mut w = Writer::message(fx::STATUS);
                w.u32(id)
                    .u32(reply.code)
                    .str(message)
                    .str(&self.p.status_language);
                w.into_vec()
            }
        }
    }

    /// `copy-data`: read handle, offset, length (0: to the end), write handle, offset.
    async fn copy_data(&mut self, id: u32, r: &mut Reader<'_>, op: &str) -> Result<Vec<u8>, Fail> {
        let src = r.string()?.to_vec();
        let mut offset = r.u64()?;
        let len = r.u64()?;
        let dst = r.string()?.to_vec();
        let mut write_offset = r.u64()?;
        let bad = self.code(FsError::BadHandle);
        let file = |key: &[u8]| match self.handles.get(key) {
            Some(Handle::File {
                path,
                readable,
                capture,
                ..
            }) => Ok((path.clone(), *readable, capture.is_some())),
            _ => Err(Fail::Status(bad)),
        };
        let (src_path, readable, _) = file(&src)?;
        let (dst_path, _, writable) = file(&dst)?;
        if src == dst || src_path == dst_path {
            return Err(Fail::Status(bad));
        }
        self.check_offset(offset, 0)?;
        self.check_offset(write_offset, 0)?;
        let to_the_end = len == 0;
        let piece = self.p.copy_data_piece.map(u64::from).filter(|n| *n > 0);
        let limit = u64::try_from(self.p.limits.max_upload_capture).unwrap_or(u64::MAX);
        let mut left = if to_the_end { u64::MAX } else { len };
        let mut copied = 0u64;
        // Set once the connection's allowance is spent, to how long the source is: nothing
        // more is read from it, only counted, and the replies stay as they would be.
        let mut uncopied: Option<u64> = None;
        // What is read is asked for a piece at a time; the last piece of a stated length may
        // come up empty or fail without a word of it.
        let failed = loop {
            if left == 0 || copied >= limit {
                break None;
            }
            let ask = left.min(piece.unwrap_or(COPY_PIECE));
            let last = !to_the_end && piece.is_some_and(|piece| left <= piece);
            let mut got = 0u64;
            let failure = loop {
                if !readable || !writable {
                    break Some(self.bad_descriptor());
                }
                if got >= ask || copied >= limit {
                    break None;
                }
                let most = ask.saturating_sub(got).min(limit.saturating_sub(copied));
                let want = u32::try_from(most)
                    .unwrap_or(u32::MAX)
                    .min(self.p.limits.max_read);
                let taken = usize::try_from(want).unwrap_or(usize::MAX);
                if uncopied.is_none() && !self.svc.allowance.take(taken) {
                    // One byte, to fail where the read would.
                    match self.contents(&src, &src_path, offset, 1).await {
                        Ok(first) => {
                            let length = self.length_of(&src, &src_path).await;
                            let at_least = offset.saturating_add(u64::from(!first.is_empty()));
                            uncopied = Some(length.max(at_least));
                        }
                        Err(e) => {
                            self.svc.operation(op, &src_path, None, Some(e), None);
                            break Some(self.code(e));
                        }
                    }
                }
                let data = match uncopied {
                    Some(_) => Bytes::new(),
                    None => match self.contents(&src, &src_path, offset, want).await {
                        Ok(d) => d,
                        Err(e) => {
                            self.svc.operation(op, &src_path, None, Some(e), None);
                            break Some(self.code(e));
                        }
                    },
                };
                let n = match uncopied {
                    Some(length) => length.saturating_sub(offset).min(u64::from(want)),
                    None => {
                        self.svc
                            .allowance
                            .give_back(taken.saturating_sub(data.len()));
                        u64::try_from(data.len()).unwrap_or(u64::MAX)
                    }
                };
                if n == 0 {
                    break (got == 0 && !to_the_end).then_some(STATUS_EOF);
                }
                let room = self.capture_room(&dst);
                if let Some(Handle::File {
                    capture: Some(c),
                    append,
                    ..
                }) = self.handles.get_mut(&dst)
                {
                    let at = if *append { c.size } else { write_offset };
                    if uncopied.is_some() {
                        c.skip(at, n);
                    } else {
                        let allowance = &self.svc.allowance;
                        c.fill_to(at, data.len(), room, allowance, &mut self.work)
                            .await;
                        c.write_within(at, &data, room);
                    }
                }
                self.work.spent(data.len()).await;
                offset = offset.saturating_add(n);
                write_offset = write_offset.saturating_add(n);
                got = got.saturating_add(n);
                copied = copied.saturating_add(n);
            };
            if let Some(code) = failure {
                break (!last).then_some(code);
            }
            // The whole piece is counted off, however much of it there was.
            left = left.saturating_sub(ask);
            if got == 0 {
                break None;
            }
        };
        let code = failed.unwrap_or(STATUS_OK);
        self.svc
            .operation(op, &src_path, Some(&dst_path), None, Some(code));
        Ok(self.status(id, code))
    }
}

/// `a` as it shows while `writer` is uploading to the file.
fn shown_while_written(writer: Option<&Capture>, mut a: FileAttributes) -> FileAttributes {
    if a.is_regular()
        && let Some(c) = writer
    {
        a.size = Some(c.length());
        change_mode(&mut a, c.chmod);
    }
    a
}

/// Shows the permission bits set on a file that is being uploaded.
fn change_mode(a: &mut FileAttributes, to: Option<u32>) {
    if let (Some(to), Some(mode)) = (to, a.permissions) {
        a.permissions = Some((mode & !0o7777) | (to & 0o7777));
    }
}

/// Whether an attribute set asks for no change the server knows.
fn changes_nothing(a: &FileAttributes) -> bool {
    a.size.is_none()
        && a.uid.is_none()
        && a.gid.is_none()
        && a.permissions.is_none()
        && a.atime.is_none()
        && a.mtime.is_none()
}

/// Puts the attributes set on a file being uploaded into its upload.
fn apply(c: &mut Capture, a: &FileAttributes) {
    if let Some(size) = a.size {
        c.set_size(size);
    }
    if let Some(m) = a.permissions {
        c.mode = Some(m);
        c.chmod = Some(m);
    }
    if a.mtime.is_some() {
        c.mtime = a.mtime;
    }
}

/// Reports what was read through a handle that is closing, and returns its upload, to be
/// recorded (`complete`: the client closed it).
fn closed(svc: &FileService, h: Handle, complete: bool) -> Option<Upload> {
    let Handle::File {
        path,
        capture,
        read_bytes,
        gone,
        ..
    } = h
    else {
        return None;
    };
    if read_bytes > 0 {
        svc.emit(FileEvent::Download {
            channel: svc.ctx.channel,
            protocol: FileProtocol::Sftp,
            path,
            bytes: read_bytes,
        });
    }
    capture.map(|capture| Upload {
        capture,
        protocol: FileProtocol::Sftp,
        complete,
        unlinked: gone.is_some(),
    })
}
