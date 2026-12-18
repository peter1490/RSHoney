//! SFTP served by the engine (draft-ietf-secsh-filexfer-02, protocol version 3 wire format)
//! over a session channel's byte streams, against the caller's [`SshFileSystem`].
//!
//! Requests are handled one at a time, in order. Reads, listings and attributes come from the
//! file system; uploads are captured (bounded) and handed to the [`crate::files::FileSink`]
//! when their handle closes, or when the subsystem ends with the handle still open. Every
//! text, code, handle form, listing format and limit comes from the [`SftpPersona`].

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::backend::{ChannelReader, ChannelWriter, ExitStatus, SessionIo};
use crate::files::{
    FileAttributes, FileEvent, FileProtocol, FsError, OpenFlags, parent_of, resolve_path,
};
use crate::persona::{HandleEncoding, SftpPersona};
use crate::transfer::{Capture, FileService, expand, longname};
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
    },
    Dir {
        path: String,
        pending: Option<VecDeque<(String, FileAttributes)>>,
    },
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
}

impl Drop for Sftp {
    fn drop(&mut self) {
        self.finish_handles(false);
    }
}

/// Reads one length-prefixed packet. `Ok(None)` at a clean end of input.
async fn read_packet(stdin: &mut ChannelReader, max: u32) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0u8; 4];
    match stdin.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let n = u32::from_be_bytes(len);
    if n == 0 || n > max {
        return Err(format!("packet length {n}"));
    }
    let mut body = vec![0u8; usize::try_from(n).map_err(|_| "packet length".to_owned())?];
    match stdin.read_exact(&mut body).await {
        Ok(_) => Ok(Some(body)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.to_string()),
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
    let mut s = Sftp {
        next_handle: persona.handles.first,
        p: persona,
        svc,
        home,
        version: 0,
        handles: HashMap::new(),
    };
    loop {
        let packet = match read_packet(&mut stdin, s.p.limits.max_packet).await {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(detail) => {
                s.svc.protocol_error(detail);
                break;
            }
        };
        let reply = s.request(&packet).await;
        match reply {
            Ok(Some(payload)) => {
                if write_packet(&mut stdout, &payload).await.is_err() {
                    break;
                }
            }
            Ok(None) => {}
            Err(()) => break,
        }
    }
    s.finish_handles(false);
    let _ = stdout.shutdown().await;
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

    fn path(&self, raw: &[u8]) -> Result<String, Fail> {
        let text = String::from_utf8_lossy(raw);
        resolve_path(&self.home, &text, self.p.limits.max_path)
            .ok_or(Fail::Status(error_code(&self.p, FsError::InvalidPath)))
    }

    fn new_handle(&mut self, h: Handle) -> Result<Vec<u8>, Fail> {
        let max = usize::try_from(self.p.limits.max_handles).unwrap_or(usize::MAX);
        if self.handles.len() >= max {
            return Err(Fail::Status(self.code(FsError::Failure)));
        }
        for _ in 0..max.saturating_add(1) {
            let n = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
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

    /// Finalises every open upload (`complete` says whether the client closed it).
    fn finish_handles(&mut self, complete: bool) {
        for (_, h) in self.handles.drain() {
            finish_handle(&self.svc, h, complete);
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
            return Ok(self.init(&mut r));
        }
        if self.version == 0 {
            self.svc.protocol_error(format!("request {t} before INIT"));
            return Err(());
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

    fn init(&mut self, r: &mut Reader<'_>) -> Option<Vec<u8>> {
        let Ok(client_version) = r.u32() else {
            self.svc.protocol_error("INIT without version");
            return None;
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
            return None;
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
            w.str(&e.name).str(&e.value);
        }
        Some(w.into_vec())
    }

    fn advertised(&self, name: &str) -> bool {
        self.p.extensions.iter().any(|e| e.name == name)
    }

    async fn dispatch(&mut self, t: u8, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let unsupported = self.code(FsError::Unsupported);
        if self.version < 3 && matches!(t, fx::READLINK | fx::SYMLINK | fx::EXTENDED) {
            return Err(Fail::Status(unsupported));
        }
        match t {
            fx::OPEN => self.open(id, r).await,
            fx::CLOSE => self.close(id, r),
            fx::READ => self.read(id, r).await,
            fx::WRITE => self.write(id, r),
            fx::LSTAT | fx::STAT => {
                let path = self.path(r.string()?)?;
                let follow = t == fx::STAT;
                let op = if follow { "stat" } else { "lstat" };
                let a = self.stat(op, &path, follow).await?;
                Ok(self.attrs_reply(id, &a))
            }
            fx::FSTAT => {
                let h = r.string()?.to_vec();
                let a = self.fstat(&h).await?;
                Ok(self.attrs_reply(id, &a))
            }
            fx::SETSTAT => {
                let path = self.path(r.string()?)?;
                let a = read_attrs(r)?;
                let res = self
                    .svc
                    .call(self.svc.fs.set_attributes(&self.svc.ctx, &path, &a))
                    .await;
                self.done("setstat", &path, None, id, res)
            }
            fx::FSETSTAT => self.fsetstat(id, r).await,
            fx::OPENDIR => self.opendir(id, r).await,
            fx::READDIR => self.readdir(id, r).await,
            fx::REMOVE => {
                let path = self.path(r.string()?)?;
                let res = self
                    .svc
                    .call(self.svc.fs.remove_file(&self.svc.ctx, &path))
                    .await;
                self.done("remove", &path, None, id, res)
            }
            fx::MKDIR => {
                let path = self.path(r.string()?)?;
                let a = read_attrs(r)?;
                let res = self
                    .svc
                    .call(self.svc.fs.make_dir(&self.svc.ctx, &path, &a))
                    .await;
                self.done("mkdir", &path, None, id, res)
            }
            fx::RMDIR => {
                let path = self.path(r.string()?)?;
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
                let from = self.path(r.string()?)?;
                let to = self.path(r.string()?)?;
                let res = self
                    .svc
                    .call(self.svc.fs.rename(&self.svc.ctx, &from, &to, false))
                    .await;
                self.done("rename", &from, Some(&to), id, res)
            }
            fx::READLINK => {
                let path = self.path(r.string()?)?;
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
            fx::SYMLINK => {
                let first = String::from_utf8_lossy(r.string()?).into_owned();
                let second = String::from_utf8_lossy(r.string()?).into_owned();
                let (link_raw, target) = if self.p.symlink_target_first {
                    (second, first)
                } else {
                    (first, second)
                };
                let link = self.path(link_raw.as_bytes())?;
                if target.len() > self.p.limits.max_path {
                    return Err(Fail::Status(self.code(FsError::InvalidPath)));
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
            w.str(name).str(long);
            write_attrs(&mut w, a);
        }
        w.into_vec()
    }

    fn realpath_long(&self, path: &str) -> String {
        let value = |k: &str| (k == "path").then(|| path.to_owned());
        expand(&self.p.realpath_longname, &value)
    }

    async fn realpath(&mut self, id: u32, raw: &[u8], op: &str) -> Result<Vec<u8>, Fail> {
        let path = self.path(raw)?;
        let canonical = match self
            .svc
            .call(self.svc.fs.canonicalize(&self.svc.ctx, &path))
            .await
        {
            Ok(c) => resolve_path("/", &c, self.p.limits.max_path).unwrap_or(path.clone()),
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

    async fn open(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let path = self.path(r.string()?)?;
        let pflags = r.u32()?;
        let attrs = read_attrs(r)?;
        let handle = if pflags & PF_WRITE == 0 {
            match self
                .svc
                .call(self.svc.fs.stat(&self.svc.ctx, &path, true))
                .await
            {
                Ok(_) => Handle::File {
                    path: path.clone(),
                    readable: true,
                    append: false,
                    capture: None,
                    read_bytes: 0,
                },
                Err(e) => return self.fail("open", &path, None, e),
            }
        } else {
            let flags = OpenFlags {
                read: pflags & PF_READ != 0,
                append: pflags & PF_APPEND != 0,
                create: pflags & PF_CREAT != 0,
                truncate: pflags & PF_TRUNC != 0,
                exclusive: pflags & PF_EXCL != 0,
            };
            match self
                .svc
                .call(self.svc.fs.create(&self.svc.ctx, &path, flags, &attrs))
                .await
            {
                Ok(()) => Handle::File {
                    path: path.clone(),
                    readable: flags.read,
                    append: flags.append,
                    capture: Some(Capture::new(
                        path.clone(),
                        self.p.limits.max_upload_capture,
                        attrs.permissions,
                    )),
                    read_bytes: 0,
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

    fn close(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?;
        let Some(h) = self.handles.remove(key) else {
            return Err(Fail::Status(self.code(FsError::BadHandle)));
        };
        finish_handle(&self.svc, h, true);
        Ok(self.status(id, STATUS_OK))
    }

    async fn read(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let offset = r.u64()?;
        let len = r.u32()?.min(self.p.limits.max_read);
        let bad = self.code(FsError::BadHandle);
        let (path, captured) = match self.handles.get(&key) {
            Some(Handle::File {
                path,
                readable: true,
                capture,
                ..
            }) => (
                path.clone(),
                capture.as_ref().map(|c| c.read_at(offset, len)),
            ),
            _ => return Err(Fail::Status(bad)),
        };
        let data = match captured {
            Some(d) => d,
            None => match self
                .svc
                .call(self.svc.fs.read(&self.svc.ctx, &path, offset, len))
                .await
            {
                Ok(d) => d,
                Err(e) => return self.fail("read", &path, None, e),
            },
        };
        if data.is_empty() {
            return Ok(self.status(id, STATUS_EOF));
        }
        let data = data.slice(..data.len().min(usize::try_from(len).unwrap_or(usize::MAX)));
        if let Some(Handle::File { read_bytes, .. }) = self.handles.get_mut(&key) {
            *read_bytes = read_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(0));
        }
        let mut w = Writer::message(fx::DATA);
        w.u32(id).string(&data);
        Ok(w.into_vec())
    }

    fn write(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let key = r.string()?.to_vec();
        let offset = r.u64()?;
        let data = r.string()?;
        let bad = self.code(FsError::BadHandle);
        match self.handles.get_mut(&key) {
            Some(Handle::File {
                capture: Some(c),
                append,
                ..
            }) => {
                if *append {
                    c.append(data);
                } else {
                    c.write_at(offset, data);
                }
                Ok(self.status(id, STATUS_OK))
            }
            _ => Err(Fail::Status(bad)),
        }
    }

    async fn fstat(&self, key: &[u8]) -> Result<FileAttributes, Fail> {
        let bad = self.code(FsError::BadHandle);
        let (path, upload) = match self.handles.get(key) {
            Some(Handle::File { path, capture, .. }) => (
                path.clone(),
                capture.as_ref().map(|c| (c.size, c.mode, c.mtime)),
            ),
            Some(Handle::Dir { path, .. }) => (path.clone(), None),
            None => return Err(Fail::Status(bad)),
        };
        let stat = self
            .svc
            .call(self.svc.fs.stat(&self.svc.ctx, &path, true))
            .await;
        match (stat, upload) {
            (Ok(mut a), Some((size, _, mtime))) => {
                a.size = Some(size);
                if mtime.is_some() {
                    a.mtime = mtime;
                }
                Ok(a)
            }
            (Ok(a), None) => Ok(a),
            (Err(_), Some((size, mode, mtime))) => Ok(FileAttributes {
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
        let a = read_attrs(r)?;
        let bad = self.code(FsError::BadHandle);
        let path = match self.handles.get_mut(&key) {
            Some(Handle::File {
                capture: Some(c), ..
            }) => {
                if let Some(m) = a.permissions {
                    c.mode = Some(m);
                }
                if a.mtime.is_some() {
                    c.mtime = a.mtime;
                }
                let path = c.path.clone();
                self.svc
                    .operation("fsetstat", &path, None, None, Some(STATUS_OK));
                return Ok(self.status(id, STATUS_OK));
            }
            Some(Handle::File { path, .. }) | Some(Handle::Dir { path, .. }) => path.clone(),
            None => return Err(Fail::Status(bad)),
        };
        let res = self
            .svc
            .call(self.svc.fs.set_attributes(&self.svc.ctx, &path, &a))
            .await;
        self.done("fsetstat", &path, None, id, res)
    }

    async fn opendir(&mut self, id: u32, r: &mut Reader<'_>) -> Result<Vec<u8>, Fail> {
        let path = self.path(r.string()?)?;
        match self
            .svc
            .call(self.svc.fs.stat(&self.svc.ctx, &path, true))
            .await
        {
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
            let mut entries = VecDeque::new();
            if self.p.readdir_dot_entries {
                for (name, p) in [(".", path.clone()), ("..", parent_of(&path))] {
                    if let Ok(a) = self
                        .svc
                        .call(self.svc.fs.stat(&self.svc.ctx, &p, false))
                        .await
                    {
                        entries.push_back((name.to_owned(), a));
                    }
                }
            }
            match self
                .svc
                .call(self.svc.fs.read_dir(&self.svc.ctx, &path))
                .await
            {
                Ok(list) => {
                    for e in list.into_iter().take(self.p.limits.max_dir_entries) {
                        if !e.name.is_empty() && !e.name.contains('/') {
                            entries.push_back((e.name, e.attributes));
                        }
                    }
                }
                Err(e) => return self.fail("readdir", &path, None, e),
            }
            self.svc.operation("readdir", &path, None, None, None);
            if let Some(Handle::Dir { pending, .. }) = self.handles.get_mut(&key) {
                *pending = Some(entries);
            }
        }
        let batch = usize::try_from(self.p.readdir_batch).unwrap_or(1).max(1);
        let now = i64::try_from(rsh_base::unix_seconds(self.svc.env.as_ref())).unwrap_or(0);
        let mut out = Vec::new();
        if let Some(Handle::Dir {
            pending: Some(queue),
            ..
        }) = self.handles.get_mut(&key)
        {
            while out.len() < batch {
                let Some((name, a)) = queue.pop_front() else {
                    break;
                };
                out.push((name, a));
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
                let from = self.path(r.string()?)?;
                let to = self.path(r.string()?)?;
                let res = self
                    .svc
                    .call(self.svc.fs.rename(&self.svc.ctx, &from, &to, true))
                    .await;
                self.done(&op, &from, Some(&to), id, res)
            }
            "hardlink@openssh.com" => {
                let target = self.path(r.string()?)?;
                let link = self.path(r.string()?)?;
                let res = self
                    .svc
                    .call(self.svc.fs.hard_link(&self.svc.ctx, &link, &target))
                    .await;
                self.done(&op, &link, Some(&target), id, res)
            }
            "lsetstat@openssh.com" => {
                let path = self.path(r.string()?)?;
                let a = read_attrs(r)?;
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
                    _ => Err(Fail::Status(self.code(FsError::BadHandle))),
                }
            }
            "statvfs@openssh.com" | "fstatvfs@openssh.com" => {
                let path = if name == "statvfs@openssh.com" {
                    self.path(r.string()?)?
                } else {
                    match self.handles.get(r.string()?) {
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
                let raw = String::from_utf8_lossy(r.string()?).into_owned();
                let expanded = if raw == "~" {
                    self.home.clone()
                } else if let Some(rest) = raw.strip_prefix("~/") {
                    format!("{}/{rest}", self.home)
                } else {
                    raw
                };
                self.realpath(id, expanded.as_bytes(), &op).await
            }
            "home-directory" => {
                let user = r.string_lossy()?;
                if !user.is_empty() && user != self.svc.ctx.username {
                    return self.fail(&op, &user, None, FsError::NotFound);
                }
                let home = self.home.clone();
                self.svc.operation(&op, &home, None, None, None);
                let long = self.realpath_long(&home);
                Ok(self.name_reply(id, &[(home, long, FileAttributes::default())]))
            }
            "copy-data" => self.copy_data(id, r, &op).await,
            _ => {
                self.svc
                    .operation(&op, "", None, Some(FsError::Unsupported), Some(unsupported));
                Err(Fail::Status(unsupported))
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
        let src_path = match self.handles.get(&src) {
            Some(Handle::File {
                path,
                readable: true,
                ..
            }) => path.clone(),
            _ => return Err(Fail::Status(bad)),
        };
        if !matches!(
            self.handles.get(&dst),
            Some(Handle::File {
                capture: Some(_),
                ..
            })
        ) {
            return Err(Fail::Status(bad));
        }
        let limit = u64::try_from(self.p.limits.max_upload_capture).unwrap_or(u64::MAX);
        let mut left = if len == 0 { limit } else { len.min(limit) };
        let chunk = self.p.limits.max_read;
        while left > 0 {
            let want = u32::try_from(left.min(u64::from(chunk))).unwrap_or(chunk);
            let data = match self
                .svc
                .call(self.svc.fs.read(&self.svc.ctx, &src_path, offset, want))
                .await
            {
                Ok(d) => d,
                Err(e) => return self.fail(op, &src_path, None, e),
            };
            if data.is_empty() {
                break;
            }
            let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if let Some(Handle::File {
                capture: Some(c), ..
            }) = self.handles.get_mut(&dst)
            {
                c.write_at(write_offset, &data);
            }
            offset = offset.saturating_add(n);
            write_offset = write_offset.saturating_add(n);
            left = left.saturating_sub(n);
        }
        let dst_path = match self.handles.get(&dst) {
            Some(Handle::File { path, .. }) => path.clone(),
            _ => String::new(),
        };
        self.svc
            .operation(op, &src_path, Some(&dst_path), None, Some(STATUS_OK));
        Ok(self.status(id, STATUS_OK))
    }
}

/// Reports a closed handle: downloads as such, uploads to the sink.
fn finish_handle(svc: &FileService, h: Handle, complete: bool) {
    if let Handle::File {
        path,
        capture,
        read_bytes,
        ..
    } = h
    {
        if read_bytes > 0 {
            svc.emit(FileEvent::Download {
                channel: svc.ctx.channel,
                protocol: FileProtocol::Sftp,
                path: path.clone(),
                bytes: read_bytes,
            });
        }
        if let Some(c) = capture {
            let file = c.finish(FileProtocol::Sftp, complete);
            svc.store(&file);
        }
    }
}
