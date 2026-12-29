//! A small SFTP version 3 client for a twin's `sftp` subsystem, with the OpenSSH extensions
//! the decoy's own SFTP service offers.
//!
//! Names are bytes here, as on the wire, so that a name that is not UTF-8 reaches the
//! intruder as the machine has it. The twin belongs to the intruder by the time it answers:
//! every length it gives is bounded, every request has a time, and one answer that does not
//! make sense ends the client. One request is in flight at a time.

use std::time::Duration;

use rsh_proto_ssh::{FileAttributes, FsError, FsStats};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const SETSTAT: u8 = 9;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const STAT: u8 = 17;
const RENAME: u8 = 18;
const READLINK: u8 = 19;
const SYMLINK: u8 = 20;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;
const EXTENDED: u8 = 200;
const EXTENDED_REPLY: u8 = 201;

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;

/// Open flags (`SSH_FXF_*`).
pub(super) mod open_flags {
    pub const READ: u32 = 0x01;
    pub const WRITE: u32 = 0x02;
    pub const APPEND: u32 = 0x04;
    pub const CREAT: u32 = 0x08;
    pub const TRUNC: u32 = 0x10;
    pub const EXCL: u32 = 0x20;
}

/// Bytes asked for or given in one READ or WRITE.
pub(super) const CHUNK: usize = 32 * 1024;
/// Most extensions remembered from VERSION.
const MAX_EXTENSIONS: usize = 64;

/// Bounds of the client.
#[derive(Clone, Copy, Debug)]
pub(super) struct SftpLimits {
    /// Largest packet taken.
    pub packet: usize,
    /// Most names of one directory.
    pub names: usize,
    /// Most bytes held for one directory's listing.
    pub listing_bytes: usize,
    /// Time one request may take.
    pub request: Duration,
}

/// An open file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Handle(Vec<u8>);

/// One name of a listing.
#[derive(Clone, Debug)]
pub(super) struct Name {
    pub name: Vec<u8>,
    /// The server's `ls -l` line.
    pub long: Vec<u8>,
    pub attributes: FileAttributes,
}

/// Why a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SftpError {
    /// The server's status.
    Status(u32),
    /// The server did not answer, or not as the protocol says.
    Broken,
}

impl From<SftpError> for FsError {
    fn from(e: SftpError) -> Self {
        match e {
            SftpError::Status(2) => FsError::NotFound,
            SftpError::Status(3) => FsError::PermissionDenied,
            SftpError::Status(8) => FsError::Unsupported,
            SftpError::Status(_) | SftpError::Broken => FsError::Failure,
        }
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn string(mut self, v: &[u8]) -> Self {
        self = self.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(v);
        self
    }

    fn attributes(mut self, a: &FileAttributes) -> Self {
        let owner = a.uid.is_some() || a.gid.is_some();
        let times = a.atime.is_some() || a.mtime.is_some();
        let flags = a.size.map_or(0, |_| ATTR_SIZE)
            | if owner { ATTR_UIDGID } else { 0 }
            | a.permissions.map_or(0, |_| ATTR_PERMISSIONS)
            | if times { ATTR_ACMODTIME } else { 0 };
        self = self.u32(flags);
        if let Some(size) = a.size {
            self = self.u64(size);
        }
        if owner {
            self = self.u32(a.uid.unwrap_or(0)).u32(a.gid.unwrap_or(0));
        }
        if let Some(p) = a.permissions {
            self = self.u32(p);
        }
        if times {
            let mtime = a.mtime.or(a.atime).unwrap_or(0);
            self = self.u32(a.atime.unwrap_or(mtime)).u32(mtime);
        }
        self
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SftpError> {
        if n > self.0.len() {
            return Err(SftpError::Broken);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, SftpError> {
        self.take(1)?.first().copied().ok_or(SftpError::Broken)
    }

    fn u32(&mut self) -> Result<u32, SftpError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes(
            b.try_into().map_err(|_| SftpError::Broken)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, SftpError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(
            b.try_into().map_err(|_| SftpError::Broken)?,
        ))
    }

    fn string(&mut self) -> Result<&'a [u8], SftpError> {
        let n = usize::try_from(self.u32()?).map_err(|_| SftpError::Broken)?;
        self.take(n)
    }

    fn attributes(&mut self) -> Result<FileAttributes, SftpError> {
        let flags = self.u32()?;
        let mut a = FileAttributes::default();
        if flags & ATTR_SIZE != 0 {
            a.size = Some(self.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            a.uid = Some(self.u32()?);
            a.gid = Some(self.u32()?);
        }
        if flags & ATTR_PERMISSIONS != 0 {
            a.permissions = Some(self.u32()?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            a.atime = Some(self.u32()?);
            a.mtime = Some(self.u32()?);
        }
        if flags & ATTR_EXTENDED != 0 {
            // Read past and dropped: nothing here shows them, and a server can send as much
            // of them as its packets hold. The packet bounds the loop.
            for _ in 0..self.u32()? {
                self.string()?;
                self.string()?;
            }
        }
        Ok(a)
    }
}

/// The client.
pub(super) struct Sftp<S> {
    io: S,
    next: u32,
    limits: SftpLimits,
    /// The extensions the server announced.
    extensions: Vec<Vec<u8>>,
    broken: bool,
}

impl<S> std::fmt::Debug for Sftp<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Sftp<S> {
    /// Exchanges versions.
    pub async fn start(io: S, limits: SftpLimits) -> Result<Self, SftpError> {
        let mut client = Self {
            io,
            next: 0,
            limits,
            extensions: Vec::new(),
            broken: false,
        };
        let deadline = limits.request;
        let exchange = async {
            client.send(INIT, &Writer::new().u32(3).0).await?;
            let (kind, body) = client.receive().await?;
            let mut r = Reader(&body);
            if kind != VERSION || r.u32()? < 3 {
                return Err(SftpError::Broken);
            }
            while !r.0.is_empty() && client.extensions.len() < MAX_EXTENSIONS {
                let name = r.string()?.to_vec();
                r.string()?;
                client.extensions.push(name);
            }
            Ok(())
        };
        tokio::time::timeout(deadline, exchange)
            .await
            .map_err(|_| SftpError::Broken)??;
        Ok(client)
    }

    pub fn broken(&self) -> bool {
        self.broken
    }

    pub fn has(&self, extension: &str) -> bool {
        self.extensions.iter().any(|e| e == extension.as_bytes())
    }

    async fn send(&mut self, kind: u8, body: &[u8]) -> Result<(), SftpError> {
        let len = u32::try_from(body.len().saturating_add(1)).map_err(|_| SftpError::Broken)?;
        let mut packet = Vec::with_capacity(body.len().saturating_add(5));
        packet.extend_from_slice(&len.to_be_bytes());
        packet.push(kind);
        packet.extend_from_slice(body);
        self.io
            .write_all(&packet)
            .await
            .and(self.io.flush().await)
            .map_err(|_| SftpError::Broken)
    }

    async fn receive(&mut self) -> Result<(u8, Vec<u8>), SftpError> {
        let mut len = [0u8; 4];
        self.io
            .read_exact(&mut len)
            .await
            .map_err(|_| SftpError::Broken)?;
        let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| SftpError::Broken)?;
        if len == 0 || len > self.limits.packet {
            return Err(SftpError::Broken);
        }
        let mut packet = vec![0u8; len];
        self.io
            .read_exact(&mut packet)
            .await
            .map_err(|_| SftpError::Broken)?;
        let kind = Reader(&packet).u8()?;
        packet.remove(0);
        Ok((kind, packet))
    }

    /// One request and its answer: the answer's type and what follows the request id.
    async fn request(&mut self, kind: u8, body: Writer) -> Result<(u8, Vec<u8>), SftpError> {
        if self.broken {
            return Err(SftpError::Broken);
        }
        self.next = self.next.wrapping_add(1);
        let id = self.next;
        let mut full = id.to_be_bytes().to_vec();
        full.extend_from_slice(&body.0);
        let deadline = self.limits.request;
        // Left set if the caller drops the request half way: the stream is then out of step.
        self.broken = true;
        let exchange = async {
            self.send(kind, &full).await?;
            let (kind, mut body) = self.receive().await?;
            if Reader(&body).u32()? != id {
                return Err(SftpError::Broken);
            }
            body.drain(..4);
            Ok((kind, body))
        };
        let answer = tokio::time::timeout(deadline, exchange)
            .await
            .map_err(|_| SftpError::Broken)??;
        self.broken = false;
        Ok(answer)
    }

    /// The status of an answer that must be one.
    fn status_of(&mut self, kind: u8, body: &[u8]) -> SftpError {
        match (kind, Reader(body).u32()) {
            (STATUS, Ok(code)) => SftpError::Status(code),
            _ => {
                self.broken = true;
                SftpError::Broken
            }
        }
    }

    /// A request answered by a status.
    async fn simple(&mut self, kind: u8, body: Writer) -> Result<(), SftpError> {
        let (kind, body) = self.request(kind, body).await?;
        match self.status_of(kind, &body) {
            SftpError::Status(0) => Ok(()),
            e => Err(e),
        }
    }

    async fn handle(&mut self, kind: u8, body: Writer) -> Result<Handle, SftpError> {
        let (kind, body) = self.request(kind, body).await?;
        if kind != HANDLE {
            return Err(self.status_of(kind, &body));
        }
        let handle = Reader(&body).string()?;
        // The protocol's own bound.
        if handle.len() > 256 {
            self.broken = true;
            return Err(SftpError::Broken);
        }
        Ok(Handle(handle.to_vec()))
    }

    async fn attributes(&mut self, kind: u8, body: Writer) -> Result<FileAttributes, SftpError> {
        let (kind, body) = self.request(kind, body).await?;
        if kind != ATTRS {
            return Err(self.status_of(kind, &body));
        }
        Reader(&body).attributes()
    }

    fn names(
        &mut self,
        body: &[u8],
        out: &mut Vec<Name>,
        bytes: &mut usize,
    ) -> Result<(), SftpError> {
        let mut r = Reader(body);
        let n = r.u32()?;
        for _ in 0..n {
            let name = r.string()?.to_vec();
            let long = r.string()?.to_vec();
            let attributes = r.attributes()?;
            // All that is held of the name: its bytes and the entry itself.
            *bytes = bytes
                .saturating_add(name.len())
                .saturating_add(long.len())
                .saturating_add(size_of::<Name>());
            if out.len() >= self.limits.names || *bytes > self.limits.listing_bytes {
                self.broken = true;
                return Err(SftpError::Broken);
            }
            out.push(Name {
                name,
                long,
                attributes,
            });
        }
        Ok(())
    }

    /// The single name `REALPATH` and `READLINK` answer with.
    async fn name(&mut self, kind: u8, path: &[u8]) -> Result<Vec<u8>, SftpError> {
        let (kind, body) = self.request(kind, Writer::new().string(path)).await?;
        if kind != NAME {
            return Err(self.status_of(kind, &body));
        }
        let mut out = Vec::new();
        self.names(&body, &mut out, &mut 0)?;
        out.into_iter()
            .next()
            .map(|n| n.name)
            .ok_or(SftpError::Broken)
    }

    pub async fn stat(&mut self, path: &[u8], follow: bool) -> Result<FileAttributes, SftpError> {
        let kind = if follow { STAT } else { LSTAT };
        self.attributes(kind, Writer::new().string(path)).await
    }

    pub async fn open(
        &mut self,
        path: &[u8],
        flags: u32,
        attributes: &FileAttributes,
    ) -> Result<Handle, SftpError> {
        let body = Writer::new().string(path).u32(flags).attributes(attributes);
        self.handle(OPEN, body).await
    }

    pub async fn close(&mut self, handle: &Handle) -> Result<(), SftpError> {
        self.simple(CLOSE, Writer::new().string(&handle.0)).await
    }

    /// At most `len` bytes from `offset`; empty at the end of the file.
    pub async fn read(
        &mut self,
        handle: &Handle,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, SftpError> {
        let len = len.min(u32::try_from(CHUNK).unwrap_or(u32::MAX));
        let body = Writer::new().string(&handle.0).u64(offset).u32(len);
        let (kind, mut body) = self.request(READ, body).await?;
        if kind != DATA {
            return match self.status_of(kind, &body) {
                SftpError::Status(1) => Ok(Vec::new()),
                e => Err(e),
            };
        }
        let n = Reader(&body).string()?.len();
        if n > usize::try_from(len).unwrap_or(usize::MAX) {
            self.broken = true;
            return Err(SftpError::Broken);
        }
        body.drain(..4);
        body.truncate(n);
        Ok(body)
    }

    pub async fn write(
        &mut self,
        handle: &Handle,
        offset: u64,
        data: &[u8],
    ) -> Result<(), SftpError> {
        let mut at = offset;
        for chunk in data.chunks(CHUNK) {
            let body = Writer::new().string(&handle.0).u64(at).string(chunk);
            self.simple(WRITE, body).await?;
            at = at.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    /// Every name of a directory, `.` and `..` included.
    pub async fn read_dir(&mut self, path: &[u8]) -> Result<Vec<Name>, SftpError> {
        let handle = self.handle(OPENDIR, Writer::new().string(path)).await?;
        let mut out = Vec::new();
        let mut bytes = 0;
        let end = loop {
            let body = Writer::new().string(&handle.0);
            let (kind, body) = self.request(READDIR, body).await?;
            if kind != NAME {
                break self.status_of(kind, &body);
            }
            let before = out.len();
            self.names(&body, &mut out, &mut bytes)?;
            // A server that answers with nothing would be asked for ever.
            if out.len() == before {
                break SftpError::Broken;
            }
        };
        self.close(&handle).await?;
        match end {
            SftpError::Status(1) => Ok(out),
            e => Err(e),
        }
    }

    pub async fn set_attributes(
        &mut self,
        path: &[u8],
        attributes: &FileAttributes,
    ) -> Result<(), SftpError> {
        let body = Writer::new().string(path).attributes(attributes);
        self.simple(SETSTAT, body).await
    }

    pub async fn make_dir(
        &mut self,
        path: &[u8],
        attributes: &FileAttributes,
    ) -> Result<(), SftpError> {
        let body = Writer::new().string(path).attributes(attributes);
        self.simple(MKDIR, body).await
    }

    pub async fn remove_dir(&mut self, path: &[u8]) -> Result<(), SftpError> {
        self.simple(RMDIR, Writer::new().string(path)).await
    }

    pub async fn remove(&mut self, path: &[u8]) -> Result<(), SftpError> {
        self.simple(REMOVE, Writer::new().string(path)).await
    }

    pub async fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), SftpError> {
        self.simple(RENAME, Writer::new().string(from).string(to))
            .await
    }

    /// The two names of `SSH_FXP_SYMLINK` in the order the server takes them.
    pub async fn symlink(&mut self, first: &[u8], second: &[u8]) -> Result<(), SftpError> {
        self.simple(SYMLINK, Writer::new().string(first).string(second))
            .await
    }

    pub async fn read_link(&mut self, path: &[u8]) -> Result<Vec<u8>, SftpError> {
        self.name(READLINK, path).await
    }

    pub async fn real_path(&mut self, path: &[u8]) -> Result<Vec<u8>, SftpError> {
        self.name(REALPATH, path).await
    }

    /// `posix-rename@openssh.com` and `hardlink@openssh.com`: two paths, a status.
    pub async fn extended_two(
        &mut self,
        extension: &str,
        first: &[u8],
        second: &[u8],
    ) -> Result<(), SftpError> {
        if !self.has(extension) {
            return Err(SftpError::Status(8));
        }
        let body = Writer::new()
            .string(extension.as_bytes())
            .string(first)
            .string(second);
        self.simple(EXTENDED, body).await
    }

    pub async fn statvfs(&mut self, path: &[u8]) -> Result<FsStats, SftpError> {
        const NAME: &str = "statvfs@openssh.com";
        if !self.has(NAME) {
            return Err(SftpError::Status(8));
        }
        let body = Writer::new().string(NAME.as_bytes()).string(path);
        let (kind, body) = self.request(EXTENDED, body).await?;
        if kind != EXTENDED_REPLY {
            return Err(self.status_of(kind, &body));
        }
        let mut r = Reader(&body);
        Ok(FsStats {
            bsize: r.u64()?,
            frsize: r.u64()?,
            blocks: r.u64()?,
            bfree: r.u64()?,
            bavail: r.u64()?,
            files: r.u64()?,
            ffree: r.u64()?,
            favail: r.u64()?,
            fsid: r.u64()?,
            flag: r.u64()?,
            namemax: r.u64()?,
        })
    }

    /// `users-groups-by-id@openssh.com`: a name for each id, empty for one without.
    pub async fn names_by_id(
        &mut self,
        users: &[u32],
        groups: &[u32],
    ) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), SftpError> {
        const NAME: &str = "users-groups-by-id@openssh.com";
        if !self.has(NAME) {
            return Err(SftpError::Status(8));
        }
        let ids = |ids: &[u32]| {
            ids.iter()
                .flat_map(|i| i.to_be_bytes())
                .collect::<Vec<u8>>()
        };
        let body = Writer::new()
            .string(NAME.as_bytes())
            .string(&ids(users))
            .string(&ids(groups));
        let (kind, body) = self.request(EXTENDED, body).await?;
        if kind != EXTENDED_REPLY {
            return Err(self.status_of(kind, &body));
        }
        let mut r = Reader(&body);
        let names = |mut list: Reader<'_>, expected: usize| {
            let mut out = Vec::new();
            while !list.0.is_empty() && out.len() < expected {
                out.push(list.string()?.to_vec());
            }
            out.resize(expected, Vec::new());
            Ok::<_, SftpError>(out)
        };
        let user_names = names(Reader(r.string()?), users.len())?;
        let group_names = names(Reader(r.string()?), groups.len())?;
        Ok((user_names, group_names))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    const LIMITS: SftpLimits = SftpLimits {
        packet: 64 * 1024,
        names: 100,
        listing_bytes: 4096,
        request: Duration::from_secs(2),
    };

    /// A server that answers INIT, then each request with the next of `answers` (type and
    /// what follows the id).
    async fn server(mut io: DuplexStream, answers: Vec<(u8, Vec<u8>)>) {
        let read = async |io: &mut DuplexStream| {
            let mut len = [0; 4];
            io.read_exact(&mut len).await.ok()?;
            let mut packet = vec![0; u32::from_be_bytes(len) as usize];
            io.read_exact(&mut packet).await.ok()?;
            Some(packet)
        };
        let send = async |io: &mut DuplexStream, kind: u8, body: &[u8]| {
            let mut out = (body.len() as u32 + 1).to_be_bytes().to_vec();
            out.push(kind);
            out.extend_from_slice(body);
            let _ = io.write_all(&out).await;
        };
        if read(&mut io).await.is_none() {
            return;
        }
        let version = Writer::new()
            .u32(3)
            .string(b"posix-rename@openssh.com")
            .string(b"1");
        send(&mut io, VERSION, &version.0).await;
        for (kind, body) in answers {
            let Some(request) = read(&mut io).await else {
                return;
            };
            let mut full = request[1..5].to_vec();
            full.extend_from_slice(&body);
            send(&mut io, kind, &full).await;
        }
        // Silent from here.
        let mut rest = Vec::new();
        let _ = io.read_to_end(&mut rest).await;
    }

    async fn client(answers: Vec<(u8, Vec<u8>)>) -> Sftp<DuplexStream> {
        let (mine, theirs) = tokio::io::duplex(256 * 1024);
        tokio::spawn(server(theirs, answers));
        Sftp::start(mine, LIMITS).await.unwrap()
    }

    fn status(code: u32) -> (u8, Vec<u8>) {
        (STATUS, Writer::new().u32(code).string(b"").string(b"").0)
    }

    #[tokio::test]
    async fn answers_are_read_and_statuses_become_errors() {
        let attrs = Writer::new().attributes(&FileAttributes {
            size: Some(7),
            uid: Some(1),
            gid: Some(2),
            permissions: Some(0o100_644),
            atime: Some(3),
            mtime: Some(4),
            ..FileAttributes::default()
        });
        let mut c = client(vec![(ATTRS, attrs.0), status(2), status(3)]).await;
        assert!(c.has("posix-rename@openssh.com") && !c.has("statvfs@openssh.com"));
        let a = c.stat(b"/f\xff", true).await.unwrap();
        assert_eq!((a.size, a.mtime, a.gid), (Some(7), Some(4), Some(2)));
        assert_eq!(
            c.remove(b"/x").await.map_err(FsError::from),
            Err(FsError::NotFound)
        );
        assert_eq!(
            c.remove(b"/x").await.map_err(FsError::from),
            Err(FsError::PermissionDenied)
        );
        assert!(!c.broken());
        assert_eq!(c.statvfs(b"/").await.map(|_| ()), Err(SftpError::Status(8)));
    }

    #[tokio::test]
    async fn a_listing_ends_at_its_end_and_is_bounded() {
        let names = |n: u32| {
            let mut w = Writer::new().u32(n);
            for i in 0..n {
                w = w.string(format!("f{i}").as_bytes()).string(b"-rw").u32(0);
            }
            (NAME, w.0)
        };
        let handle = (HANDLE, Writer::new().string(b"h").0);
        let mut c = client(vec![handle.clone(), names(2), status(1), status(0)]).await;
        assert_eq!(c.read_dir(b"/").await.unwrap().len(), 2);

        let mut c = client(vec![handle.clone(), names(101)]).await;
        assert_eq!(c.read_dir(b"/").await.map(|_| ()), Err(SftpError::Broken));
        assert!(c.broken());

        // A server that answers with empty batches is given up.
        let mut c = client(vec![handle, names(0), status(0)]).await;
        assert!(c.read_dir(b"/").await.is_err());
    }

    #[tokio::test]
    async fn a_listing_keeps_no_extended_attributes_and_counts_all_it_holds() {
        let handle = (HANDLE, Writer::new().string(b"h").0);
        // Ten names with 4 KiB of extended attributes each: within the bound, as they are
        // not kept.
        let names = |n: u32, extended: usize| {
            let mut w = Writer::new().u32(n);
            for _ in 0..n {
                w = w.string(b"f").string(b"").u32(ATTR_EXTENDED).u32(1);
                w = w.string(b"x@y").string(&vec![b'v'; extended]);
            }
            (NAME, w.0)
        };
        let answers = vec![handle.clone(), names(10, 4096), status(1), status(0)];
        let mut c = client(answers).await;
        let listed = c.read_dir(b"/").await.unwrap();
        assert_eq!(listed.len(), 10);
        assert!(listed.iter().all(|n| n.attributes.extended.is_empty()));

        // Names of one byte are held in far more than one byte each.
        let entries = u32::try_from(LIMITS.listing_bytes / size_of::<Name>() + 1).unwrap();
        assert!(usize::try_from(entries).unwrap() < LIMITS.names);
        let mut c = client(vec![handle, names(entries, 0), status(1), status(0)]).await;
        assert_eq!(c.read_dir(b"/").await.map(|_| ()), Err(SftpError::Broken));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_server_breaks_the_client() {
        let mut c = client(Vec::new()).await;
        assert_eq!(c.remove(b"/x").await, Err(SftpError::Broken));
        assert!(c.broken());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn any_answer_is_survived(
            kind in any::<u8>(),
            body in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                for op in 0..6 {
                    let handle = (HANDLE, Writer::new().string(b"h").0);
                    let mut answers = vec![(kind, body.clone()), (kind, body.clone())];
                    if op >= 4 {
                        answers.insert(0, handle);
                    }
                    let mut c = client(answers).await;
                    match op {
                        0 => drop(c.stat(b"/", true).await),
                        1 => drop(c.real_path(b"/").await),
                        2 => drop(c.statvfs(b"/").await),
                        3 => drop(c.open(b"/", 1, &FileAttributes::default()).await),
                        4 => {
                            let h = c.open(b"/", 1, &FileAttributes::default()).await.unwrap();
                            drop(c.read(&h, 0, 100).await);
                        }
                        _ => drop(c.read_dir(b"/").await),
                    }
                }
            });
        }
    }
}
