//! SFTP and SCP of a session on a twin: the engine's own services, which report every
//! operation, over the twin's file system.
//!
//! Files are the twin's: what exists, who may read it, what a write fails with. An upload is
//! written to the twin as it arrives, so that its size is the twin's business, and is
//! captured here like any other; its mode and times are set when it is closed.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_proto_ssh::files::{IdNames, name_from_wire, name_to_wire};
use rsh_proto_ssh::{
    DirEntry, FileAttributes, FileContext, FileSink, FsError, FsStats, OpenFlags, SshFileSystem,
    UploadedFile,
};
use rsh_twin::ActivityHandle;
use russh::ChannelStream;
use russh::client::Msg;
use tokio_util::sync::CancellationToken;

use super::client::Link;
use super::sftp::{CHUNK, Handle, Name, Sftp, SftpLimits, open_flags};
use crate::services::ssh::telemetry::Telemetry;

/// Files kept open on the twin for writing; the one used longest ago is closed beyond it.
const MAX_WRITING: usize = 16;

type Client = Sftp<ChannelStream<Msg>>;

struct Writing {
    path: String,
    handle: Handle,
    /// The mode the file was opened with.
    mode: Option<u32>,
    append: bool,
}

#[derive(Default)]
struct State {
    sftp: Option<Client>,
    home: Option<String>,
    /// The file being downloaded.
    reading: Option<(String, Handle)>,
    /// Files open for writing, the one used last at the back.
    writing: VecDeque<Writing>,
}

/// What is left to do on the twin for an upload that was closed.
struct Closed {
    path: String,
    mode: Option<u32>,
    mtime: Option<u32>,
    /// The size the client set on the open file.
    size: Option<u64>,
    unlinked: bool,
}

struct Inner {
    link: Arc<Link>,
    telemetry: Telemetry,
    limits: SftpLimits,
    /// `SSH_FXP_SYMLINK` gives the target first, as OpenSSH reads it.
    symlink_target_first: bool,
    revoked: CancellationToken,
    /// What the client does with files keeps the twin's session from being idle.
    activity: ActivityHandle,
    state: tokio::sync::Mutex<State>,
    closed: Mutex<VecDeque<Closed>>,
}

/// The twin's file system, for one connection.
#[derive(Clone)]
pub(crate) struct TwinFs {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for TwinFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinFs").finish_non_exhaustive()
    }
}

fn wire(path: &str) -> std::borrow::Cow<'_, [u8]> {
    name_to_wire(path)
}

/// Owner, group and link count as the server's `ls -l` line has them.
fn described(mut entry: Name) -> DirEntry {
    let long = String::from_utf8_lossy(&entry.long);
    let mut fields = long.split_ascii_whitespace().skip(1);
    entry.attributes.nlink = fields.next().and_then(|f| f.parse().ok());
    entry.attributes.owner = fields.next().map(str::to_owned);
    entry.attributes.group = fields.next().map(str::to_owned);
    DirEntry {
        name: name_from_wire(&entry.name),
        attributes: entry.attributes,
    }
}

impl Inner {
    /// The SFTP client, opened or opened again as needed.
    async fn client<'a>(&self, state: &'a mut State) -> Result<&'a mut Client, FsError> {
        if self.revoked.is_cancelled() {
            return Err(FsError::Failure);
        }
        self.activity.touch();
        if state.sftp.as_ref().is_some_and(Sftp::broken) {
            // What was open went with it.
            state.sftp = None;
            state.reading = None;
            state.writing.clear();
        }
        if state.sftp.is_none() {
            let channel = self
                .link
                .session(self.limits.request)
                .await
                .ok_or(FsError::Failure)?;
            let subsystem = async {
                channel.request_subsystem(true, "sftp").await.ok()?;
                let mut channel = channel;
                loop {
                    match channel.wait().await? {
                        russh::ChannelMsg::Success => return Some(channel),
                        russh::ChannelMsg::Failure => return None,
                        _ => {}
                    }
                }
            };
            let channel = tokio::time::timeout(self.limits.request, subsystem)
                .await
                .ok()
                .flatten()
                .ok_or(FsError::Failure)?;
            state.sftp = Some(Sftp::start(channel.into_stream(), self.limits).await?);
        }
        state.sftp.as_mut().ok_or(FsError::Failure)
    }

    /// The state, with what closed uploads still had to do done.
    async fn ready(&self) -> tokio::sync::MutexGuard<'_, State> {
        let mut state = self.state.lock().await;
        loop {
            let next = self.closed.lock().pop_front();
            let Some(closed) = next else {
                break;
            };
            self.finish(&mut state, closed).await;
        }
        state
    }

    /// Closes what was written and sets what the client asked of the file.
    async fn finish(&self, state: &mut State, closed: Closed) {
        let open = state.writing.iter().position(|w| w.path == closed.path);
        let writing = open.and_then(|at| state.writing.remove(at));
        let Ok(sftp) = self.client(state).await else {
            return;
        };
        let opened_with = writing.as_ref().map(|w| w.mode);
        if let Some(w) = writing {
            let _ = sftp.close(&w.handle).await;
        }
        if closed.unlinked {
            return;
        }
        let bits = |mode: Option<u32>| mode.map(|m| m & 0o7777);
        // The twin applied its umask to the mode the file was created with. A mode set on
        // the open file, or one that comes with times to preserve, is set as it is.
        let chmod =
            closed.mtime.is_some() || opened_with.is_some_and(|m| bits(m) != bits(closed.mode));
        let attributes = FileAttributes {
            size: closed.size,
            permissions: bits(closed.mode).filter(|_| chmod),
            mtime: closed.mtime,
            ..FileAttributes::default()
        };
        if attributes != FileAttributes::default() {
            let _ = sftp.set_attributes(&wire(&closed.path), &attributes).await;
        }
    }

    fn drop_reading_of(state: &mut State, path: &str) -> Option<Handle> {
        match state.reading.take() {
            Some((p, handle)) if p == path => Some(handle),
            other => {
                state.reading = other;
                None
            }
        }
    }

    /// A path is about to change: what is held open under it is let go.
    async fn forget(&self, state: &mut State, path: &str) {
        if let Some(handle) = Self::drop_reading_of(state, path)
            && let Ok(sftp) = self.client(state).await
        {
            let _ = sftp.close(&handle).await;
        }
    }

    async fn open_write(
        &self,
        state: &mut State,
        path: &str,
        flags: u32,
        attributes: &FileAttributes,
    ) -> Result<(), FsError> {
        if let Some(at) = state.writing.iter().position(|w| w.path == path)
            && let Some(old) = state.writing.remove(at)
        {
            let _ = self.client(state).await?.close(&old.handle).await;
        }
        if state.writing.len() >= MAX_WRITING
            && let Some(oldest) = state.writing.pop_front()
        {
            let _ = self.client(state).await?.close(&oldest.handle).await;
        }
        self.forget(state, path).await;
        let handle = self
            .client(state)
            .await?
            .open(&wire(path), flags, attributes)
            .await?;
        state.writing.push_back(Writing {
            path: path.to_owned(),
            handle,
            mode: attributes.permissions,
            append: flags & open_flags::APPEND != 0,
        });
        Ok(())
    }
}

impl TwinFs {
    pub(super) fn new(
        link: Arc<Link>,
        telemetry: Telemetry,
        limits: SftpLimits,
        symlink_target_first: bool,
        revoked: CancellationToken,
        activity: ActivityHandle,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                link,
                telemetry,
                limits,
                symlink_target_first,
                revoked,
                activity,
                state: tokio::sync::Mutex::new(State::default()),
                closed: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Does what closed uploads still have to do, within `within`.
    pub async fn flush(&self, within: Duration) {
        let _ = tokio::time::timeout(within, async { drop(self.inner.ready().await) }).await;
    }

    async fn resolve(&self, path: &str) -> Result<String, FsError> {
        let mut state = self.inner.ready().await;
        let sftp = self.inner.client(&mut state).await?;
        Ok(name_from_wire(&sftp.real_path(&wire(path)).await?))
    }

    async fn download(&self, path: &str, offset: u64, len: u32) -> Result<Bytes, FsError> {
        let mut state = self.inner.ready().await;
        // A read from the start is a new look at the file.
        if offset == 0 || len == 0 {
            self.inner.forget(&mut state, path).await;
        }
        // Opening again after a failure forgets the handles of the client that failed.
        self.inner.client(&mut state).await?;
        let held = Inner::drop_reading_of(&mut state, path);
        let handle = match held {
            Some(h) => h,
            None => {
                if let Some((_, other)) = state.reading.take() {
                    let _ = self.inner.client(&mut state).await?.close(&other).await;
                }
                self.inner
                    .client(&mut state)
                    .await?
                    .open(&wire(path), open_flags::READ, &FileAttributes::default())
                    .await?
            }
        };
        let sftp = self.inner.client(&mut state).await?;
        let mut out = Vec::new();
        let want = usize::try_from(len).unwrap_or(usize::MAX);
        let result = loop {
            if out.len() >= want {
                break Ok(());
            }
            let ask = u32::try_from((want - out.len()).min(CHUNK)).unwrap_or(u32::MAX);
            let at = offset.saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
            match sftp.read(&handle, at, ask).await {
                Ok(data) if data.is_empty() => break Ok(()),
                Ok(data) => out.extend_from_slice(&data),
                Err(e) => break Err(e),
            }
        };
        if len == 0 {
            // Only asked whether it may be read.
            let _ = sftp.close(&handle).await;
        } else {
            state.reading = Some((path.to_owned(), handle));
        }
        result?;
        Ok(Bytes::from(out))
    }

    async fn upload(&self, path: &str, offset: u64, data: &[u8]) -> Result<(), FsError> {
        let mut state = self.inner.ready().await;
        self.inner.client(&mut state).await?;
        if !state.writing.iter().any(|w| w.path == path) {
            // Closed to make room for others: opened again, as it is.
            let none = FileAttributes::default();
            self.inner
                .open_write(&mut state, path, open_flags::WRITE, &none)
                .await?;
        }
        let Some(at) = state.writing.iter().position(|w| w.path == path) else {
            return Err(FsError::Failure);
        };
        let Some(writing) = state.writing.remove(at) else {
            return Err(FsError::Failure);
        };
        let offset = if writing.append { 0 } else { offset };
        let written = match self.inner.client(&mut state).await {
            Ok(sftp) => sftp
                .write(&writing.handle, offset, data)
                .await
                .map_err(FsError::from),
            Err(e) => Err(e),
        };
        state.writing.push_back(writing);
        written
    }

    async fn make(
        &self,
        path: &str,
        flags: OpenFlags,
        attributes: &FileAttributes,
    ) -> Result<(), FsError> {
        let mut pflags = open_flags::WRITE;
        for (set, flag) in [
            (flags.read, open_flags::READ),
            (flags.append, open_flags::APPEND),
            (flags.create, open_flags::CREAT),
            (flags.truncate, open_flags::TRUNC),
            (flags.exclusive, open_flags::EXCL),
        ] {
            if set {
                pflags |= flag;
            }
        }
        let asked = FileAttributes {
            permissions: attributes.permissions,
            ..FileAttributes::default()
        };
        let mut state = self.inner.ready().await;
        self.inner
            .open_write(&mut state, path, pflags, &asked)
            .await
    }
}

/// One operation on the twin that names paths and answers with a status.
macro_rules! operation {
    ($self:ident, $changes:expr, |$sftp:ident| $call:expr) => {
        Box::pin(async move {
            let mut state = $self.inner.ready().await;
            for path in $changes {
                $self.inner.forget(&mut state, path).await;
            }
            let $sftp = $self.inner.client(&mut state).await?;
            $call.await.map_err(FsError::from)
        })
    };
}

impl SshFileSystem for TwinFs {
    fn home<'a>(&'a self, _ctx: &'a FileContext) -> BoxFuture<'a, String> {
        Box::pin(async move {
            if let Some(home) = self.inner.ready().await.home.clone() {
                return home;
            }
            // Where the server starts: the account's home.
            let home = self.resolve(".").await.unwrap_or_else(|_| "/".to_owned());
            self.inner.state.lock().await.home = Some(home.clone());
            home
        })
    }

    fn stat<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        follow: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        operation!(self, [], |sftp| sftp.stat(&wire(path), follow))
    }

    fn read_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        Box::pin(async move {
            let mut state = self.inner.ready().await;
            let sftp = self.inner.client(&mut state).await?;
            let names = sftp.read_dir(&wire(path)).await?;
            Ok(names
                .into_iter()
                .filter(|n| n.name != b"." && n.name != b".." && !n.name.contains(&b'/'))
                .map(described)
                .collect())
        })
    }

    fn read<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(self.download(path, offset, len))
    }

    fn canonicalize<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        Box::pin(self.resolve(path))
    }

    fn read_link<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            let mut state = self.inner.ready().await;
            let sftp = self.inner.client(&mut state).await?;
            Ok(name_from_wire(&sftp.read_link(&wire(path)).await?))
        })
    }

    fn create<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        flags: OpenFlags,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.make(path, flags, attributes))
    }

    fn write<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(self.upload(path, offset, data))
    }

    fn make_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [], |sftp| sftp.make_dir(&wire(path), attributes))
    }

    fn remove_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [], |sftp| sftp.remove_dir(&wire(path)))
    }

    fn remove_file<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [path], |sftp| sftp.remove(&wire(path)))
    }

    fn rename<'a>(
        &'a self,
        _ctx: &'a FileContext,
        from: &'a str,
        to: &'a str,
        overwrite: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [from, to], |sftp| async {
            if overwrite {
                sftp.extended_two("posix-rename@openssh.com", &wire(from), &wire(to))
                    .await
            } else {
                sftp.rename(&wire(from), &wire(to)).await
            }
        })
    }

    fn symlink<'a>(
        &'a self,
        _ctx: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let (first, second) = if self.inner.symlink_target_first {
            (target, link)
        } else {
            (link, target)
        };
        operation!(self, [link], |sftp| sftp
            .symlink(&wire(first), &wire(second)))
    }

    fn hard_link<'a>(
        &'a self,
        _ctx: &'a FileContext,
        link: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [link], |sftp| sftp.extended_two(
            "hardlink@openssh.com",
            &wire(target),
            &wire(link)
        ))
    }

    fn set_attributes<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        operation!(self, [path], |sftp| sftp
            .set_attributes(&wire(path), attributes))
    }

    fn supports_names_by_id(&self) -> bool {
        // The engine announces it only when the persona, which the twin is, lists it.
        true
    }

    fn names_by_id<'a>(
        &'a self,
        _ctx: &'a FileContext,
        users: &'a [u32],
        groups: &'a [u32],
    ) -> BoxFuture<'a, Result<IdNames, FsError>> {
        Box::pin(async move {
            let mut state = self.inner.ready().await;
            let sftp = self.inner.client(&mut state).await?;
            let (users, groups) = sftp.names_by_id(users, groups).await?;
            let text = |names: Vec<Vec<u8>>| {
                names
                    .iter()
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .collect()
            };
            Ok(IdNames {
                users: text(users),
                groups: text(groups),
            })
        })
    }

    fn statvfs<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<FsStats, FsError>> {
        operation!(self, [], |sftp| sftp.statvfs(&wire(path)))
    }
}

impl FileSink for TwinFs {
    fn store(&self, _ctx: &FileContext, file: &UploadedFile) {
        self.inner
            .telemetry
            .send_written(file.path.clone(), file.data.to_vec(), file.truncated);
        self.inner.closed.lock().push_back(Closed {
            path: file.path.clone(),
            mode: file.mode,
            mtime: file.mtime,
            size: file.kept.map(|_| file.size),
            unlinked: file.unlinked,
        });
        // Now, unless an operation that follows gets to it first.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let inner = Arc::clone(&self.inner);
            runtime.spawn(async move { drop(inner.ready().await) });
        }
    }
}
