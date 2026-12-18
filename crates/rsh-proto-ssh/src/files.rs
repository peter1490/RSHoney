//! File transfer served by the engine (`subsystem sftp`, `exec scp …`): the virtual file
//! system the caller supplies, the sink every upload goes to, and the file telemetry.
//!
//! The engine never touches the host's file system. Reads, listings and attributes come
//! from an [`SshFileSystem`]; every byte a client uploads is captured and handed to a
//! [`FileSink`] (and summarised as a [`FileEvent::Upload`]). Mutations other than uploads
//! (`mkdir`, `rm`, `rename`…) are offered to the file system, whose default answer is a
//! refusal. Whether SFTP and SCP are served at all, and every reply text, code and limit, is
//! persona data ([`crate::persona::SftpPersona`], [`crate::persona::ScpPersona`]).

use bytes::Bytes;
use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

/// Which transfer protocol an operation came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileProtocol {
    /// The SFTP subsystem.
    Sftp,
    /// The legacy `scp -t` / `scp -f` protocol over `exec`.
    Scp,
}

/// Who is asking, for every file-system call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContext {
    /// The connection.
    pub conn: ConnInfo,
    /// User name the client authenticated as.
    pub username: String,
    /// Principal chosen by the authentication policy.
    pub principal: String,
    /// Our channel number.
    pub channel: u32,
    /// SFTP or SCP.
    pub protocol: FileProtocol,
}

/// File-system failure, as a kind. The persona maps each kind to the protocol's status code
/// and text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsError {
    /// No such file or directory.
    NotFound,
    /// Permission denied.
    PermissionDenied,
    /// The path exists and must not (exclusive create, mkdir).
    AlreadyExists,
    /// A directory was named where a file is needed.
    IsADirectory,
    /// A file was named where a directory is needed.
    NotADirectory,
    /// The directory is not empty.
    NotEmpty,
    /// No space left.
    NoSpace,
    /// The path is malformed or too long.
    InvalidPath,
    /// The handle is unknown or not open for this operation.
    BadHandle,
    /// The operation is not supported.
    Unsupported,
    /// Any other failure.
    Failure,
}

impl FsError {
    /// Neutral English wording, used when the persona has no text for the kind.
    pub fn neutral_text(self) -> &'static str {
        match self {
            FsError::NotFound => "not found",
            FsError::PermissionDenied => "permission denied",
            FsError::AlreadyExists => "already exists",
            FsError::IsADirectory => "is a directory",
            FsError::NotADirectory => "not a directory",
            FsError::NotEmpty => "directory not empty",
            FsError::NoSpace => "no space left",
            FsError::InvalidPath => "invalid path",
            FsError::BadHandle => "bad handle",
            FsError::Unsupported => "unsupported operation",
            FsError::Failure => "failure",
        }
    }
}

/// `S_IFMT` mask and the file types of a mode.
pub mod mode {
    /// File-type mask.
    pub const S_IFMT: u32 = 0o170_000;
    /// Directory.
    pub const S_IFDIR: u32 = 0o040_000;
    /// Regular file.
    pub const S_IFREG: u32 = 0o100_000;
    /// Symbolic link.
    pub const S_IFLNK: u32 = 0o120_000;
    /// Character device.
    pub const S_IFCHR: u32 = 0o020_000;
    /// Block device.
    pub const S_IFBLK: u32 = 0o060_000;
    /// FIFO.
    pub const S_IFIFO: u32 = 0o010_000;
    /// Socket.
    pub const S_IFSOCK: u32 = 0o140_000;
}

/// File attributes (the SFTP version 3 set, plus names for listings). `None` fields are not
/// sent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttributes {
    /// Size in bytes.
    #[serde(default)]
    pub size: Option<u64>,
    /// Owner id.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Group id.
    #[serde(default)]
    pub gid: Option<u32>,
    /// Mode, file-type bits included (see [`mode`]).
    #[serde(default)]
    pub permissions: Option<u32>,
    /// Access time, seconds since the epoch.
    #[serde(default)]
    pub atime: Option<u32>,
    /// Modification time, seconds since the epoch.
    #[serde(default)]
    pub mtime: Option<u32>,
    /// Owner name for long listings (else the uid is shown).
    #[serde(default)]
    pub owner: Option<String>,
    /// Group name for long listings (else the gid is shown).
    #[serde(default)]
    pub group: Option<String>,
    /// Link count for long listings.
    #[serde(default)]
    pub nlink: Option<u32>,
    /// Extended attributes `(type, data)`, sent as SFTP extended attributes.
    #[serde(default)]
    pub extended: Vec<(String, Vec<u8>)>,
}

impl FileAttributes {
    /// File-type bits of `permissions`.
    pub fn file_type(&self) -> Option<u32> {
        self.permissions.map(|p| p & mode::S_IFMT)
    }

    /// Whether this is a directory.
    pub fn is_dir(&self) -> bool {
        self.file_type() == Some(mode::S_IFDIR)
    }

    /// Whether this is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.file_type() == Some(mode::S_IFLNK)
    }

    /// Whether this is a regular file (a missing type counts as regular).
    pub fn is_regular(&self) -> bool {
        matches!(self.file_type(), None | Some(mode::S_IFREG))
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Name within the directory (no `/`).
    pub name: String,
    /// Its attributes (not following a final symbolic link).
    pub attributes: FileAttributes,
}

/// File-system statistics (`statvfs@openssh.com`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsStats {
    /// File-system block size.
    pub bsize: u64,
    /// Fundamental block size.
    pub frsize: u64,
    /// Blocks, in `frsize` units.
    pub blocks: u64,
    /// Free blocks.
    pub bfree: u64,
    /// Free blocks for unprivileged users.
    pub bavail: u64,
    /// Inodes.
    pub files: u64,
    /// Free inodes.
    pub ffree: u64,
    /// Free inodes for unprivileged users.
    pub favail: u64,
    /// File-system id.
    pub fsid: u64,
    /// Mount flags (`ST_RDONLY` 1, `ST_NOSUID` 2).
    pub flag: u64,
    /// Longest file name.
    pub namemax: u64,
}

/// How a file is being opened for writing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFlags {
    /// Opened for reading too.
    pub read: bool,
    /// Writes go to the end.
    pub append: bool,
    /// Create the file if it does not exist.
    pub create: bool,
    /// Truncate an existing file.
    pub truncate: bool,
    /// Fail if the file exists.
    pub exclusive: bool,
}

/// The decoy's file system as SFTP and SCP see it. Paths are absolute and normalised by the
/// engine (no `.`, `..` or repeated `/`), lossy UTF-8.
///
/// Read operations are required. Mutations have default bodies that refuse with
/// [`FsError::PermissionDenied`]; uploads do not go through this trait but to the
/// [`FileSink`] once [`SshFileSystem::create`] has allowed them.
pub trait SshFileSystem: Send + Sync + 'static {
    /// The directory relative paths start from (the user's home).
    fn home<'a>(&'a self, ctx: &'a FileContext) -> BoxFuture<'a, String>;

    /// Attributes of `path`, following a final symbolic link when `follow`.
    fn stat<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        follow: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>>;

    /// The entries of a directory (without `.` and `..`; the persona decides whether those
    /// are listed).
    fn read_dir<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>>;

    /// At most `len` bytes of a regular file from `offset`; empty at the end of the file.
    fn read<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>>;

    /// The canonical form of an absolute, lexically normalised path (symbolic links
    /// resolved). Default: the path itself.
    fn canonicalize<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        let path = path.to_owned();
        Box::pin(async move { Ok(path) })
    }

    /// Target of a symbolic link. Default: not supported.
    fn read_link<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<String, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Whether `path` may be opened for writing with `flags`. Default: POSIX semantics over
    /// [`SshFileSystem::stat`] (parent must be a directory; an existing directory is
    /// refused; `exclusive` refuses an existing path; without `create` the file must exist).
    fn create<'a>(
        &'a self,
        ctx: &'a FileContext,
        path: &'a str,
        flags: OpenFlags,
        _attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let parent = parent_of(path);
            match self.stat(ctx, &parent, true).await {
                Ok(a) if a.is_dir() => {}
                Ok(_) => return Err(FsError::NotADirectory),
                Err(e) => return Err(e),
            }
            match self.stat(ctx, path, true).await {
                Ok(a) if a.is_dir() => Err(FsError::IsADirectory),
                Ok(_) if flags.exclusive => Err(FsError::AlreadyExists),
                Ok(_) => Ok(()),
                Err(FsError::NotFound) if flags.create => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    /// Creates a directory. Default: refused.
    fn make_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
        _attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Removes an empty directory. Default: refused.
    fn remove_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Removes a file. Default: refused.
    fn remove_file<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Renames `from` to `to`; `overwrite` for POSIX semantics (replace an existing `to`).
    /// Default: refused.
    fn rename<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _from: &'a str,
        _to: &'a str,
        _overwrite: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Creates a symbolic link `link` pointing at `target` (stored as given). Default:
    /// refused.
    fn symlink<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _link: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Creates a hard link `link` to the existing `target`. Default: refused.
    fn hard_link<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _link: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// Changes attributes (mode, owner, times, size). Default: refused.
    fn set_attributes<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
        _attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// File-system statistics. Default: not supported.
    fn statvfs<'a>(
        &'a self,
        _ctx: &'a FileContext,
        _path: &'a str,
    ) -> BoxFuture<'a, Result<FsStats, FsError>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
}

/// A finished (or interrupted) upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadedFile {
    /// Absolute path the client wrote to.
    pub path: String,
    /// SFTP or SCP.
    pub protocol: FileProtocol,
    /// The captured bytes (at most the persona's capture limit; gaps between writes are
    /// zero-filled).
    pub data: Bytes,
    /// Size the client produced (highest offset written).
    pub size: u64,
    /// Bytes written in total (overlapping writes counted each time).
    pub bytes_written: u64,
    /// Whether some of the data lies beyond the capture limit and is missing from `data`.
    pub truncated: bool,
    /// SHA-256 of `data`, lower-case hex.
    pub sha256: String,
    /// Mode the client asked for, if any.
    pub mode: Option<u32>,
    /// Modification time the client set (SCP `-p`, SFTP `setstat`), if any.
    pub mtime: Option<u32>,
    /// Whether the upload ended normally (else the client went away mid-transfer).
    pub complete: bool,
}

/// Where uploads go. Called once per file, when it is closed (or when the session ends with
/// the file still open).
pub trait FileSink: Send + Sync + 'static {
    /// Takes an upload. Must not block: hand the data off.
    fn store(&self, ctx: &FileContext, file: &UploadedFile);
}

/// Mode of an SCP command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScpMode {
    /// `scp -t`: the client uploads.
    Sink,
    /// `scp -f`: the client downloads.
    Source,
}

/// File-transfer telemetry, delivered through [`crate::SshHandler::file_event`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FileEvent {
    /// The SFTP version exchange.
    SftpStarted {
        /// Channel.
        channel: u32,
        /// Version in the client's INIT.
        client_version: u32,
        /// Version the server answered.
        server_version: u32,
        /// Extensions in the client's INIT `(name, data)`, lossy.
        client_extensions: Vec<(String, String)>,
    },
    /// An SCP command was recognised.
    ScpStarted {
        /// Channel.
        channel: u32,
        /// Sink (upload) or source (download).
        mode: ScpMode,
        /// `-r`.
        recursive: bool,
        /// `-p`.
        preserve: bool,
        /// `-d` (target must be a directory).
        target_is_dir: bool,
        /// Paths named on the command line.
        paths: Vec<String>,
        /// The command as sent (lossy).
        command: String,
    },
    /// One request and its outcome.
    Operation {
        /// Channel.
        channel: u32,
        /// SFTP or SCP.
        protocol: FileProtocol,
        /// Operation, e.g. `open`, `opendir`, `remove`, `rename`, `mkdir`, `setstat`,
        /// `realpath`, `extended:statvfs@openssh.com`, `scp:C`.
        operation: String,
        /// The path concerned (absolute, normalised).
        path: String,
        /// Second path (rename and link targets).
        target: Option<String>,
        /// Failure kind, if it failed.
        error: Option<FsError>,
        /// Status code sent (SFTP), if any.
        status: Option<u32>,
    },
    /// A file was read by the client (reported when the handle closes or the transfer ends).
    Download {
        /// Channel.
        channel: u32,
        /// SFTP or SCP.
        protocol: FileProtocol,
        /// Absolute path.
        path: String,
        /// Bytes sent.
        bytes: u64,
    },
    /// A file was uploaded (the data went to the [`FileSink`]).
    Upload {
        /// Channel.
        channel: u32,
        /// SFTP or SCP.
        protocol: FileProtocol,
        /// Absolute path.
        path: String,
        /// Size the client produced.
        size: u64,
        /// Bytes captured.
        captured: u64,
        /// Whether the capture is truncated.
        truncated: bool,
        /// SHA-256 of the captured bytes.
        sha256: String,
        /// Whether the upload ended normally.
        complete: bool,
    },
    /// A protocol error by the client (malformed packet, oversized length, bad SCP line).
    ProtocolError {
        /// Channel.
        channel: u32,
        /// SFTP or SCP.
        protocol: FileProtocol,
        /// What was wrong.
        detail: String,
    },
    /// A message the SCP client sent on its error channel (`\x01` warning, `\x02` fatal).
    ClientMessage {
        /// Channel.
        channel: u32,
        /// Whether it was fatal.
        fatal: bool,
        /// Text (lossy).
        text: String,
    },
}

/// Joins `path` to `base` (when relative) and normalises the result lexically: an absolute
/// path without `.`, `..`, empty components or trailing `/`. `..` at the root stays at the
/// root. `None` when the result would be longer than `max_len` bytes.
pub fn resolve_path(base: &str, path: &str, max_len: usize) -> Option<String> {
    if path.len() > max_len || base.len() > max_len {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    let joined = if path.starts_with('/') {
        [path, ""]
    } else {
        [base, path]
    };
    for piece in joined {
        for c in piece.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
    }
    let mut out = String::with_capacity(path.len().saturating_add(base.len()).saturating_add(1));
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    (out.len() <= max_len).then_some(out)
}

/// Parent directory of an absolute normalised path (`/` for `/` itself).
pub fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => path.get(..i).unwrap_or("/").to_owned(),
    }
}

/// Last component of an absolute normalised path (empty for `/`).
pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}
