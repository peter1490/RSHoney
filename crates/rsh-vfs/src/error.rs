//! Error kinds returned by every filesystem operation.
//!
//! The kinds are deliberately finer than either operating system's codes so that each
//! flavour's distinctions survive: Windows separates "file not found" from "path not found",
//! Unix separates `EACCES` from `EPERM`. Callers (FTP, SMB, the shell emulator) map a kind to
//! their protocol's code and text through their own persona; this crate never produces
//! protocol codes or message text.

use serde::{Deserialize, Serialize};

/// Why an operation failed.
///
/// The "typically" notes name the usual analogue for orientation only; the authoritative
/// mapping is the caller's persona.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum VfsError {
    /// The last component does not exist. Typically `ENOENT`, Windows "file not found".
    #[error("not found")]
    NotFound,
    /// An intermediate component does not exist, or (Windows flavour) is not a directory.
    /// Typically `ENOENT`, Windows "path not found".
    #[error("parent path not found")]
    ParentNotFound,
    /// The path names a drive letter the filesystem does not have (Windows flavour).
    #[error("no such drive")]
    NoSuchDrive,
    /// A component used as a directory is not one: an intermediate component (Unix flavour),
    /// or the target of a directory operation such as list, chdir or rmdir (both flavours).
    /// Typically `ENOTDIR`, Windows "the directory name is invalid".
    #[error("not a directory")]
    NotADirectory,
    /// A file operation was applied to a directory. Typically `EISDIR`.
    #[error("is a directory")]
    IsADirectory,
    /// The target exists and the operation required that it did not. Typically `EEXIST`,
    /// Windows "name collision".
    #[error("already exists")]
    AlreadyExists,
    /// A directory to remove or replace is not empty. Typically `ENOTEMPTY`.
    #[error("directory not empty")]
    DirectoryNotEmpty,
    /// Denied by permission bits or the read-only attribute. Typically `EACCES`, Windows
    /// "access denied".
    #[error("permission denied")]
    PermissionDenied,
    /// Denied because the caller is not the owner or not privileged (chmod, chown, sticky
    /// directories). Typically `EPERM`.
    #[error("operation not permitted")]
    NotPermitted,
    /// The filesystem is configured read-only. Typically `EROFS`.
    #[error("read-only filesystem")]
    ReadOnlyFilesystem,
    /// A component contains a character the flavour forbids (NUL; on Windows `<>:"|?*` and
    /// control characters), or the path syntax is not accepted.
    #[error("invalid name")]
    InvalidName,
    /// A component is a reserved device name (Windows flavour, list from the descriptor).
    #[error("reserved name")]
    ReservedName,
    /// A component is longer than the flavour allows. Typically `ENAMETOOLONG`.
    #[error("name too long")]
    NameTooLong,
    /// The path, or the tree depth it would create, exceeds the configured limits.
    #[error("path too long")]
    PathTooLong,
    /// Too many symbolic links were followed. Typically `ELOOP`.
    #[error("too many levels of symbolic links")]
    TooManySymlinks,
    /// The request is malformed for this operation (rename into own subtree, `.` as the
    /// last component of a removal). Typically `EINVAL`.
    #[error("invalid argument")]
    InvalidArgument,
    /// The target is a filesystem root or drive root and cannot be removed or renamed.
    /// Typically `EBUSY`.
    #[error("resource busy")]
    Busy,
    /// The overlay's byte or node budget is exhausted, reported as "disk full". Typically
    /// `ENOSPC`, Windows "disk full".
    #[error("no space left on device")]
    NoSpace,
    /// The overlay's budget is exhausted, reported as a quota. Typically `EDQUOT`, Windows
    /// "quota exceeded".
    #[error("quota exceeded")]
    QuotaExceeded,
    /// A single file would exceed the configured maximum size. Typically `EFBIG`.
    #[error("file too large")]
    FileTooLarge,
    /// File content could not be produced: blob missing or corrupt, provider failure.
    /// Typically `EIO`.
    #[error("input/output error")]
    Io,
}
