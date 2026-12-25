//! The SMB service descriptor: `descriptor("smb", <profile name>)`.
//!
//! It names everything the service loads; nothing an attacker could fingerprint is chosen in
//! code (rule R1). See `README.md` in this directory for an annotated example.

use std::collections::BTreeMap;

use rsh_proto_smb::FsError;
use rsh_vfs::VfsError;
use serde::Deserialize;

/// Descriptor kind of the SMB engine persona documents (`rsh_proto_smb::SmbPersona`).
pub const PERSONA_KIND: &str = "smb-persona";
/// Descriptor kind of the file trees behind disk shares (`rsh_vfs::Manifest`).
pub const MANIFEST_KIND: &str = "vfs-manifest";

/// The SMB service descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmbDescriptor {
    /// Engine persona (descriptor kind `smb-persona`): dialects, capabilities, server GUID,
    /// times, security blob, shares, pipes, statuses and the engine's limits.
    pub persona: String,
    /// NTLM persona (catalogue `ntlm_personas`) behind `SESSION_SETUP` (raw NTLMSSP and
    /// SPNEGO). Required: SMB has no other way to authenticate.
    pub ntlm_persona: String,
    /// The file tree behind each disk share of the engine persona that some session kind
    /// may connect to, by share name (case-insensitive).
    pub shares: BTreeMap<String, ShareSpec>,
    /// The file tree of the home shares (the engine persona's `homes`): each persona account
    /// that accepts `smb`, and the guest name when anonymous or guest sessions have a home,
    /// gets a world of its own built from this. Absent: a home share cannot be connected.
    #[serde(default)]
    pub homes: Option<ShareSpec>,
    /// Disk shares made from the share trees of the persona's world, on top of the
    /// persona's own.
    #[serde(default)]
    pub world_shares: Option<WorldShares>,
    /// Filesystem errors the virtual filesystem distinguishes and SMB has no single answer
    /// for: which engine error (and so which persona status) each one becomes.
    pub errors: ErrorMap,
    /// Bounds of the service around the engine (the engine's own bounds are in its persona).
    pub limits: ServiceLimits,
}

/// Disk shares made from a world: one per share tree that `spec.world.roots` selects, named
/// after it. A persona share of the same name wins.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldShares {
    /// The persona disk share whose settings (access, flags, volume, security) each takes.
    pub like: String,
    /// The share's remark (`{name}`).
    pub remark: String,
    /// The local path `srvsvc` reports (`{name}`). Empty: that of `like`.
    #[serde(default)]
    pub path: String,
    /// The share's filesystem, as in `shares`: its `world.share` says where the tree is
    /// mounted (`\\` for the share's root). The `fs_id` gets the tree's name.
    pub spec: ShareSpec,
}

/// The file tree of one disk share.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareSpec {
    /// The base tree (descriptor kind `vfs-manifest`, Windows flavour, no drive letters).
    /// Entries with a `honeytoken` are honey files: opening or reading one emits the token
    /// event.
    pub manifest: String,
    /// What the share takes from the persona's world (file trees and log streams). The
    /// manifest's own entries keep priority.
    #[serde(default)]
    pub world: Option<crate::catalog::world::files::WorldFiles>,
    /// rsh-vfs configuration: world mode (an overlay per actor, or one shared world),
    /// read-only, quotas (written bytes, files, size of one file), expiry, metadata of new
    /// entries and the host-protection limits.
    pub config: rsh_vfs::VfsConfig,
    /// Content providers the manifest names: provider name → template (`{{world}}`,
    /// `{{actor}}`, `{{path}}`).
    #[serde(default)]
    pub providers: BTreeMap<String, String>,
    /// NTFS alternate data streams in the share: a client may then create, write, read and list
    /// `name:stream` (rsh-vfs `rules.alternate_streams`). `false` (the default) keeps the
    /// manifest's own setting, and a share whose manifest leaves streams off refuses such
    /// names; `true` turns them on whatever the manifest says.
    #[serde(default)]
    pub alternate_streams: bool,
    /// The order a directory lists its entries in. A server returns its disk's order, which
    /// is not sorted: with `creation`, list the manifest in the order to be shown.
    #[serde(default)]
    pub listing: ListingOrder,
}

/// The order of a directory listing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingOrder {
    /// By name, ignoring case.
    #[default]
    Name,
    /// Manifest order, then the order entries were created in.
    Creation,
}

/// An engine filesystem error, as the descriptor names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsErrorKind {
    /// `status.object_name_not_found`.
    NotFound,
    /// `status.object_path_not_found`.
    PathNotFound,
    /// `status.not_a_directory`.
    NotADirectory,
    /// `status.file_is_a_directory`.
    IsADirectory,
    /// `status.object_name_collision`.
    AlreadyExists,
    /// `status.directory_not_empty`.
    NotEmpty,
    /// `status.access_denied`.
    AccessDenied,
    /// `status.write_refused`.
    ReadOnly,
    /// `status.disk_full`.
    NoSpace,
    /// `status.unexpected_io_error`.
    Io,
}

impl FsErrorKind {
    /// The engine error.
    pub fn to_fs_error(self, detail: &str) -> FsError {
        match self {
            FsErrorKind::NotFound => FsError::NotFound,
            FsErrorKind::PathNotFound => FsError::PathNotFound,
            FsErrorKind::NotADirectory => FsError::NotADirectory,
            FsErrorKind::IsADirectory => FsError::IsADirectory,
            FsErrorKind::AlreadyExists => FsError::AlreadyExists,
            FsErrorKind::NotEmpty => FsError::NotEmpty,
            FsErrorKind::AccessDenied => FsError::AccessDenied,
            FsErrorKind::ReadOnly => FsError::ReadOnly,
            FsErrorKind::NoSpace => FsError::NoSpace,
            FsErrorKind::Io => FsError::Other(detail.to_owned()),
        }
    }
}

/// What each ambiguous virtual-filesystem error becomes. The others have one meaning in SMB
/// and are mapped directly: not found, parent not found (path not found), not a directory,
/// is a directory, already exists, directory not empty, permission denied (access denied),
/// read-only filesystem (write refused), no space (disk full).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorMap {
    /// A forbidden character or syntax the engine let through.
    pub invalid_name: FsErrorKind,
    /// A reserved device name (`CON`, `NUL`, `COM1`… as the manifest's rules list them).
    pub reserved_name: FsErrorKind,
    /// A component longer than the manifest's rules allow.
    pub name_too_long: FsErrorKind,
    /// A path deeper or longer than the manifest's rules allow.
    pub path_too_long: FsErrorKind,
    /// A drive letter (share manifests have none).
    pub no_such_drive: FsErrorKind,
    /// Symbolic-link resolution hit its hop limit.
    pub too_many_symlinks: FsErrorKind,
    /// A malformed operation (rename into its own subtree…).
    pub invalid_argument: FsErrorKind,
    /// The share root cannot be removed or renamed.
    pub busy: FsErrorKind,
    /// Not the owner (Unix-style checks; unused by Windows manifests).
    pub not_permitted: FsErrorKind,
    /// The overlay's quota is exhausted.
    pub quota_exceeded: FsErrorKind,
    /// One file would exceed the quota's file size.
    pub file_too_large: FsErrorKind,
    /// Content could not be produced (blob or provider failure).
    pub io: FsErrorKind,
}

impl ErrorMap {
    /// The engine error for a virtual-filesystem error.
    pub fn map(&self, e: VfsError) -> FsError {
        let detail = e.to_string();
        match e {
            VfsError::NotFound => FsError::NotFound,
            VfsError::ParentNotFound => FsError::PathNotFound,
            VfsError::NotADirectory => FsError::NotADirectory,
            VfsError::IsADirectory => FsError::IsADirectory,
            VfsError::AlreadyExists => FsError::AlreadyExists,
            VfsError::DirectoryNotEmpty => FsError::NotEmpty,
            VfsError::PermissionDenied => FsError::AccessDenied,
            VfsError::ReadOnlyFilesystem => FsError::ReadOnly,
            VfsError::NoSpace => FsError::NoSpace,
            VfsError::InvalidName => self.invalid_name.to_fs_error(&detail),
            VfsError::ReservedName => self.reserved_name.to_fs_error(&detail),
            VfsError::NameTooLong => self.name_too_long.to_fs_error(&detail),
            VfsError::PathTooLong => self.path_too_long.to_fs_error(&detail),
            VfsError::NoSuchDrive => self.no_such_drive.to_fs_error(&detail),
            VfsError::TooManySymlinks => self.too_many_symlinks.to_fs_error(&detail),
            VfsError::InvalidArgument => self.invalid_argument.to_fs_error(&detail),
            VfsError::Busy => self.busy.to_fs_error(&detail),
            VfsError::NotPermitted => self.not_permitted.to_fs_error(&detail),
            VfsError::QuotaExceeded => self.quota_exceeded.to_fs_error(&detail),
            VfsError::FileTooLarge => self.file_too_large.to_fs_error(&detail),
            VfsError::Io => self.io.to_fs_error(&detail),
        }
    }
}

/// Bounds of the service around the engine. None is visible to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceLimits {
    /// Engine events queued between the engine and the bus; past it events are dropped and
    /// counted.
    pub event_queue: usize,
    /// Events one session may publish; past it they are dropped and counted.
    pub max_events: u64,
    /// Events of each kind of what the client did (credentials, commands, files, honeytokens,
    /// outbound attempts) that nothing else can crowd out, within `max_events`. Absent: a
    /// twentieth of it; never more than a fifth.
    #[serde(default)]
    pub kept_events: Option<u64>,
    /// Bytes of one written file kept in the recording (the overlay keeps the whole file
    /// within its quota).
    pub max_stored_file_bytes: u64,
    /// Written files stored per session.
    pub max_stored_files: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::windows::parse_descriptor;

    fn fixture() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-windows/illustrative-smb-service.yaml");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn fixture_parses() {
        let d: SmbDescriptor = parse_descriptor(&fixture()).unwrap_or_else(|e| panic!("{e}"));
        assert!(!d.persona.is_empty());
        assert!(d.shares.keys().any(|s| s.eq_ignore_ascii_case("public")));
        assert!(d.limits.max_events > 0);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut text = fixture();
        text.push_str("\nbanner: hello\n");
        assert!(parse_descriptor::<SmbDescriptor>(&text).is_err());
    }

    #[test]
    fn ambiguous_errors_follow_the_map() {
        let d: SmbDescriptor = parse_descriptor(&fixture()).unwrap_or_else(|e| panic!("{e}"));
        let mut m = d.errors;
        m.reserved_name = FsErrorKind::AccessDenied;
        assert_eq!(m.map(VfsError::ReservedName), FsError::AccessDenied);
        m.reserved_name = FsErrorKind::NotFound;
        assert_eq!(m.map(VfsError::ReservedName), FsError::NotFound);
        assert_eq!(m.map(VfsError::ParentNotFound), FsError::PathNotFound);
        m.io = FsErrorKind::Io;
        assert!(matches!(m.map(VfsError::Io), FsError::Other(_)));
    }
}
