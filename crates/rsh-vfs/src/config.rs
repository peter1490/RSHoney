//! Per-filesystem configuration: world mode, quotas, expiry, persistence, defaults for
//! entries actors create, and resource limits. Everything is serde-deserialisable and comes
//! from the persona or the decoy descriptor.

use serde::{Deserialize, Serialize};

use crate::error::VfsError;
use crate::meta::{Attributes, Mode};

/// Whether actors share one overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorldMode {
    /// Each actor writes to its own overlay and sees only its own changes (default posture).
    Private,
    /// Every actor writes to one overlay and sees the others' leftovers, as on a real
    /// compromised server.
    Shared,
}

/// Error reported when a quota is exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaError {
    /// [`VfsError::NoSpace`]: the device looks full (`ENOSPC`, "disk full").
    NoSpace,
    /// [`VfsError::QuotaExceeded`]: a user quota (`EDQUOT`, "quota exceeded").
    QuotaExceeded,
    /// [`VfsError::FileTooLarge`]: the file is too large (`EFBIG`).
    FileTooLarge,
}

impl From<QuotaError> for VfsError {
    fn from(q: QuotaError) -> Self {
        match q {
            QuotaError::NoSpace => VfsError::NoSpace,
            QuotaError::QuotaExceeded => VfsError::QuotaExceeded,
            QuotaError::FileTooLarge => VfsError::FileTooLarge,
        }
    }
}

/// Limits on what one overlay may hold. In shared mode they apply to the shared world (see
/// [`VfsConfig::actor_quota`] for limits per actor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    /// Total bytes of file content written by actors.
    pub max_bytes: u64,
    /// Number of files whose content actors wrote.
    pub max_files: u64,
    /// Size of one file.
    pub max_file_size: u64,
    /// Overlay entries of any kind (files, directories, links, deletion markers). Bounds
    /// memory independently of content.
    pub max_nodes: u64,
    /// Error reported when `max_bytes` (or `max_nodes`) would be exceeded.
    pub bytes_error: QuotaError,
    /// Error reported when `max_files` would be exceeded.
    pub files_error: QuotaError,
    /// Error reported when `max_file_size` would be exceeded.
    pub file_size_error: QuotaError,
}

/// Expiry of overlays. `None` disables a criterion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtlConfig {
    /// Discard an overlay this long after its last activity.
    #[serde(default)]
    pub idle_secs: Option<u64>,
    /// Discard an overlay this long after its creation, whatever its activity.
    #[serde(default)]
    pub max_age_secs: Option<u64>,
}

/// When overlays are written to the [`crate::OverlayStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistConfig {
    /// Save after mutating operations (subject to `min_interval_secs`), at
    /// [`crate::Vfs::finish_write`] and at session end. Otherwise only on explicit calls and
    /// eviction.
    pub write_through: bool,
    /// Minimum time between two automatic saves of one overlay.
    pub min_interval_secs: u64,
    /// Files larger than this are saved to the blob store and referenced by digest instead
    /// of being embedded in the snapshot. `None` embeds everything.
    #[serde(default)]
    pub externalise_over: Option<u64>,
    /// On restore, keep the entries of a snapshot that pass validation and report the rest
    /// ([`crate::VfsEventKind::OverlayPartiallyRestored`]) instead of refusing the whole
    /// snapshot.
    #[serde(default)]
    pub partial_restore: bool,
}

/// Metadata of entries actors create.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewEntryDefaults {
    /// Applied to the requested or default mode, as `open(2)` does.
    pub umask: Mode,
    /// Mode of a new file when the caller gives none (before the umask).
    pub file_mode: Mode,
    /// Mode of a new directory when the caller gives none (before the umask).
    pub dir_mode: Mode,
    /// Mode reported for symbolic links (the umask does not apply).
    pub symlink_mode: Mode,
    /// Owner when the actor has no credentials.
    pub uid: u32,
    /// Group when the actor has no credentials.
    pub gid: u32,
    /// Owner name when the actor has no credentials.
    #[serde(default)]
    pub owner: Option<String>,
    /// Group name when the actor has no credentials.
    #[serde(default)]
    pub group: Option<String>,
    /// Windows attributes of a new file.
    #[serde(default)]
    pub file_attributes: Attributes,
    /// Windows attributes of a new directory.
    #[serde(default)]
    pub dir_attributes: Attributes,
    /// Attribute bits set when a file's content is modified (the archive bit on NTFS).
    #[serde(default)]
    pub modify_attributes: Attributes,
}

/// Resource limits that protect the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Paths longer than this (bytes) are rejected before parsing.
    pub max_input_path_bytes: usize,
    /// Largest read returned by one call.
    pub max_read_len: usize,
    /// Largest content a provider may generate.
    pub max_generated_size: u64,
    /// Generated content cached per overlay.
    pub max_generated_cache_bytes: u64,
    /// Blob bytes cached in memory across overlays.
    pub blob_cache_bytes: u64,
    /// Overlays kept in memory before the least recently active is saved and dropped.
    pub max_resident_worlds: usize,
    /// Longest symbolic-link target an actor may create.
    pub max_symlink_target_len: usize,
    /// Largest access-control blob ([`crate::SecurityDescriptor`]) an actor may store.
    #[serde(default = "default_max_security_len")]
    pub max_security_len: usize,
    /// Access-control data actors may make one overlay hold in all; storing more fails as
    /// the byte quota does.
    #[serde(default = "default_max_security_bytes")]
    pub max_security_bytes: u64,
    /// Shared worlds: how much of `max_security_bytes` one actor may hold, so that one
    /// cannot take it all; `None` is a quarter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_security_bytes_per_actor: Option<u64>,
    /// Open handles ([`crate::Vfs::open`]) one world keeps at once; further opens fail
    /// with [`VfsError::Busy`].
    #[serde(default = "default_max_open_handles")]
    pub max_open_handles: usize,
    /// Shared worlds: how many of `max_open_handles` one actor may keep, so that one cannot
    /// keep the others out; `None` is a quarter (at least one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_open_handles_per_actor: Option<usize>,
    /// Named alternate data streams one file may have; creating another fails as the
    /// file-count quota does.
    #[serde(default = "default_max_streams_per_file")]
    pub max_streams_per_file: usize,
}

fn default_max_security_len() -> usize {
    64 * 1024
}

fn default_max_security_bytes() -> u64 {
    1024 * 1024
}

fn default_max_open_handles() -> usize {
    1024
}

fn default_max_streams_per_file() -> usize {
    64
}

/// Configuration of one filesystem instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VfsConfig {
    /// Identifier of the filesystem (decoy and surface), keys persisted overlays.
    pub fs_id: String,
    /// Private overlay per actor, or one shared overlay.
    pub world_mode: WorldMode,
    /// Refuse every modification with [`VfsError::ReadOnlyFilesystem`].
    #[serde(default)]
    pub read_only: bool,
    /// Limits on overlay content.
    pub quota: QuotaConfig,
    /// Overlay expiry.
    #[serde(default)]
    pub ttl: TtlConfig,
    /// When overlays are saved.
    pub persist: PersistConfig,
    /// Metadata of entries actors create.
    pub new_entries: NewEntryDefaults,
    /// Resource limits that protect the host.
    pub limits: Limits,
    /// When reads update the access time (the `atime` mount options).
    #[serde(default)]
    pub atime: AtimeMode,
    /// Shared mode: limits on what each actor may add to the shared world, on top of
    /// [`VfsConfig::quota`]. An actor is charged for the entries it created and for the
    /// content it last wrote (see the README); `None` charges nobody. Ignored in private
    /// mode, where the world quota is the actor's.
    #[serde(default)]
    pub actor_quota: Option<QuotaConfig>,
}

/// Access-time updates on read, as the `noatime`, `relatime` and `strictatime` mount
/// options (and NTFS last-access updates) choose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AtimeMode {
    /// Reads never change the access time.
    #[default]
    Never,
    /// The access time moves when it is not later than the modification or change time,
    /// or is more than `relatime_secs` old (Linux `relatime`, 24 hours).
    Relatime {
        /// Age after which the access time is refreshed anyway.
        #[serde(default = "default_relatime_secs")]
        relatime_secs: u64,
    },
    /// Every read sets the access time.
    Strict,
}

fn default_relatime_secs() -> u64 {
    86_400
}
