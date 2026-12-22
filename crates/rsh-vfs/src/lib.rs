//! `rsh-vfs` — the virtual filesystem and actor state behind every decoy surface that exposes
//! files: FTP and SMB shares, the emulated shell, webshell landing paths and file-disclosure
//! vulnerability packs.
//!
//! * A **base layer** ([`BaseTree`]) is built once from a [`Manifest`] (YAML or JSON): paths,
//!   types, owners, modes or Windows attributes, timestamps, and content that is inline,
//!   a blob in a [`BlobStore`], or generated lazily by a [`ContentProvider`].
//! * Each actor gets a **copy-on-write overlay** (or all actors share one, per filesystem):
//!   writes, deletions (whiteouts), renames, new directories and metadata changes, with quotas
//!   and expiry. Overlays are saved through an [`OverlayStore`] so they survive restarts.
//! * Every **operation** resolves attacker-supplied paths inside the virtual root — `..`,
//!   symbolic links, drive letters, stream suffixes and short names cannot escape it — and
//!   returns a [`VfsError`] kind the caller maps to its protocol's code.
//! * **Telemetry**: typed [`VfsEvent`]s for every operation, honeytoken reads and mints,
//!   uploads (with SHA-256) and path anomalies.
//! * [`ActorStateStore`] keeps small per-actor facts with expiry.
//!
//! Nothing here touches the host filesystem: paths are virtual and content lives in memory or
//! behind the store traits.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod base;
mod config;
mod content;
mod error;
mod events;
mod fs;
mod manifest;
mod meta;
mod overlay;
mod path;
mod state;
mod store;
mod timestamp;

pub use base::{BaseTree, BlobProblem};
pub use config::{
    AtimeMode, Limits, NewEntryDefaults, PersistConfig, QuotaConfig, QuotaError, TtlConfig,
    VfsConfig, WorldMode,
};
pub use content::{
    ContentProvider, GenerateRequest, Generated, MintedToken, ProviderError, TemplateProvider,
};
pub use error::VfsError;
pub use events::{
    AnomalyKind, CollectingObserver, NullObserver, OpKind, OpResult, VfsEvent, VfsEventKind,
    VfsObserver,
};
pub use fs::{
    BuildError, CreateOptions, FileHandle, OpenOptions, Ownership, RenameOptions, SetTimes,
    StreamInfo, Vfs, VfsBuilder,
};
pub use manifest::{
    ContentSpec, Defaults, EntrySpec, EntryType, HoneytokenSpec, Manifest, ManifestError,
    SecuritySpec, StreamSpec,
};
pub use meta::{
    Actor, Attributes, Creds, DirEntry, FileType, Metadata, Mode, SecurityDescriptor,
    SecurityFormat, Stat, attr,
};
pub use overlay::{
    OverlaySnapshot, SNAPSHOT_VERSION, SnapBody, SnapContent, SnapEntry, SnapGenerated, SnapInode,
    SnapStream, Usage, Writer,
};
pub use path::{DirLinkCount, DotDot, Flavor, PathRules, VPath};
pub use state::{ActorStateStore, MemoryActorState, StateError, StateLimits, get_json, put_json};
pub use store::{BlobStore, MemoryBlobStore, MemoryOverlayStore, OverlayStore, Sha256, StoreError};
pub use timestamp::Timestamp;
