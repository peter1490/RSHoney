//! Typed telemetry: every operation, anomaly, honeytoken access and upload.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::content::MintedToken;
use crate::error::VfsError;
use crate::store::Sha256;
use crate::timestamp::Timestamp;

/// Operation names used in events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    /// [`crate::Vfs::resolve_path`] and [`crate::Vfs::chdir`].
    Resolve,
    /// [`crate::Vfs::stat`].
    Stat,
    /// [`crate::Vfs::list`].
    List,
    /// [`crate::Vfs::read`].
    Read,
    /// [`crate::Vfs::read_link`].
    ReadLink,
    /// [`crate::Vfs::create`].
    Create,
    /// [`crate::Vfs::write`] and [`crate::Vfs::write_file`].
    Write,
    /// [`crate::Vfs::append`].
    Append,
    /// [`crate::Vfs::truncate`].
    Truncate,
    /// [`crate::Vfs::mkdir`].
    Mkdir,
    /// [`crate::Vfs::symlink`].
    Symlink,
    /// [`crate::Vfs::unlink`].
    Unlink,
    /// [`crate::Vfs::rmdir`].
    Rmdir,
    /// [`crate::Vfs::remove_all`].
    RemoveAll,
    /// [`crate::Vfs::rename`].
    Rename,
    /// [`crate::Vfs::chmod`].
    Chmod,
    /// [`crate::Vfs::chown`].
    Chown,
    /// [`crate::Vfs::set_times`].
    SetTimes,
    /// [`crate::Vfs::set_attributes`].
    SetAttributes,
    /// [`crate::Vfs::security`].
    GetSecurity,
    /// [`crate::Vfs::set_security`].
    SetSecurity,
    /// [`crate::Vfs::link`].
    Link,
    /// [`crate::Vfs::open`].
    Open,
    /// [`crate::Vfs::close`].
    Close,
    /// [`crate::Vfs::list_streams`].
    ListStreams,
}

/// Outcome of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpResult {
    /// The operation succeeded.
    Ok,
    /// The operation failed with this error, as returned to the caller.
    Error(VfsError),
}

impl<T> From<&Result<T, VfsError>> for OpResult {
    fn from(r: &Result<T, VfsError>) -> Self {
        match r {
            Ok(_) => OpResult::Ok,
            Err(e) => OpResult::Error(*e),
        }
    }
}

/// Something about a path worth an analyst's attention, whatever the operation's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// The path contains `..` components.
    DotDot,
    /// `..` tried to climb above the root (or the drive root) and was clamped.
    TraversalAboveRoot,
    /// A NUL character in a name.
    NulByte,
    /// The path or a name exceeded a length limit.
    OversizedPath,
    /// A Windows reserved device name.
    ReservedName,
    /// `::$DATA` was stripped from a name.
    DefaultStreamSuffix,
    /// Alternate-stream syntax (`name:stream`) was refused.
    StreamSyntax,
    /// Trailing dots or spaces were stripped from a name.
    TrailingDotsSpaces,
    /// A `\\?\`, `\\.\` or `\??\` prefix.
    VerbatimPrefix,
    /// A UNC path (`\\server\share`).
    UncPath,
    /// A component matched an 8.3 short name rather than a long name.
    ShortNameLookup,
    /// Symbolic-link resolution hit the hop limit.
    SymlinkLoop,
    /// A named alternate data stream (`name:stream`) was addressed.
    AlternateStream,
}

/// Payload of a [`VfsEvent`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum VfsEventKind {
    /// One filesystem operation.
    Op {
        /// Which operation.
        op: OpKind,
        /// The path exactly as the caller passed it.
        path: String,
        /// Canonical path it resolved to, when resolution got that far.
        resolved: Option<String>,
        /// Second path (rename destination, symbolic-link target) as passed.
        target: Option<String>,
        /// Canonical path the second path resolved to.
        target_resolved: Option<String>,
        /// Outcome returned to the caller.
        result: OpResult,
        /// Byte offset of a read or write.
        offset: Option<u64>,
        /// Bytes requested (reads) or supplied (writes).
        len: Option<u64>,
        /// Bytes actually transferred, or the file size after the operation.
        size: Option<u64>,
    },
    /// Anomalies seen while parsing or resolving a path.
    Anomaly {
        /// The path exactly as the caller passed it.
        path: String,
        /// What was seen, in a stable order, without duplicates.
        anomalies: Vec<AnomalyKind>,
    },
    /// A file flagged as a honeytoken was read.
    HoneytokenRead {
        /// Identifier from the manifest's `honeytoken.id`.
        token_id: String,
        /// Kind from the manifest's `honeytoken.kind`.
        token_kind: Option<String>,
        /// Canonical path of the file read.
        path: String,
        /// First byte returned.
        offset: u64,
        /// Number of bytes returned.
        len: u64,
    },
    /// A content provider minted secrets for this world.
    HoneytokenMinted {
        /// Canonical path of the generated file.
        path: String,
        /// Name of the content provider.
        provider: String,
        /// The secrets planted in the content.
        tokens: Vec<MintedToken>,
    },
    /// A file was created or modified by the actor. Emitted when the write is finished
    /// (explicitly, at session end, before the file is deleted or overwritten, or when the
    /// overlay is evicted).
    Upload {
        /// Canonical path of the file when it was reported.
        path: String,
        /// Digest of the full content.
        sha256: Sha256,
        /// Size of the content in bytes.
        size: u64,
        /// `false` when a file of the base layer was modified.
        created: bool,
    },
    /// The overlay expired and was discarded.
    OverlayExpired {
        /// Which criterion expired, in words (idle time or maximum age).
        reason: String,
    },
    /// The overlay was restored from the store.
    OverlayRestored {
        /// Overlay entries restored.
        nodes: u64,
        /// Content bytes restored.
        bytes: u64,
    },
    /// A stored overlay was restored without the entries that failed validation
    /// ([`crate::PersistConfig::partial_restore`]); entries below a dropped directory are
    /// dropped with it.
    OverlayPartiallyRestored {
        /// Overlay entries restored.
        nodes: u64,
        /// Content bytes restored.
        bytes: u64,
        /// Entries and cached generated files left out.
        dropped: u64,
        /// The first distinct reasons.
        reasons: Vec<String>,
    },
    /// A stored overlay could not be restored; the actor starts from the base layer.
    OverlayRestoreFailed {
        /// Why the snapshot was refused.
        reason: String,
    },
    /// Persisting the overlay failed (state may be lost on restart).
    OverlayPersistFailed {
        /// Why saving failed.
        reason: String,
    },
}

/// One telemetry event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsEvent {
    /// Time from the filesystem's [`rsh_base::Env`].
    pub at: Timestamp,
    /// The filesystem's [`crate::VfsConfig::fs_id`].
    pub fs_id: String,
    /// Overlay key: the actor's private world or the shared world.
    pub world: String,
    /// [`crate::Actor::id`] of the actor that caused the event.
    pub actor: String,
    /// [`crate::Actor::session_id`], when the caller set one.
    pub session_id: Option<String>,
    /// What happened.
    #[serde(flatten)]
    pub kind: VfsEventKind,
}

/// Receives events. Called synchronously on the operation's task: implementations queue and
/// return.
pub trait VfsObserver: Send + Sync + 'static {
    /// Called once per event.
    fn on_event(&self, event: &VfsEvent);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl VfsObserver for NullObserver {
    fn on_event(&self, _event: &VfsEvent) {}
}

/// Keeps every event in memory (tests and tools).
#[derive(Debug, Default)]
pub struct CollectingObserver {
    events: Mutex<Vec<VfsEvent>>,
}

impl CollectingObserver {
    /// An observer with no events yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of the events received so far.
    pub fn events(&self) -> Vec<VfsEvent> {
        self.events.lock().clone()
    }

    /// Removes and returns the events received so far.
    pub fn take(&self) -> Vec<VfsEvent> {
        std::mem::take(&mut *self.events.lock())
    }
}

impl VfsObserver for CollectingObserver {
    fn on_event(&self, event: &VfsEvent) {
        self.events.lock().push(event.clone());
    }
}
