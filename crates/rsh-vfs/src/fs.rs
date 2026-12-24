//! The filesystem: resolution over base plus overlay, every operation, events, quotas,
//! expiry and persistence.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use rsh_base::Env;
use tokio::sync::{Mutex as AsyncMutex, OnceCell, OwnedMutexGuard};

use crate::base::{BaseContent, BaseKind, BaseNode, BaseTree, NodeId, unused_short_name};
use crate::config::VfsConfig;
use crate::content::{ContentProvider, GenerateRequest};
use crate::error::VfsError;
use crate::events::{
    AnomalyKind, NullObserver, OpKind, OpResult, VfsEvent, VfsEventKind, VfsObserver,
};
use crate::meta::{
    Actor, Creds, DirEntry, FileType, Metadata, Mode, SecurityDescriptor, Stat, attr,
};
use crate::overlay::{
    self, Authors, FileContent, FileTarget, HandleTarget, OpenHandle, OvDir, OvEntry, OvFile,
    OvKind, OvNode, OverlaySnapshot, OverlayState, RestoreLimits, SharedInode, Usage, Writer,
    len64,
};
use crate::path::{Anchor, Comp, DirLinkCount, DotDot, Flavor, PathRules, VPath};
use crate::store::{BlobStore, MemoryBlobStore, MemoryOverlayStore, OverlayStore, Sha256};
use crate::timestamp::Timestamp;

/// Options of [`Vfs::create`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateOptions {
    /// Fail with [`VfsError::AlreadyExists`] if the path exists (`O_EXCL`, `CREATE_NEW`).
    pub exclusive: bool,
    /// Truncate an existing file to zero length (`O_TRUNC`, `CREATE_ALWAYS`).
    pub truncate: bool,
    /// Requested mode, before the umask. `None` uses the configured default.
    pub mode: Option<Mode>,
}

/// Options of [`Vfs::rename`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenameOptions {
    /// Replace an existing destination (POSIX `rename`, `MOVEFILE_REPLACE_EXISTING`).
    pub replace: bool,
}

/// Ownership change for [`Vfs::chown`]. `None` leaves a field unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ownership {
    /// Numeric owner (Unix).
    pub uid: Option<u32>,
    /// Numeric group (Unix).
    pub gid: Option<u32>,
    /// Owner name as listed (`ls -l`, Windows owner).
    pub owner: Option<String>,
    /// Group name as listed.
    pub group: Option<String>,
}

/// Times for [`Vfs::set_times`]. `None` leaves a time unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetTimes {
    /// Last access time.
    pub atime: Option<Timestamp>,
    /// Last modification time.
    pub mtime: Option<Timestamp>,
    /// Creation (birth) time.
    pub btime: Option<Timestamp>,
}

/// Failure to assemble a filesystem.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The manifest names a content provider that was not registered on the builder.
    #[error("content provider {0:?} is referenced by the manifest but not registered")]
    UnknownProvider(String),
    /// The configuration is inconsistent with itself or with the manifest.
    #[error("invalid configuration: {0}")]
    Config(String),
}

struct Slot {
    state: Option<OverlayState>,
    evicted: bool,
    /// Loading failed for a reason that may be transient: never overwrite the stored copy.
    persist_blocked: bool,
    /// Set while a save is storing blobs with the world released: one at a time.
    saving: Arc<AtomicBool>,
}

/// Clears [`Slot::saving`], also when the save is abandoned.
struct Saving(Arc<AtomicBool>);

impl Drop for Saving {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

type SlotGuard = OwnedMutexGuard<Slot>;

#[derive(Default)]
struct BlobCache {
    map: HashMap<Sha256, Bytes>,
    order: VecDeque<Sha256>,
    bytes: u64,
}

/// Blobs fetched for an edit that is about to copy them up: kept until the edit is done, so
/// that it does not fetch with the world locked, whatever the cache holds.
type Pins = parking_lot::Mutex<HashMap<Sha256, (u32, Bytes)>>;

/// Releases one pin when dropped.
struct BlobPin<'a> {
    pins: &'a Pins,
    sha: Sha256,
}

impl Drop for BlobPin<'_> {
    fn drop(&mut self) {
        let mut pins = self.pins.lock();
        if let Some((count, _)) = pins.get_mut(&self.sha) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pins.remove(&self.sha);
            }
        }
    }
}

/// What an edit is about to change.
enum CopySource<'a> {
    Path(&'a VPath, &'a str),
    Handle(&'a FileHandle),
}

/// A virtual filesystem: one immutable base layer and one copy-on-write overlay per actor
/// (or one shared overlay). Share it as `Arc<Vfs>`; every operation takes `&self`.
pub struct Vfs {
    base: Arc<BaseTree>,
    config: VfsConfig,
    env: Arc<dyn Env>,
    blobs: Arc<dyn BlobStore>,
    store: Arc<dyn OverlayStore>,
    observer: Arc<dyn VfsObserver>,
    providers: HashMap<String, Arc<dyn ContentProvider>>,
    worlds: parking_lot::Mutex<HashMap<String, Arc<AsyncMutex<Slot>>>>,
    blob_cache: parking_lot::Mutex<BlobCache>,
    pinned_blobs: Pins,
    /// Blobs being fetched, so that concurrent readers of one blob share one fetch.
    blob_fetches: parking_lot::Mutex<HashMap<Sha256, Arc<OnceCell<Bytes>>>>,
    /// Source of [`OverlayState::epoch`] values (handles of an earlier state are refused).
    epochs: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Vfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vfs")
            .field("fs_id", &self.config.fs_id)
            .field("flavor", &self.base.rules().flavor)
            .finish_non_exhaustive()
    }
}

/// Assembles a [`Vfs`].
pub struct VfsBuilder {
    base: Arc<BaseTree>,
    config: VfsConfig,
    env: Arc<dyn Env>,
    blobs: Option<Arc<dyn BlobStore>>,
    store: Option<Arc<dyn OverlayStore>>,
    observer: Option<Arc<dyn VfsObserver>>,
    providers: HashMap<String, Arc<dyn ContentProvider>>,
}

impl VfsBuilder {
    /// Blob store for base blobs and externalised overlay content. Default: an empty
    /// in-memory store.
    pub fn blob_store(mut self, s: Arc<dyn BlobStore>) -> Self {
        self.blobs = Some(s);
        self
    }

    /// Overlay persistence. Default: in-memory.
    pub fn overlay_store(mut self, s: Arc<dyn OverlayStore>) -> Self {
        self.store = Some(s);
        self
    }

    /// Event receiver. Default: discard.
    pub fn observer(mut self, o: Arc<dyn VfsObserver>) -> Self {
        self.observer = Some(o);
        self
    }

    /// Registers a content provider under the name the manifest uses.
    pub fn provider(mut self, name: impl Into<String>, p: Arc<dyn ContentProvider>) -> Self {
        self.providers.insert(name.into(), p);
        self
    }

    /// Checks that every referenced provider is registered and the configuration is usable.
    pub fn build(self) -> Result<Vfs, BuildError> {
        for p in self.base.referenced_providers() {
            if !self.providers.contains_key(&p) {
                return Err(BuildError::UnknownProvider(p));
            }
        }
        if self.config.fs_id.is_empty() {
            return Err(BuildError::Config("fs_id is empty".into()));
        }
        if self.config.limits.max_resident_worlds == 0 {
            return Err(BuildError::Config(
                "max_resident_worlds must be positive".into(),
            ));
        }
        Ok(Vfs {
            base: self.base,
            config: self.config,
            env: self.env,
            blobs: self
                .blobs
                .unwrap_or_else(|| Arc::new(MemoryBlobStore::new(0))),
            store: self
                .store
                .unwrap_or_else(|| Arc::new(MemoryOverlayStore::new())),
            observer: self.observer.unwrap_or_else(|| Arc::new(NullObserver)),
            providers: self.providers,
            worlds: parking_lot::Mutex::new(HashMap::new()),
            blob_cache: parking_lot::Mutex::new(BlobCache::default()),
            pinned_blobs: Pins::default(),
            blob_fetches: parking_lot::Mutex::default(),
            epochs: std::sync::atomic::AtomicU64::new(1),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Read-only view over base + overlay
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum NRef<'a> {
    Base(NodeId, &'a BaseNode),
    Ov(&'a OvNode),
    /// A name of a shared inode: the entry's own metadata (its short name) and the inode.
    Shared {
        name: &'a str,
        entry_meta: &'a Metadata,
        id: u64,
        inode: &'a SharedInode,
    },
}

#[derive(Clone, Copy)]
struct MDir<'a> {
    ov: Option<&'a OvDir>,
    lower: Option<NodeId>,
}

/// Named streams of a file as seen through the overlay.
enum StreamSrc<'a> {
    Owned(&'a overlay::StreamMap),
    Base(&'a BTreeMap<String, (String, Bytes)>),
    Empty,
}

impl<'a> StreamSrc<'a> {
    /// (name, bytes) of the stream with comparison key `key`.
    fn get(&self, key: &str) -> Option<(String, Bytes)> {
        match self {
            StreamSrc::Owned(m) => m
                .get(key)
                .map(|s| (s.name.clone(), Bytes::copy_from_slice(&s.data))),
            StreamSrc::Base(m) => m.get(key).map(|(n, b)| (n.clone(), b.clone())),
            StreamSrc::Empty => None,
        }
    }

    /// (name, size) of every stream, by comparison key.
    fn list(&self) -> Vec<(String, u64)> {
        match self {
            StreamSrc::Owned(m) => m
                .values()
                .map(|s| (s.name.clone(), len64(s.data.len())))
                .collect(),
            StreamSrc::Base(m) => m
                .values()
                .map(|(n, b)| (n.clone(), len64(b.len())))
                .collect(),
            StreamSrc::Empty => Vec::new(),
        }
    }

    fn owned(&self) -> bool {
        matches!(self, StreamSrc::Owned(_))
    }
}

impl<'a> NRef<'a> {
    fn meta(self) -> &'a Metadata {
        match self {
            NRef::Base(_, b) => &b.meta,
            NRef::Ov(n) => &n.meta,
            NRef::Shared { inode, .. } => &inode.meta,
        }
    }

    /// Short name of this directory entry (per name, also for hard links).
    fn short_name(self) -> Option<&'a str> {
        match self {
            NRef::Shared { entry_meta, .. } => entry_meta.short_name.as_deref(),
            _ => self.meta().short_name.as_deref(),
        }
    }

    fn name(self) -> &'a str {
        match self {
            NRef::Base(_, b) => &b.name,
            NRef::Ov(n) => &n.name,
            NRef::Shared { name, .. } => name,
        }
    }

    fn file_type(self) -> FileType {
        match self {
            NRef::Base(_, b) => b.file_type(),
            NRef::Ov(n) => n.file_type(),
            NRef::Shared { .. } => FileType::File,
        }
    }

    fn symlink_target(self) -> Option<&'a str> {
        match self {
            NRef::Base(_, b) => match &b.kind {
                BaseKind::Symlink(t) => Some(t),
                _ => None,
            },
            NRef::Ov(n) => match &n.kind {
                OvKind::Symlink(t) => Some(t),
                _ => None,
            },
            NRef::Shared { .. } => None,
        }
    }

    fn as_dir(self) -> Option<MDir<'a>> {
        match self {
            NRef::Base(id, b) => match b.kind {
                BaseKind::Dir { .. } => Some(MDir {
                    ov: None,
                    lower: Some(id),
                }),
                _ => None,
            },
            NRef::Ov(n) => match &n.kind {
                OvKind::Dir(d) => Some(MDir {
                    ov: Some(d),
                    lower: d.lower,
                }),
                _ => None,
            },
            NRef::Shared { .. } => None,
        }
    }

    /// The overlay file, when the overlay holds one.
    fn file(self) -> Option<&'a OvFile> {
        match self {
            NRef::Ov(OvNode {
                kind: OvKind::File(f),
                ..
            }) => Some(f),
            NRef::Shared { inode, .. } => Some(&inode.file),
            _ => None,
        }
    }

    /// The base node whose content this file still shows, if unchanged.
    fn base_content(self) -> Option<NodeId> {
        match self {
            NRef::Base(id, b) => {
                matches!(b.kind, BaseKind::File(_)).then_some(b.content_of.unwrap_or(id))
            }
            _ => match self.file()?.content {
                FileContent::Base(id) => Some(id),
                FileContent::Owned(_) => None,
            },
        }
    }

    fn owned(self) -> Option<&'a Vec<u8>> {
        match &self.file()?.content {
            FileContent::Owned(v) => Some(v),
            FileContent::Base(_) => None,
        }
    }

    /// Hard-link count of a file.
    fn nlink(self, base: &BaseTree) -> u64 {
        match self {
            NRef::Shared { inode, .. } => inode.nlink,
            NRef::Base(_, b) => b
                .link_group
                .and_then(|g| base.group(g))
                .map(|(_, n)| len64(n))
                .unwrap_or(1),
            NRef::Ov(_) => 1,
        }
    }

    /// Actor charged for the entry's content.
    fn charge(self) -> Option<&'a str> {
        match self {
            NRef::Ov(n) => n.charge.as_deref(),
            NRef::Shared { inode, .. } => inode.charge.as_deref(),
            NRef::Base(..) => None,
        }
    }

    /// Named streams of a file.
    fn streams(self, base: &'a BaseTree) -> StreamSrc<'a> {
        if let NRef::Base(_, b) = self {
            return if b.streams.is_empty() {
                StreamSrc::Empty
            } else {
                StreamSrc::Base(&b.streams)
            };
        }
        let (owned, below) = match (self, self.file()) {
            (_, Some(f)) => (&f.streams, f.origin),
            (
                NRef::Ov(OvNode {
                    kind: OvKind::Dir(d),
                    ..
                }),
                None,
            ) => (&d.streams, d.lower),
            _ => return StreamSrc::Empty,
        };
        if let Some(m) = owned {
            return StreamSrc::Owned(m);
        }
        match below.and_then(|o| base.node(o).ok()) {
            Some(b) if !b.streams.is_empty() => StreamSrc::Base(&b.streams),
            _ => StreamSrc::Empty,
        }
    }

    /// Usage charged for this file's entry and content (what moves to a new writer).
    fn charged_usage(self) -> Usage {
        let mut u = match self {
            NRef::Ov(OvNode {
                kind: OvKind::Dir(d),
                ..
            }) => overlay::streams_usage(&d.streams),
            _ => self.file().map(OvFile::usage).unwrap_or_default(),
        };
        if !matches!(self, NRef::Shared { .. }) {
            u.nodes = u.nodes.saturating_add(1);
        }
        u
    }
}

/// An overlay entry as seen through the inode table.
fn wrap_ov<'a>(st: &'a OverlayState, n: &'a OvNode) -> Option<NRef<'a>> {
    match n.kind {
        OvKind::Link(id) => st.inodes.get(&id).map(|inode| NRef::Shared {
            name: &n.name,
            entry_meta: &n.meta,
            id,
            inode,
        }),
        _ => Some(NRef::Ov(n)),
    }
}

/// A base entry as seen through the inode table (members of a materialised link group
/// show the group's inode).
fn wrap_base<'a>(st: &'a OverlayState, id: NodeId, b: &'a BaseNode) -> NRef<'a> {
    if let Some(g) = b.link_group
        && let Some(sid) = st.base_groups.get(&g)
        && let Some(inode) = st.inodes.get(sid)
    {
        return NRef::Shared {
            name: &b.name,
            entry_meta: &b.meta,
            id: *sid,
            inode,
        };
    }
    NRef::Base(id, b)
}

fn lookup<'a>(
    base: &'a BaseTree,
    st: &'a OverlayState,
    dir: MDir<'a>,
    key: &str,
) -> Option<NRef<'a>> {
    if let Some(ov) = dir.ov
        && let Some(e) = ov.entries.get(key)
    {
        return match e {
            OvEntry::Whiteout => None,
            OvEntry::Node(n) => wrap_ov(st, n),
        };
    }
    let id = base.child(dir.lower?, key)?;
    Some(wrap_base(st, id, base.node(id).ok()?))
}

fn merged_entries<'a>(
    base: &'a BaseTree,
    st: &'a OverlayState,
    dir: MDir<'a>,
) -> BTreeMap<&'a str, NRef<'a>> {
    let mut out: BTreeMap<&'a str, NRef<'a>> = BTreeMap::new();
    if let Some(children) = dir.lower.and_then(|l| base.children(l)) {
        for (k, id) in children {
            if let Ok(n) = base.node(*id) {
                out.insert(k.as_str(), wrap_base(st, *id, n));
            }
        }
    }
    if let Some(ov) = dir.ov {
        for (k, e) in &ov.entries {
            match e {
                OvEntry::Whiteout => {
                    out.remove(k.as_str());
                }
                OvEntry::Node(n) => match wrap_ov(st, n) {
                    Some(r) => {
                        out.insert(k.as_str(), r);
                    }
                    None => {
                        out.remove(k.as_str());
                    }
                },
            }
        }
    }
    out
}

fn node_at<'a>(base: &'a BaseTree, st: &'a OverlayState, keys: &[String]) -> Option<NRef<'a>> {
    let mut cur = NRef::Ov(&st.root);
    for k in keys {
        cur = lookup(base, st, cur.as_dir()?, k)?;
    }
    Some(cur)
}

/// A name being removed that may be a hard link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkRef {
    Inode(u64),
    Group(u32),
}

/// The hard-link reference of an entry, if it has one.
fn link_ref(n: NRef<'_>) -> Option<LinkRef> {
    match n {
        NRef::Shared { id, .. } => Some(LinkRef::Inode(id)),
        NRef::Base(_, b) => b.link_group.map(LinkRef::Group),
        NRef::Ov(_) => None,
    }
}

/// Hard-link references of every name in the subtree at `n` (merged view).
fn subtree_links(base: &BaseTree, st: &OverlayState, n: NRef<'_>) -> Vec<LinkRef> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(cur) = stack.pop() {
        if let Some(l) = link_ref(cur) {
            out.push(l);
        }
        if let Some(d) = cur.as_dir() {
            stack.extend(merged_entries(base, st, d).into_values());
        }
    }
    out
}

/// Size information of one named alternate data stream ([`Vfs::list_streams`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    /// Name as written when the stream was created (without `:` or `:$DATA`).
    pub name: String,
    /// Length in bytes.
    pub size: u64,
}

/// How [`Vfs::open`] opens a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenOptions {
    /// Read through the handle.
    pub read: bool,
    /// Write through the handle.
    pub write: bool,
    /// Every write goes to the end (`O_APPEND`, `FILE_APPEND_DATA` only).
    pub append: bool,
    /// Create the file when missing.
    pub create: bool,
    /// With `create`: fail with [`VfsError::AlreadyExists`] if it exists.
    pub exclusive: bool,
    /// Truncate an existing file to zero length.
    pub truncate: bool,
    /// Mode of a created file, before the umask. `None` uses the configured default.
    pub mode: Option<Mode>,
}

/// An open file ([`Vfs::open`]). It keeps the file readable and writable when it is
/// renamed or its last name is removed, until [`Vfs::close`]. A handle is valid only for
/// the world that opened it, and only while that world stays resident: after expiry or
/// [`Vfs::evict`] every call with it fails with [`VfsError::InvalidArgument`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileHandle {
    id: u64,
    world: String,
    epoch: u64,
}

impl FileHandle {
    /// Identifier, unique within its world while the world stays resident.
    pub fn id(&self) -> u64 {
        self.id
    }
}

struct Frame<'a> {
    key: String,
    node: NRef<'a>,
}

enum Walked<'a> {
    Found(Vec<Frame<'a>>),
    Missing(Vec<Frame<'a>>, String),
}

/// Outcome of resolving a path, detached from the overlay borrow.
#[derive(Clone, Debug)]
struct Resolved {
    names: Vec<String>,
    keys: Vec<String>,
    found: bool,
    ftype: Option<FileType>,
    meta: Option<Metadata>,
    parent_meta: Option<Metadata>,
    trailing_sep: bool,
    last_is_dot: bool,
    display: String,
    /// The last component as requested (before matching an existing entry's stored name).
    requested_leaf: Option<String>,
    /// Named alternate data stream addressed (name as written).
    stream: Option<String>,
}

impl Resolved {
    /// Display path of the addressed stream (`file:stream`), or of the entry.
    fn stream_display(&self) -> String {
        match &self.stream {
            Some(s) => format!("{}:{s}", self.display),
            None => self.display.clone(),
        }
    }

    fn parent_keys(&self) -> &[String] {
        self.keys.split_last().map(|(_, p)| p).unwrap_or(&[])
    }

    fn leaf_key(&self) -> Result<&String, VfsError> {
        self.keys.last().ok_or(VfsError::Busy)
    }

    fn leaf_name(&self) -> Result<&String, VfsError> {
        self.names.last().ok_or(VfsError::Busy)
    }
}

/// Telemetry being assembled for one operation.
struct Rec {
    op: OpKind,
    path: String,
    resolved: Option<String>,
    target: Option<String>,
    target_resolved: Option<String>,
    offset: Option<u64>,
    len: Option<u64>,
    size: Option<u64>,
    anomalies: BTreeSet<AnomalyKind>,
}

struct PendingUpload {
    keys: Vec<String>,
    names: Vec<String>,
    /// The named stream reported (comparison key, name as written).
    stream: Option<(String, String)>,
    /// The shared inode reported (instead of the entry at `keys`).
    inode: Option<u64>,
    sha: Sha256,
    size: u64,
    created: bool,
    /// Who made the change; the report is theirs, whoever causes it.
    by: Option<Writer>,
}

/// Pending uploads of one file: its content and its named streams.
fn file_uploads(
    f: &OvFile,
    keys: &[String],
    names: &[String],
    inode: Option<u64>,
    out: &mut Vec<PendingUpload>,
) {
    if let (true, FileContent::Owned(v)) = (f.upload_pending, &f.content) {
        out.push(PendingUpload {
            keys: keys.to_vec(),
            names: names.to_vec(),
            stream: None,
            inode,
            sha: Sha256::digest(v),
            size: len64(v.len()),
            created: f.created,
            by: f.authors.last.clone(),
        });
    }
    stream_uploads(&f.streams, keys, names, inode, f.created, out);
}

/// Pending uploads of the named streams of a file or directory.
fn stream_uploads(
    streams: &Option<overlay::StreamMap>,
    keys: &[String],
    names: &[String],
    inode: Option<u64>,
    created: bool,
    out: &mut Vec<PendingUpload>,
) {
    for (k, st) in streams.iter().flatten() {
        if st.upload_pending {
            out.push(PendingUpload {
                keys: keys.to_vec(),
                names: names.to_vec(),
                stream: Some((k.clone(), st.name.clone())),
                inode,
                sha: Sha256::digest(&st.data),
                size: len64(st.data.len()),
                created,
                by: st.authors.last.clone(),
            });
        }
    }
}

/// Pending uploads of shared inodes.
fn inode_uploads(st: &OverlayState, only: Option<u64>) -> Vec<PendingUpload> {
    let mut out = Vec::new();
    for (id, i) in &st.inodes {
        if only.is_none_or(|o| o == *id) {
            file_uploads(&i.file, &[], &i.names, Some(*id), &mut out);
        }
    }
    out
}

/// Marks reported uploads as reported.
fn clear_uploads(base: &BaseTree, st: &mut OverlayState, ups: &[PendingUpload]) {
    for u in ups {
        let (main, streams) = match u.inode {
            Some(id) => match st.inodes.get_mut(&id) {
                Some(i) => (
                    Some((&mut i.file.upload_pending, &mut i.file.authors)),
                    &mut i.file.streams,
                ),
                None => continue,
            },
            None => match st.node_mut(base, &u.keys) {
                Ok(OvNode {
                    kind: OvKind::File(f),
                    ..
                }) => (
                    Some((&mut f.upload_pending, &mut f.authors)),
                    &mut f.streams,
                ),
                Ok(OvNode {
                    kind: OvKind::Dir(d),
                    ..
                }) => (None, &mut d.streams),
                _ => continue,
            },
        };
        match &u.stream {
            None => {
                if let Some((flag, authors)) = main {
                    *flag = false;
                    *authors = Authors::default();
                }
            }
            Some((k, _)) => {
                if let Some(s) = streams.as_mut().and_then(|m| m.get_mut(k)) {
                    s.upload_pending = false;
                    s.authors = Authors::default();
                }
            }
        }
    }
    if !ups.is_empty() {
        st.dirty = true;
    }
}

fn writer_of(actor: &Actor) -> Writer {
    Writer {
        actor: actor.id.clone(),
        session: actor.session_id.clone(),
    }
}

/// The (actor, session) a handle belongs to, when the actor names a session.
fn session_of(actor: &Actor) -> Option<(String, String)> {
    let session = actor.session_id.as_ref()?;
    Some((actor.id.clone(), session.clone()))
}

fn truncate_for_event(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_owned()
}

fn pending_uploads(node: &OvNode, keys: Vec<String>, names: Vec<String>) -> Vec<PendingUpload> {
    let mut out = Vec::new();
    let mut stack: Vec<(&OvNode, Vec<String>, Vec<String>)> = vec![(node, keys, names)];
    while let Some((n, k, nm)) = stack.pop() {
        match &n.kind {
            OvKind::File(f) => file_uploads(f, &k, &nm, None, &mut out),
            OvKind::Dir(d) => {
                stream_uploads(&d.streams, &k, &nm, None, d.lower.is_none(), &mut out);
                for (key, e) in &d.entries {
                    if let OvEntry::Node(c) = e {
                        let mut ck = k.clone();
                        ck.push(key.clone());
                        let mut cn = nm.clone();
                        cn.push(c.name.clone());
                        stack.push((c, ck, cn));
                    }
                }
            }
            // Shared inodes are reported on their own.
            OvKind::Symlink(_) | OvKind::Link(_) => {}
        }
    }
    out
}

fn to_usize(v: u64) -> Result<usize, VfsError> {
    usize::try_from(v).map_err(|_| VfsError::FileTooLarge)
}

impl Vfs {
    /// Starts assembling a filesystem.
    pub fn builder(base: Arc<BaseTree>, config: VfsConfig, env: Arc<dyn Env>) -> VfsBuilder {
        VfsBuilder {
            base,
            config,
            env,
            blobs: None,
            store: None,
            observer: None,
            providers: HashMap::new(),
        }
    }

    /// Identifier of this filesystem.
    pub fn fs_id(&self) -> &str {
        &self.config.fs_id
    }

    /// Path rules of the base layer.
    pub fn rules(&self) -> &PathRules {
        self.base.rules()
    }

    /// Configuration.
    pub fn config(&self) -> &VfsConfig {
        &self.config
    }

    /// Formats a canonical path in the flavour's syntax.
    pub fn display(&self, p: &VPath) -> String {
        self.rules().display(p)
    }

    /// Working directory to start a session in: the root, or the first drive's root.
    pub fn default_cwd(&self) -> VPath {
        match self.rules().drives.first() {
            Some(d) if self.rules().has_drives() => {
                VPath::from_names(vec![d.to_ascii_uppercase().to_string()])
            }
            _ => VPath::root(),
        }
    }

    /// Overlay key for an actor: its own in private mode, the shared one otherwise.
    pub fn world_key(&self, actor: &Actor) -> String {
        match self.config.world_mode {
            crate::config::WorldMode::Shared => "shared".to_owned(),
            crate::config::WorldMode::Private => {
                if actor.id.len() <= 128 {
                    format!("actor:{}", actor.id)
                } else {
                    format!("actor-sha256:{}", Sha256::digest(actor.id.as_bytes()))
                }
            }
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::from_system_time(self.env.now())
    }

    fn emit(&self, world: &str, actor: &Actor, kind: VfsEventKind) {
        self.observer.on_event(&VfsEvent {
            at: self.now(),
            fs_id: self.config.fs_id.clone(),
            world: world.to_owned(),
            actor: actor.id.clone(),
            session_id: actor.session_id.clone(),
            kind,
        });
    }

    fn rec(&self, op: OpKind, path: &str) -> Rec {
        Rec {
            op,
            path: truncate_for_event(path, self.config.limits.max_input_path_bytes),
            resolved: None,
            target: None,
            target_resolved: None,
            offset: None,
            len: None,
            size: None,
            anomalies: BTreeSet::new(),
        }
    }

    fn finish<T>(&self, world: &str, actor: &Actor, rec: Rec, res: &Result<T, VfsError>) {
        if !rec.anomalies.is_empty() {
            self.emit(
                world,
                actor,
                VfsEventKind::Anomaly {
                    path: rec.path.clone(),
                    anomalies: rec.anomalies.iter().copied().collect(),
                },
            );
        }
        self.emit(
            world,
            actor,
            VfsEventKind::Op {
                op: rec.op,
                path: rec.path,
                resolved: rec.resolved,
                target: rec.target,
                target_resolved: rec.target_resolved,
                result: OpResult::from(res),
                offset: rec.offset,
                len: rec.len,
                size: rec.size,
            },
        );
    }

    // -----------------------------------------------------------------------------------------
    // Worlds: loading, expiry, eviction, persistence
    // -----------------------------------------------------------------------------------------

    async fn open_world(&self, actor: &Actor) -> Result<(String, SlotGuard), VfsError> {
        let key = self.world_key(actor);
        loop {
            let slot = {
                let mut map = self.worlds.lock();
                map.entry(key.clone())
                    .or_insert_with(|| {
                        Arc::new(AsyncMutex::new(Slot {
                            state: None,
                            evicted: false,
                            persist_blocked: false,
                            saving: Arc::default(),
                        }))
                    })
                    .clone()
            };
            let mut guard = slot.lock_owned().await;
            if guard.evicted {
                continue;
            }
            if guard.state.is_none() {
                let (mut state, blocked) = self.load_world(&key, actor).await?;
                state.epoch = self.next_epoch();
                guard.state = Some(state);
                guard.persist_blocked = blocked;
            }
            self.check_expiry(&key, actor, &mut guard).await?;
            let now = self.now();
            if let Some(st) = guard.state.as_mut() {
                st.last_activity = now;
            }
            self.maybe_evict(&key).await;
            return Ok((key, guard));
        }
    }

    fn next_epoch(&self) -> u64 {
        self.epochs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn restore_limits(&self) -> RestoreLimits {
        RestoreLimits {
            max_nodes: self.config.quota.max_nodes,
            max_bytes: self.config.quota.max_bytes,
            max_depth: self.rules().max_depth,
            max_generated_bytes: self.config.limits.max_generated_cache_bytes,
        }
    }

    async fn load_world(&self, key: &str, actor: &Actor) -> Result<(OverlayState, bool), VfsError> {
        let fresh = || OverlayState::new(&self.base, self.now());
        match self.store.load(&self.config.fs_id, key).await {
            Ok(None) => Ok((fresh()?, false)),
            Ok(Some(snap)) => {
                let restored = if snap.fs_id != self.config.fs_id || snap.world != key {
                    Err("snapshot belongs to another filesystem or world".to_owned())
                } else {
                    overlay::restore(
                        &snap,
                        &self.base,
                        self.blobs.as_ref(),
                        &self.restore_limits(),
                        self.config.persist.partial_restore,
                    )
                    .await
                };
                match restored {
                    Ok((st, dropped)) => {
                        if dropped.count > 0 {
                            tracing::warn!(
                                fs = %self.config.fs_id,
                                world = key,
                                dropped = dropped.count,
                                "overlay partially restored"
                            );
                            self.emit(
                                key,
                                actor,
                                VfsEventKind::OverlayPartiallyRestored {
                                    nodes: st.usage.nodes,
                                    bytes: st.usage.bytes,
                                    dropped: dropped.count,
                                    reasons: dropped.reasons,
                                },
                            );
                        } else {
                            self.emit(
                                key,
                                actor,
                                VfsEventKind::OverlayRestored {
                                    nodes: st.usage.nodes,
                                    bytes: st.usage.bytes,
                                },
                            );
                        }
                        Ok((st, false))
                    }
                    Err(reason) => {
                        tracing::warn!(fs = %self.config.fs_id, world = key, %reason, "overlay restore failed");
                        self.emit(key, actor, VfsEventKind::OverlayRestoreFailed { reason });
                        Ok((fresh()?, false))
                    }
                }
            }
            Err(e) => {
                let reason = format!("store: {e}");
                tracing::warn!(fs = %self.config.fs_id, world = key, %reason, "overlay load failed");
                self.emit(key, actor, VfsEventKind::OverlayRestoreFailed { reason });
                Ok((fresh()?, true))
            }
        }
    }

    fn expired_reason(&self, st: &OverlayState, now: Timestamp) -> Option<String> {
        let ttl = &self.config.ttl;
        let elapsed =
            |since: Timestamp| u64::try_from(now.secs.saturating_sub(since.secs)).unwrap_or(0);
        if let Some(idle) = ttl.idle_secs
            && elapsed(st.last_activity) > idle
        {
            return Some(format!("idle for more than {idle} s"));
        }
        if let Some(max) = ttl.max_age_secs
            && elapsed(st.created) > max
        {
            return Some(format!("older than {max} s"));
        }
        None
    }

    async fn check_expiry(
        &self,
        key: &str,
        actor: &Actor,
        slot: &mut SlotGuard,
    ) -> Result<(), VfsError> {
        let now = self.now();
        let Some(st) = slot.state.as_mut() else {
            return Ok(());
        };
        let Some(reason) = self.expired_reason(st, now) else {
            return Ok(());
        };
        self.flush_all_uploads(key, actor, st);
        if !slot.persist_blocked
            && let Err(e) = self.store.delete(&self.config.fs_id, key).await
        {
            tracing::warn!(fs = %self.config.fs_id, world = key, error = %e, "deleting expired overlay failed");
        }
        let mut fresh = OverlayState::new(&self.base, now)?;
        fresh.epoch = self.next_epoch();
        slot.state = Some(fresh);
        self.emit(key, actor, VfsEventKind::OverlayExpired { reason });
        Ok(())
    }

    async fn maybe_evict(&self, keep: &str) {
        let candidates: Vec<(String, Arc<AsyncMutex<Slot>>)> = {
            let map = self.worlds.lock();
            if map.len() <= self.config.limits.max_resident_worlds {
                return;
            }
            map.iter()
                .filter(|(k, _)| k.as_str() != keep)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let mut oldest: Option<(Timestamp, String, SlotGuard)> = None;
        for (k, slot) in candidates {
            let Ok(guard) = slot.try_lock_owned() else {
                continue;
            };
            // A world with open handles stays resident (its handles would go stale).
            if guard.state.as_ref().is_some_and(|s| !s.handles.is_empty()) {
                continue;
            }
            let t = guard
                .state
                .as_ref()
                .map(|s| s.last_activity)
                .unwrap_or_default();
            if oldest.as_ref().is_none_or(|(ot, _, _)| t < *ot) {
                oldest = Some((t, k, guard));
            }
        }
        let Some((_, key, mut guard)) = oldest else {
            return;
        };
        let actor = Actor::new("farm:eviction");
        if let Some(st) = guard.state.as_mut() {
            self.flush_all_uploads(&key, &actor, st);
        }
        self.persist_slot(&key, &actor, &mut guard, true, &HashSet::new())
            .await;
        guard.evicted = true;
        guard.state = None;
        self.worlds.lock().remove(&key);
    }

    async fn persist_slot(
        &self,
        key: &str,
        actor: &Actor,
        slot: &mut SlotGuard,
        force: bool,
        stored: &HashSet<Sha256>,
    ) {
        if !self.persist_due(slot, force) {
            return;
        }
        let now = self.now();
        let Some(st) = slot.state.as_mut() else {
            return;
        };
        let snap = overlay::snapshot(
            st,
            &self.base,
            &self.config.fs_id,
            key,
            self.config.persist.externalise_over,
            self.blobs.as_ref(),
            stored,
        )
        .await;
        let result = match snap {
            Ok(s) => self
                .store
                .save(&self.config.fs_id, key, &s)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                st.dirty = false;
                st.last_persist = Some(now);
            }
            Err(reason) => {
                tracing::warn!(fs = %self.config.fs_id, world = key, %reason, "overlay persist failed");
                self.emit(key, actor, VfsEventKind::OverlayPersistFailed { reason });
            }
        }
    }

    /// Saves the actor's overlay now if it changed.
    pub async fn persist(&self, actor: &Actor) -> Result<(), VfsError> {
        let (key, mut slot) = self.open_world(actor).await?;
        self.persist_slot(&key, actor, &mut slot, true, &HashSet::new())
            .await;
        Ok(())
    }

    /// Saves every resident overlay that changed.
    pub async fn persist_all(&self) {
        let slots: Vec<(String, Arc<AsyncMutex<Slot>>)> = self
            .worlds
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let actor = Actor::new("farm:persist");
        for (k, s) in slots {
            let mut g = s.lock_owned().await;
            if !g.evicted {
                self.persist_slot(&k, &actor, &mut g, true, &HashSet::new())
                    .await;
            }
        }
    }

    /// Reports pending uploads, saves the overlay and drops it from memory. The next access
    /// restores it from the store.
    pub async fn evict(&self, actor: &Actor) -> Result<(), VfsError> {
        let (key, mut slot) = self.open_world(actor).await?;
        if let Some(st) = slot.state.as_mut() {
            self.flush_all_uploads(&key, actor, st);
        }
        self.persist_slot(&key, actor, &mut slot, true, &HashSet::new())
            .await;
        slot.evicted = true;
        slot.state = None;
        self.worlds.lock().remove(&key);
        Ok(())
    }

    /// Discards expired overlays, resident or stored. Returns how many were discarded.
    pub async fn sweep_expired(&self) -> usize {
        let now = self.now();
        let mut count = 0usize;
        let actor = Actor::new("farm:sweep");
        let resident: Vec<(String, Arc<AsyncMutex<Slot>>)> = self
            .worlds
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut seen = HashSet::new();
        for (k, s) in resident {
            seen.insert(k.clone());
            let Ok(mut g) = s.try_lock_owned() else {
                continue;
            };
            let Some(reason) = g.state.as_ref().and_then(|st| self.expired_reason(st, now)) else {
                continue;
            };
            if let Some(st) = g.state.as_mut() {
                self.flush_all_uploads(&k, &actor, st);
            }
            if !g.persist_blocked {
                let _ = self.store.delete(&self.config.fs_id, &k).await;
            }
            g.evicted = true;
            g.state = None;
            self.worlds.lock().remove(&k);
            self.emit(&k, &actor, VfsEventKind::OverlayExpired { reason });
            count += 1;
        }
        let stored = self
            .store
            .list(&self.config.fs_id)
            .await
            .unwrap_or_default();
        for k in stored {
            if seen.contains(&k) {
                continue;
            }
            let Ok(Some(snap)) = self.store.load(&self.config.fs_id, &k).await else {
                continue;
            };
            let probe = OverlayState {
                created: snap.created,
                last_activity: snap.last_activity,
                ..match OverlayState::new(&self.base, now) {
                    Ok(s) => s,
                    Err(_) => continue,
                }
            };
            if let Some(reason) = self.expired_reason(&probe, now) {
                let _ = self.store.delete(&self.config.fs_id, &k).await;
                self.emit(&k, &actor, VfsEventKind::OverlayExpired { reason });
                count += 1;
            }
        }
        count
    }

    /// Saves what an operation changed, when that is due. Large file contents are put into
    /// the blob store with the world released, so that a slow store does not stall it.
    async fn after_op(&self, key: &str, actor: &Actor, mut slot: SlotGuard, force: bool) {
        if force && !self.config.persist.write_through {
            return;
        }
        if !self.persist_due(&slot, force) {
            return;
        }
        let pending = match (self.config.persist.externalise_over, slot.state.as_ref()) {
            (Some(limit), Some(st)) => st.unstored_content(limit),
            _ => Vec::new(),
        };
        if pending.is_empty() {
            self.persist_slot(key, actor, &mut slot, force, &HashSet::new())
                .await;
            return;
        }
        // Whoever is storing already saves the latest state when it is done.
        if slot.saving.swap(true, Ordering::AcqRel) {
            return;
        }
        let saving = Saving(slot.saving.clone());
        drop(slot);
        let mut stored = HashSet::new();
        for data in pending {
            // A failure is met again, and reported, by the snapshot.
            if let Ok(sha) = self.blobs.put(data).await {
                stored.insert(sha);
            }
        }
        let Some(world) = self.worlds.lock().get(key).cloned() else {
            return;
        };
        let mut slot = world.lock_owned().await;
        // Cleared with the world held: a change made from here on saves itself.
        drop(saving);
        if !slot.evicted {
            self.persist_slot(key, actor, &mut slot, force, &stored)
                .await;
        }
    }

    /// Whether a save is due now.
    fn persist_due(&self, slot: &SlotGuard, force: bool) -> bool {
        let Some(st) = slot.state.as_ref() else {
            return false;
        };
        if slot.persist_blocked || !st.dirty {
            return false;
        }
        if force {
            return true;
        }
        if !self.config.persist.write_through {
            return false;
        }
        st.last_persist.is_none_or(|last| {
            let since = u64::try_from(self.now().secs.saturating_sub(last.secs)).unwrap_or(0);
            since >= self.config.persist.min_interval_secs
        })
    }

    /// Space used by the actor's overlay.
    pub async fn usage(&self, actor: &Actor) -> Result<Usage, VfsError> {
        let (_, slot) = self.open_world(actor).await?;
        Ok(slot.state.as_ref().map(|s| s.usage).unwrap_or_default())
    }

    /// Checks internal invariants of the actor's overlay (incremental accounting matches a
    /// full recount). For tests.
    #[doc(hidden)]
    pub async fn check_invariants(&self, actor: &Actor) -> Result<(), String> {
        let (_, slot) = self.open_world(actor).await.map_err(|e| e.to_string())?;
        let st = slot.state.as_ref().ok_or("no state")?;
        let re = st.recompute_usage();
        if re != st.usage {
            return Err(format!(
                "usage drift: incremental {:?} recomputed {:?}",
                st.usage, re
            ));
        }
        let actors = st.recompute_actor_usage();
        if actors != st.actor_usage {
            return Err(format!(
                "actor usage drift: incremental {:?} recomputed {:?}",
                st.actor_usage, actors
            ));
        }
        let refs = st.link_refs();
        for (id, i) in &st.inodes {
            let named = refs.get(id).copied().unwrap_or(0);
            let ok = match i.group {
                None => named == i.nlink,
                Some(_) => named <= i.nlink,
            };
            if !ok {
                return Err(format!(
                    "inode {id}: link count {} but {named} names",
                    i.nlink
                ));
            }
            if i.nlink == 0 && i.open == 0 {
                return Err(format!("inode {id} has no name and no handle"));
            }
            let held = len64(
                st.handles
                    .values()
                    .filter(|h| h.target == HandleTarget::Shared(*id))
                    .count(),
            );
            if held != i.open {
                return Err(format!("inode {id}: {} opens but {held} handles", i.open));
            }
        }
        if refs.keys().any(|id| !st.inodes.contains_key(id)) {
            return Err("a link names a missing inode".into());
        }
        Ok(())
    }

    /// The snapshot that would be saved for the actor's overlay (inspection and tools).
    pub async fn snapshot(&self, actor: &Actor) -> Result<OverlaySnapshot, VfsError> {
        let (key, mut slot) = self.open_world(actor).await?;
        let st = slot.state.as_mut().ok_or(VfsError::Io)?;
        overlay::snapshot(
            st,
            &self.base,
            &self.config.fs_id,
            &key,
            self.config.persist.externalise_over,
            self.blobs.as_ref(),
            &HashSet::new(),
        )
        .await
        .map_err(|_| VfsError::Io)
    }

    // -----------------------------------------------------------------------------------------
    // Resolution
    // -----------------------------------------------------------------------------------------

    /// Whether a read of an entry with `m` updates its access time.
    fn atime_due(&self, m: &Metadata) -> bool {
        if self.config.read_only {
            return false;
        }
        match self.config.atime {
            crate::config::AtimeMode::Never => false,
            crate::config::AtimeMode::Strict => true,
            crate::config::AtimeMode::Relatime { relatime_secs } => {
                let now = self.now();
                let age = now.secs.saturating_sub(m.atime.secs);
                m.atime <= m.mtime
                    || m.atime <= m.ctime
                    || u64::try_from(age).is_ok_and(|a| a > relatime_secs)
            }
        }
    }

    /// Moves the access time of the entry `r` names, when it is due. Best effort: a quota
    /// that refuses the copy-up leaves the time as it was.
    fn touch_entry(&self, st: &mut OverlayState, r: &Resolved) {
        if let Some(m) = &r.meta
            && self.atime_due(m)
            && self.check_nodes(st, st.copy_up_cost(&r.keys)).is_ok()
        {
            let now = self.now();
            let _ = self.update_meta(st, &r.keys, |m| m.atime = now);
        }
    }

    /// The same for a read through a handle on an unchanged base file: the entry becomes
    /// the overlay's, as when the file is opened for writing, and the handle follows it.
    /// A file renamed or removed since it was opened is left as it is.
    fn touch_base_handle(&self, st: &mut OverlayState, hid: u64, names: &[String], id: NodeId) {
        let keys: Vec<String> = names.iter().map(|n| self.rules().fold(n)).collect();
        let due = matches!(
            node_at(&self.base, st, &keys),
            Some(NRef::Base(found, b))
                if found == id && b.link_group.is_none() && self.atime_due(&b.meta)
        );
        if !due || self.check_nodes(st, st.copy_up_cost(&keys)).is_err() {
            return;
        }
        let now = self.now();
        let Ok(shared) = st.make_shared(&self.base, &keys, names) else {
            return;
        };
        // The copy-up moves every handle on the base file to the shared inode and counts
        // them there; one that is still on the base file is moved and counted here.
        let moved = st
            .handles
            .get(&hid)
            .is_some_and(|h| h.target == HandleTarget::Shared(shared));
        if let Some(i) = st.inodes.get_mut(&shared) {
            if !moved {
                i.open = i.open.saturating_add(1);
            }
            i.meta.atime = now;
        }
        if let Some(h) = st.handles.get_mut(&hid) {
            h.target = HandleTarget::Shared(shared);
        }
        st.dirty = true;
    }

    /// Error for an intermediate component that is not a directory: `ENOTDIR` on Unix,
    /// "path not found" on Windows. When the target itself must be a directory (list,
    /// chdir, rmdir), both flavours report [`VfsError::NotADirectory`].
    fn not_dir_error(&self) -> VfsError {
        match self.rules().flavor {
            Flavor::Unix => VfsError::NotADirectory,
            Flavor::Windows => VfsError::ParentNotFound,
        }
    }

    fn lexical(&self, comps: Vec<Comp>, an: &mut BTreeSet<AnomalyKind>) -> Vec<Comp> {
        let min = self.rules().min_depth();
        let mut out: Vec<String> = Vec::new();
        for c in comps {
            match c {
                Comp::Cur => {}
                Comp::Parent => {
                    if out.len() > min {
                        out.pop();
                    } else {
                        an.insert(AnomalyKind::TraversalAboveRoot);
                    }
                }
                Comp::Name(n) => out.push(n),
            }
        }
        out.into_iter().map(Comp::Name).collect()
    }

    fn start_comps(
        &self,
        cwd: &VPath,
        anchor: &Anchor,
        comps: Vec<Comp>,
        an: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Vec<Comp>, VfsError> {
        let rules = self.rules();
        if cwd.depth() > rules.max_depth {
            return Err(VfsError::PathTooLong);
        }
        let default_cwd = self.default_cwd();
        let cwd = if rules.has_drives() && cwd.depth() == 0 {
            &default_cwd
        } else {
            cwd
        };
        let cwd_drive = cwd.names().first().cloned();
        let start: Vec<String> = match anchor {
            Anchor::Relative => cwd.names().to_vec(),
            Anchor::Root => {
                if rules.has_drives() {
                    cwd_drive.into_iter().collect()
                } else {
                    Vec::new()
                }
            }
            Anchor::Drive(d) => vec![d.clone()],
            Anchor::DriveRelative(d) => {
                if cwd_drive.as_ref() == Some(d) {
                    cwd.names().to_vec()
                } else {
                    vec![d.clone()]
                }
            }
        };
        let mut all: Vec<Comp> = start.into_iter().map(Comp::Name).collect();
        all.extend(comps);
        Ok(if rules.dotdot == DotDot::Lexical {
            self.lexical(all, an)
        } else {
            all
        })
    }

    fn walk<'a>(
        &'a self,
        st: &'a OverlayState,
        comps: Vec<Comp>,
        follow_last: bool,
        creds: Option<&Creds>,
        an: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Walked<'a>, VfsError> {
        let base: &'a BaseTree = &self.base;
        let rules = self.rules();
        let min = rules.min_depth();
        let mut frames: Vec<Frame<'a>> = vec![Frame {
            key: String::new(),
            node: NRef::Ov(&st.root),
        }];
        let mut queue: VecDeque<Comp> = comps.into();
        let mut hops = 0u32;
        while let Some(c) = queue.pop_front() {
            let top = frames.last().map(|f| f.node).ok_or(VfsError::Io)?;
            let Some(dir) = top.as_dir() else {
                return Err(self.not_dir_error());
            };
            let name = match c {
                Comp::Cur => continue,
                Comp::Parent => {
                    if frames.len() > min.saturating_add(1) {
                        frames.pop();
                    } else {
                        an.insert(AnomalyKind::TraversalAboveRoot);
                    }
                    continue;
                }
                Comp::Name(n) => n,
            };
            self.access(creds, top.meta(), FileType::Dir, 1)?;
            if frames.len() > rules.max_depth {
                return Err(VfsError::PathTooLong);
            }
            let key = rules.fold(&name);
            let mut found = lookup(base, st, dir, &key);
            if found.is_none() && rules.short_names && key.contains('~') {
                found = merged_entries(base, st, dir)
                    .into_values()
                    .find(|n| n.short_name().is_some_and(|s| rules.fold(s) == key));
                if found.is_some() {
                    an.insert(AnomalyKind::ShortNameLookup);
                }
            }
            let is_last = queue.is_empty();
            let Some(node) = found else {
                if is_last {
                    return Ok(Walked::Missing(frames, name));
                }
                return Err(VfsError::ParentNotFound);
            };
            let real_key = rules.fold(node.name());
            match node.symlink_target() {
                Some(target) if !is_last || follow_last => {
                    hops = hops.saturating_add(1);
                    if hops > rules.max_symlink_hops {
                        an.insert(AnomalyKind::SymlinkLoop);
                        return Err(VfsError::TooManySymlinks);
                    }
                    let mut ignored = BTreeSet::new();
                    let parsed = rules.parse(target, usize::MAX, &mut ignored)?;
                    let mut next: Vec<Comp> = Vec::new();
                    let current_drive = frames.get(1).map(|f| f.node.name().to_owned());
                    match parsed.anchor {
                        Anchor::Relative => {}
                        Anchor::Root => {
                            frames.truncate(1);
                            if rules.has_drives()
                                && let Some(d) = current_drive
                            {
                                next.push(Comp::Name(d));
                            }
                        }
                        Anchor::Drive(d) => {
                            frames.truncate(1);
                            next.push(Comp::Name(d));
                        }
                        Anchor::DriveRelative(d) => {
                            if current_drive.as_deref() != Some(d.as_str()) {
                                frames.truncate(1);
                                next.push(Comp::Name(d));
                            }
                        }
                    }
                    next.extend(parsed.comps);
                    next.extend(queue.drain(..));
                    if rules.dotdot == DotDot::Lexical {
                        let mut all: Vec<Comp> = frames
                            .iter()
                            .skip(1)
                            .map(|f| Comp::Name(f.node.name().to_owned()))
                            .collect();
                        all.extend(next);
                        frames.truncate(1);
                        next = self.lexical(all, an);
                    }
                    queue = next.into();
                }
                _ => frames.push(Frame {
                    key: real_key,
                    node,
                }),
            }
        }
        Ok(Walked::Found(frames))
    }

    /// Resolves a path that must not name an alternate data stream.
    fn resolve(
        &self,
        st: &OverlayState,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
        an: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Resolved, VfsError> {
        let r = self.resolve_any(st, actor, cwd, path, follow, an)?;
        if r.stream.is_some() {
            an.insert(AnomalyKind::StreamSyntax);
            return Err(VfsError::InvalidName);
        }
        Ok(r)
    }

    /// Resolves a path that may name an alternate data stream (`file:stream`).
    fn resolve_any(
        &self,
        st: &OverlayState,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
        an: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Resolved, VfsError> {
        let rules = self.rules();
        let parsed = rules.parse(path, self.config.limits.max_input_path_bytes, an)?;
        let stream = parsed.stream.clone();
        let requested_leaf = match parsed.comps.last() {
            Some(Comp::Name(n)) => Some(n.clone()),
            _ => None,
        };
        let comps = self.start_comps(cwd, &parsed.anchor, parsed.comps, an)?;
        let follow = follow || parsed.trailing_sep;
        let walked = self.walk(st, comps, follow, actor.creds.as_ref(), an)?;
        let (frames, missing) = match walked {
            Walked::Found(f) => (f, None),
            Walked::Missing(f, name) => (f, Some(name)),
        };
        let mut names: Vec<String> = frames
            .iter()
            .skip(1)
            .map(|f| f.node.name().to_owned())
            .collect();
        let mut keys: Vec<String> = frames.iter().skip(1).map(|f| f.key.clone()).collect();
        let top = frames.last().map(|f| f.node);
        let r = match missing {
            None => {
                let top = top.ok_or(VfsError::Io)?;
                if parsed.trailing_sep && top.file_type() != FileType::Dir {
                    return Err(match rules.flavor {
                        Flavor::Unix => VfsError::NotADirectory,
                        Flavor::Windows => VfsError::InvalidName,
                    });
                }
                let parent_meta = frames
                    .len()
                    .checked_sub(2)
                    .and_then(|i| frames.get(i))
                    .map(|f| f.node.meta().clone());
                Resolved {
                    found: true,
                    ftype: Some(top.file_type()),
                    meta: Some(top.meta().clone()),
                    parent_meta,
                    trailing_sep: parsed.trailing_sep,
                    last_is_dot: parsed.last_is_dot,
                    display: String::new(),
                    requested_leaf: requested_leaf.clone(),
                    stream: stream.clone(),
                    names,
                    keys,
                }
            }
            Some(name) => {
                if rules.has_drives() && names.is_empty() {
                    return Err(VfsError::NoSuchDrive);
                }
                keys.push(rules.fold(&name));
                names.push(name);
                Resolved {
                    found: false,
                    ftype: None,
                    meta: None,
                    parent_meta: top.map(|t| t.meta().clone()),
                    trailing_sep: parsed.trailing_sep,
                    last_is_dot: parsed.last_is_dot,
                    display: String::new(),
                    requested_leaf: requested_leaf.clone(),
                    stream,
                    names,
                    keys,
                }
            }
        };
        let display = rules.display(&VPath::from_names(r.names.clone()));
        Ok(Resolved { display, ..r })
    }

    // -----------------------------------------------------------------------------------------
    // Permissions
    // -----------------------------------------------------------------------------------------

    /// `want`: 4 read, 2 write, 1 execute/search.
    fn access(
        &self,
        creds: Option<&Creds>,
        meta: &Metadata,
        ftype: FileType,
        want: u32,
    ) -> Result<(), VfsError> {
        if self.rules().flavor != Flavor::Unix {
            return Ok(());
        }
        let Some(c) = creds else {
            return Ok(());
        };
        let mode = meta.mode.0;
        if c.is_root() {
            if want & 1 != 0 && ftype != FileType::Dir && mode & 0o111 == 0 {
                return Err(VfsError::PermissionDenied);
            }
            return Ok(());
        }
        let bits = if c.uid == meta.uid {
            (mode >> 6) & 7
        } else if c.in_group(meta.gid) {
            (mode >> 3) & 7
        } else {
            mode & 7
        };
        if bits & want == want {
            Ok(())
        } else {
            Err(VfsError::PermissionDenied)
        }
    }

    fn check_parent_write(&self, actor: &Actor, r: &Resolved) -> Result<(), VfsError> {
        match &r.parent_meta {
            Some(pm) => self.access(actor.creds.as_ref(), pm, FileType::Dir, 3),
            None => Ok(()),
        }
    }

    fn check_sticky(&self, actor: &Actor, r: &Resolved) -> Result<(), VfsError> {
        if self.rules().flavor != Flavor::Unix {
            return Ok(());
        }
        let (Some(c), Some(pm), Some(m)) = (actor.creds.as_ref(), &r.parent_meta, &r.meta) else {
            return Ok(());
        };
        if !c.is_root() && pm.mode.0 & Mode::STICKY != 0 && c.uid != m.uid && c.uid != pm.uid {
            return Err(VfsError::NotPermitted);
        }
        Ok(())
    }

    fn check_win_readonly(&self, meta: Option<&Metadata>) -> Result<(), VfsError> {
        if self.rules().flavor == Flavor::Windows
            && meta.is_some_and(|m| m.attributes.0 & attr::READONLY != 0)
        {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    fn check_owner(&self, actor: &Actor, meta: &Metadata) -> Result<(), VfsError> {
        if self.rules().flavor != Flavor::Unix {
            return Ok(());
        }
        match &actor.creds {
            Some(c) if !c.is_root() && c.uid != meta.uid => Err(VfsError::NotPermitted),
            _ => Ok(()),
        }
    }

    /// Whether a path operation is refused before its paths are looked up. Linux looks
    /// them up first: a missing source is `ENOENT` and an existing destination `EEXIST`
    /// on a read-only file system too (see `tests/reference_fs.rs`).
    fn writable_before_lookup(&self) -> Result<(), VfsError> {
        match self.rules().flavor {
            Flavor::Unix => Ok(()),
            Flavor::Windows => self.writable(),
        }
    }

    fn writable(&self) -> Result<(), VfsError> {
        if self.config.read_only {
            Err(VfsError::ReadOnlyFilesystem)
        } else {
            Ok(())
        }
    }

    // -----------------------------------------------------------------------------------------
    // Quotas and new entries
    // -----------------------------------------------------------------------------------------

    fn check_nodes(&self, st: &OverlayState, extra: u64) -> Result<(), VfsError> {
        if st.usage.nodes.saturating_add(extra) > self.config.quota.max_nodes {
            return Err(self.config.quota.files_error.into());
        }
        Ok(())
    }

    fn check_content(
        &self,
        st: &OverlayState,
        old_owned: Option<u64>,
        new_len: u64,
    ) -> Result<(), VfsError> {
        let q = &self.config.quota;
        if new_len > q.max_file_size {
            return Err(q.file_size_error.into());
        }
        let bytes = st
            .usage
            .bytes
            .saturating_sub(old_owned.unwrap_or(0))
            .saturating_add(new_len);
        if bytes > q.max_bytes {
            return Err(q.bytes_error.into());
        }
        if old_owned.is_none() && st.usage.files.saturating_add(1) > q.max_files {
            return Err(q.files_error.into());
        }
        Ok(())
    }

    /// The account an actor's additions are charged to (shared mode with per-actor quotas).
    /// Open handles one actor may keep in a shared world.
    fn handle_share(&self) -> Option<usize> {
        let l = &self.config.limits;
        (self.config.world_mode == crate::config::WorldMode::Shared).then(|| {
            l.max_open_handles_per_actor
                .unwrap_or_else(|| (l.max_open_handles / 4).max(1))
        })
    }

    /// Access-control bytes one actor may hold in a shared world.
    fn security_share(&self) -> Option<u64> {
        let l = &self.config.limits;
        (self.config.world_mode == crate::config::WorldMode::Shared).then(|| {
            l.max_security_bytes_per_actor
                .unwrap_or(l.max_security_bytes / 4)
        })
    }

    fn actor_key(&self, actor: &Actor) -> Option<String> {
        if self.config.world_mode != crate::config::WorldMode::Shared
            || self.config.actor_quota.is_none()
        {
            return None;
        }
        Some(if actor.id.len() <= 128 {
            actor.id.clone()
        } else {
            format!("sha256:{}", Sha256::digest(actor.id.as_bytes()))
        })
    }

    /// Checks the per-actor quota for a change that adds `add` to `who`'s account after
    /// removing `sub` from it; `file_len` is the length of a file or stream being written.
    fn check_actor(
        &self,
        st: &OverlayState,
        who: Option<&str>,
        add: Usage,
        sub: Usage,
        file_len: Option<u64>,
    ) -> Result<(), VfsError> {
        let (Some(who), Some(q)) = (who, &self.config.actor_quota) else {
            return Ok(());
        };
        if file_len.is_some_and(|l| l > q.max_file_size) {
            return Err(q.file_size_error.into());
        }
        let cur = st.actor_usage.get(who).copied().unwrap_or_default();
        let after = |c: u64, s: u64, a: u64| c.saturating_sub(s).saturating_add(a);
        // Only growth is refused: an actor over its quota may still shrink or remove.
        if add.bytes > sub.bytes && after(cur.bytes, sub.bytes, add.bytes) > q.max_bytes {
            return Err(q.bytes_error.into());
        }
        if add.files > sub.files && after(cur.files, sub.files, add.files) > q.max_files {
            return Err(q.files_error.into());
        }
        if add.nodes > sub.nodes && after(cur.nodes, sub.nodes, add.nodes) > q.max_nodes {
            return Err(q.files_error.into());
        }
        Ok(())
    }

    /// Per-actor check for a new entry (`files`: 1 for a file) with `bytes` of content.
    fn check_actor_new(
        &self,
        st: &OverlayState,
        actor: &Actor,
        files: u64,
        bytes: u64,
    ) -> Result<(), VfsError> {
        let who = self.actor_key(actor);
        let add = Usage {
            bytes,
            files,
            nodes: 1,
        };
        let len = (files > 0).then_some(bytes);
        self.check_actor(st, who.as_deref(), add, Usage::default(), len)
    }

    fn check_new_location(&self, r: &Resolved) -> Result<(), VfsError> {
        let rules = self.rules();
        if r.names.len() > rules.max_depth {
            return Err(VfsError::PathTooLong);
        }
        if rules.flavor == Flavor::Windows && rules.len_units(&r.display) > rules.max_path_len {
            return Err(VfsError::PathTooLong);
        }
        Ok(())
    }

    fn new_meta(
        &self,
        st: &mut OverlayState,
        actor: &Actor,
        t: FileType,
        mode: Option<Mode>,
    ) -> Metadata {
        let ne = &self.config.new_entries;
        let now = self.now();
        let (uid, gid, owner, group) = match &actor.creds {
            Some(c) => (c.uid, c.gid, c.user_name.clone(), c.group_name.clone()),
            None => (ne.uid, ne.gid, ne.owner.clone(), ne.group.clone()),
        };
        let mode = match t {
            FileType::Symlink => ne.symlink_mode,
            FileType::File => Mode(mode.unwrap_or(ne.file_mode).0 & !ne.umask.0 & Mode::MASK),
            FileType::Dir => Mode(mode.unwrap_or(ne.dir_mode).0 & !ne.umask.0 & Mode::MASK),
        };
        let attributes = match t {
            FileType::Dir => ne.dir_attributes,
            _ => ne.file_attributes,
        };
        Metadata {
            mode,
            uid,
            gid,
            owner,
            group,
            attributes,
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
            inode: st.take_inode(),
            short_name: None,
            security: None,
            security_by: None,
        }
    }

    fn new_short_name(
        &self,
        st: &OverlayState,
        parent_keys: &[String],
        name: &str,
        exclude_key: Option<&str>,
    ) -> Option<String> {
        let rules = self.rules();
        if !rules.short_names || PathRules::is_valid_short_name(name) {
            return None;
        }
        let dir = node_at(&self.base, st, parent_keys)?.as_dir()?;
        let mut used = HashSet::new();
        for (k, n) in merged_entries(&self.base, st, dir) {
            if Some(k) == exclude_key {
                continue;
            }
            used.insert(rules.fold(n.name()));
            if let Some(s) = n.short_name() {
                used.insert(rules.fold(s));
            }
        }
        Some(unused_short_name(rules, name, &used))
    }

    // -----------------------------------------------------------------------------------------
    // Content
    // -----------------------------------------------------------------------------------------

    fn cached_blob(&self, sha: &Sha256) -> Option<Bytes> {
        if let Some((_, data)) = self.pinned_blobs.lock().get(sha) {
            return Some(data.clone());
        }
        self.blob_cache.lock().map.get(sha).cloned()
    }

    /// Fetches the blob an edit of `source` will copy up before the world is locked for
    /// the edit, so that a slow store does not stall the others of a shared world. Best
    /// effort: on any failure the edit meets the same one itself.
    async fn prefetch(&self, actor: &Actor, source: CopySource<'_>) -> Option<BlobPin<'_>> {
        if !self.base.has_blobs() {
            return None;
        }
        let (sha, size) = {
            let (world, slot) = self.open_world(actor).await.ok()?;
            let st = slot.state.as_ref()?;
            let content = match source {
                CopySource::Path(cwd, path) => {
                    let mut anomalies = BTreeSet::new();
                    let r = self
                        .resolve_any(st, actor, cwd, path, true, &mut anomalies)
                        .ok()?;
                    if !r.found || r.stream.is_some() {
                        return None;
                    }
                    node_at(&self.base, st, &r.keys)?.base_content()?
                }
                CopySource::Handle(h) => {
                    let oh = self.handle_ref(st, &world, h).ok()?;
                    if !oh.write || oh.stream.is_some() {
                        return None;
                    }
                    self.handle_view(st, oh).ok()?.base_content()?
                }
            };
            match &self.base.node(content).ok()?.kind {
                BaseKind::File(BaseContent::Blob { sha, size }) => (*sha, *size),
                _ => return None,
            }
        };
        let data = self.fetch_blob(&sha, size).await.ok()?;
        self.pinned_blobs
            .lock()
            .entry(sha)
            .and_modify(|(count, _)| *count = count.saturating_add(1))
            .or_insert((1, data));
        Some(BlobPin {
            pins: &self.pinned_blobs,
            sha,
        })
    }

    /// The blob `sha` from the cache or the blob store. Readers asking for the same blob
    /// while it is fetched wait for that fetch instead of starting their own.
    async fn fetch_blob(&self, sha: &Sha256, size: u64) -> Result<Bytes, VfsError> {
        let data = match self.cached_blob(sha) {
            Some(b) => b,
            None => {
                let cell = self.blob_fetches.lock().entry(*sha).or_default().clone();
                let data = cell
                    .get_or_try_init(|| self.load_blob(sha, size))
                    .await
                    .cloned();
                if data.is_ok() {
                    let mut fetches = self.blob_fetches.lock();
                    if fetches.get(sha).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
                        fetches.remove(sha);
                    }
                }
                data?
            }
        };
        // Another manifest entry may give the same digest a wrong size, and the bytes
        // may have come from the cache or from that entry's fetch.
        if len64(data.len()) == size {
            Ok(data)
        } else {
            Err(VfsError::Io)
        }
    }

    /// Fetches a blob from the store, checks it and caches it.
    async fn load_blob(&self, sha: &Sha256, size: u64) -> Result<Bytes, VfsError> {
        if let Some(b) = self.cached_blob(sha) {
            return Ok(b);
        }
        let data = self
            .blobs
            .get(sha)
            .await
            .map_err(|e| {
                tracing::warn!(%sha, error = %e, "blob store failure");
                VfsError::Io
            })?
            .ok_or_else(|| {
                tracing::warn!(%sha, "blob missing");
                VfsError::Io
            })?;
        if Sha256::digest(&data) != *sha || len64(data.len()) != size {
            tracing::warn!(%sha, "blob corrupt or of unexpected size");
            return Err(VfsError::Io);
        }
        let len = len64(data.len());
        let max = self.config.limits.blob_cache_bytes;
        if len <= max {
            let mut c = self.blob_cache.lock();
            while c.bytes.saturating_add(len) > max {
                let Some(old) = c.order.pop_front() else {
                    break;
                };
                if let Some(b) = c.map.remove(&old) {
                    c.bytes = c.bytes.saturating_sub(len64(b.len()));
                }
            }
            if c.map.insert(*sha, data.clone()).is_none() {
                c.order.push_back(*sha);
                c.bytes = c.bytes.saturating_add(len);
            }
        }
        Ok(data)
    }

    async fn generated(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        id: NodeId,
    ) -> Result<Bytes, VfsError> {
        if let Some(b) = st.generated.get(&id) {
            return Ok(b.clone());
        }
        let node = self.base.node(id)?;
        let BaseKind::File(BaseContent::Generated { provider, params }) = &node.kind else {
            return Err(VfsError::Io);
        };
        let p = self.providers.get(provider).ok_or(VfsError::Io)?;
        let path = self
            .rules()
            .display(&VPath::from_names(self.base_names(id)));
        let req = GenerateRequest {
            fs_id: self.config.fs_id.clone(),
            world: world.to_owned(),
            actor: actor.id.clone(),
            path: path.clone(),
            provider: provider.clone(),
            params: params.clone(),
        };
        let out = p.generate(&req).await.map_err(|e| {
            tracing::warn!(provider = %provider, error = %e, "content provider failed");
            VfsError::Io
        })?;
        let len = len64(out.content.len());
        if len > self.config.limits.max_generated_size {
            tracing::warn!(provider = %provider, len, "generated content too large");
            return Err(VfsError::Io);
        }
        if !out.minted.is_empty() {
            self.emit(
                world,
                actor,
                VfsEventKind::HoneytokenMinted {
                    path,
                    provider: provider.clone(),
                    tokens: out.minted,
                },
            );
        }
        if st.generated_bytes.saturating_add(len) <= self.config.limits.max_generated_cache_bytes {
            st.generated.insert(id, out.content.clone());
            st.generated_bytes = st.generated_bytes.saturating_add(len);
            st.dirty = true;
        }
        Ok(out.content)
    }

    fn base_names(&self, id: NodeId) -> Vec<String> {
        let keys = self.base.key_path(id);
        let mut names = Vec::with_capacity(keys.len());
        let mut cur = crate::base::ROOT;
        for k in &keys {
            match self.base.child(cur, k) {
                Some(c) => {
                    cur = c;
                    names.push(
                        self.base
                            .node(c)
                            .map(|n| n.name.clone())
                            .unwrap_or_default(),
                    );
                }
                None => break,
            }
        }
        names
    }

    async fn base_bytes(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        id: NodeId,
    ) -> Result<Bytes, VfsError> {
        let node = self.base.node(id)?;
        match &node.kind {
            BaseKind::File(BaseContent::Inline(b)) => Ok(b.clone()),
            BaseKind::File(BaseContent::Blob { sha, size }) => {
                let (sha, size) = (*sha, *size);
                self.fetch_blob(&sha, size).await
            }
            BaseKind::File(BaseContent::Generated { .. }) => {
                self.generated(st, world, actor, id).await
            }
            _ => Err(VfsError::Io),
        }
    }

    /// The content of base file `id` as far as it is available under the world's lock:
    /// a blob that is not cached is only named, to be fetched once the lock is released
    /// (base content never changes).
    async fn locate_base(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        id: NodeId,
    ) -> Result<Content, VfsError> {
        if let BaseKind::File(BaseContent::Blob { sha, size }) = &self.base.node(id)?.kind {
            let (sha, size) = (*sha, *size);
            return Ok(match self.cached_blob(&sha) {
                Some(b) if len64(b.len()) == size => Content::Ready(b),
                _ => Content::Blob { sha, size },
            });
        }
        Ok(Content::Ready(self.base_bytes(st, world, actor, id).await?))
    }

    /// Cuts the requested range out of located content and reports a honeytoken read.
    /// Runs without the world's lock.
    async fn deliver(
        &self,
        world: &str,
        actor: &Actor,
        located: Located,
        offset: u64,
        len: u64,
    ) -> Result<Bytes, VfsError> {
        let content = match located.content {
            Content::Ready(b) => b,
            Content::Blob { sha, size } => self.fetch_blob(&sha, size).await?,
        };
        let total = len64(content.len());
        let start = offset.min(total);
        let want = len.min(len64(self.config.limits.max_read_len));
        let end = start.saturating_add(want).min(total);
        let out = content.slice(to_usize(start)?..to_usize(end)?);
        if let Some(id) = located.base_id
            && let Ok(node) = self.base.node(id)
            && let Some(ht) = &node.honeytoken
        {
            self.emit(
                world,
                actor,
                VfsEventKind::HoneytokenRead {
                    token_id: ht.id.clone(),
                    token_kind: ht.kind.clone(),
                    path: located.path,
                    offset: start,
                    len: end.saturating_sub(start),
                },
            );
        }
        Ok(out)
    }

    /// Generates (and caches) content of generated files among `ids`, returning sizes of
    /// those that could not be cached.
    async fn ensure_generated(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        ids: Vec<NodeId>,
    ) -> Result<HashMap<NodeId, u64>, VfsError> {
        let mut sizes = HashMap::new();
        for id in ids {
            let is_gen = matches!(
                self.base.node(id).map(|n| &n.kind),
                Ok(BaseKind::File(BaseContent::Generated { .. }))
            );
            if is_gen && !st.generated.contains_key(&id) {
                let b = self.generated(st, world, actor, id).await?;
                if !st.generated.contains_key(&id) {
                    sizes.insert(id, len64(b.len()));
                }
            }
        }
        Ok(sizes)
    }

    fn file_size(&self, st: &OverlayState, node: NRef<'_>, extra: &HashMap<NodeId, u64>) -> u64 {
        if let Some(v) = node.owned() {
            return len64(v.len());
        }
        let Some(id) = node.base_content() else {
            return 0;
        };
        match self.base.node(id).map(|n| &n.kind) {
            Ok(BaseKind::File(BaseContent::Inline(b))) => len64(b.len()),
            Ok(BaseKind::File(BaseContent::Blob { size, .. })) => *size,
            Ok(BaseKind::File(BaseContent::Generated { .. })) => st
                .generated
                .get(&id)
                .map(|b| len64(b.len()))
                .or_else(|| extra.get(&id).copied())
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn build_stat(
        &self,
        st: &OverlayState,
        names: &[String],
        node: NRef<'_>,
        extra: &HashMap<NodeId, u64>,
    ) -> Stat {
        let rules = self.rules();
        let ft = node.file_type();
        let size = match ft {
            FileType::File => self.file_size(st, node, extra),
            FileType::Symlink => len64(node.symlink_target().map(str::len).unwrap_or(0)),
            FileType::Dir => {
                let lower = node.as_dir().and_then(|d| d.lower);
                match lower.map(|l| self.base.node(l).map(|n| &n.kind)) {
                    Some(Ok(BaseKind::Dir { size, .. })) => *size,
                    _ => self.base_dir_size(),
                }
            }
        };
        let nlink = match (ft, rules.dir_link_count) {
            (FileType::Dir, DirLinkCount::SubdirsPlusTwo) => {
                let subdirs = node
                    .as_dir()
                    .map(|d| {
                        merged_entries(&self.base, st, d)
                            .values()
                            .filter(|n| n.file_type() == FileType::Dir)
                            .count()
                    })
                    .unwrap_or(0);
                len64(subdirs).saturating_add(2)
            }
            (FileType::File, _) => node.nlink(&self.base),
            _ => 1,
        };
        let bs = rules.block_size;
        let blocks = if ft == FileType::Symlink {
            0
        } else {
            size.div_ceil(bs).saturating_mul(bs / 512)
        };
        let mut meta = node.meta().clone();
        if let NRef::Shared { entry_meta, .. } = node {
            meta.short_name.clone_from(&entry_meta.short_name);
        }
        if rules.flavor == Flavor::Windows && ft == FileType::Dir {
            meta.attributes.0 |= attr::DIRECTORY;
        }
        Stat {
            path: rules.display(&VPath::from_names(names.to_vec())),
            name: names.last().cloned().unwrap_or_default(),
            file_type: ft,
            size,
            nlink,
            blocks,
            block_size: bs,
            meta,
            symlink_target: node.symlink_target().map(str::to_owned),
        }
    }

    /// Metadata of a named stream: the file's, with the stream's size and name.
    fn stream_stat(&self, file: Stat, name: &str, size: u64) -> Stat {
        let bs = self.rules().block_size;
        let mut meta = file.meta.clone();
        meta.attributes.0 &= !attr::DIRECTORY;
        Stat {
            path: format!("{}:{name}", file.path),
            name: format!("{}:{name}", file.name),
            file_type: FileType::File,
            nlink: if file.file_type == FileType::Dir {
                1
            } else {
                file.nlink
            },
            size,
            blocks: size.div_ceil(bs).saturating_mul(bs / 512),
            meta,
            ..file
        }
    }

    fn base_dir_size(&self) -> u64 {
        match self.base.node(crate::base::ROOT).map(|n| &n.kind) {
            Ok(BaseKind::Dir { size, .. }) => *size,
            _ => 0,
        }
    }

    /// Reports uploads, each under the actor and session that wrote it (`actor` for one
    /// whose writer is not known).
    fn emit_uploads(&self, world: &str, actor: &Actor, uploads: Vec<PendingUpload>) {
        for u in uploads {
            let writer = u.by.map(|w| Actor {
                id: w.actor,
                session_id: w.session,
                creds: None,
            });
            let mut path = self.rules().display(&VPath::from_names(u.names));
            if let Some((_, name)) = &u.stream {
                path.push(':');
                path.push_str(name);
            }
            self.emit(
                world,
                writer.as_ref().unwrap_or(actor),
                VfsEventKind::Upload {
                    path,
                    sha256: u.sha,
                    size: u.size,
                    created: u.created,
                },
            );
        }
    }

    fn emit_removed(&self, world: &str, actor: &Actor, r: &Resolved, removed: Option<OvEntry>) {
        if let Some(OvEntry::Node(n)) = removed {
            let ups = pending_uploads(&n, r.keys.clone(), r.names.clone());
            self.emit_uploads(world, actor, ups);
        }
    }

    fn flush_all_uploads(&self, world: &str, actor: &Actor, st: &mut OverlayState) {
        let mut ups = pending_uploads(&st.root, Vec::new(), Vec::new());
        ups.extend(inode_uploads(st, None));
        clear_uploads(&self.base, st, &ups);
        self.emit_uploads(world, actor, ups);
    }

    /// Reports the pending uploads of the ending session: what it wrote itself (and what
    /// its actor wrote outside any session). The others stay pending for their writers.
    fn flush_session_uploads(&self, world: &str, actor: &Actor, st: &mut OverlayState) {
        // Only a private world makes an upload of unknown writer this actor's.
        let private = self.config.world_mode != crate::config::WorldMode::Shared;
        let mut ups = pending_uploads(&st.root, Vec::new(), Vec::new());
        ups.extend(inode_uploads(st, None));
        ups.retain(|u| match &u.by {
            Some(w) => {
                w.actor == actor.id
                    && (w.session.is_none()
                        || actor.session_id.is_none()
                        || w.session == actor.session_id)
            }
            None => private,
        });
        clear_uploads(&self.base, st, &ups);
        self.emit_uploads(world, actor, ups);
    }

    /// Before `actor` changes content whose upload another actor still owes, reports that
    /// actor's version of it (the named stream `stream`, or the main content), which the
    /// change would otherwise destroy or attribute to `actor`.
    fn report_displaced(
        &self,
        st: &OverlayState,
        world: &str,
        actor: &Actor,
        at: EditAt<'_>,
        stream: Option<&str>,
    ) {
        let Ok(node) = self.edit_view(st, at) else {
            return;
        };
        let (names, inode): (Vec<String>, Option<u64>) = match (at, node) {
            (EditAt::Path(r), NRef::Shared { id, .. }) => (r.names.clone(), Some(id)),
            (EditAt::Path(r), _) => (r.names.clone(), None),
            (EditAt::Inode(id), NRef::Shared { inode, .. }) => (inode.names.clone(), Some(id)),
            (EditAt::Inode(id), _) => (Vec::new(), Some(id)),
        };
        let upload = match stream {
            None => {
                let Some(f) = node.file() else { return };
                let FileContent::Owned(v) = &f.content else {
                    return;
                };
                if !f.upload_pending || f.authors.displaced(&actor.id).is_none() {
                    return;
                }
                PendingUpload {
                    keys: Vec::new(),
                    names,
                    stream: None,
                    inode,
                    sha: Sha256::digest(v),
                    size: len64(v.len()),
                    created: f.created,
                    by: f.authors.last.clone(),
                }
            }
            Some(key) => {
                let owned = match (node, node.file()) {
                    (_, Some(f)) => f.streams.as_ref().map(|m| (m, f.created)),
                    (
                        NRef::Ov(OvNode {
                            kind: OvKind::Dir(d),
                            ..
                        }),
                        None,
                    ) => d.streams.as_ref().map(|m| (m, d.lower.is_none())),
                    _ => None,
                };
                let Some((map, created)) = owned else { return };
                let Some(s) = map.get(key) else { return };
                if !s.upload_pending || s.authors.displaced(&actor.id).is_none() {
                    return;
                }
                PendingUpload {
                    keys: Vec::new(),
                    names,
                    stream: Some((key.to_owned(), s.name.clone())),
                    inode,
                    sha: Sha256::digest(&s.data),
                    size: len64(s.data.len()),
                    created,
                    by: s.authors.last.clone(),
                }
            }
        };
        self.emit_uploads(world, actor, vec![upload]);
    }

    /// Removes one name of each hard link in `links`: the link count drops, and an inode
    /// left with no name and no handle is dropped (its pending upload reported).
    fn drop_names(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        links: Vec<LinkRef>,
    ) -> Result<(), VfsError> {
        let now = self.now();
        for l in links {
            let id = match l {
                LinkRef::Inode(id) => id,
                LinkRef::Group(g) => st.materialize_group(&self.base, g)?,
            };
            if let Some(i) = st.inodes.get_mut(&id) {
                i.nlink = i.nlink.saturating_sub(1);
                i.meta.ctime = now;
                st.dirty = true;
            }
            if st
                .inodes
                .get(&id)
                .is_some_and(|i| i.nlink == 0 && i.open == 0)
            {
                let ups = inode_uploads(st, Some(id));
                st.release_inode(id);
                self.emit_uploads(world, actor, ups);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Public operations
    // -----------------------------------------------------------------------------------------

    /// Canonical path of an existing entry.
    pub async fn resolve_path(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
    ) -> Result<VPath, VfsError> {
        let mut rec = self.rec(OpKind::Resolve, path);
        let (world, slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_ref().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, path, follow, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            Ok(VPath::from_names(r.names))
        })();
        self.finish(&world, actor, rec, &res);
        res
    }

    /// Resolves a directory to change into (`cd`, `CWD`): it must exist, be a directory and
    /// be searchable.
    pub async fn chdir(&self, actor: &Actor, cwd: &VPath, path: &str) -> Result<VPath, VfsError> {
        let mut rec = self.rec(OpKind::Resolve, path);
        let (world, slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_ref().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, path, true, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            if r.ftype != Some(FileType::Dir) {
                return Err(VfsError::NotADirectory);
            }
            if let Some(m) = &r.meta {
                self.access(actor.creds.as_ref(), m, FileType::Dir, 1)?;
            }
            Ok(VPath::from_names(r.names))
        })();
        self.finish(&world, actor, rec, &res);
        res
    }

    /// Metadata of an entry. With `follow`, symbolic links are followed (`stat`); otherwise
    /// the link itself is described (`lstat`).
    pub async fn stat(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
    ) -> Result<Stat, VfsError> {
        let mut rec = self.rec(OpKind::Stat, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = self
            .stat_inner(&mut slot, &world, actor, cwd, path, follow, &mut rec)
            .await;
        if let Ok(s) = &res {
            rec.size = Some(s.size);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn stat_inner(
        &self,
        slot: &mut SlotGuard,
        world: &str,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
        rec: &mut Rec,
    ) -> Result<Stat, VfsError> {
        let st = slot.state.as_mut().ok_or(VfsError::Io)?;
        let r = self.resolve_any(st, actor, cwd, path, follow, &mut rec.anomalies)?;
        rec.resolved = Some(r.stream_display());
        if !r.found {
            return Err(VfsError::NotFound);
        }
        let ids: Vec<NodeId> = node_at(&self.base, st, &r.keys)
            .and_then(|n| n.base_content())
            .into_iter()
            .collect();
        let extra = self.ensure_generated(st, world, actor, ids).await?;
        let node = node_at(&self.base, st, &r.keys).ok_or(VfsError::NotFound)?;
        let stat = self.build_stat(st, &r.names, node, &extra);
        match &r.stream {
            None => Ok(stat),
            Some(name) => {
                let (stored, data) = node
                    .streams(&self.base)
                    .get(&self.rules().fold(name))
                    .ok_or(VfsError::NotFound)?;
                Ok(self.stream_stat(stat, &stored, len64(data.len())))
            }
        }
    }

    /// Entries of a directory, sorted by comparison key, with their metadata (links not
    /// followed). `.` and `..` are not included.
    pub async fn list(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
    ) -> Result<Vec<DirEntry>, VfsError> {
        let mut rec = self.rec(OpKind::List, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = self
            .list_inner(&mut slot, &world, actor, cwd, path, &mut rec)
            .await;
        if let Ok(v) = &res {
            rec.size = Some(len64(v.len()));
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    async fn list_inner(
        &self,
        slot: &mut SlotGuard,
        world: &str,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        rec: &mut Rec,
    ) -> Result<Vec<DirEntry>, VfsError> {
        let st = slot.state.as_mut().ok_or(VfsError::Io)?;
        let r = self.resolve(st, actor, cwd, path, true, &mut rec.anomalies)?;
        rec.resolved = Some(r.display.clone());
        if !r.found {
            return Err(VfsError::NotFound);
        }
        if r.ftype != Some(FileType::Dir) {
            return Err(VfsError::NotADirectory);
        }
        if let Some(m) = &r.meta {
            self.access(actor.creds.as_ref(), m, FileType::Dir, 4)?;
        }
        let ids: Vec<NodeId> = {
            let dir = node_at(&self.base, st, &r.keys)
                .and_then(|n| n.as_dir())
                .ok_or(VfsError::NotFound)?;
            merged_entries(&self.base, st, dir)
                .values()
                .filter_map(|n| n.base_content())
                .collect()
        };
        let extra = self.ensure_generated(st, world, actor, ids).await?;
        let dir = node_at(&self.base, st, &r.keys)
            .and_then(|n| n.as_dir())
            .ok_or(VfsError::NotFound)?;
        let mut out = Vec::new();
        for n in merged_entries(&self.base, st, dir).into_values() {
            let mut names = r.names.clone();
            names.push(n.name().to_owned());
            let stat = self.build_stat(st, &names, n, &extra);
            out.push(DirEntry {
                name: n.name().to_owned(),
                stat,
            });
        }
        // Reading a directory is a read of it.
        self.touch_entry(st, &r);
        Ok(out)
    }

    /// Reads up to `len` bytes at `offset` (capped by the configured maximum read). Reading
    /// at or past the end returns an empty buffer. Reports honeytoken reads.
    pub async fn read(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        offset: u64,
        len: u64,
    ) -> Result<Bytes, VfsError> {
        let mut rec = self.rec(OpKind::Read, path);
        rec.offset = Some(offset);
        rec.len = Some(len);
        let (world, mut slot) = self.open_world(actor).await?;
        let located = self
            .read_inner(&mut slot, &world, actor, cwd, path, &mut rec)
            .await;
        // Releases the world: a blob is fetched without holding it.
        self.after_op(&world, actor, slot, false).await;
        let res = match located {
            Ok(l) => self.deliver(&world, actor, l, offset, len).await,
            Err(e) => Err(e),
        };
        if let Ok(b) = &res {
            rec.size = Some(len64(b.len()));
        }
        self.finish(&world, actor, rec, &res);
        res
    }

    async fn read_inner(
        &self,
        slot: &mut SlotGuard,
        world: &str,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        rec: &mut Rec,
    ) -> Result<Located, VfsError> {
        let st = slot.state.as_mut().ok_or(VfsError::Io)?;
        let r = self.resolve_any(st, actor, cwd, path, true, &mut rec.anomalies)?;
        rec.resolved = Some(r.stream_display());
        if !r.found {
            return Err(VfsError::NotFound);
        }
        if r.ftype == Some(FileType::Dir) && r.stream.is_none() {
            return Err(VfsError::IsADirectory);
        }
        if let Some(m) = &r.meta {
            self.access(actor.creds.as_ref(), m, FileType::File, 4)?;
        }
        let (owned, base_id) = {
            let node = node_at(&self.base, st, &r.keys).ok_or(VfsError::NotFound)?;
            match &r.stream {
                Some(name) => {
                    let (_, data) = node
                        .streams(&self.base)
                        .get(&self.rules().fold(name))
                        .ok_or(VfsError::NotFound)?;
                    (Some(data), None)
                }
                None => (
                    node.owned().map(|v| Bytes::copy_from_slice(v)),
                    node.base_content(),
                ),
            }
        };
        let content = match (owned, base_id) {
            (Some(b), _) => Content::Ready(b),
            (None, Some(id)) => self.locate_base(st, world, actor, id).await?,
            (None, None) => return Err(VfsError::Io),
        };
        // A read of no bytes is not an access (ext4).
        if rec.len != Some(0) {
            self.touch_entry(st, &r);
        }
        Ok(Located {
            content,
            base_id,
            path: r.display,
        })
    }

    /// Target of a symbolic link, as stored.
    pub async fn read_link(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
    ) -> Result<String, VfsError> {
        let mut rec = self.rec(OpKind::ReadLink, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, path, false, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            let target = node_at(&self.base, st, &r.keys)
                .and_then(|n| n.symlink_target().map(str::to_owned))
                .ok_or(VfsError::InvalidArgument)?;
            self.touch_entry(st, &r);
            Ok(target)
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Opens a file for writing, creating it if needed (`open` with `O_CREAT`, SMB `CREATE`).
    /// Returns the file's metadata afterwards.
    pub async fn create(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        opts: CreateOptions,
    ) -> Result<Stat, VfsError> {
        let mut rec = self.rec(OpKind::Create, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = self
            .create_inner(&mut slot, &world, actor, cwd, path, opts, &mut rec)
            .await;
        if let Ok(s) = &res {
            rec.size = Some(s.size);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_inner(
        &self,
        slot: &mut SlotGuard,
        world: &str,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        opts: CreateOptions,
        rec: &mut Rec,
    ) -> Result<Stat, VfsError> {
        self.writable()?;
        {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve_any(st, actor, cwd, path, !opts.exclusive, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            self.prepare_open(
                st,
                world,
                actor,
                &r,
                opts.exclusive,
                opts.truncate,
                opts.mode,
            )
            .await?;
        }
        self.stat_inner(slot, world, actor, cwd, path, true, rec)
            .await
    }

    /// The common part of [`Vfs::create`] and [`Vfs::open`] with creation: checks an existing
    /// file (or stream) for writing and truncates it, or creates it.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_open(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        r: &Resolved,
        exclusive: bool,
        truncate: bool,
        mode: Option<Mode>,
    ) -> Result<(), VfsError> {
        if !r.found {
            self.create_file(st, actor, r, mode, Vec::new())?;
            if r.stream.is_some() {
                self.modify_content(st, world, actor, r, ContentEdit::SetLen(0), true)
                    .await?;
            }
            return Ok(());
        }
        let stream_exists = match &r.stream {
            None => true,
            Some(name) => node_at(&self.base, st, &r.keys).is_some_and(|n| {
                n.streams(&self.base)
                    .get(&self.rules().fold(name))
                    .is_some()
            }),
        };
        if exclusive && stream_exists {
            return Err(VfsError::AlreadyExists);
        }
        self.check_write_target(actor, r)?;
        if truncate || !stream_exists {
            self.modify_content(st, world, actor, r, ContentEdit::SetLen(0), true)
                .await?;
        }
        Ok(())
    }

    /// Writes `data` at `offset`, extending the file with zeros if needed. With `create`, a
    /// missing file is created. Returns the file size afterwards.
    pub async fn write(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        offset: u64,
        data: &[u8],
        create: bool,
    ) -> Result<u64, VfsError> {
        self.write_op(
            OpKind::Write,
            actor,
            cwd,
            path,
            Some(offset),
            data,
            create,
            false,
        )
        .await
    }

    /// Appends `data`. With `create`, a missing file is created. Returns the size afterwards.
    pub async fn append(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        data: &[u8],
        create: bool,
    ) -> Result<u64, VfsError> {
        self.write_op(OpKind::Append, actor, cwd, path, None, data, create, false)
            .await
    }

    /// Replaces the whole content (create or truncate, write, finish), as an upload through
    /// FTP `STOR` or a shell redirection does. Reports the upload.
    pub async fn write_file(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        data: &[u8],
    ) -> Result<u64, VfsError> {
        let size = self
            .write_op(OpKind::Write, actor, cwd, path, Some(0), data, true, true)
            .await?;
        self.finish_write(actor, cwd, path).await?;
        Ok(size)
    }

    /// Sets the file length, truncating or extending with zeros.
    pub async fn truncate(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        size: u64,
    ) -> Result<u64, VfsError> {
        let mut rec = self.rec(OpKind::Truncate, path);
        rec.len = Some(size);
        let _pin = match size {
            0 => None,
            _ => self.prefetch(actor, CopySource::Path(cwd, path)).await,
        };
        let (world, mut slot) = self.open_world(actor).await?;
        let res = async {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve_any(st, actor, cwd, path, true, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            self.check_write_target(actor, &r)?;
            self.modify_content(st, &world, actor, &r, ContentEdit::SetLen(size), false)
                .await
        }
        .await;
        if let Ok(s) = &res {
            rec.size = Some(*s);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_op(
        &self,
        op: OpKind,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        offset: Option<u64>,
        data: &[u8],
        create: bool,
        truncate_first: bool,
    ) -> Result<u64, VfsError> {
        let mut rec = self.rec(op, path);
        rec.offset = offset;
        rec.len = Some(len64(data.len()));
        let _pin = if truncate_first || data.is_empty() {
            None
        } else {
            self.prefetch(actor, CopySource::Path(cwd, path)).await
        };
        let (world, mut slot) = self.open_world(actor).await?;
        let res = async {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve_any(st, actor, cwd, path, true, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            let edit = if truncate_first {
                ContentEdit::Replace(data)
            } else {
                ContentEdit::WriteAt(offset, data)
            };
            if !r.found {
                if !create {
                    return Err(VfsError::NotFound);
                }
                if r.stream.is_some() {
                    self.create_file(st, actor, &r, None, Vec::new())?;
                    return self.modify_content(st, &world, actor, &r, edit, true).await;
                }
                // A write of no bytes makes an empty file, wherever it points.
                let off = if data.is_empty() {
                    0
                } else {
                    to_usize(offset.unwrap_or(0))?
                };
                let end = off.checked_add(data.len()).ok_or(VfsError::FileTooLarge)?;
                if len64(end) > self.config.quota.max_file_size {
                    return Err(self.config.quota.file_size_error.into());
                }
                let mut content = vec![0u8; off];
                content.extend_from_slice(data);
                self.create_file(st, actor, &r, None, content)?;
                return Ok(len64(end));
            }
            self.check_write_target(actor, &r)?;
            self.modify_content(st, &world, actor, &r, edit, create)
                .await
        }
        .await;
        if let Ok(s) = &res {
            rec.size = Some(*s);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Whether the content of an existing file, or a named stream of a file or directory,
    /// may be written. A directory's read-only attribute does not protect its streams.
    fn check_write_target(&self, actor: &Actor, r: &Resolved) -> Result<(), VfsError> {
        let dir = r.ftype == Some(FileType::Dir);
        if dir && r.stream.is_none() {
            return Err(VfsError::IsADirectory);
        }
        if let Some(m) = &r.meta {
            self.access(actor.creds.as_ref(), m, FileType::File, 2)?;
        }
        if dir {
            return Ok(());
        }
        self.check_win_readonly(r.meta.as_ref())
    }

    /// Creates a new file under an existing parent (no checks on the leaf's existence).
    fn create_file(
        &self,
        st: &mut OverlayState,
        actor: &Actor,
        r: &Resolved,
        mode: Option<Mode>,
        content: Vec<u8>,
    ) -> Result<(), VfsError> {
        self.check_parent_write(actor, r)?;
        if r.trailing_sep {
            return Err(match self.rules().flavor {
                Flavor::Unix => VfsError::IsADirectory,
                Flavor::Windows => VfsError::InvalidName,
            });
        }
        self.check_new_location(r)?;
        let len = len64(content.len());
        self.check_content(st, None, len)?;
        self.check_nodes(st, st.copy_up_cost(r.parent_keys()).saturating_add(1))?;
        self.check_actor_new(st, actor, 1, len)?;
        let key = r.leaf_key()?.clone();
        let name = r.leaf_name()?.clone();
        let mut meta = self.new_meta(st, actor, FileType::File, mode);
        meta.short_name = self.new_short_name(st, r.parent_keys(), &name, None);
        let node = OvNode {
            name,
            meta,
            kind: OvKind::File(OvFile::created(content, writer_of(actor))),
            charge: self.actor_key(actor),
        };
        let now = self.now();
        st.insert_child(&self.base, r.parent_keys(), key, node, now)?;
        Ok(())
    }

    /// Applies a content change to an existing file (or to the named stream `r` addresses),
    /// copying it up first. Returns the new size. `create_stream`: a missing stream is
    /// created instead of refused.
    async fn modify_content(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        r: &Resolved,
        edit: ContentEdit<'_>,
        create_stream: bool,
    ) -> Result<u64, VfsError> {
        match &r.stream {
            None => {
                self.edit_main(st, world, actor, EditAt::Path(r), edit)
                    .await
            }
            Some(name) => {
                self.edit_stream(st, world, actor, EditAt::Path(r), name, edit, create_stream)
            }
        }
    }

    /// The file an edit applies to.
    fn edit_view<'a>(&'a self, st: &'a OverlayState, at: EditAt<'_>) -> Result<NRef<'a>, VfsError> {
        match at {
            EditAt::Path(r) => node_at(&self.base, st, &r.keys).ok_or(VfsError::NotFound),
            EditAt::Inode(id) => {
                let inode = st.inodes.get(&id).ok_or(VfsError::InvalidArgument)?;
                Ok(NRef::Shared {
                    name: "",
                    entry_meta: &inode.meta,
                    id,
                    inode,
                })
            }
        }
    }

    /// Changes a file's main content.
    async fn edit_main(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        at: EditAt<'_>,
        edit: ContentEdit<'_>,
    ) -> Result<u64, VfsError> {
        let (old_owned, base_id, charged, prev_who) = {
            let node = self.edit_view(st, at)?;
            if node.file_type() != FileType::File {
                return Err(VfsError::IsADirectory);
            }
            (
                node.owned().map(|v| len64(v.len())),
                node.base_content(),
                node.charged_usage(),
                node.charge().map(str::to_owned),
            )
        };
        let discard_old = matches!(edit, ContentEdit::Replace(_) | ContentEdit::SetLen(0));
        let base_bytes = match base_id {
            Some(id) if !discard_old => Some(self.base_bytes(st, world, actor, id).await?),
            Some(_) => Some(Bytes::new()),
            None => None,
        };
        let cur_len = match (&base_bytes, old_owned) {
            (Some(b), _) => len64(b.len()),
            (None, Some(l)) => l,
            (None, None) => 0,
        };
        // Writing nothing changes nothing, least of all whose content it is.
        if edit.changes_nothing() {
            return Ok(cur_len);
        }
        // Nor does setting the length a file already has, though that sets its times.
        let same = matches!(edit, ContentEdit::SetLen(n) if old_owned == Some(n));
        let new_len = edit.new_len(cur_len)?;
        // Truncating content the overlay already holds only gives room back, so no quota
        // refuses it: a caller out of quota can still empty a file that is not theirs.
        // (Truncating an untouched base file makes an overlay file, and is checked.)
        let frees = old_owned.is_some_and(|owned| edit.only_removes(owned));
        if !frees {
            self.check_content(st, old_owned, new_len)?;
            if let EditAt::Path(r) = at {
                self.check_nodes(st, st.copy_up_cost(&r.keys))?;
            }
        }
        let mut who = self.actor_key(actor);
        let mut after = charged;
        after.bytes = after
            .bytes
            .saturating_sub(old_owned.unwrap_or(0))
            .saturating_add(new_len);
        after.files = after.files.max(1);
        let sub = if prev_who == who {
            charged
        } else {
            Usage::default()
        };
        if let Err(e) = self.check_actor(st, who.as_deref(), after, sub, Some(new_len)) {
            if !frees {
                return Err(e);
            }
            // What is left stays charged where it was.
            who = prev_who;
        }
        let new_len_usize = to_usize(new_len)?;
        let now = self.now();
        let modify_attrs = self.config.new_entries.modify_attributes.0;
        if !same {
            self.report_displaced(st, world, actor, at, None);
        }
        let writer = writer_of(actor);
        st.edit_file(&self.base, at.target(), who.as_deref(), |f, meta| {
            if let Some(b) = base_bytes {
                f.content = FileContent::Owned(b.to_vec());
            }
            let FileContent::Owned(v) = &mut f.content else {
                return Err(VfsError::Io);
            };
            edit.apply(v, cur_len, new_len_usize)?;
            if !same {
                f.upload_pending = true;
                f.authors.changed_by(writer);
                f.stored_as = None;
            }
            meta.mtime = now;
            meta.ctime = now;
            meta.attributes.0 |= modify_attrs;
            Ok(())
        })?;
        Ok(new_len)
    }

    /// Projected stream usage of a file after the stream `key` becomes `new_len` bytes
    /// (`None`: removed): (bytes and count the overlay owns now, bytes and count after).
    fn stream_projection(
        list: &[(String, u64)],
        owned: bool,
        cur: Option<u64>,
        new_len: Option<u64>,
    ) -> ((u64, u64), (u64, u64)) {
        let all_bytes = list.iter().map(|(_, l)| *l).fold(0u64, u64::saturating_add);
        let all_count = len64(list.len());
        let own = if owned {
            (all_bytes, all_count)
        } else {
            (0, 0)
        };
        let bytes = all_bytes
            .saturating_sub(cur.unwrap_or(0))
            .saturating_add(new_len.unwrap_or(0));
        let count = match (cur.is_some(), new_len.is_some()) {
            (false, true) => all_count.saturating_add(1),
            (true, false) => all_count.saturating_sub(1),
            _ => all_count,
        };
        (own, (bytes, count))
    }

    /// Checks world and actor quotas for a change of a file's named streams.
    #[allow(clippy::too_many_arguments)]
    fn check_streams(
        &self,
        st: &OverlayState,
        actor: &Actor,
        at: EditAt<'_>,
        charged: Usage,
        prev_who: Option<&str>,
        own: (u64, u64),
        proj: (u64, u64),
        file_len: Option<u64>,
    ) -> Result<(), VfsError> {
        let q = &self.config.quota;
        if file_len.is_some_and(|l| l > q.max_file_size) {
            return Err(q.file_size_error.into());
        }
        let world_bytes = st.usage.bytes.saturating_sub(own.0).saturating_add(proj.0);
        if proj.0 > own.0 && world_bytes > q.max_bytes {
            return Err(q.bytes_error.into());
        }
        let copy = match at {
            EditAt::Path(r) => st.copy_up_cost(&r.keys),
            EditAt::Inode(_) => 0,
        };
        self.check_nodes(st, copy.saturating_add(proj.1.saturating_sub(own.1)))?;
        let who = self.actor_key(actor);
        let mut after = charged;
        after.bytes = after.bytes.saturating_sub(own.0).saturating_add(proj.0);
        after.nodes = after.nodes.saturating_sub(own.1).saturating_add(proj.1);
        let sub = if prev_who == who.as_deref() {
            charged
        } else {
            Usage::default()
        };
        self.check_actor(st, who.as_deref(), after, sub, file_len)
    }

    /// Changes a named stream of a file. Returns the stream's new size.
    #[allow(clippy::too_many_arguments)]
    fn edit_stream(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        at: EditAt<'_>,
        name: &str,
        edit: ContentEdit<'_>,
        create: bool,
    ) -> Result<u64, VfsError> {
        let key = self.rules().fold(name);
        let (cur, list, owned, charged, prev_who) = {
            let node = self.edit_view(st, at)?;
            // Files and directories have streams; the virtual root above the drives and
            // symbolic links do not.
            let holds = match node.file_type() {
                FileType::File => true,
                FileType::Dir => !matches!(at, EditAt::Path(r) if r.keys.is_empty()),
                FileType::Symlink => false,
            };
            if !holds {
                return Err(VfsError::InvalidName);
            }
            let src = node.streams(&self.base);
            (
                src.get(&key).map(|(_, b)| len64(b.len())),
                src.list(),
                src.owned(),
                node.charged_usage(),
                node.charge().map(str::to_owned),
            )
        };
        if cur.is_none() && !create {
            return Err(VfsError::NotFound);
        }
        if cur.is_none() && len64(list.len()) >= len64(self.config.limits.max_streams_per_file) {
            return Err(self.config.quota.files_error.into());
        }
        let cur_len = cur.unwrap_or(0);
        // As for the main content: neither changes whose content it is.
        if cur.is_some() && edit.changes_nothing() {
            return Ok(cur_len);
        }
        let same = owned && matches!(edit, ContentEdit::SetLen(n) if cur == Some(n));
        let new_len = edit.new_len(cur_len)?;
        // As for the main content: truncating a stream that exists is never refused.
        let frees = owned && cur.is_some() && edit.only_removes(cur_len);
        let (own, proj) = Self::stream_projection(&list, owned, cur, Some(new_len));
        let checked = self.check_streams(
            st,
            actor,
            at,
            charged,
            prev_who.as_deref(),
            own,
            proj,
            Some(new_len),
        );
        if !frees {
            checked?;
        }
        let new_len_usize = to_usize(new_len)?;
        let now = self.now();
        // The archive bit marks changed files, not directories.
        let modify_attrs = match self.edit_view(st, at)?.file_type() {
            FileType::Dir => 0,
            _ => self.config.new_entries.modify_attributes.0,
        };
        let who = if checked.is_ok() {
            self.actor_key(actor)
        } else {
            prev_who
        };
        if !same {
            self.report_displaced(st, world, actor, at, Some(&key));
        }
        let writer = writer_of(actor);
        st.edit_streams(&self.base, at.target(), who.as_deref(), |m, meta| {
            let s = m.entry(key).or_insert_with(|| overlay::OvStream {
                name: name.to_owned(),
                data: Vec::new(),
                upload_pending: true,
                authors: Authors::default(),
            });
            edit.apply(&mut s.data, cur_len, new_len_usize)?;
            if !same {
                s.upload_pending = true;
                s.authors.changed_by(writer);
            }
            meta.mtime = now;
            meta.ctime = now;
            meta.attributes.0 |= modify_attrs;
            Ok(())
        })?;
        Ok(new_len)
    }

    /// Deletes the named stream `r` addresses, reporting its pending upload.
    fn delete_stream(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        r: &Resolved,
        name: &str,
    ) -> Result<(), VfsError> {
        let key = self.rules().fold(name);
        let at = EditAt::Path(r);
        let (cur, list, owned, charged, prev_who) = {
            let node = self.edit_view(st, at)?;
            let src = node.streams(&self.base);
            (
                src.get(&key).map(|(_, b)| len64(b.len())),
                src.list(),
                src.owned(),
                node.charged_usage(),
                node.charge().map(str::to_owned),
            )
        };
        if cur.is_none() {
            return Err(VfsError::NotFound);
        }
        // A deletion is refused by no quota. The rest of the file is charged to the caller
        // if their share can take it, and stays charged where it was otherwise.
        let (own, proj) = Self::stream_projection(&list, owned, cur, None);
        let who = match self.check_streams(
            st,
            actor,
            at,
            charged,
            prev_who.as_deref(),
            own,
            proj,
            None,
        ) {
            Ok(()) => self.actor_key(actor),
            Err(_) => prev_who,
        };
        let now = self.now();
        let removed = st.edit_streams(&self.base, at.target(), who.as_deref(), |m, meta| {
            meta.mtime = now;
            meta.ctime = now;
            Ok(m.remove(&key))
        })?;
        if let Some(s) = removed
            && s.upload_pending
        {
            self.emit_uploads(
                world,
                actor,
                vec![PendingUpload {
                    keys: r.keys.clone(),
                    names: r.names.clone(),
                    stream: Some((key, s.name)),
                    inode: None,
                    sha: Sha256::digest(&s.data),
                    size: len64(s.data.len()),
                    created: false,
                    by: s.authors.last,
                }],
            );
        }
        Ok(())
    }

    /// Sets metadata of the entry at `keys` (of its inode, for a hard link).
    fn update_meta(
        &self,
        st: &mut OverlayState,
        keys: &[String],
        f: impl FnOnce(&mut Metadata),
    ) -> Result<(), VfsError> {
        let link = match &st.node_mut(&self.base, keys)?.kind {
            OvKind::Link(id) => Some(*id),
            _ => None,
        };
        match link {
            Some(id) => f(&mut st.inodes.get_mut(&id).ok_or(VfsError::Io)?.meta),
            None => f(&mut st.node_mut(&self.base, keys)?.meta),
        }
        st.dirty = true;
        Ok(())
    }

    /// Reports the file as an upload if it changed since last reported (end of an FTP
    /// `STOR`, SMB `CLOSE`, shell redirection).
    pub async fn finish_write(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
    ) -> Result<(), VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let mut an = BTreeSet::new();
            let r = self.resolve_any(st, actor, cwd, path, true, &mut an)?;
            if !r.found {
                return Err(VfsError::NotFound);
            }
            let mut ups = match node_at(&self.base, st, &r.keys) {
                Some(NRef::Ov(OvNode {
                    kind: OvKind::Dir(d),
                    ..
                })) if r.stream.is_some() => {
                    let mut v = Vec::new();
                    let new = d.lower.is_none();
                    stream_uploads(&d.streams, &r.keys, &r.names, None, new, &mut v);
                    v
                }
                Some(NRef::Ov(n)) => pending_uploads(n, r.keys.clone(), r.names.clone()),
                Some(NRef::Shared { id, .. }) => {
                    let mut v = inode_uploads(st, Some(id));
                    for u in &mut v {
                        u.names.clone_from(&r.names);
                    }
                    v
                }
                _ => Vec::new(),
            };
            if let Some(s) = &r.stream {
                let key = self.rules().fold(s);
                ups.retain(|u| u.stream.as_ref().is_some_and(|(k, _)| *k == key));
            }
            if ups.is_empty() {
                return Ok(());
            }
            clear_uploads(&self.base, st, &ups);
            self.emit_uploads(&world, actor, ups);
            Ok(())
        })();
        self.after_op(&world, actor, slot, true).await;
        res
    }

    /// Reports every pending upload of the actor's overlay.
    pub async fn flush_uploads(&self, actor: &Actor) -> Result<(), VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        if let Some(st) = slot.state.as_mut() {
            self.flush_all_uploads(&world, actor, st);
        }
        Ok(())
    }

    /// End of a session: closes the handles the session still has open (those opened with
    /// the same actor and session identifier; none when `actor` carries no session), reports
    /// the uploads that session still owes and saves the overlay. In a shared world, what
    /// others wrote stays pending: it is reported when their session ends, or with the
    /// world (eviction, expiry), always under their own identity.
    pub async fn end_session(&self, actor: &Actor) -> Result<(), VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        if let Some(st) = slot.state.as_mut() {
            if let Some(owner) = session_of(actor) {
                let left: Vec<u64> = st
                    .handles
                    .iter()
                    .filter(|(_, h)| h.owner.as_ref() == Some(&owner))
                    .map(|(id, _)| *id)
                    .collect();
                for hid in left {
                    self.close_handle(st, &world, actor, hid)?;
                }
            }
            self.flush_session_uploads(&world, actor, st);
        }
        self.after_op(&world, actor, slot, true).await;
        Ok(())
    }

    /// Creates a directory.
    pub async fn mkdir(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        mode: Option<Mode>,
    ) -> Result<(), VfsError> {
        let mut rec = self.rec(OpKind::Mkdir, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable_before_lookup()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, path, false, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if r.found {
                return Err(VfsError::AlreadyExists);
            }
            self.writable()?;
            self.check_parent_write(actor, &r)?;
            self.check_new_location(&r)?;
            self.check_nodes(st, st.copy_up_cost(r.parent_keys()).saturating_add(1))?;
            self.check_actor_new(st, actor, 0, 0)?;
            let key = r.leaf_key()?.clone();
            let name = r.leaf_name()?.clone();
            let mut meta = self.new_meta(st, actor, FileType::Dir, mode);
            meta.short_name = self.new_short_name(st, r.parent_keys(), &name, None);
            let node = OvNode {
                name,
                meta,
                kind: OvKind::Dir(OvDir {
                    entries: BTreeMap::new(),
                    lower: None,
                    streams: None,
                }),
                charge: self.actor_key(actor),
            };
            let now = self.now();
            st.insert_child(&self.base, r.parent_keys(), key, node, now)?;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Creates a symbolic link at `link` pointing to `target` (stored as given).
    pub async fn symlink(
        &self,
        actor: &Actor,
        cwd: &VPath,
        target: &str,
        link: &str,
    ) -> Result<(), VfsError> {
        let mut rec = self.rec(OpKind::Symlink, link);
        rec.target = Some(truncate_for_event(
            target,
            self.config.limits.max_input_path_bytes,
        ));
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable_before_lookup()?;
            if target.is_empty() || target.contains('\0') {
                return Err(VfsError::InvalidArgument);
            }
            if target.len() > self.config.limits.max_symlink_target_len {
                return Err(VfsError::NameTooLong);
            }
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, link, false, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if r.found {
                return Err(VfsError::AlreadyExists);
            }
            if r.trailing_sep {
                return Err(match self.rules().flavor {
                    Flavor::Unix => VfsError::NotFound,
                    Flavor::Windows => VfsError::InvalidName,
                });
            }
            self.writable()?;
            self.check_parent_write(actor, &r)?;
            self.check_new_location(&r)?;
            self.check_nodes(st, st.copy_up_cost(r.parent_keys()).saturating_add(1))?;
            self.check_actor_new(st, actor, 0, 0)?;
            let key = r.leaf_key()?.clone();
            let name = r.leaf_name()?.clone();
            let mut meta = self.new_meta(st, actor, FileType::Symlink, None);
            meta.short_name = self.new_short_name(st, r.parent_keys(), &name, None);
            let node = OvNode {
                name,
                meta,
                kind: OvKind::Symlink(target.to_owned()),
                charge: self.actor_key(actor),
            };
            let now = self.now();
            st.insert_child(&self.base, r.parent_keys(), key, node, now)?;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Removes a file or symbolic link.
    pub async fn unlink(&self, actor: &Actor, cwd: &VPath, path: &str) -> Result<(), VfsError> {
        self.remove_op(OpKind::Unlink, actor, cwd, path).await
    }

    /// Removes an empty directory.
    pub async fn rmdir(&self, actor: &Actor, cwd: &VPath, path: &str) -> Result<(), VfsError> {
        self.remove_op(OpKind::Rmdir, actor, cwd, path).await
    }

    /// Removes an entry and everything below it (`rm -rf`). Only the parent's permissions
    /// are checked.
    pub async fn remove_all(&self, actor: &Actor, cwd: &VPath, path: &str) -> Result<(), VfsError> {
        self.remove_op(OpKind::RemoveAll, actor, cwd, path).await
    }

    async fn remove_op(
        &self,
        op: OpKind,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
    ) -> Result<(), VfsError> {
        let mut rec = self.rec(op, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable_before_lookup()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve_any(st, actor, cwd, path, false, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            if let Some(name) = &r.stream {
                if op != OpKind::Unlink {
                    rec.anomalies.insert(AnomalyKind::StreamSyntax);
                    return Err(VfsError::InvalidName);
                }
                if !r.found {
                    return Err(VfsError::NotFound);
                }
                if r.ftype != Some(FileType::Dir) {
                    self.check_win_readonly(r.meta.as_ref())?;
                }
                return self.delete_stream(st, &world, actor, &r, name);
            }
            if !r.found {
                return Err(VfsError::NotFound);
            }
            self.writable()?;
            let is_dir = r.ftype == Some(FileType::Dir);
            match op {
                OpKind::Unlink => {
                    if is_dir {
                        return Err(VfsError::IsADirectory);
                    }
                }
                OpKind::Rmdir => {
                    if r.last_is_dot {
                        return Err(VfsError::InvalidArgument);
                    }
                    if !is_dir {
                        return Err(VfsError::NotADirectory);
                    }
                    if r.names.len() <= self.rules().min_depth() {
                        return Err(VfsError::Busy);
                    }
                    let empty = node_at(&self.base, st, &r.keys)
                        .and_then(|n| n.as_dir())
                        .map(|d| merged_entries(&self.base, st, d).is_empty())
                        .unwrap_or(false);
                    if !empty {
                        return Err(VfsError::DirectoryNotEmpty);
                    }
                }
                _ => {
                    if r.last_is_dot {
                        return Err(VfsError::InvalidArgument);
                    }
                    if r.names.len() <= self.rules().min_depth() {
                        return Err(VfsError::Busy);
                    }
                }
            }
            self.check_parent_write(actor, &r)?;
            self.check_sticky(actor, &r)?;
            self.check_win_readonly(r.meta.as_ref())?;
            self.pin_base_handles(st, &r.keys)?;
            let links = match node_at(&self.base, st, &r.keys) {
                Some(n) if op == OpKind::RemoveAll => subtree_links(&self.base, st, n),
                Some(n) => link_ref(n).into_iter().collect(),
                None => Vec::new(),
            };
            let key = r.leaf_key()?.clone();
            let now = self.now();
            let removed = st.remove_child(&self.base, r.parent_keys(), &key, now)?;
            self.emit_removed(&world, actor, &r, removed);
            self.drop_names(st, &world, actor, links)?;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Renames or moves an entry. Symbolic links are not followed on either side.
    pub async fn rename(
        &self,
        actor: &Actor,
        cwd: &VPath,
        from: &str,
        to: &str,
        opts: RenameOptions,
    ) -> Result<(), VfsError> {
        let mut rec = self.rec(OpKind::Rename, from);
        rec.target = Some(truncate_for_event(
            to,
            self.config.limits.max_input_path_bytes,
        ));
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let src = self.resolve(st, actor, cwd, from, false, &mut rec.anomalies)?;
            rec.resolved = Some(src.display.clone());
            if !src.found {
                return Err(VfsError::NotFound);
            }
            let min = self.rules().min_depth();
            if src.names.len() <= min {
                return Err(VfsError::Busy);
            }
            if src.last_is_dot {
                return Err(VfsError::InvalidArgument);
            }
            let dst = self.resolve(st, actor, cwd, to, false, &mut rec.anomalies)?;
            rec.target_resolved = Some(dst.display.clone());
            if dst.names.len() <= min {
                return Err(VfsError::Busy);
            }
            if dst.last_is_dot {
                return Err(VfsError::InvalidArgument);
            }
            let src_is_dir = src.ftype == Some(FileType::Dir);
            if !dst.found && dst.trailing_sep && !src_is_dir {
                return Err(VfsError::NotADirectory);
            }
            if src.keys == dst.keys {
                // Same entry: a case-only rename changes the displayed name.
                let name = dst
                    .requested_leaf
                    .clone()
                    .unwrap_or(dst.leaf_name()?.clone());
                if self.rules().fold(&name) == *dst.leaf_key()? && Some(&name) != src.names.last() {
                    self.check_parent_write(actor, &src)?;
                    let now = self.now();
                    self.check_nodes(st, st.copy_up_cost(&src.keys))?;
                    let short =
                        self.new_short_name(st, src.parent_keys(), &name, Some(src.leaf_key()?));
                    let node = st.node_mut(&self.base, &src.keys)?;
                    node.name = name;
                    node.meta.ctime = now;
                    node.meta.short_name = short;
                    st.dirty = true;
                }
                return Ok(());
            }
            let src_link = node_at(&self.base, st, &src.keys).and_then(link_ref);
            if dst.found
                && src_link.is_some()
                && src_link == node_at(&self.base, st, &dst.keys).and_then(link_ref)
            {
                // Two names of one file: nothing to do (POSIX `rename`).
                return Ok(());
            }
            if dst.keys.starts_with(&src.keys) {
                return Err(VfsError::InvalidArgument);
            }
            if dst.found {
                if !opts.replace {
                    return Err(VfsError::AlreadyExists);
                }
                let dst_is_dir = dst.ftype == Some(FileType::Dir);
                if self.rules().flavor == Flavor::Windows && (dst_is_dir || src_is_dir) {
                    return Err(VfsError::PermissionDenied);
                }
                self.check_win_readonly(dst.meta.as_ref())?;
                match (src_is_dir, dst_is_dir) {
                    (true, false) => return Err(VfsError::NotADirectory),
                    (false, true) => return Err(VfsError::IsADirectory),
                    (true, true) => {
                        let empty = node_at(&self.base, st, &dst.keys)
                            .and_then(|n| n.as_dir())
                            .map(|d| merged_entries(&self.base, st, d).is_empty())
                            .unwrap_or(false);
                        if !empty {
                            return Err(VfsError::DirectoryNotEmpty);
                        }
                    }
                    (false, false) => {}
                }
                self.check_sticky(actor, &dst)?;
            }
            self.check_parent_write(actor, &src)?;
            self.check_parent_write(actor, &dst)?;
            self.check_sticky(actor, &src)?;
            self.check_new_location(&dst)?;
            let height = match node_at(&self.base, st, &src.keys).ok_or(VfsError::NotFound)? {
                NRef::Ov(n) => overlay::node_height(n, &self.base),
                NRef::Base(id, _) => {
                    overlay::node_height(&overlay::ov_from_base(&self.base, id)?, &self.base)
                }
                NRef::Shared { .. } => 1,
            };
            if dst.names.len().saturating_add(height).saturating_sub(1) > self.rules().max_depth {
                return Err(VfsError::PathTooLong);
            }
            self.check_nodes(
                st,
                st.copy_up_cost(&src.keys)
                    .saturating_add(st.copy_up_cost(dst.parent_keys()))
                    .saturating_add(2),
            )?;
            let dst_links = if dst.found {
                self.pin_base_handles(st, &dst.keys)?;
                node_at(&self.base, st, &dst.keys)
                    .and_then(link_ref)
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            let now = self.now();
            let src_key = src.leaf_key()?.clone();
            let mut node = st.take_child(&self.base, src.parent_keys(), &src_key, now)?;
            let new_name = dst.leaf_name()?.clone();
            let dst_key = dst.leaf_key()?.clone();
            node.meta.short_name =
                self.new_short_name(st, dst.parent_keys(), &new_name, Some(&dst_key));
            node.name = new_name;
            node.meta.ctime = now;
            let replaced = st.insert_child(&self.base, dst.parent_keys(), dst_key, node, now)?;
            self.emit_removed(&world, actor, &dst, replaced);
            self.drop_names(st, &world, actor, dst_links)?;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Before the base file at `keys` loses its name, gives the open handles reading it an
    /// inode of their own (so that their link count and later changes are right).
    fn pin_base_handles(&self, st: &mut OverlayState, keys: &[String]) -> Result<(), VfsError> {
        let pinned = match node_at(&self.base, st, keys) {
            Some(NRef::Base(id, b)) if matches!(b.kind, BaseKind::File(_)) => st
                .handles
                .values()
                .any(|h| h.target == HandleTarget::Base(id)),
            _ => false,
        };
        if pinned {
            st.node_mut(&self.base, keys)?;
            st.dirty = true;
        }
        Ok(())
    }

    /// Creates a hard link: `new` becomes another name of the file `existing` names (whose
    /// symbolic links are followed). Both names share content, metadata and streams; the
    /// file lives until its last name is removed and its last handle closed. Directories
    /// cannot be linked ([`VfsError::NotPermitted`] on Unix, [`VfsError::PermissionDenied`]
    /// on Windows).
    pub async fn link(
        &self,
        actor: &Actor,
        cwd: &VPath,
        existing: &str,
        new: &str,
    ) -> Result<(), VfsError> {
        let mut rec = self.rec(OpKind::Link, existing);
        rec.target = Some(truncate_for_event(
            new,
            self.config.limits.max_input_path_bytes,
        ));
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable_before_lookup()?;
            let unix = self.rules().flavor == Flavor::Unix;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let src = self.resolve(st, actor, cwd, existing, true, &mut rec.anomalies)?;
            rec.resolved = Some(src.display.clone());
            if !src.found {
                return Err(VfsError::NotFound);
            }
            // Linux refuses a directory only after it has looked at the new name.
            let kind = match src.ftype {
                Some(FileType::File) => Ok(()),
                Some(FileType::Dir) if unix => Err(VfsError::NotPermitted),
                Some(FileType::Dir) => Err(VfsError::PermissionDenied),
                _ => Err(VfsError::InvalidArgument),
            };
            if !unix {
                kind?;
            }
            let dst = self.resolve(st, actor, cwd, new, false, &mut rec.anomalies)?;
            rec.target_resolved = Some(dst.display.clone());
            if dst.found {
                return Err(VfsError::AlreadyExists);
            }
            if dst.trailing_sep || dst.last_is_dot {
                return Err(if unix {
                    VfsError::NotFound
                } else {
                    VfsError::InvalidName
                });
            }
            self.writable()?;
            self.check_parent_write(actor, &dst)?;
            kind?;
            self.check_new_location(&dst)?;
            self.check_nodes(
                st,
                st.copy_up_cost(&src.keys)
                    .saturating_add(st.copy_up_cost(dst.parent_keys()))
                    .saturating_add(1),
            )?;
            self.check_actor_new(st, actor, 0, 0)?;
            let id = st.make_shared(&self.base, &src.keys, &src.names)?;
            let key = dst.leaf_key()?.clone();
            let name = dst.leaf_name()?.clone();
            let now = self.now();
            let mut meta = st.inodes.get(&id).ok_or(VfsError::Io)?.meta.clone();
            meta.short_name = self.new_short_name(st, dst.parent_keys(), &name, None);
            meta.security = None;
            let node = OvNode {
                name,
                meta,
                kind: OvKind::Link(id),
                charge: self.actor_key(actor),
            };
            st.insert_child(&self.base, dst.parent_keys(), key, node, now)?;
            if let Some(i) = st.inodes.get_mut(&id) {
                i.nlink = i.nlink.saturating_add(1);
                i.meta.ctime = now;
            }
            st.dirty = true;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Named alternate data streams of a file (the default stream excluded), sorted by
    /// comparison key. A directory or a file without streams has none.
    pub async fn list_streams(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
    ) -> Result<Vec<StreamInfo>, VfsError> {
        let mut rec = self.rec(OpKind::ListStreams, path);
        let (world, slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_ref().ok_or(VfsError::Io)?;
            let r = self.resolve(st, actor, cwd, path, true, &mut rec.anomalies)?;
            rec.resolved = Some(r.display.clone());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            let node = node_at(&self.base, st, &r.keys).ok_or(VfsError::NotFound)?;
            Ok(node
                .streams(&self.base)
                .list()
                .into_iter()
                .map(|(name, size)| StreamInfo { name, size })
                .collect::<Vec<_>>())
        })();
        if let Ok(v) = &res {
            rec.size = Some(len64(v.len()));
        }
        self.finish(&world, actor, rec, &res);
        res
    }

    // -----------------------------------------------------------------------------------------
    // Open handles
    // -----------------------------------------------------------------------------------------

    /// Removes handle `hid`: reports what was written through it and drops a file nothing
    /// names or holds any more.
    fn close_handle(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        hid: u64,
    ) -> Result<(), VfsError> {
        let oh = st.handles.remove(&hid).ok_or(VfsError::InvalidArgument)?;
        let HandleTarget::Shared(id) = oh.target else {
            return Ok(());
        };
        if let Some(i) = st.inodes.get_mut(&id) {
            i.open = i.open.saturating_sub(1);
        }
        if oh.written {
            let mut ups = inode_uploads(st, Some(id));
            for u in &mut ups {
                u.names.clone_from(&oh.names);
            }
            clear_uploads(&self.base, st, &ups);
            self.emit_uploads(world, actor, ups);
        }
        if st
            .inodes
            .get(&id)
            .is_some_and(|i| i.nlink == 0 && i.open == 0)
        {
            let ups = inode_uploads(st, Some(id));
            st.release_inode(id);
            self.emit_uploads(world, actor, ups);
        }
        Ok(())
    }

    /// Opens a file (or a named stream) and returns a handle with the file's metadata. The
    /// handle reads and writes the file it opened even after the file is renamed or its last
    /// name removed; such a file is dropped at [`Vfs::close`] of its last handle.
    /// Permissions are checked here, not on each access. A world keeps at most
    /// [`crate::Limits::max_open_handles`] handles ([`VfsError::Busy`] beyond).
    pub async fn open(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        opts: OpenOptions,
    ) -> Result<(FileHandle, Stat), VfsError> {
        let mut rec = self.rec(OpKind::Open, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = self
            .open_inner(&mut slot, &world, actor, cwd, path, opts, &mut rec)
            .await;
        if let Ok((_, s)) = &res {
            rec.size = Some(s.size);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_inner(
        &self,
        slot: &mut SlotGuard,
        world: &str,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        opts: OpenOptions,
        rec: &mut Rec,
    ) -> Result<(FileHandle, Stat), VfsError> {
        let writes = opts.write || opts.append;
        if writes || opts.truncate {
            self.writable()?;
        }
        let st = slot.state.as_mut().ok_or(VfsError::Io)?;
        if st.handles.len() >= self.config.limits.max_open_handles
            || self.handle_share().is_some_and(|share| {
                st.handles.values().filter(|h| h.actor == actor.id).count() >= share
            })
        {
            return Err(VfsError::Busy);
        }
        let exclusive = opts.create && opts.exclusive;
        let r = self.resolve_any(st, actor, cwd, path, !exclusive, &mut rec.anomalies)?;
        rec.resolved = Some(r.stream_display());
        if r.found {
            if r.ftype == Some(FileType::Dir) {
                return Err(VfsError::IsADirectory);
            }
            if let Some(m) = &r.meta {
                if opts.read {
                    self.access(actor.creds.as_ref(), m, FileType::File, 4)?;
                }
                if writes || opts.truncate {
                    self.access(actor.creds.as_ref(), m, FileType::File, 2)?;
                }
            }
            if writes || opts.truncate {
                self.check_win_readonly(r.meta.as_ref())?;
            }
            let stream_missing = r.stream.as_ref().is_some_and(|name| {
                node_at(&self.base, st, &r.keys).is_none_or(|n| {
                    n.streams(&self.base)
                        .get(&self.rules().fold(name))
                        .is_none()
                })
            });
            if stream_missing && !opts.create {
                return Err(VfsError::NotFound);
            }
            if exclusive || opts.truncate || stream_missing {
                self.writable()?;
                self.prepare_open(st, world, actor, &r, exclusive, opts.truncate, opts.mode)
                    .await?;
            }
        } else {
            if !opts.create {
                return Err(VfsError::NotFound);
            }
            self.writable()?;
            self.prepare_open(st, world, actor, &r, exclusive, false, opts.mode)
                .await?;
        }
        let pure_base = match node_at(&self.base, st, &r.keys).ok_or(VfsError::NotFound)? {
            NRef::Base(id, b) if b.link_group.is_none() => Some(id),
            _ => None,
        };
        let target = match pure_base {
            Some(id) if !writes => HandleTarget::Base(id),
            _ => {
                self.check_nodes(st, st.copy_up_cost(&r.keys))?;
                let id = st.make_shared(&self.base, &r.keys, &r.names)?;
                if let Some(i) = st.inodes.get_mut(&id) {
                    i.open = i.open.saturating_add(1);
                }
                HandleTarget::Shared(id)
            }
        };
        let hid = st.next_handle;
        st.next_handle = st.next_handle.saturating_add(1);
        let rules = self.rules();
        st.handles.insert(
            hid,
            OpenHandle {
                target,
                read: opts.read,
                write: writes,
                append: opts.append,
                stream: r.stream.as_ref().map(|n| (rules.fold(n), n.clone())),
                names: r.names.clone(),
                written: false,
                owner: session_of(actor),
                actor: actor.id.clone(),
            },
        );
        let handle = FileHandle {
            id: hid,
            world: world.to_owned(),
            epoch: st.epoch,
        };
        let stat = self.handle_stat(st, world, actor, hid).await?;
        Ok((handle, stat))
    }

    /// The open handle `h` names in this world's state.
    fn handle_ref<'s>(
        &self,
        st: &'s OverlayState,
        world: &str,
        h: &FileHandle,
    ) -> Result<&'s OpenHandle, VfsError> {
        if h.world != world || h.epoch != st.epoch {
            return Err(VfsError::InvalidArgument);
        }
        st.handles.get(&h.id).ok_or(VfsError::InvalidArgument)
    }

    /// The file an open handle refers to.
    fn handle_view<'a>(
        &'a self,
        st: &'a OverlayState,
        oh: &'a OpenHandle,
    ) -> Result<NRef<'a>, VfsError> {
        match oh.target {
            HandleTarget::Shared(id) => {
                let inode = st.inodes.get(&id).ok_or(VfsError::Io)?;
                Ok(NRef::Shared {
                    name: oh.names.last().map(String::as_str).unwrap_or(""),
                    entry_meta: &inode.meta,
                    id,
                    inode,
                })
            }
            HandleTarget::Base(id) => Ok(NRef::Base(id, self.base.node(id)?)),
        }
    }

    async fn handle_stat(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        hid: u64,
    ) -> Result<Stat, VfsError> {
        let (names, ids) = {
            let oh = st.handles.get(&hid).ok_or(VfsError::InvalidArgument)?;
            let n = self.handle_view(st, oh)?;
            (oh.names.clone(), n.base_content().into_iter().collect())
        };
        let extra = self.ensure_generated(st, world, actor, ids).await?;
        let oh = st.handles.get(&hid).ok_or(VfsError::InvalidArgument)?;
        let node = self.handle_view(st, oh)?;
        let stat = self.build_stat(st, &names, node, &extra);
        match &oh.stream {
            None => Ok(stat),
            Some((key, name)) => {
                let (_, data) = node
                    .streams(&self.base)
                    .get(key)
                    .ok_or(VfsError::NotFound)?;
                Ok(self.stream_stat(stat, name, len64(data.len())))
            }
        }
    }

    /// Display path of a handle for events (empty for an unknown handle).
    fn handle_display(&self, slot: &SlotGuard, world: &str, h: &FileHandle) -> String {
        slot.state
            .as_ref()
            .and_then(|st| self.handle_ref(st, world, h).ok())
            .map(|oh| {
                let mut d = self.rules().display(&VPath::from_names(oh.names.clone()));
                if let Some((_, name)) = &oh.stream {
                    d.push(':');
                    d.push_str(name);
                }
                d
            })
            .unwrap_or_default()
    }

    /// Metadata of the file a handle refers to (its link count is 0 once every name is gone).
    pub async fn stat_handle(&self, actor: &Actor, h: &FileHandle) -> Result<Stat, VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        let mut rec = self.rec(OpKind::Stat, &self.handle_display(&slot, &world, h));
        let res = async {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            self.handle_ref(st, &world, h)?;
            self.handle_stat(st, &world, actor, h.id).await
        }
        .await;
        if let Ok(s) = &res {
            rec.size = Some(s.size);
        }
        self.finish(&world, actor, rec, &res);
        res
    }

    /// Reads up to `len` bytes at `offset` through a handle opened for reading.
    pub async fn read_at(
        &self,
        actor: &Actor,
        h: &FileHandle,
        offset: u64,
        len: u64,
    ) -> Result<Bytes, VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        let mut rec = self.rec(OpKind::Read, &self.handle_display(&slot, &world, h));
        rec.offset = Some(offset);
        rec.len = Some(len);
        let located = async {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let oh = self.handle_ref(st, &world, h)?.clone();
            if !oh.read {
                return Err(VfsError::PermissionDenied);
            }
            let (owned, base_id) = {
                let node = self.handle_view(st, &oh)?;
                match &oh.stream {
                    Some((key, _)) => {
                        let (_, data) = node
                            .streams(&self.base)
                            .get(key)
                            .ok_or(VfsError::NotFound)?;
                        (Some(data), None)
                    }
                    None => (
                        node.owned().map(|v| Bytes::copy_from_slice(v)),
                        node.base_content(),
                    ),
                }
            };
            let content = match (owned, base_id) {
                (Some(b), _) => Content::Ready(b),
                (None, Some(id)) => self.locate_base(st, &world, actor, id).await?,
                (None, None) => return Err(VfsError::Io),
            };
            if len > 0 {
                match oh.target {
                    HandleTarget::Shared(id) => {
                        if let Some(i) = st.inodes.get_mut(&id)
                            && self.atime_due(&i.meta)
                        {
                            i.meta.atime = self.now();
                            st.dirty = true;
                        }
                    }
                    HandleTarget::Base(id) => self.touch_base_handle(st, h.id, &oh.names, id),
                }
            }
            Ok(Located {
                content,
                base_id,
                path: self.rules().display(&VPath::from_names(oh.names.clone())),
            })
        }
        .await;
        self.after_op(&world, actor, slot, false).await;
        let res = match located {
            Ok(l) => self.deliver(&world, actor, l, offset, len).await,
            Err(e) => Err(e),
        };
        if let Ok(b) = &res {
            rec.size = Some(len64(b.len()));
        }
        self.finish(&world, actor, rec, &res);
        res
    }

    /// Writes `data` at `offset` (`None`, or a handle opened for append: at the end)
    /// through a handle opened for writing. Returns the size afterwards.
    pub async fn write_at(
        &self,
        actor: &Actor,
        h: &FileHandle,
        offset: Option<u64>,
        data: &[u8],
    ) -> Result<u64, VfsError> {
        let _pin = match data {
            [] => None,
            _ => self.prefetch(actor, CopySource::Handle(h)).await,
        };
        let (world, mut slot) = self.open_world(actor).await?;
        let mut rec = self.rec(OpKind::Write, &self.handle_display(&slot, &world, h));
        rec.offset = offset;
        rec.len = Some(len64(data.len()));
        let res = async {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let oh = self.handle_ref(st, &world, h)?.clone();
            let offset = if oh.append { None } else { offset };
            self.handle_edit(
                st,
                &world,
                actor,
                h.id,
                &oh,
                ContentEdit::WriteAt(offset, data),
            )
            .await
        }
        .await;
        if let Ok(s) = &res {
            rec.size = Some(*s);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Sets the length of the file (or stream) through a handle opened for writing.
    pub async fn set_len(&self, actor: &Actor, h: &FileHandle, size: u64) -> Result<u64, VfsError> {
        let _pin = match size {
            0 => None,
            _ => self.prefetch(actor, CopySource::Handle(h)).await,
        };
        let (world, mut slot) = self.open_world(actor).await?;
        let mut rec = self.rec(OpKind::Truncate, &self.handle_display(&slot, &world, h));
        rec.len = Some(size);
        let res = async {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let oh = self.handle_ref(st, &world, h)?.clone();
            if !oh.write && self.rules().flavor == Flavor::Unix {
                return Err(VfsError::InvalidArgument);
            }
            self.handle_edit(st, &world, actor, h.id, &oh, ContentEdit::SetLen(size))
                .await
        }
        .await;
        if let Ok(s) = &res {
            rec.size = Some(*s);
        }
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    async fn handle_edit(
        &self,
        st: &mut OverlayState,
        world: &str,
        actor: &Actor,
        hid: u64,
        oh: &OpenHandle,
        edit: ContentEdit<'_>,
    ) -> Result<u64, VfsError> {
        if !oh.write {
            return Err(VfsError::PermissionDenied);
        }
        let HandleTarget::Shared(id) = oh.target else {
            return Err(VfsError::PermissionDenied);
        };
        let size = match &oh.stream {
            None => {
                self.edit_main(st, world, actor, EditAt::Inode(id), edit)
                    .await?
            }
            Some((_, name)) => {
                self.edit_stream(st, world, actor, EditAt::Inode(id), name, edit, true)?
            }
        };
        if let Some(h) = st.handles.get_mut(&hid) {
            h.written = true;
        }
        Ok(size)
    }

    /// Closes a handle. When it wrote, the file is reported as an upload; a file whose last
    /// name is gone is dropped with its last handle. [`Vfs::end_session`] closes the handles
    /// a session left open.
    pub async fn close(&self, actor: &Actor, h: &FileHandle) -> Result<(), VfsError> {
        let (world, mut slot) = self.open_world(actor).await?;
        let rec = self.rec(OpKind::Close, &self.handle_display(&slot, &world, h));
        let res = (|| {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            self.handle_ref(st, &world, h)?;
            self.close_handle(st, &world, actor, h.id)
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Changes permission bits (follows symbolic links).
    pub async fn chmod(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        mode: Mode,
    ) -> Result<(), VfsError> {
        self.meta_op(OpKind::Chmod, actor, cwd, path, true, |vfs, actor, m| {
            vfs.check_owner(actor, m)?;
            m.mode = Mode(mode.0 & Mode::MASK);
            Ok(())
        })
        .await
    }

    /// Changes ownership. With `follow` false, a symbolic link itself is changed.
    pub async fn chown(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        own: Ownership,
        follow: bool,
    ) -> Result<(), VfsError> {
        self.meta_op(
            OpKind::Chown,
            actor,
            cwd,
            path,
            follow,
            move |vfs, actor, m| {
                if vfs.rules().flavor == Flavor::Unix
                    && let Some(c) = &actor.creds
                    && !c.is_root()
                {
                    if own.uid.is_some_and(|u| u != m.uid) || c.uid != m.uid {
                        return Err(VfsError::NotPermitted);
                    }
                    if own.gid.is_some_and(|g| !c.in_group(g)) {
                        return Err(VfsError::NotPermitted);
                    }
                }
                if let Some(u) = own.uid {
                    m.uid = u;
                }
                if let Some(g) = own.gid {
                    m.gid = g;
                }
                if own.owner.is_some() {
                    m.owner.clone_from(&own.owner);
                }
                if own.group.is_some() {
                    m.group.clone_from(&own.group);
                }
                Ok(())
            },
        )
        .await
    }

    /// Sets access, modification and creation times (owner or privileged only).
    pub async fn set_times(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        times: SetTimes,
        follow: bool,
    ) -> Result<(), VfsError> {
        self.meta_op(
            OpKind::SetTimes,
            actor,
            cwd,
            path,
            follow,
            move |vfs, actor, m| {
                vfs.check_owner(actor, m)?;
                if let Some(t) = times.atime {
                    m.atime = t;
                }
                if let Some(t) = times.mtime {
                    m.mtime = t;
                }
                if let Some(t) = times.btime {
                    m.btime = t;
                }
                Ok(())
            },
        )
        .await
    }

    /// Sets Windows attribute bits (the directory bit is managed by the filesystem).
    pub async fn set_attributes(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        attributes: u32,
    ) -> Result<(), VfsError> {
        self.meta_op(
            OpKind::SetAttributes,
            actor,
            cwd,
            path,
            true,
            move |_, _, m| {
                m.attributes.0 = attributes & !attr::DIRECTORY;
                Ok(())
            },
        )
        .await
    }

    /// The entry's opaque access-control data (`None` when none was ever stored).
    pub async fn security(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
    ) -> Result<Option<SecurityDescriptor>, VfsError> {
        let mut rec = self.rec(OpKind::GetSecurity, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            let r = self.resolve_any(st, actor, cwd, path, follow, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            Ok(r.meta.as_ref().and_then(|m| m.security.clone()))
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }

    /// Stores (or with `None` clears) the entry's opaque access-control data. Only the
    /// owner (or root) may on Unix; the data must be [`SecurityDescriptor::well_formed`]
    /// and within [`crate::Limits::max_security_len`].
    pub async fn set_security(
        &self,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        security: Option<SecurityDescriptor>,
        follow: bool,
    ) -> Result<(), VfsError> {
        if let Some(sd) = &security
            && (sd.data.len() > self.config.limits.max_security_len || !sd.well_formed())
        {
            let mut rec = self.rec(OpKind::SetSecurity, path);
            rec.len = Some(len64(sd.data.len()));
            let res = Err(VfsError::InvalidArgument);
            let world = self.world_key(actor);
            self.finish(&world, actor, rec, &res);
            return res;
        }
        self.meta_op(
            OpKind::SetSecurity,
            actor,
            cwd,
            path,
            follow,
            move |vfs, actor, m| {
                vfs.check_owner(actor, m)?;
                m.security = security;
                Ok(())
            },
        )
        .await
    }

    async fn meta_op<F>(
        &self,
        op: OpKind,
        actor: &Actor,
        cwd: &VPath,
        path: &str,
        follow: bool,
        f: F,
    ) -> Result<(), VfsError>
    where
        F: FnOnce(&Vfs, &Actor, &mut Metadata) -> Result<(), VfsError>,
    {
        let mut rec = self.rec(op, path);
        let (world, mut slot) = self.open_world(actor).await?;
        let res = (|| {
            self.writable()?;
            let st = slot.state.as_mut().ok_or(VfsError::Io)?;
            // A stream's metadata is its file's.
            let r = self.resolve_any(st, actor, cwd, path, follow, &mut rec.anomalies)?;
            rec.resolved = Some(r.stream_display());
            if !r.found {
                return Err(VfsError::NotFound);
            }
            let mut meta = r.meta.clone().ok_or(VfsError::Io)?;
            let held = |m: &Metadata| m.security.as_ref().map_or(0, |s| len64(s.data.len()));
            let before = held(&meta);
            f(self, actor, &mut meta)?;
            let after = held(&meta);
            if after > before
                && st
                    .security_bytes(None)
                    .saturating_sub(before)
                    .saturating_add(after)
                    > self.config.limits.max_security_bytes
            {
                return Err(self.config.quota.bytes_error.into());
            }
            if op == OpKind::SetSecurity {
                // A descriptor counts against whoever stored it last.
                let held_already = if meta.security_by.as_deref() == Some(actor.id.as_str()) {
                    before
                } else {
                    0
                };
                if after > held_already
                    && self.security_share().is_some_and(|share| {
                        st.security_bytes(Some(&actor.id))
                            .saturating_sub(held_already)
                            .saturating_add(after)
                            > share
                    })
                {
                    return Err(self.config.quota.bytes_error.into());
                }
                meta.security_by = meta.security.is_some().then(|| actor.id.clone());
            }
            self.check_nodes(st, st.copy_up_cost(&r.keys))?;
            meta.ctime = self.now();
            self.update_meta(st, &r.keys, |m| *m = meta)?;
            Ok(())
        })();
        self.finish(&world, actor, rec, &res);
        self.after_op(&world, actor, slot, false).await;
        res
    }
}

/// Content of a file as found under the world's lock.
enum Content {
    Ready(Bytes),
    /// A base blob still to be fetched.
    Blob {
        sha: Sha256,
        size: u64,
    },
}

/// What a read found under the world's lock.
struct Located {
    content: Content,
    /// Base file whose content this is, when unchanged (honeytoken reporting).
    base_id: Option<NodeId>,
    /// Display path for events.
    path: String,
}

/// A change to a file's content.
#[derive(Clone, Copy)]
enum ContentEdit<'a> {
    /// Write at an offset (`None`: at the end).
    WriteAt(Option<u64>, &'a [u8]),
    /// Truncate or extend.
    SetLen(u64),
    /// Replace everything.
    Replace(&'a [u8]),
}

impl ContentEdit<'_> {
    /// Whether this is a write of no bytes. Wherever it points, it changes nothing: it does
    /// not extend the content up to its offset either, as `write` of zero bytes does not.
    fn changes_nothing(self) -> bool {
        matches!(self, ContentEdit::WriteAt(_, data) if data.is_empty())
    }

    /// Whether the edit only takes away from content of which the overlay holds `owned`
    /// bytes: nothing new is stored.
    fn only_removes(self, owned: u64) -> bool {
        match self {
            ContentEdit::SetLen(n) => n <= owned,
            ContentEdit::Replace(data) => data.is_empty(),
            ContentEdit::WriteAt(..) => false,
        }
    }

    /// Length after the edit of content now `cur_len` long.
    fn new_len(self, cur_len: u64) -> Result<u64, VfsError> {
        Ok(match self {
            ContentEdit::Replace(d) => len64(d.len()),
            ContentEdit::SetLen(n) => n,
            // A file or stream made by an empty write is empty.
            ContentEdit::WriteAt(_, []) => cur_len,
            ContentEdit::WriteAt(off, d) => {
                let off = off.unwrap_or(cur_len);
                cur_len.max(
                    off.checked_add(len64(d.len()))
                        .ok_or(VfsError::FileTooLarge)?,
                )
            }
        })
    }

    /// Applies the edit to `v` (now `cur_len` long); `new_len` is [`Self::new_len`].
    fn apply(self, v: &mut Vec<u8>, cur_len: u64, new_len: usize) -> Result<(), VfsError> {
        match self {
            ContentEdit::Replace(d) => {
                v.clear();
                v.extend_from_slice(d);
            }
            ContentEdit::SetLen(_) => v.resize(new_len, 0),
            ContentEdit::WriteAt(_, []) => {}
            ContentEdit::WriteAt(off, d) => {
                let off = to_usize(off.unwrap_or(cur_len))?;
                let end = off.checked_add(d.len()).ok_or(VfsError::FileTooLarge)?;
                if v.len() < end {
                    v.resize(end, 0);
                }
                v.get_mut(off..end).ok_or(VfsError::Io)?.copy_from_slice(d);
            }
        }
        Ok(())
    }
}

/// Where a content change applies.
#[derive(Clone, Copy)]
enum EditAt<'r> {
    /// The file a path resolved to.
    Path(&'r Resolved),
    /// A shared inode (open handle).
    Inode(u64),
}

impl<'r> EditAt<'r> {
    fn target(self) -> FileTarget<'r> {
        match self {
            EditAt::Path(r) => FileTarget::Path(&r.keys),
            EditAt::Inode(id) => FileTarget::Inode(id),
        }
    }
}

/// Compile-time guard: the futures of the public async methods are `Send` (callers spawn
/// them). Never called; `cargo check` fails here if one stops being `Send`.
#[allow(dead_code, clippy::too_many_arguments)]
fn _assert_send_futures(
    vfs: &Vfs,
    actor: &Actor,
    cwd: &VPath,
    h: &FileHandle,
    create: CreateOptions,
    open: OpenOptions,
    rename: RenameOptions,
    own: Ownership,
    times: SetTimes,
    sd: Option<SecurityDescriptor>,
) {
    fn send<T: Send>(_: &T) {}
    send(&vfs.persist(actor));
    send(&vfs.persist_all());
    send(&vfs.evict(actor));
    send(&vfs.sweep_expired());
    send(&vfs.usage(actor));
    send(&vfs.check_invariants(actor));
    send(&vfs.snapshot(actor));
    send(&vfs.resolve_path(actor, cwd, "p", true));
    send(&vfs.chdir(actor, cwd, "p"));
    send(&vfs.stat(actor, cwd, "p", true));
    send(&vfs.list(actor, cwd, "p"));
    send(&vfs.read(actor, cwd, "p", 0, 1));
    send(&vfs.read_link(actor, cwd, "p"));
    send(&vfs.create(actor, cwd, "p", create));
    send(&vfs.write(actor, cwd, "p", 0, b"", true));
    send(&vfs.append(actor, cwd, "p", b"", true));
    send(&vfs.write_file(actor, cwd, "p", b""));
    send(&vfs.truncate(actor, cwd, "p", 0));
    send(&vfs.finish_write(actor, cwd, "p"));
    send(&vfs.flush_uploads(actor));
    send(&vfs.end_session(actor));
    send(&vfs.mkdir(actor, cwd, "p", None));
    send(&vfs.symlink(actor, cwd, "t", "p"));
    send(&vfs.unlink(actor, cwd, "p"));
    send(&vfs.rmdir(actor, cwd, "p"));
    send(&vfs.remove_all(actor, cwd, "p"));
    send(&vfs.rename(actor, cwd, "a", "b", rename));
    send(&vfs.link(actor, cwd, "a", "b"));
    send(&vfs.list_streams(actor, cwd, "p"));
    send(&vfs.open(actor, cwd, "p", open));
    send(&vfs.stat_handle(actor, h));
    send(&vfs.read_at(actor, h, 0, 1));
    send(&vfs.write_at(actor, h, None, b""));
    send(&vfs.set_len(actor, h, 0));
    send(&vfs.close(actor, h));
    send(&vfs.chmod(actor, cwd, "p", Mode(0)));
    send(&vfs.chown(actor, cwd, "p", own, true));
    send(&vfs.set_times(actor, cwd, "p", times, true));
    send(&vfs.set_attributes(actor, cwd, "p", 0));
    send(&vfs.security(actor, cwd, "p", true));
    send(&vfs.set_security(actor, cwd, "p", sd, true));
}
