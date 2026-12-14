//! Copy-on-write overlay over the base tree, and its persistent snapshot form.
//!
//! An overlay directory records the entries that differ from the layer below it. Each
//! overlay directory names its own lower directory (`lower`), which is how deleted-and-
//! recreated directories stay opaque (`lower: None`) and how renamed base directories keep
//! their content (`lower` points at the original). A whiteout hides a lower entry.

use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::base::{BaseContent, BaseKind, BaseTree, NodeId, ROOT};
use crate::error::VfsError;
use crate::meta::{FileType, Metadata};
use crate::store::{BlobStore, Sha256};
use crate::timestamp::Timestamp;

/// Space an overlay uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Bytes of content owned by the overlay.
    pub bytes: u64,
    /// Files with owned content.
    pub files: u64,
    /// Overlay entries of any kind, the root excluded.
    pub nodes: u64,
}

impl Usage {
    fn add(&mut self, o: Usage) {
        self.bytes = self.bytes.saturating_add(o.bytes);
        self.files = self.files.saturating_add(o.files);
        self.nodes = self.nodes.saturating_add(o.nodes);
    }

    fn sub(&mut self, o: Usage) {
        self.bytes = self.bytes.saturating_sub(o.bytes);
        self.files = self.files.saturating_sub(o.files);
        self.nodes = self.nodes.saturating_sub(o.nodes);
    }
}

#[derive(Clone, Debug)]
pub(crate) enum FileContent {
    /// Unchanged content of a base file.
    Base(NodeId),
    Owned(Vec<u8>),
}

#[derive(Clone, Debug)]
pub(crate) struct OvFile {
    pub content: FileContent,
    /// Modified since last reported as an upload.
    pub upload_pending: bool,
    /// Created by an actor (as opposed to a modified base file).
    pub created: bool,
    /// Digest under which the current content was saved to the blob store, if it was.
    pub stored_as: Option<Sha256>,
}

#[derive(Clone, Debug)]
pub(crate) struct OvDir {
    pub entries: BTreeMap<String, OvEntry>,
    pub lower: Option<NodeId>,
}

#[derive(Clone, Debug)]
pub(crate) enum OvKind {
    File(OvFile),
    Dir(OvDir),
    Symlink(String),
}

#[derive(Clone, Debug)]
pub(crate) struct OvNode {
    pub name: String,
    pub meta: Metadata,
    pub kind: OvKind,
}

impl OvNode {
    pub(crate) fn file_type(&self) -> FileType {
        match self.kind {
            OvKind::File(_) => FileType::File,
            OvKind::Dir(_) => FileType::Dir,
            OvKind::Symlink(_) => FileType::Symlink,
        }
    }
}

// Whiteouts are rare next to nodes; boxing every node would cost an allocation and an
// indirection on each lookup to save memory on the few whiteouts.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub(crate) enum OvEntry {
    Whiteout,
    Node(OvNode),
}

/// One overlay ("world").
#[derive(Clone, Debug)]
pub(crate) struct OverlayState {
    pub root: OvNode,
    pub created: Timestamp,
    pub last_activity: Timestamp,
    pub next_inode: u64,
    pub usage: Usage,
    pub generated: HashMap<NodeId, Bytes>,
    pub generated_bytes: u64,
    /// Changed since the last save.
    pub dirty: bool,
    pub last_persist: Option<Timestamp>,
}

/// Builds the overlay form of a base node without its descendants (they stay below).
pub(crate) fn ov_from_base(base: &BaseTree, id: NodeId) -> Result<OvNode, VfsError> {
    let b = base.node(id)?;
    let kind = match &b.kind {
        BaseKind::File(_) => OvKind::File(OvFile {
            content: FileContent::Base(id),
            upload_pending: false,
            created: false,
            stored_as: None,
        }),
        BaseKind::Dir { .. } => OvKind::Dir(OvDir {
            entries: BTreeMap::new(),
            lower: Some(id),
        }),
        BaseKind::Symlink(t) => OvKind::Symlink(t.clone()),
    };
    Ok(OvNode {
        name: b.name.clone(),
        meta: b.meta.clone(),
        kind,
    })
}

/// Usage of an entry and everything below it.
pub(crate) fn entry_usage(entry: &OvEntry) -> Usage {
    let mut u = Usage::default();
    let mut stack: Vec<&OvEntry> = vec![entry];
    while let Some(e) = stack.pop() {
        u.nodes = u.nodes.saturating_add(1);
        if let OvEntry::Node(n) = e {
            match &n.kind {
                OvKind::File(OvFile {
                    content: FileContent::Owned(v),
                    ..
                }) => {
                    u.files = u.files.saturating_add(1);
                    u.bytes = u.bytes.saturating_add(len64(v.len()));
                }
                OvKind::Dir(d) => stack.extend(d.entries.values()),
                _ => {}
            }
        }
    }
    u
}

/// Height of an overlay subtree (1 for a leaf). Base directories below count as height 1:
/// their depth is checked against the rules when the base tree is built.
pub(crate) fn node_height(node: &OvNode, base: &BaseTree) -> usize {
    let mut max = 0usize;
    let mut stack: Vec<(&OvNode, usize)> = vec![(node, 1)];
    while let Some((n, h)) = stack.pop() {
        let mut h_here = h;
        if let OvKind::Dir(d) = &n.kind {
            if let Some(lower) = d.lower {
                h_here = h.saturating_add(base_height(base, lower).saturating_sub(1));
            }
            for e in d.entries.values() {
                if let OvEntry::Node(c) = e {
                    stack.push((c, h.saturating_add(1)));
                }
            }
        }
        max = max.max(h_here);
    }
    max
}

fn base_height(base: &BaseTree, id: NodeId) -> usize {
    let mut max = 0usize;
    let mut stack = vec![(id, 1usize)];
    while let Some((n, h)) = stack.pop() {
        max = max.max(h);
        if let Some(children) = base.children(n) {
            for c in children.values() {
                stack.push((*c, h.saturating_add(1)));
            }
        }
    }
    max
}

pub(crate) fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl OverlayState {
    pub(crate) fn new(base: &BaseTree, now: Timestamp) -> Result<Self, VfsError> {
        Ok(Self {
            root: ov_from_base(base, ROOT)?,
            created: now,
            last_activity: now,
            next_inode: base.max_inode().saturating_add(1),
            usage: Usage::default(),
            generated: HashMap::new(),
            generated_bytes: 0,
            dirty: false,
            last_persist: None,
        })
    }

    pub(crate) fn take_inode(&mut self) -> u64 {
        let i = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        i
    }

    /// Number of entries a copy-up of `keys` would add (upper bound for quota checks).
    pub(crate) fn copy_up_cost(&self, keys: &[String]) -> u64 {
        let mut cur = &self.root;
        for (i, k) in keys.iter().enumerate() {
            let OvKind::Dir(d) = &cur.kind else {
                return len64(keys.len());
            };
            match d.entries.get(k) {
                Some(OvEntry::Node(n)) => cur = n,
                _ => return len64(keys.len().saturating_sub(i)),
            }
        }
        0
    }

    /// The overlay node at `keys`, copying up every ancestor and the node itself.
    pub(crate) fn node_mut(
        &mut self,
        base: &BaseTree,
        keys: &[String],
    ) -> Result<&mut OvNode, VfsError> {
        let mut cur: &mut OvNode = &mut self.root;
        let usage = &mut self.usage;
        for key in keys {
            let OvKind::Dir(dir) = &mut cur.kind else {
                return Err(VfsError::NotADirectory);
            };
            if !dir.entries.contains_key(key) {
                let lower = dir.lower.ok_or(VfsError::NotFound)?;
                let child = base.child(lower, key).ok_or(VfsError::NotFound)?;
                dir.entries
                    .insert(key.clone(), OvEntry::Node(ov_from_base(base, child)?));
                usage.nodes = usage.nodes.saturating_add(1);
            }
            cur = match dir.entries.get_mut(key) {
                Some(OvEntry::Node(n)) => n,
                _ => return Err(VfsError::NotFound),
            };
        }
        Ok(cur)
    }

    /// Removes the entry `key` from the directory at `parent`, leaving a whiteout when the
    /// lower directory has that key. Returns the removed overlay entry, if there was one.
    pub(crate) fn remove_child(
        &mut self,
        base: &BaseTree,
        parent: &[String],
        key: &str,
        now: Timestamp,
    ) -> Result<Option<OvEntry>, VfsError> {
        let p = self.node_mut(base, parent)?;
        p.meta.mtime = now;
        p.meta.ctime = now;
        let OvKind::Dir(dir) = &mut p.kind else {
            return Err(VfsError::NotADirectory);
        };
        let lower_has = dir.lower.and_then(|l| base.child(l, key)).is_some();
        let removed = dir.entries.remove(key);
        if lower_has {
            dir.entries.insert(key.to_owned(), OvEntry::Whiteout);
        }
        if let Some(r) = &removed {
            self.usage.sub(entry_usage(r));
        }
        if lower_has {
            self.usage.nodes = self.usage.nodes.saturating_add(1);
        }
        self.dirty = true;
        Ok(removed)
    }

    /// Takes the node at `parent/key` out of the tree (copying it up first if it is a base
    /// node), for a rename.
    pub(crate) fn take_child(
        &mut self,
        base: &BaseTree,
        parent: &[String],
        key: &str,
        now: Timestamp,
    ) -> Result<OvNode, VfsError> {
        let mut path = parent.to_vec();
        path.push(key.to_owned());
        // Copy up so that the overlay entry carries the node.
        self.node_mut(base, &path)?;
        match self.remove_child(base, parent, key, now)? {
            Some(OvEntry::Node(n)) => Ok(n),
            _ => Err(VfsError::NotFound),
        }
    }

    /// Inserts `node` as `parent/key`, replacing whatever overlay entry was there. Returns the
    /// replaced entry.
    pub(crate) fn insert_child(
        &mut self,
        base: &BaseTree,
        parent: &[String],
        key: String,
        node: OvNode,
        now: Timestamp,
    ) -> Result<Option<OvEntry>, VfsError> {
        let entry = OvEntry::Node(node);
        let added = entry_usage(&entry);
        let p = self.node_mut(base, parent)?;
        p.meta.mtime = now;
        p.meta.ctime = now;
        let OvKind::Dir(dir) = &mut p.kind else {
            return Err(VfsError::NotADirectory);
        };
        let replaced = dir.entries.insert(key, entry);
        if let Some(r) = &replaced {
            self.usage.sub(entry_usage(r));
        }
        self.usage.add(added);
        self.dirty = true;
        Ok(replaced)
    }

    /// Recomputes usage from scratch (invariant checks).
    pub(crate) fn recompute_usage(&self) -> Usage {
        let mut u = Usage::default();
        if let OvKind::Dir(d) = &self.root.kind {
            for e in d.entries.values() {
                u.add(entry_usage(e));
            }
        }
        u
    }

    /// Adjusts usage after a file's owned content changed size or became owned.
    pub(crate) fn account_file_change(&mut self, old: Option<u64>, new_len: u64) {
        match old {
            Some(o) => {
                self.usage.bytes = self.usage.bytes.saturating_sub(o).saturating_add(new_len);
            }
            None => {
                self.usage.bytes = self.usage.bytes.saturating_add(new_len);
                self.usage.files = self.usage.files.saturating_add(1);
            }
        }
        self.dirty = true;
    }
}

// ---------------------------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------------------------

/// Version of the snapshot format.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Serialisable form of an overlay. Flat (entries in pre-order with a parent index), so that
/// deep trees do not hit recursion limits of decoders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlaySnapshot {
    /// [`SNAPSHOT_VERSION`] of the writer; other versions are refused on restore.
    pub version: u32,
    /// Filesystem the overlay belongs to; must match on restore.
    pub fs_id: String,
    /// World key (actor or shared world).
    pub world: String,
    /// When the overlay was created (for `max_age_secs`).
    pub created: Timestamp,
    /// Last operation on the overlay (for `idle_secs`).
    pub last_activity: Timestamp,
    /// Next inode number given to a new entry.
    pub next_inode: u64,
    /// Metadata of the root directory.
    pub root_meta: Metadata,
    /// Overlay entries in pre-order.
    pub entries: Vec<SnapEntry>,
    /// Generated content cached for this world, so secrets stay stable across restarts.
    pub generated: Vec<SnapGenerated>,
}

/// One overlay entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapEntry {
    /// Index of the parent directory entry; `None` for children of the root.
    pub parent: Option<u32>,
    /// Comparison key within the parent.
    pub key: String,
    /// What the entry is.
    pub body: SnapBody,
}

/// Kind and content of an entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapBody {
    /// Deletion marker hiding a base entry.
    Whiteout,
    /// A directory present in the overlay.
    Dir {
        /// Name as displayed.
        name: String,
        /// Its metadata.
        meta: Metadata,
        /// Key path of the base directory below, `None` when opaque.
        lower: Option<Vec<String>>,
    },
    /// A file created or modified in the overlay.
    File {
        /// Name as displayed.
        name: String,
        /// Its metadata.
        meta: Metadata,
        /// Where its bytes are.
        content: SnapContent,
        /// An [`crate::VfsEventKind::Upload`] is still owed for this file.
        upload_pending: bool,
        /// The file did not exist in the base layer.
        created: bool,
    },
    /// A symbolic link created or changed in the overlay.
    Symlink {
        /// Name as displayed.
        name: String,
        /// Its metadata.
        meta: Metadata,
        /// Target as written.
        target: String,
    },
}

/// Where a snapshot file's content is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SnapContent {
    /// Unchanged base content, by key path.
    Base {
        /// Key path of the base file.
        keys: Vec<String>,
    },
    /// Embedded bytes (base64 in JSON).
    Inline {
        /// The content.
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    /// Bytes saved to the [`crate::BlobStore`] (files over `externalise_over`).
    Blob {
        /// Digest of the content.
        sha256: Sha256,
        /// Size of the content.
        size: u64,
    },
}

/// Cached generated content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapGenerated {
    /// Key path of the generated base file.
    pub keys: Vec<String>,
    /// The content as generated.
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

mod b64 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// Builds a snapshot. Files above `externalise_over` are put into `blobs` (once per content).
pub(crate) async fn snapshot(
    st: &mut OverlayState,
    base: &BaseTree,
    fs_id: &str,
    world: &str,
    externalise_over: Option<u64>,
    blobs: &dyn BlobStore,
) -> Result<OverlaySnapshot, String> {
    // Externalise first (needs mutable access to remember what was stored).
    if let Some(limit) = externalise_over {
        let mut pending: Vec<Vec<String>> = Vec::new();
        collect_files(&st.root, &[], &mut |path, f| {
            if let FileContent::Owned(v) = &f.content
                && len64(v.len()) > limit
                && f.stored_as.is_none()
            {
                pending.push(path.to_vec());
            }
        });
        for path in pending {
            let data = match st.node_mut(base, &path).map(|n| &n.kind) {
                Ok(OvKind::File(OvFile {
                    content: FileContent::Owned(v),
                    ..
                })) => Bytes::copy_from_slice(v),
                _ => continue,
            };
            let sha = blobs.put(data).await.map_err(|e| e.to_string())?;
            if let Ok(OvNode {
                kind: OvKind::File(f),
                ..
            }) = st.node_mut(base, &path)
            {
                f.stored_as = Some(sha);
            }
        }
    }
    let mut entries = Vec::new();
    // (overlay dir node, parent index)
    let mut stack: Vec<(&OvNode, Option<u32>)> = vec![(&st.root, None)];
    while let Some((dir_node, parent_idx)) = stack.pop() {
        let OvKind::Dir(d) = &dir_node.kind else {
            continue;
        };
        for (key, e) in &d.entries {
            let idx = u32::try_from(entries.len()).map_err(|_| "too many entries".to_owned())?;
            let body = match e {
                OvEntry::Whiteout => SnapBody::Whiteout,
                OvEntry::Node(n) => match &n.kind {
                    OvKind::Dir(od) => {
                        stack.push((n, Some(idx)));
                        SnapBody::Dir {
                            name: n.name.clone(),
                            meta: n.meta.clone(),
                            lower: od.lower.map(|l| base.key_path(l)),
                        }
                    }
                    OvKind::File(f) => SnapBody::File {
                        name: n.name.clone(),
                        meta: n.meta.clone(),
                        content: match (&f.content, f.stored_as) {
                            (FileContent::Base(id), _) => SnapContent::Base {
                                keys: base.key_path(*id),
                            },
                            (FileContent::Owned(v), Some(sha)) => SnapContent::Blob {
                                sha256: sha,
                                size: len64(v.len()),
                            },
                            (FileContent::Owned(v), None) => {
                                SnapContent::Inline { data: v.clone() }
                            }
                        },
                        upload_pending: f.upload_pending,
                        created: f.created,
                    },
                    OvKind::Symlink(t) => SnapBody::Symlink {
                        name: n.name.clone(),
                        meta: n.meta.clone(),
                        target: t.clone(),
                    },
                },
            };
            entries.push(SnapEntry {
                parent: parent_idx,
                key: key.clone(),
                body,
            });
        }
    }
    let mut generated: Vec<SnapGenerated> = st
        .generated
        .iter()
        .map(|(id, data)| SnapGenerated {
            keys: base.key_path(*id),
            data: data.to_vec(),
        })
        .collect();
    generated.sort_by(|a, b| a.keys.cmp(&b.keys));
    Ok(OverlaySnapshot {
        version: SNAPSHOT_VERSION,
        fs_id: fs_id.to_owned(),
        world: world.to_owned(),
        created: st.created,
        last_activity: st.last_activity,
        next_inode: st.next_inode,
        root_meta: st.root.meta.clone(),
        entries,
        generated,
    })
}

fn collect_files(node: &OvNode, path: &[String], f: &mut dyn FnMut(&[String], &OvFile)) {
    // Iterative to bound stack use regardless of depth.
    let mut stack: Vec<(&OvNode, Vec<String>)> = vec![(node, path.to_vec())];
    while let Some((n, p)) = stack.pop() {
        match &n.kind {
            OvKind::File(file) => f(&p, file),
            OvKind::Dir(d) => {
                for (k, e) in &d.entries {
                    if let OvEntry::Node(c) = e {
                        let mut cp = p.clone();
                        cp.push(k.clone());
                        stack.push((c, cp));
                    }
                }
            }
            OvKind::Symlink(_) => {}
        }
    }
}

/// Limits a restore must respect.
pub(crate) struct RestoreLimits {
    pub max_nodes: u64,
    pub max_bytes: u64,
    pub max_depth: usize,
    pub max_generated_bytes: u64,
}

/// Rebuilds an overlay from a snapshot, validating it against the base tree and limits.
pub(crate) async fn restore(
    snap: &OverlaySnapshot,
    base: &BaseTree,
    blobs: &dyn BlobStore,
    limits: &RestoreLimits,
) -> Result<OverlayState, String> {
    if snap.version != SNAPSHOT_VERSION {
        return Err(format!("unsupported snapshot version {}", snap.version));
    }
    if len64(snap.entries.len()) > limits.max_nodes {
        return Err("snapshot exceeds the node quota".into());
    }
    let rules = base.rules();
    let mut st = OverlayState::new(base, snap.created).map_err(|e| e.to_string())?;
    st.root.meta = snap.root_meta.clone();
    st.last_activity = snap.last_activity;
    st.next_inode = snap.next_inode;
    // Key path of each entry that is a directory (None for non-directories).
    let mut dir_paths: Vec<Option<Vec<String>>> = Vec::with_capacity(snap.entries.len());
    let mut bytes = 0u64;
    for (i, e) in snap.entries.iter().enumerate() {
        let parent_path: Vec<String> = match e.parent {
            None => Vec::new(),
            Some(p) => {
                if p as usize >= i {
                    return Err("entry precedes its parent".into());
                }
                dir_paths
                    .get(p as usize)
                    .cloned()
                    .flatten()
                    .ok_or("parent is not a directory")?
            }
        };
        if parent_path.len() >= limits.max_depth {
            return Err("snapshot deeper than max_depth".into());
        }
        let check_name = |name: &str| -> Result<(), String> {
            let stored = rules
                .validate_name(name)
                .map_err(|e| format!("{name:?}: {e}"))?;
            if stored != name || rules.fold(name) != e.key {
                return Err(format!("name {name:?} does not match key"));
            }
            Ok(())
        };
        let (entry, is_dir) = match &e.body {
            SnapBody::Whiteout => (OvEntry::Whiteout, false),
            SnapBody::Dir { name, meta, lower } => {
                check_name(name)?;
                let lower = match lower {
                    None => None,
                    Some(keys) => {
                        let id = base
                            .lookup_keys(keys)
                            .ok_or("lower directory missing from base")?;
                        if !matches!(base.node(id).map(|n| &n.kind), Ok(BaseKind::Dir { .. })) {
                            return Err("lower is not a directory".into());
                        }
                        Some(id)
                    }
                };
                (
                    OvEntry::Node(OvNode {
                        name: name.clone(),
                        meta: meta.clone(),
                        kind: OvKind::Dir(OvDir {
                            entries: BTreeMap::new(),
                            lower,
                        }),
                    }),
                    true,
                )
            }
            SnapBody::File {
                name,
                meta,
                content,
                upload_pending,
                created,
            } => {
                check_name(name)?;
                let (content, stored_as) = match content {
                    SnapContent::Base { keys } => {
                        let id = base.lookup_keys(keys).ok_or("base file missing")?;
                        if !matches!(base.node(id).map(|n| &n.kind), Ok(BaseKind::File(_))) {
                            return Err("base content is not a file".into());
                        }
                        (FileContent::Base(id), None)
                    }
                    SnapContent::Inline { data } => {
                        bytes = bytes.saturating_add(len64(data.len()));
                        if bytes > limits.max_bytes {
                            return Err("snapshot exceeds the byte quota".into());
                        }
                        (FileContent::Owned(data.clone()), None)
                    }
                    SnapContent::Blob { sha256, size } => {
                        bytes = bytes.saturating_add(*size);
                        if bytes > limits.max_bytes {
                            return Err("snapshot exceeds the byte quota".into());
                        }
                        let data = blobs
                            .get(sha256)
                            .await
                            .map_err(|e| e.to_string())?
                            .ok_or("blob missing")?;
                        if Sha256::digest(&data) != *sha256 || len64(data.len()) != *size {
                            return Err("blob corrupt".into());
                        }
                        (FileContent::Owned(data.to_vec()), Some(*sha256))
                    }
                };
                (
                    OvEntry::Node(OvNode {
                        name: name.clone(),
                        meta: meta.clone(),
                        kind: OvKind::File(OvFile {
                            content,
                            upload_pending: *upload_pending,
                            created: *created,
                            stored_as,
                        }),
                    }),
                    false,
                )
            }
            SnapBody::Symlink { name, meta, target } => {
                check_name(name)?;
                if target.is_empty() || target.contains('\0') {
                    return Err("invalid symlink target".into());
                }
                (
                    OvEntry::Node(OvNode {
                        name: name.clone(),
                        meta: meta.clone(),
                        kind: OvKind::Symlink(target.clone()),
                    }),
                    false,
                )
            }
        };
        // Insert without copy-up: the parent must already be an overlay directory.
        let mut cur = &mut st.root;
        for k in &parent_path {
            let OvKind::Dir(d) = &mut cur.kind else {
                return Err("parent is not a directory".into());
            };
            cur = match d.entries.get_mut(k) {
                Some(OvEntry::Node(n)) => n,
                _ => return Err("parent missing".into()),
            };
        }
        let OvKind::Dir(d) = &mut cur.kind else {
            return Err("parent is not a directory".into());
        };
        if d.entries.insert(e.key.clone(), entry).is_some() {
            return Err("duplicate entry".into());
        }
        dir_paths.push(if is_dir {
            let mut p = parent_path;
            p.push(e.key.clone());
            Some(p)
        } else {
            None
        });
    }
    let mut gen_bytes = 0u64;
    for g in &snap.generated {
        let id = base
            .lookup_keys(&g.keys)
            .ok_or("generated file missing from base")?;
        if !matches!(
            base.node(id).map(|n| &n.kind),
            Ok(BaseKind::File(BaseContent::Generated { .. }))
        ) {
            return Err("cached content for a non-generated file".into());
        }
        gen_bytes = gen_bytes.saturating_add(len64(g.data.len()));
        if gen_bytes > limits.max_generated_bytes {
            return Err("generated cache exceeds its limit".into());
        }
        st.generated.insert(id, Bytes::from(g.data.clone()));
    }
    st.generated_bytes = gen_bytes;
    st.usage = st.recompute_usage();
    st.dirty = false;
    Ok(st)
}
