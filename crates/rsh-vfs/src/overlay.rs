//! Copy-on-write overlay over the base tree, and its persistent snapshot form.
//!
//! An overlay directory records the entries that differ from the layer below it. Each
//! overlay directory names its own lower directory (`lower`), which is how deleted-and-
//! recreated directories stay opaque (`lower: None`) and how renamed base directories keep
//! their content (`lower` points at the original). A whiteout hides a lower entry.

use std::collections::{BTreeMap, HashMap, HashSet};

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
    pub(crate) fn add(&mut self, o: Usage) {
        self.bytes = self.bytes.saturating_add(o.bytes);
        self.files = self.files.saturating_add(o.files);
        self.nodes = self.nodes.saturating_add(o.nodes);
    }

    pub(crate) fn sub(&mut self, o: Usage) {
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

/// Who last changed content that is still to be reported as an upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Writer {
    /// Actor identifier.
    pub actor: String,
    /// Session of the change, when the actor named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// Early reports one pending upload can cause (see [`Authors::displaced`]).
const MAX_EARLY_REPORTS: usize = 16;

/// The writers of content that still owes an upload report.
#[derive(Clone, Debug, Default)]
pub(crate) struct Authors {
    /// The writer of the pending change.
    pub last: Option<Writer>,
    /// Actors whose version was already reported because another actor changed it. Each is
    /// reported that way once, so that alternating writers cannot have the content hashed
    /// at every write. Not stored.
    pub reported: Vec<String>,
}

impl Authors {
    pub(crate) fn of(writer: Writer) -> Self {
        Self {
            last: Some(writer),
            reported: Vec::new(),
        }
    }

    /// The writer whose version must be reported before `actor` changes the content.
    pub(crate) fn displaced(&self, actor: &str) -> Option<&Writer> {
        if self.reported.len() >= MAX_EARLY_REPORTS {
            return None;
        }
        self.last
            .as_ref()
            .filter(|w| w.actor != actor && !self.reported.contains(&w.actor))
    }

    /// Records a change by `writer`.
    pub(crate) fn changed_by(&mut self, writer: Writer) {
        let new = writer.actor.clone();
        if let Some(old) = self.last.replace(writer)
            && old.actor != new
            && self.reported.len() < MAX_EARLY_REPORTS
            && !self.reported.contains(&old.actor)
        {
            self.reported.push(old.actor);
        }
    }
}

/// One named alternate data stream owned by the overlay.
#[derive(Clone, Debug)]
pub(crate) struct OvStream {
    /// Name as written when the stream was created.
    pub name: String,
    pub data: Vec<u8>,
    /// Modified since last reported as an upload.
    pub upload_pending: bool,
    /// Who made the pending change.
    pub authors: Authors,
}

/// Named streams by comparison key.
pub(crate) type StreamMap = BTreeMap<String, OvStream>;

#[derive(Clone, Debug)]
pub(crate) struct OvFile {
    pub content: FileContent,
    /// Modified since last reported as an upload.
    pub upload_pending: bool,
    /// Who made the pending change to the main content.
    pub authors: Authors,
    /// Created by an actor (as opposed to a modified base file).
    pub created: bool,
    /// Digest under which the current content was saved to the blob store, if it was.
    pub stored_as: Option<Sha256>,
    /// Base file this one was copied up from: its named streams show through while
    /// `streams` is `None`.
    pub origin: Option<NodeId>,
    /// Named streams owned by the overlay; `None` shows the origin's base streams.
    pub streams: Option<StreamMap>,
}

impl OvFile {
    /// A new file created by an actor.
    pub(crate) fn created(content: Vec<u8>, writer: Writer) -> Self {
        Self {
            content: FileContent::Owned(content),
            upload_pending: true,
            authors: Authors::of(writer),
            created: true,
            stored_as: None,
            origin: None,
            streams: None,
        }
    }

    /// The unchanged form of base file `id` (whose content is that of `content_id`).
    pub(crate) fn of_base(content_id: NodeId) -> Self {
        Self {
            content: FileContent::Base(content_id),
            upload_pending: false,
            authors: Authors::default(),
            created: false,
            stored_as: None,
            origin: Some(content_id),
            streams: None,
        }
    }

    /// Space the file's own content and streams take.
    pub(crate) fn usage(&self) -> Usage {
        let mut u = Usage::default();
        if let FileContent::Owned(v) = &self.content {
            u.files = 1;
            u.bytes = len64(v.len());
        }
        u.add(streams_usage(&self.streams));
        u
    }

    /// Makes the named streams owned by the overlay (copying those of the origin).
    pub(crate) fn own_streams(&mut self, base: &BaseTree) -> &mut StreamMap {
        own_streams(&mut self.streams, base, self.origin)
    }
}

/// Space named streams take.
pub(crate) fn streams_usage(streams: &Option<StreamMap>) -> Usage {
    let mut u = Usage::default();
    for st in streams.iter().flat_map(|m| m.values()) {
        u.nodes = u.nodes.saturating_add(1);
        u.bytes = u.bytes.saturating_add(len64(st.data.len()));
    }
    u
}

/// Makes `streams` owned by the overlay, copying those of the base node below on first use.
fn own_streams<'a>(
    streams: &'a mut Option<StreamMap>,
    base: &BaseTree,
    origin: Option<NodeId>,
) -> &'a mut StreamMap {
    streams.get_or_insert_with(|| {
        let mut m = StreamMap::new();
        if let Some(b) = origin.and_then(|o| base.node(o).ok()) {
            for (k, (name, data)) in &b.streams {
                m.insert(
                    k.clone(),
                    OvStream {
                        name: name.clone(),
                        data: data.to_vec(),
                        upload_pending: false,
                        authors: Authors::default(),
                    },
                );
            }
        }
        m
    })
}

/// Content and metadata shared by several directory entries (hard links), or kept for open
/// handles after the last name is gone.
#[derive(Clone, Debug)]
pub(crate) struct SharedInode {
    pub meta: Metadata,
    pub file: OvFile,
    /// Directory entries naming the inode.
    pub nlink: u64,
    /// Open handles on the inode (not persisted).
    pub open: u64,
    /// Names of the last known path (upload reports after the last name is gone).
    pub names: Vec<String>,
    /// Base hard-link group this inode stands for, if any.
    pub group: Option<u32>,
    /// Actor charged for the content (shared mode with per-actor quotas).
    pub charge: Option<String>,
}

/// What an open handle refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandleTarget {
    /// A shared inode of the overlay.
    Shared(u64),
    /// An untouched base file opened for reading; its content is immutable.
    Base(NodeId),
}

/// One open handle.
#[derive(Clone, Debug)]
pub(crate) struct OpenHandle {
    pub target: HandleTarget,
    pub read: bool,
    pub write: bool,
    pub append: bool,
    /// Named stream (comparison key, name as written).
    pub stream: Option<(String, String)>,
    /// Names of the canonical path at open time (events, upload reports).
    pub names: Vec<String>,
    /// Content was changed through the handle since it was last reported.
    pub written: bool,
    /// Actor and session that opened the handle; the end of that session closes it.
    pub owner: Option<(String, String)>,
    /// Actor that opened the handle, with or without a session (its share of the handles).
    pub actor: String,
}

#[derive(Clone, Debug)]
pub(crate) struct OvDir {
    pub entries: BTreeMap<String, OvEntry>,
    pub lower: Option<NodeId>,
    /// Named streams of the directory; `None` shows those of `lower`.
    pub streams: Option<StreamMap>,
}

#[derive(Clone, Debug)]
pub(crate) enum OvKind {
    File(OvFile),
    Dir(OvDir),
    Symlink(String),
    /// A name of a shared inode (hard link, open file).
    Link(u64),
}

#[derive(Clone, Debug)]
pub(crate) struct OvNode {
    pub name: String,
    pub meta: Metadata,
    pub kind: OvKind,
    /// Actor charged for this entry (shared mode with per-actor quotas).
    pub charge: Option<String>,
}

impl OvNode {
    pub(crate) fn file_type(&self) -> FileType {
        match self.kind {
            OvKind::File(_) | OvKind::Link(_) => FileType::File,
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
    /// Shared inodes (hard links, open files), by identifier.
    pub inodes: BTreeMap<u64, SharedInode>,
    pub next_shared: u64,
    /// Base hard-link groups that have a shared inode.
    pub base_groups: BTreeMap<u32, u64>,
    /// Open handles (never persisted).
    pub handles: BTreeMap<u64, OpenHandle>,
    pub next_handle: u64,
    /// Distinguishes this state from a later one of the same world (handles of an expired
    /// or evicted world are refused).
    pub epoch: u64,
    /// Usage charged to each actor (shared mode).
    pub actor_usage: BTreeMap<String, Usage>,
}

/// Builds the overlay form of a base node without its descendants (they stay below).
pub(crate) fn ov_from_base(base: &BaseTree, id: NodeId) -> Result<OvNode, VfsError> {
    let b = base.node(id)?;
    let kind = match &b.kind {
        BaseKind::File(_) => OvKind::File(OvFile::of_base(b.content_of.unwrap_or(id))),
        BaseKind::Dir { .. } => OvKind::Dir(OvDir {
            entries: BTreeMap::new(),
            lower: Some(id),
            streams: None,
        }),
        BaseKind::Symlink(t) => OvKind::Symlink(t.clone()),
    };
    Ok(OvNode {
        name: b.name.clone(),
        meta: b.meta.clone(),
        kind,
        charge: None,
    })
}

/// What [`OverlayState::edit_file`] changes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FileTarget<'k> {
    /// The file named by these keys.
    Path(&'k [String]),
    /// A shared inode.
    Inode(u64),
}

/// The metadata a directory entry naming a shared inode keeps of its own: the inode's is
/// authoritative, so the access-control data is not copied.
pub(crate) fn link_meta(m: &Metadata) -> Metadata {
    let mut m = m.clone();
    m.security = None;
    m
}

/// The shared inode of base hard-link group `g`, created with every member named.
fn group_inode(
    base: &BaseTree,
    g: u32,
    inodes: &mut BTreeMap<u64, SharedInode>,
    base_groups: &mut BTreeMap<u32, u64>,
    next_shared: &mut u64,
) -> Result<u64, VfsError> {
    if let Some(id) = base_groups.get(&g) {
        return Ok(*id);
    }
    let (primary, members) = base.group(g).ok_or(VfsError::Io)?;
    let prim = base.node(primary)?;
    let id = *next_shared;
    *next_shared = next_shared.saturating_add(1);
    inodes.insert(
        id,
        SharedInode {
            meta: prim.meta.clone(),
            file: OvFile::of_base(primary),
            nlink: len64(members),
            open: 0,
            names: base.names_of(primary),
            group: Some(g),
            charge: None,
        },
    );
    base_groups.insert(g, id);
    Ok(id)
}

/// The overlay form of base entry `child` on copy-up. A member of a hard-link group, and a
/// file an open handle reads, become names of a shared inode (so that later changes reach
/// every name and handle).
fn copy_up(
    base: &BaseTree,
    child: NodeId,
    inodes: &mut BTreeMap<u64, SharedInode>,
    base_groups: &mut BTreeMap<u32, u64>,
    handles: &mut BTreeMap<u64, OpenHandle>,
    next_shared: &mut u64,
) -> Result<OvNode, VfsError> {
    let b = base.node(child)?;
    if let Some(g) = b.link_group {
        let id = group_inode(base, g, inodes, base_groups, next_shared)?;
        return Ok(OvNode {
            name: b.name.clone(),
            meta: link_meta(&b.meta),
            kind: OvKind::Link(id),
            charge: None,
        });
    }
    let pinned: Vec<u64> = handles
        .iter()
        .filter(|(_, h)| h.target == HandleTarget::Base(child))
        .map(|(k, _)| *k)
        .collect();
    if matches!(b.kind, BaseKind::File(_)) && !pinned.is_empty() {
        let id = *next_shared;
        *next_shared = next_shared.saturating_add(1);
        inodes.insert(
            id,
            SharedInode {
                meta: b.meta.clone(),
                file: OvFile::of_base(b.content_of.unwrap_or(child)),
                nlink: 1,
                open: len64(pinned.len()),
                names: base.names_of(child),
                group: None,
                charge: None,
            },
        );
        for h in pinned {
            if let Some(h) = handles.get_mut(&h) {
                h.target = HandleTarget::Shared(id);
            }
        }
        return Ok(OvNode {
            name: b.name.clone(),
            meta: link_meta(&b.meta),
            kind: OvKind::Link(id),
            charge: None,
        });
    }
    ov_from_base(base, child)
}

/// Usage of an entry and everything below it (shared inodes are counted on their own).
pub(crate) fn entry_usage(entry: &OvEntry) -> Usage {
    let mut u = Usage::default();
    let mut stack: Vec<&OvEntry> = vec![entry];
    while let Some(e) = stack.pop() {
        u.nodes = u.nodes.saturating_add(1);
        if let OvEntry::Node(n) = e {
            match &n.kind {
                OvKind::File(f) => u.add(f.usage()),
                OvKind::Dir(d) => {
                    u.add(streams_usage(&d.streams));
                    stack.extend(d.entries.values());
                }
                _ => {}
            }
        }
    }
    u
}

/// What a node is charged for: the entry itself and, for a file, its own content.
pub(crate) fn node_charge_usage(n: &OvNode) -> Usage {
    let mut u = Usage {
        nodes: 1,
        ..Usage::default()
    };
    match &n.kind {
        OvKind::File(f) => u.add(f.usage()),
        OvKind::Dir(d) => u.add(streams_usage(&d.streams)),
        _ => {}
    }
    u
}

/// Usage of an entry and everything below it, by charged actor.
pub(crate) fn entry_charges(entry: &OvEntry) -> Vec<(String, Usage)> {
    let mut out: Vec<(String, Usage)> = Vec::new();
    let mut stack: Vec<&OvEntry> = vec![entry];
    while let Some(e) = stack.pop() {
        let OvEntry::Node(n) = e else { continue };
        if let Some(a) = &n.charge {
            let u = node_charge_usage(n);
            match out.iter_mut().find(|(k, _)| k == a) {
                Some((_, acc)) => acc.add(u),
                None => out.push((a.clone(), u)),
            }
        }
        if let OvKind::Dir(d) = &n.kind {
            stack.extend(d.entries.values());
        }
    }
    out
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
            inodes: BTreeMap::new(),
            next_shared: 1,
            base_groups: BTreeMap::new(),
            handles: BTreeMap::new(),
            next_handle: 1,
            epoch: 0,
            actor_usage: BTreeMap::new(),
        })
    }

    pub(crate) fn take_shared(&mut self) -> u64 {
        let i = self.next_shared;
        self.next_shared = self.next_shared.saturating_add(1);
        i
    }

    /// Adds `u` to `who`'s account only. An actor with nothing charged has no account, so
    /// actors that only pass through cost no memory.
    pub(crate) fn actor_add(&mut self, who: Option<&str>, u: Usage) {
        if let Some(a) = who
            && u != Usage::default()
        {
            self.actor_usage.entry(a.to_owned()).or_default().add(u);
        }
    }

    /// Removes `u` from `who`'s account only.
    pub(crate) fn actor_sub(&mut self, who: Option<&str>, u: Usage) {
        if let Some(a) = who {
            let empty = match self.actor_usage.get_mut(a) {
                Some(acc) => {
                    acc.sub(u);
                    *acc == Usage::default()
                }
                None => false,
            };
            if empty {
                self.actor_usage.remove(a);
            }
        }
    }

    /// Adds `u` to the world's usage and to `who`'s.
    pub(crate) fn charge_add(&mut self, who: Option<&str>, u: Usage) {
        self.usage.add(u);
        self.actor_add(who, u);
    }

    /// Removes `u` from the world's usage and from `who`'s.
    pub(crate) fn charge_sub(&mut self, who: Option<&str>, u: Usage) {
        self.usage.sub(u);
        self.actor_sub(who, u);
    }

    /// Moves `u` of the actor accounts from `from` to `to` (the world total is unchanged).
    pub(crate) fn charge_move(&mut self, from: Option<&str>, to: Option<&str>, u: Usage) {
        if from == to {
            return;
        }
        self.actor_sub(from, u);
        self.actor_add(to, u);
    }

    /// The shared inode standing for base hard-link group `g`, created on first need with
    /// every member still named.
    pub(crate) fn materialize_group(&mut self, base: &BaseTree, g: u32) -> Result<u64, VfsError> {
        let before = self.base_groups.len();
        let id = group_inode(
            base,
            g,
            &mut self.inodes,
            &mut self.base_groups,
            &mut self.next_shared,
        )?;
        if self.base_groups.len() != before {
            self.dirty = true;
        }
        Ok(id)
    }

    /// Turns the file at `keys` into a shared inode (copying it up first) and returns the
    /// inode. A name of a shared inode returns that inode.
    pub(crate) fn make_shared(
        &mut self,
        base: &BaseTree,
        keys: &[String],
        names: &[String],
    ) -> Result<u64, VfsError> {
        match &self.node_mut(base, keys)?.kind {
            OvKind::Link(id) => return Ok(*id),
            OvKind::File(_) => {}
            OvKind::Dir(_) => return Err(VfsError::IsADirectory),
            OvKind::Symlink(_) => return Err(VfsError::InvalidArgument),
        }
        let id = self.take_shared();
        let node = self.node_mut(base, keys)?;
        let OvKind::File(file) = std::mem::replace(&mut node.kind, OvKind::Link(id)) else {
            return Err(VfsError::Io);
        };
        // The entry's charge covered the entry and its content; the content's share moves
        // to the inode under the same actor, so no account changes.
        let inode = SharedInode {
            meta: node.meta.clone(),
            file,
            nlink: 1,
            open: 0,
            names: names.to_vec(),
            group: None,
            charge: node.charge.clone(),
        };
        // The inode keeps the metadata; a name keeps only its short name.
        node.meta.security = None;
        self.inodes.insert(id, inode);
        self.dirty = true;
        Ok(id)
    }

    /// Applies `f` to a file's content and metadata (copying it up first), then charges the
    /// content to `who` and accounts the change in usage. `f` should check before it
    /// mutates; whatever it changed is accounted even when it fails.
    pub(crate) fn edit_file<T>(
        &mut self,
        base: &BaseTree,
        target: FileTarget<'_>,
        who: Option<&str>,
        f: impl FnOnce(&mut OvFile, &mut Metadata) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let id = match target {
            FileTarget::Inode(id) => Some(id),
            FileTarget::Path(keys) => match &self.node_mut(base, keys)?.kind {
                OvKind::Link(id) => Some(*id),
                OvKind::File(_) => None,
                _ => return Err(VfsError::IsADirectory),
            },
        };
        let (out, old_who, moved, before, after) = match (id, target) {
            (Some(id), _) => {
                let i = self.inodes.get_mut(&id).ok_or(VfsError::Io)?;
                let before = i.file.usage();
                let out = f(&mut i.file, &mut i.meta);
                let after = i.file.usage();
                let old = std::mem::replace(&mut i.charge, who.map(str::to_owned));
                (out, old, before, before, after)
            }
            (None, FileTarget::Path(keys)) => {
                let n = self.node_mut(base, keys)?;
                let OvKind::File(file) = &mut n.kind else {
                    return Err(VfsError::IsADirectory);
                };
                let before = file.usage();
                let out = f(file, &mut n.meta);
                let after = file.usage();
                let old = std::mem::replace(&mut n.charge, who.map(str::to_owned));
                let mut moved = before;
                moved.nodes = moved.nodes.saturating_add(1);
                (out, old, moved, before, after)
            }
            (None, FileTarget::Inode(_)) => return Err(VfsError::Io),
        };
        self.charge_move(old_who.as_deref(), who, moved);
        self.account_content(who, before, after);
        out
    }

    /// Applies `f` to the named streams of a file or directory (copying it up first), with
    /// the accounting of [`Self::edit_file`].
    pub(crate) fn edit_streams<T>(
        &mut self,
        base: &BaseTree,
        target: FileTarget<'_>,
        who: Option<&str>,
        f: impl FnOnce(&mut StreamMap, &mut Metadata) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        if let FileTarget::Path(keys) = target {
            let n = self.node_mut(base, keys)?;
            if let OvKind::Dir(d) = &mut n.kind {
                let before = streams_usage(&d.streams);
                let out = f(own_streams(&mut d.streams, base, d.lower), &mut n.meta);
                let after = streams_usage(&d.streams);
                let old = std::mem::replace(&mut n.charge, who.map(str::to_owned));
                let mut moved = before;
                moved.nodes = moved.nodes.saturating_add(1);
                self.charge_move(old.as_deref(), who, moved);
                self.account_content(who, before, after);
                return out;
            }
        }
        self.edit_file(base, target, who, |file, meta| {
            f(file.own_streams(base), meta)
        })
    }

    /// Drops a shared inode that no entry names and no handle holds, returning it.
    pub(crate) fn release_inode(&mut self, id: u64) -> Option<SharedInode> {
        let unused = self
            .inodes
            .get(&id)
            .is_some_and(|i| i.nlink == 0 && i.open == 0);
        if !unused {
            return None;
        }
        let inode = self.inodes.remove(&id)?;
        if let Some(g) = inode.group {
            self.base_groups.remove(&g);
        }
        self.charge_sub(inode.charge.as_deref(), inode.file.usage());
        self.dirty = true;
        Some(inode)
    }

    pub(crate) fn take_inode(&mut self) -> u64 {
        let i = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        i
    }

    /// Number of entries a copy-up of `keys` would add (upper bound for quota checks).
    /// Copies of the file contents above `limit` that the blob store has not been given.
    pub(crate) fn unstored_content(&self, limit: u64) -> Vec<Bytes> {
        let mut out = Vec::new();
        let mut take = |f: &OvFile| {
            if let FileContent::Owned(v) = &f.content
                && len64(v.len()) > limit
                && f.stored_as.is_none()
            {
                out.push(Bytes::copy_from_slice(v));
            }
        };
        collect_files(&self.root, &[], &mut |_, f| take(f));
        for inode in self.inodes.values() {
            take(&inode.file);
        }
        out
    }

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
                let node = copy_up(
                    base,
                    child,
                    &mut self.inodes,
                    &mut self.base_groups,
                    &mut self.handles,
                    &mut self.next_shared,
                )?;
                dir.entries.insert(key.clone(), OvEntry::Node(node));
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
            for (who, u) in entry_charges(r) {
                self.actor_sub(Some(&who), u);
            }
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
        let added_charges = entry_charges(&entry);
        let p = self.node_mut(base, parent)?;
        p.meta.mtime = now;
        p.meta.ctime = now;
        let OvKind::Dir(dir) = &mut p.kind else {
            return Err(VfsError::NotADirectory);
        };
        let replaced = dir.entries.insert(key, entry);
        if let Some(r) = &replaced {
            self.usage.sub(entry_usage(r));
            for (who, u) in entry_charges(r) {
                self.actor_sub(Some(&who), u);
            }
        }
        self.usage.add(added);
        for (who, u) in added_charges {
            self.actor_add(Some(&who), u);
        }
        self.dirty = true;
        Ok(replaced)
    }

    /// Bytes of access-control data the overlay holds.
    pub(crate) fn security_bytes(&self, by: Option<&str>) -> u64 {
        let size = |m: &Metadata| match (&m.security, by) {
            (Some(s), None) => len64(s.data.len()),
            (Some(s), Some(actor)) if m.security_by.as_deref() == Some(actor) => {
                len64(s.data.len())
            }
            _ => 0,
        };
        let mut total = 0u64;
        let mut stack: Vec<&OvNode> = vec![&self.root];
        while let Some(n) = stack.pop() {
            total = total.saturating_add(size(&n.meta));
            if let OvKind::Dir(d) = &n.kind {
                stack.extend(d.entries.values().filter_map(|e| match e {
                    OvEntry::Node(c) => Some(c),
                    OvEntry::Whiteout => None,
                }));
            }
        }
        for i in self.inodes.values() {
            total = total.saturating_add(size(&i.meta));
        }
        total
    }

    /// Recomputes usage from scratch (invariant checks, restore).
    pub(crate) fn recompute_usage(&self) -> Usage {
        let mut u = Usage::default();
        if let OvKind::Dir(d) = &self.root.kind {
            for e in d.entries.values() {
                u.add(entry_usage(e));
            }
        }
        for i in self.inodes.values() {
            u.add(i.file.usage());
        }
        u
    }

    /// Recomputes the per-actor usage from scratch (invariant checks, restore).
    pub(crate) fn recompute_actor_usage(&self) -> BTreeMap<String, Usage> {
        let mut out: BTreeMap<String, Usage> = BTreeMap::new();
        if let OvKind::Dir(d) = &self.root.kind {
            for e in d.entries.values() {
                for (who, u) in entry_charges(e) {
                    out.entry(who).or_default().add(u);
                }
            }
        }
        for i in self.inodes.values() {
            if let Some(who) = &i.charge {
                out.entry(who.clone()).or_default().add(i.file.usage());
            }
        }
        out.retain(|_, u| *u != Usage::default());
        out
    }

    /// Adjusts usage after a file's own content or streams changed from `before` to
    /// `after`, charged to `who`.
    pub(crate) fn account_content(&mut self, who: Option<&str>, before: Usage, after: Usage) {
        self.charge_sub(who, before);
        self.charge_add(who, after);
        self.dirty = true;
    }

    /// Number of entries naming each shared inode.
    pub(crate) fn link_refs(&self) -> BTreeMap<u64, u64> {
        let mut refs: BTreeMap<u64, u64> = BTreeMap::new();
        let mut stack: Vec<&OvNode> = vec![&self.root];
        while let Some(n) = stack.pop() {
            match &n.kind {
                OvKind::Dir(d) => {
                    for e in d.entries.values() {
                        if let OvEntry::Node(c) = e {
                            stack.push(c);
                        }
                    }
                }
                OvKind::Link(id) => {
                    let r = refs.entry(*id).or_default();
                    *r = r.saturating_add(1);
                }
                _ => {}
            }
        }
        refs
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
    /// Shared inodes named by [`SnapBody::Link`] entries (hard links).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inodes: Vec<SnapInode>,
    /// Next shared-inode identifier.
    #[serde(default)]
    pub next_shared: u64,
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
        /// Named streams owned by the overlay (`None`: those of the directory below).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        streams: Option<Vec<SnapStream>>,
        /// Actor charged for the entry (shared mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charge: Option<String>,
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
        /// Who made the pending change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        writer: Option<Writer>,
        /// The file did not exist in the base layer.
        created: bool,
        /// Key path of the base file it was copied up from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<Vec<String>>,
        /// Named streams owned by the overlay (`None`: those of the origin).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        streams: Option<Vec<SnapStream>>,
        /// Actor charged for the entry and its content (shared mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charge: Option<String>,
    },
    /// A symbolic link created or changed in the overlay.
    Symlink {
        /// Name as displayed.
        name: String,
        /// Its metadata.
        meta: Metadata,
        /// Target as written.
        target: String,
        /// Actor charged for the entry (shared mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charge: Option<String>,
    },
    /// A name of a shared inode (hard link).
    Link {
        /// Name as displayed.
        name: String,
        /// [`SnapInode::id`] of the inode.
        inode: u64,
        /// Short name of this name (Windows).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        short_name: Option<String>,
        /// Actor charged for the entry (shared mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        charge: Option<String>,
    },
}

/// Content, metadata and streams shared by hard links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapInode {
    /// Identifier the [`SnapBody::Link`] entries use.
    pub id: u64,
    /// Metadata of the file.
    pub meta: Metadata,
    /// Where its bytes are.
    pub content: SnapContent,
    /// An upload is still owed.
    pub upload_pending: bool,
    /// Who made the pending change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<Writer>,
    /// The file did not exist in the base layer.
    pub created: bool,
    /// Key path of the base file it was copied up from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Vec<String>>,
    /// Named streams owned by the overlay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<Vec<SnapStream>>,
    /// Link count.
    pub nlink: u64,
    /// Key path of a member of the base hard-link group the inode stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Vec<String>>,
    /// Actor charged for the content (shared mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charge: Option<String>,
}

/// A named alternate data stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapStream {
    /// Name as written.
    pub name: String,
    /// The bytes (base64 in JSON).
    #[serde(with = "b64")]
    pub data: Vec<u8>,
    /// An upload is still owed for the stream.
    #[serde(default)]
    pub upload_pending: bool,
    /// Who made the pending change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<Writer>,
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

fn snap_content(base: &BaseTree, f: &OvFile) -> SnapContent {
    match (&f.content, f.stored_as) {
        (FileContent::Base(id), _) => SnapContent::Base {
            keys: base.key_path(*id),
        },
        (FileContent::Owned(v), Some(sha)) => SnapContent::Blob {
            sha256: sha,
            size: len64(v.len()),
        },
        (FileContent::Owned(v), None) => SnapContent::Inline { data: v.clone() },
    }
}

fn snap_streams(streams: &Option<StreamMap>) -> Option<Vec<SnapStream>> {
    streams.as_ref().map(|m| {
        m.values()
            .map(|s| SnapStream {
                name: s.name.clone(),
                data: s.data.clone(),
                upload_pending: s.upload_pending,
                writer: s.authors.last.clone(),
            })
            .collect()
    })
}

/// Saves owned content above `limit` to the blob store (once per content). What `stored`
/// names is already there.
async fn externalise(
    f: &mut OvFile,
    limit: u64,
    blobs: &dyn BlobStore,
    stored: &HashSet<Sha256>,
) -> Result<(), String> {
    if let FileContent::Owned(v) = &f.content
        && len64(v.len()) > limit
        && f.stored_as.is_none()
    {
        let known = (!stored.is_empty())
            .then(|| Sha256::digest(v))
            .filter(|sha| stored.contains(sha));
        let sha = match known {
            Some(sha) => sha,
            None => blobs
                .put(Bytes::copy_from_slice(v))
                .await
                .map_err(|e| e.to_string())?,
        };
        f.stored_as = Some(sha);
    }
    Ok(())
}

/// Builds a snapshot. Files above `externalise_over` are put into `blobs` (once per content).
pub(crate) async fn snapshot(
    st: &mut OverlayState,
    base: &BaseTree,
    fs_id: &str,
    world: &str,
    externalise_over: Option<u64>,
    blobs: &dyn BlobStore,
    stored: &HashSet<Sha256>,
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
            if let Ok(OvNode {
                kind: OvKind::File(f),
                ..
            }) = st.node_mut(base, &path)
            {
                externalise(f, limit, blobs, stored).await?;
            }
        }
        for inode in st.inodes.values_mut() {
            externalise(&mut inode.file, limit, blobs, stored).await?;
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
                            streams: snap_streams(&od.streams),
                            charge: n.charge.clone(),
                        }
                    }
                    OvKind::File(f) => SnapBody::File {
                        name: n.name.clone(),
                        meta: n.meta.clone(),
                        content: snap_content(base, f),
                        upload_pending: f.upload_pending,
                        writer: f.authors.last.clone(),
                        created: f.created,
                        origin: f.origin.map(|o| base.key_path(o)),
                        streams: snap_streams(&f.streams),
                        charge: n.charge.clone(),
                    },
                    OvKind::Symlink(t) => SnapBody::Symlink {
                        name: n.name.clone(),
                        meta: n.meta.clone(),
                        target: t.clone(),
                        charge: n.charge.clone(),
                    },
                    OvKind::Link(id) => SnapBody::Link {
                        name: n.name.clone(),
                        inode: *id,
                        short_name: n.meta.short_name.clone(),
                        charge: n.charge.clone(),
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
    // Inodes only an open handle still holds vanish with the handles, as on a restart.
    let inodes = st
        .inodes
        .iter()
        .filter(|(_, i)| i.nlink > 0)
        .map(|(id, i)| SnapInode {
            id: *id,
            meta: i.meta.clone(),
            content: snap_content(base, &i.file),
            upload_pending: i.file.upload_pending,
            writer: i.file.authors.last.clone(),
            created: i.file.created,
            origin: i.file.origin.map(|o| base.key_path(o)),
            streams: snap_streams(&i.file.streams),
            nlink: i.nlink,
            group: i
                .group
                .and_then(|g| base.group(g))
                .map(|(primary, _)| base.key_path(primary)),
            charge: i.charge.clone(),
        })
        .collect();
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
        inodes,
        next_shared: st.next_shared,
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
            OvKind::Symlink(_) | OvKind::Link(_) => {}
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

/// Entries a partial restore dropped, and why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Dropped {
    /// Entries (and cached generated files) left out.
    pub count: u64,
    /// The first distinct reasons, at most [`MAX_DROP_REASONS`].
    pub reasons: Vec<String>,
}

/// Distinct reasons a partial restore reports.
pub(crate) const MAX_DROP_REASONS: usize = 16;

impl Dropped {
    fn add(&mut self, reason: String) {
        self.count = self.count.saturating_add(1);
        if self.reasons.len() < MAX_DROP_REASONS && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }
}

/// Checks a stored name against its key and the rules.
fn check_name(base: &BaseTree, name: &str, key: &str) -> Result<(), String> {
    let rules = base.rules();
    let stored = rules
        .validate_name(name)
        .map_err(|err| format!("{name:?}: {err}"))?;
    if stored != name || rules.fold(name) != key {
        return Err(format!("name {name:?} does not match key"));
    }
    Ok(())
}

/// Content of a restored file: the content, the digest it is stored under, bytes added.
async fn restore_content(
    content: &SnapContent,
    base: &BaseTree,
    blobs: &dyn BlobStore,
    within: &(dyn Fn(u64) -> Result<u64, String> + Sync),
) -> Result<(FileContent, Option<Sha256>, u64), String> {
    Ok(match content {
        SnapContent::Base { keys } => {
            let id = base.lookup_keys(keys).ok_or("base file missing")?;
            if !matches!(base.node(id).map(|n| &n.kind), Ok(BaseKind::File(_))) {
                return Err("base content is not a file".into());
            }
            (FileContent::Base(id), None, 0)
        }
        SnapContent::Inline { data } => {
            let added = within(len64(data.len()))?;
            (FileContent::Owned(data.clone()), None, added)
        }
        SnapContent::Blob { sha256, size } => {
            let added = within(*size)?;
            let data = blobs
                .get(sha256)
                .await
                .map_err(|err| err.to_string())?
                .ok_or("blob missing")?;
            if Sha256::digest(&data) != *sha256 || len64(data.len()) != *size {
                return Err("blob corrupt".into());
            }
            (FileContent::Owned(data.to_vec()), Some(*sha256), added)
        }
    })
}

/// Origin and streams of a restored file, and the stream bytes added.
fn restore_streams(
    base: &BaseTree,
    origin: &Option<Vec<String>>,
    streams: &Option<Vec<SnapStream>>,
    within: &(dyn Fn(u64) -> Result<u64, String> + Sync),
) -> Result<(Option<NodeId>, Option<StreamMap>, u64), String> {
    let origin = match origin {
        None => None,
        Some(keys) => {
            let id = base.lookup_keys(keys).ok_or("origin missing from base")?;
            if !matches!(base.node(id).map(|n| &n.kind), Ok(BaseKind::File(_))) {
                return Err("origin is not a file".into());
            }
            Some(id)
        }
    };
    let mut added = 0u64;
    let streams = match streams {
        None => None,
        Some(list) => {
            let rules = base.rules();
            let mut m = StreamMap::new();
            for s in list {
                if s.name.is_empty()
                    || s.name
                        .chars()
                        .any(|c| matches!(c, '\0' | '/' | '\\' | ':') || (c as u32) < 0x20)
                    || rules.len_units(&s.name) > rules.max_component_len
                {
                    return Err(format!("invalid stream name {:?}", s.name));
                }
                added = added.saturating_add(len64(s.data.len()));
                within(added)?;
                let key = rules.fold(&s.name);
                if m.contains_key(&key) {
                    return Err("duplicate stream".into());
                }
                m.insert(
                    key,
                    OvStream {
                        name: s.name.clone(),
                        data: s.data.clone(),
                        upload_pending: s.upload_pending,
                        authors: Authors {
                            last: s.writer.clone(),
                            reported: Vec::new(),
                        },
                    },
                );
            }
            Some(m)
        }
    };
    Ok((origin, streams, added))
}

/// One snapshot entry turned into an overlay entry: the entry, whether it is a directory,
/// and the content bytes it adds.
async fn restore_entry(
    e: &SnapEntry,
    base: &BaseTree,
    blobs: &dyn BlobStore,
    bytes: u64,
    limits: &RestoreLimits,
    inodes: &BTreeMap<u64, SharedInode>,
) -> Result<(OvEntry, bool, u64), String> {
    let max_bytes = limits.max_bytes;
    let within = move |add: u64| -> Result<u64, String> {
        if bytes.saturating_add(add) > max_bytes {
            return Err("snapshot exceeds the byte quota".into());
        }
        Ok(add)
    };
    Ok(match &e.body {
        SnapBody::Whiteout => (OvEntry::Whiteout, false, 0),
        SnapBody::Dir {
            name,
            meta,
            lower,
            streams,
            charge,
        } => {
            check_name(base, name, &e.key)?;
            let (_, streams, stream_bytes) = restore_streams(base, &None, streams, &within)?;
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
                        streams,
                    }),
                    charge: charge.clone(),
                }),
                true,
                stream_bytes,
            )
        }
        SnapBody::File {
            name,
            meta,
            content,
            upload_pending,
            writer,
            created,
            origin,
            streams,
            charge,
        } => {
            check_name(base, name, &e.key)?;
            let (content, stored_as, added) =
                restore_content(content, base, blobs, &within).await?;
            let after_content = move |add: u64| within(added.saturating_add(add)).map(|_| add);
            let (origin, streams, stream_bytes) =
                restore_streams(base, origin, streams, &after_content)?;
            (
                OvEntry::Node(OvNode {
                    name: name.clone(),
                    meta: meta.clone(),
                    kind: OvKind::File(OvFile {
                        content,
                        upload_pending: *upload_pending,
                        authors: Authors {
                            last: writer.clone(),
                            reported: Vec::new(),
                        },
                        created: *created,
                        stored_as,
                        origin,
                        streams,
                    }),
                    charge: charge.clone(),
                }),
                false,
                added.saturating_add(stream_bytes),
            )
        }
        SnapBody::Symlink {
            name,
            meta,
            target,
            charge,
        } => {
            check_name(base, name, &e.key)?;
            if target.is_empty() || target.contains('\0') {
                return Err("invalid symlink target".into());
            }
            (
                OvEntry::Node(OvNode {
                    name: name.clone(),
                    meta: meta.clone(),
                    kind: OvKind::Symlink(target.clone()),
                    charge: charge.clone(),
                }),
                false,
                0,
            )
        }
        SnapBody::Link {
            name,
            inode,
            short_name,
            charge,
        } => {
            check_name(base, name, &e.key)?;
            let i = inodes.get(inode).ok_or("link to a missing inode")?;
            let mut meta = link_meta(&i.meta);
            meta.short_name.clone_from(short_name);
            (
                OvEntry::Node(OvNode {
                    name: name.clone(),
                    meta,
                    kind: OvKind::Link(*inode),
                    charge: charge.clone(),
                }),
                false,
                0,
            )
        }
    })
}

/// One snapshot inode, with the bytes it adds.
async fn restore_inode(
    si: &SnapInode,
    base: &BaseTree,
    blobs: &dyn BlobStore,
    bytes: u64,
    limits: &RestoreLimits,
) -> Result<(SharedInode, u64), String> {
    let max_bytes = limits.max_bytes;
    let within = move |add: u64| -> Result<u64, String> {
        if bytes.saturating_add(add) > max_bytes {
            return Err("snapshot exceeds the byte quota".into());
        }
        Ok(add)
    };
    let (content, stored_as, added) = restore_content(&si.content, base, blobs, &within).await?;
    let after_content = move |add: u64| within(added.saturating_add(add)).map(|_| add);
    let (origin, streams, stream_bytes) =
        restore_streams(base, &si.origin, &si.streams, &after_content)?;
    let group = match &si.group {
        None => None,
        Some(keys) => {
            let id = base
                .lookup_keys(keys)
                .ok_or("link group missing from base")?;
            Some(
                base.node(id)
                    .ok()
                    .and_then(|n| n.link_group)
                    .ok_or("not a member of a link group")?,
            )
        }
    };
    if si.nlink > limits.max_nodes.saturating_add(u64::from(u32::MAX)) {
        return Err("implausible link count".into());
    }
    Ok((
        SharedInode {
            meta: si.meta.clone(),
            file: OvFile {
                content,
                upload_pending: si.upload_pending,
                authors: Authors {
                    last: si.writer.clone(),
                    reported: Vec::new(),
                },
                created: si.created,
                stored_as,
                origin,
                streams,
            },
            nlink: si.nlink,
            open: 0,
            names: Vec::new(),
            group,
            charge: si.charge.clone(),
        },
        added.saturating_add(stream_bytes),
    ))
}

/// Inserts a restored entry without copy-up: the parent must already be an overlay
/// directory.
fn insert_restored(
    st: &mut OverlayState,
    parent_path: &[String],
    key: &str,
    entry: OvEntry,
) -> Result<(), String> {
    let mut cur = &mut st.root;
    for k in parent_path {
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
    if d.entries.contains_key(key) {
        return Err("duplicate entry".into());
    }
    d.entries.insert(key.to_owned(), entry);
    Ok(())
}

/// Rebuilds an overlay from a snapshot, validating it against the base tree and limits.
/// With `partial`, an entry that fails validation is left out (with everything below it)
/// and reported in the returned [`Dropped`]; otherwise the first failure refuses the whole
/// snapshot. A wrong version is always fatal.
pub(crate) async fn restore(
    snap: &OverlaySnapshot,
    base: &BaseTree,
    blobs: &dyn BlobStore,
    limits: &RestoreLimits,
    partial: bool,
) -> Result<(OverlayState, Dropped), String> {
    if snap.version != SNAPSHOT_VERSION {
        return Err(format!("unsupported snapshot version {}", snap.version));
    }
    let mut dropped = Dropped::default();
    let mut fail = |reason: String| -> Result<(), String> {
        if partial {
            dropped.add(reason);
            Ok(())
        } else {
            Err(reason)
        }
    };
    let mut entries: &[SnapEntry] = &snap.entries;
    if len64(entries.len()) > limits.max_nodes {
        let keep = usize::try_from(limits.max_nodes).unwrap_or(usize::MAX);
        let excess = entries.len().saturating_sub(keep);
        for _ in 0..excess {
            fail("snapshot exceeds the node quota".into())?;
        }
        entries = entries.get(..keep).unwrap_or_default();
    }
    let mut st = OverlayState::new(base, snap.created).map_err(|e| e.to_string())?;
    st.root.meta = snap.root_meta.clone();
    st.last_activity = snap.last_activity;
    st.next_inode = snap.next_inode;
    let mut bytes = 0u64;
    // Shared inodes first: link entries refer to them.
    let mut inode_list: &[SnapInode] = &snap.inodes;
    if len64(inode_list.len()) > limits.max_nodes {
        let keep = usize::try_from(limits.max_nodes).unwrap_or(usize::MAX);
        for _ in 0..inode_list.len().saturating_sub(keep) {
            fail("snapshot exceeds the node quota".into())?;
        }
        inode_list = inode_list.get(..keep).unwrap_or_default();
    }
    let mut max_id = 0u64;
    for si in inode_list {
        let r = if st.inodes.contains_key(&si.id) {
            Err("duplicate inode".to_owned())
        } else {
            restore_inode(si, base, blobs, bytes, limits).await
        };
        match r {
            Ok((inode, added)) => {
                if let Some(g) = inode.group {
                    if st.base_groups.contains_key(&g) {
                        fail("two inodes for one link group".into())?;
                        continue;
                    }
                    st.base_groups.insert(g, si.id);
                }
                bytes = bytes.saturating_add(added);
                max_id = max_id.max(si.id);
                st.inodes.insert(si.id, inode);
            }
            Err(reason) => fail(reason)?,
        }
    }
    st.next_shared = snap.next_shared.max(max_id.saturating_add(1)).max(1);
    // Key path of each entry that is a restored directory (None otherwise).
    let mut dir_paths: Vec<Option<Vec<String>>> = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let parent_path: Result<Vec<String>, String> = match e.parent {
            None => Ok(Vec::new()),
            Some(p) if p as usize >= i => Err("entry precedes its parent".into()),
            Some(p) => dir_paths
                .get(p as usize)
                .cloned()
                .flatten()
                .ok_or_else(|| "parent is not a directory".to_owned()),
        };
        let r = match parent_path {
            Ok(pp) if pp.len() >= limits.max_depth => Err("snapshot deeper than max_depth".into()),
            Ok(pp) => match restore_entry(e, base, blobs, bytes, limits, &st.inodes).await {
                Ok((entry, is_dir, added)) => {
                    insert_restored(&mut st, &pp, &e.key, entry).map(|()| (pp, is_dir, added))
                }
                Err(reason) => Err(reason),
            },
            Err(reason) => Err(reason),
        };
        match r {
            Ok((mut pp, is_dir, added)) => {
                bytes = bytes.saturating_add(added);
                dir_paths.push(if is_dir {
                    pp.push(e.key.clone());
                    Some(pp)
                } else {
                    None
                });
            }
            Err(reason) => {
                fail(reason)?;
                dir_paths.push(None);
            }
        }
    }
    // Link counts follow the entries actually restored; an inode nothing names is gone.
    let refs = st.link_refs();
    let mut unused = Vec::new();
    for (id, inode) in st.inodes.iter_mut() {
        let named = refs.get(id).copied().unwrap_or(0);
        inode.nlink = match inode.group.and_then(|g| base.group(g)) {
            Some((_, members)) => inode
                .nlink
                .clamp(named, named.saturating_add(len64(members))),
            None => named,
        };
        if inode.nlink == 0 {
            unused.push(*id);
        }
    }
    for id in unused {
        if let Some(i) = st.inodes.remove(&id)
            && let Some(g) = i.group
        {
            st.base_groups.remove(&g);
        }
        fail("inode named by no entry".into())?;
    }
    let mut gen_bytes = 0u64;
    for g in &snap.generated {
        let checked = match base.lookup_keys(&g.keys) {
            None => Err("generated file missing from base".to_owned()),
            Some(id)
                if !matches!(
                    base.node(id).map(|n| &n.kind),
                    Ok(BaseKind::File(BaseContent::Generated { .. }))
                ) =>
            {
                Err("cached content for a non-generated file".to_owned())
            }
            Some(_)
                if gen_bytes.saturating_add(len64(g.data.len())) > limits.max_generated_bytes =>
            {
                Err("generated cache exceeds its limit".to_owned())
            }
            Some(id) => Ok(id),
        };
        match checked {
            Ok(id) => {
                gen_bytes = gen_bytes.saturating_add(len64(g.data.len()));
                st.generated.insert(id, Bytes::from(g.data.clone()));
            }
            Err(reason) => fail(reason)?,
        }
    }
    st.generated_bytes = gen_bytes;
    st.usage = st.recompute_usage();
    st.actor_usage = st.recompute_actor_usage();
    st.dirty = dropped.count > 0;
    Ok((st, dropped))
}
