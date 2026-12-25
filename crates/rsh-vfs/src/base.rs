//! The immutable base layer, built once from a [`Manifest`] and shared by every overlay.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::Engine as _;
use bytes::Bytes;

use crate::error::VfsError;
use crate::manifest::{
    ContentSpec, Defaults, EntrySpec, EntryType, HoneytokenSpec, Manifest, ManifestError,
    StreamSpec,
};
use crate::meta::{FileType, Metadata, SecurityDescriptor};
use crate::path::{Anchor, Comp, PathRules};
use crate::store::{BlobStore, Sha256};

/// Index of a node in the base arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct NodeId(pub u32);

pub(crate) const ROOT: NodeId = NodeId(0);

#[derive(Clone, Debug)]
pub(crate) enum BaseContent {
    Inline(Bytes),
    Blob {
        sha: Sha256,
        size: u64,
    },
    Generated {
        provider: String,
        params: serde_json::Value,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum BaseKind {
    File(BaseContent),
    Dir {
        children: BTreeMap<String, NodeId>,
        size: u64,
    },
    Symlink(String),
}

/// Largest access-control data a manifest entry may carry (the size of the largest Windows
/// security descriptor).
const MAX_MANIFEST_SECURITY_LEN: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct BaseNode {
    pub name: String,
    pub parent: NodeId,
    pub meta: Metadata,
    pub kind: BaseKind,
    pub honeytoken: Option<HoneytokenSpec>,
    /// Hard-link group the file belongs to.
    pub link_group: Option<u32>,
    /// For a hard link other than the group's first member: the member whose content (and
    /// generated-content cache) it shares.
    pub content_of: Option<NodeId>,
    /// Named streams: comparison key → (name as written, bytes).
    pub streams: BTreeMap<String, (String, Bytes)>,
}

impl BaseNode {
    pub(crate) fn file_type(&self) -> FileType {
        match self.kind {
            BaseKind::File(_) => FileType::File,
            BaseKind::Dir { .. } => FileType::Dir,
            BaseKind::Symlink(_) => FileType::Symlink,
        }
    }
}

/// A problem found by [`BaseTree::verify_blobs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobProblem {
    /// The blob store has no blob with the manifest digest.
    Missing,
    /// The stored bytes do not hash to the manifest digest.
    DigestMismatch,
    /// The stored blob has a different size from the one the manifest declares.
    SizeMismatch {
        /// Size declared by the manifest.
        manifest: u64,
        /// Size of the stored blob.
        actual: u64,
    },
    /// The blob store failed; the message comes from the store.
    StoreFailure(String),
}

/// The immutable base tree.
#[derive(Clone, Debug)]
pub struct BaseTree {
    rules: PathRules,
    nodes: Vec<BaseNode>,
    max_inode: u64,
    /// Hard-link groups: members in manifest order (the first holds the content).
    groups: Vec<Vec<NodeId>>,
}

struct Builder {
    rules: PathRules,
    defaults: Defaults,
    nodes: Vec<BaseNode>,
    explicit: Vec<bool>,
    next_inode: u64,
    groups: Vec<Vec<NodeId>>,
}

impl BaseTree {
    /// Builds the tree. Fails on syntax the rules reject, duplicates (including names that
    /// collide case-insensitively), or inconsistent entries.
    pub fn from_manifest(manifest: Manifest) -> Result<Self, ManifestError> {
        let Manifest {
            rules,
            defaults,
            entries,
        } = manifest;
        validate_rules(&rules)?;
        let root_meta = Metadata {
            mode: defaults.dir_mode,
            uid: defaults.uid,
            gid: defaults.gid,
            owner: defaults.owner.clone(),
            group: defaults.group.clone(),
            attributes: defaults.dir_attributes,
            atime: defaults.mtime,
            mtime: defaults.mtime,
            ctime: defaults.mtime,
            btime: defaults.mtime,
            inode: defaults.first_inode,
            short_name: None,
            security: None,
            security_by: None,
        };
        let mut b = Builder {
            next_inode: defaults.first_inode.saturating_add(1),
            nodes: vec![BaseNode {
                name: String::new(),
                parent: ROOT,
                meta: root_meta,
                kind: BaseKind::Dir {
                    children: BTreeMap::new(),
                    size: defaults.dir_size,
                },
                honeytoken: None,
                link_group: None,
                content_of: None,
                streams: BTreeMap::new(),
            }],
            explicit: vec![false],
            rules,
            defaults,
            groups: Vec::new(),
        };
        if b.rules.has_drives() {
            let drives: Vec<char> = b.rules.drives.clone();
            for d in drives {
                let name = d.to_ascii_uppercase().to_string();
                if b.child(ROOT, &name).is_none() {
                    b.add_implicit_dir(ROOT, name)?;
                }
            }
        }
        for entry in &entries {
            b.add_entry(entry)?;
        }
        b.assign_short_names()?;
        let max_inode = b.nodes.iter().map(|n| n.meta.inode).max().unwrap_or(0);
        Ok(BaseTree {
            rules: b.rules,
            nodes: b.nodes,
            max_inode,
            groups: b.groups,
        })
    }

    /// The first member of hard-link group `g` and the number of members.
    pub(crate) fn group(&self, g: u32) -> Option<(NodeId, usize)> {
        let members = self.groups.get(g as usize)?;
        Some((*members.first()?, members.len()))
    }

    /// Display names from the root to `id`.
    pub(crate) fn names_of(&self, id: NodeId) -> Vec<String> {
        let mut names = Vec::new();
        let mut cur = id;
        for _ in 0..self.nodes.len() {
            if cur == ROOT {
                break;
            }
            let Some(node) = self.nodes.get(cur.0 as usize) else {
                break;
            };
            names.push(node.name.clone());
            cur = node.parent;
        }
        names.reverse();
        names
    }

    /// Path rules of this tree.
    pub fn rules(&self) -> &PathRules {
        &self.rules
    }

    /// Number of nodes, root included.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Names of the content providers the manifest refers to.
    pub fn referenced_providers(&self) -> BTreeSet<String> {
        self.nodes
            .iter()
            .filter_map(|n| match &n.kind {
                BaseKind::File(BaseContent::Generated { provider, .. }) => Some(provider.clone()),
                _ => None,
            })
            .collect()
    }

    /// Whether any file of the tree takes its content from the blob store.
    pub(crate) fn has_blobs(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| matches!(n.kind, BaseKind::File(BaseContent::Blob { .. })))
    }

    /// Checks that every blob the manifest refers to is present, intact and of the declared
    /// size. Returns the problems found, keyed by path.
    pub async fn verify_blobs(&self, store: &dyn BlobStore) -> Vec<(String, BlobProblem)> {
        let mut problems = Vec::new();
        for (i, node) in self.nodes.iter().enumerate() {
            let BaseKind::File(BaseContent::Blob { sha, size }) = &node.kind else {
                continue;
            };
            let path = self.display_path(NodeId(u32::try_from(i).unwrap_or(u32::MAX)));
            match store.get(sha).await {
                Ok(None) => problems.push((path, BlobProblem::Missing)),
                Ok(Some(bytes)) => {
                    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    if Sha256::digest(&bytes) != *sha {
                        problems.push((path, BlobProblem::DigestMismatch));
                    } else if actual != *size {
                        problems.push((
                            path,
                            BlobProblem::SizeMismatch {
                                manifest: *size,
                                actual,
                            },
                        ));
                    }
                }
                Err(e) => problems.push((path, BlobProblem::StoreFailure(e.to_string()))),
            }
        }
        problems
    }

    pub(crate) fn max_inode(&self) -> u64 {
        self.max_inode
    }

    pub(crate) fn node(&self, id: NodeId) -> Result<&BaseNode, VfsError> {
        self.nodes.get(id.0 as usize).ok_or(VfsError::Io)
    }

    pub(crate) fn child(&self, dir: NodeId, key: &str) -> Option<NodeId> {
        match &self.nodes.get(dir.0 as usize)?.kind {
            BaseKind::Dir { children, .. } => children.get(key).copied(),
            _ => None,
        }
    }

    pub(crate) fn children(&self, dir: NodeId) -> Option<&BTreeMap<String, NodeId>> {
        match &self.nodes.get(dir.0 as usize)?.kind {
            BaseKind::Dir { children, .. } => Some(children),
            _ => None,
        }
    }

    /// Comparison keys from the root to `id`.
    pub(crate) fn key_path(&self, id: NodeId) -> Vec<String> {
        let mut keys = Vec::new();
        let mut cur = id;
        // The parent chain is acyclic by construction; the bound guards against corruption.
        for _ in 0..self.nodes.len() {
            if cur == ROOT {
                break;
            }
            let Some(node) = self.nodes.get(cur.0 as usize) else {
                break;
            };
            keys.push(self.rules.fold(&node.name));
            cur = node.parent;
        }
        keys.reverse();
        keys
    }

    pub(crate) fn lookup_keys(&self, keys: &[String]) -> Option<NodeId> {
        let mut cur = ROOT;
        for k in keys {
            cur = self.child(cur, k)?;
        }
        Some(cur)
    }

    fn display_path(&self, id: NodeId) -> String {
        let mut names = Vec::new();
        let mut cur = id;
        for _ in 0..self.nodes.len() {
            if cur == ROOT {
                break;
            }
            let Some(node) = self.nodes.get(cur.0 as usize) else {
                break;
            };
            names.push(node.name.clone());
            cur = node.parent;
        }
        names.reverse();
        self.rules.display(&crate::path::VPath::from_names(names))
    }
}

fn validate_rules(r: &PathRules) -> Result<(), ManifestError> {
    let err = |s: &str| Err(ManifestError::Rules(s.to_owned()));
    if r.max_component_len == 0 || r.max_path_len == 0 {
        return err("length limits must be positive");
    }
    if r.max_depth == 0 {
        return err("max_depth must be positive");
    }
    if r.block_size == 0 {
        return err("block_size must be positive");
    }
    if r.drives.iter().any(|d| !d.is_ascii_alphabetic()) {
        return err("drives must be ASCII letters");
    }
    if r.flavor == crate::path::Flavor::Unix
        && (!r.drives.is_empty()
            || r.short_names
            || !r.reserved_names.is_empty()
            || r.alternate_streams)
    {
        return err("drives, short names, reserved names and streams are Windows-only");
    }
    Ok(())
}

impl Builder {
    fn child(&self, dir: NodeId, key: &str) -> Option<NodeId> {
        match &self.nodes.get(dir.0 as usize)?.kind {
            BaseKind::Dir { children, .. } => children.get(key).copied(),
            _ => None,
        }
    }

    fn push(
        &mut self,
        parent: NodeId,
        node: BaseNode,
        explicit: bool,
    ) -> Result<NodeId, ManifestError> {
        let id = NodeId(
            u32::try_from(self.nodes.len())
                .map_err(|_| ManifestError::Rules("too many entries".into()))?,
        );
        let key = self.rules.fold(&node.name);
        self.nodes.push(node);
        self.explicit.push(explicit);
        match self.nodes.get_mut(parent.0 as usize).map(|p| &mut p.kind) {
            Some(BaseKind::Dir { children, .. }) => {
                children.insert(key, id);
                Ok(id)
            }
            _ => Err(ManifestError::Rules(
                "internal: parent is not a directory".into(),
            )),
        }
    }

    fn take_inode(&mut self) -> u64 {
        let i = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        i
    }

    fn dir_meta(&mut self) -> Metadata {
        let d = &self.defaults;
        let mut m = Metadata {
            mode: d.dir_mode,
            uid: d.uid,
            gid: d.gid,
            owner: d.owner.clone(),
            group: d.group.clone(),
            attributes: d.dir_attributes,
            atime: d.mtime,
            mtime: d.mtime,
            ctime: d.mtime,
            btime: d.mtime,
            inode: 0,
            short_name: None,
            security: None,
            security_by: None,
        };
        m.inode = self.take_inode();
        m
    }

    fn add_implicit_dir(&mut self, parent: NodeId, name: String) -> Result<NodeId, ManifestError> {
        let meta = self.dir_meta();
        let size = self.defaults.dir_size;
        self.push(
            parent,
            BaseNode {
                name,
                parent,
                meta,
                kind: BaseKind::Dir {
                    children: BTreeMap::new(),
                    size,
                },
                honeytoken: None,
                link_group: None,
                content_of: None,
                streams: BTreeMap::new(),
            },
            false,
        )
    }

    /// Named streams of a manifest entry.
    fn streams_of(
        &self,
        e: &EntrySpec,
    ) -> Result<BTreeMap<String, (String, Bytes)>, ManifestError> {
        let entry_err = |reason: String| ManifestError::Entry {
            path: e.path.clone(),
            reason,
        };
        let mut out = BTreeMap::new();
        if e.streams.is_empty() {
            return Ok(out);
        }
        if !self.rules.alternate_streams
            || !matches!(e.entry_type, EntryType::File | EntryType::Dir)
        {
            return Err(entry_err(
                "streams need a file or directory and rules with alternate_streams".into(),
            ));
        }
        for StreamSpec { name, content } in &e.streams {
            if name.is_empty()
                || name
                    .chars()
                    .any(|c| matches!(c, '\0' | '/' | '\\' | ':') || (c as u32) < 0x20)
                || self.rules.len_units(name) > self.rules.max_component_len
            {
                return Err(entry_err(format!("invalid stream name {name:?}")));
            }
            let data = match content {
                ContentSpec::Inline(s) => Bytes::from(s.clone()),
                ContentSpec::InlineBase64(s) => Bytes::from(
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .map_err(|_| entry_err("invalid base64 stream content".into()))?,
                ),
                _ => return Err(entry_err("stream content must be inline".into())),
            };
            if out
                .insert(self.rules.fold(name), (name.clone(), data))
                .is_some()
            {
                return Err(entry_err(format!("duplicate stream {name:?}")));
            }
        }
        Ok(out)
    }

    /// The access-control data of a manifest entry.
    fn security_of(e: &EntrySpec) -> Result<Option<SecurityDescriptor>, ManifestError> {
        let entry_err = |reason: &str| ManifestError::Entry {
            path: e.path.clone(),
            reason: reason.to_owned(),
        };
        let Some(spec) = &e.security else {
            return Ok(None);
        };
        let data = base64::engine::general_purpose::STANDARD
            .decode(&spec.data_base64)
            .map_err(|_| entry_err("invalid base64 security data"))?;
        let sd = SecurityDescriptor {
            format: spec.format,
            data,
        };
        if sd.data.len() > MAX_MANIFEST_SECURITY_LEN || !sd.well_formed() {
            return Err(entry_err("malformed or oversized security data"));
        }
        Ok(Some(sd))
    }

    /// A hard link to an earlier file entry: same content, metadata, streams and honeytoken.
    fn add_hardlink(
        &mut self,
        e: &EntrySpec,
        parent: NodeId,
        leaf: &str,
    ) -> Result<(), ManifestError> {
        let entry_err = |reason: &str| ManifestError::Entry {
            path: e.path.clone(),
            reason: reason.to_owned(),
        };
        if e.content.is_some()
            || e.mode.is_some()
            || e.uid.is_some()
            || e.gid.is_some()
            || e.owner.is_some()
            || e.group.is_some()
            || e.attributes.is_some()
            || e.mtime.is_some()
            || e.atime.is_some()
            || e.ctime.is_some()
            || e.btime.is_some()
            || e.inode.is_some()
            || e.size.is_some()
            || e.honeytoken.is_some()
            || !e.streams.is_empty()
            || e.security.is_some()
        {
            return Err(entry_err(
                "a hard link takes its content and metadata from its target",
            ));
        }
        let target = e
            .target
            .as_deref()
            .ok_or_else(|| entry_err("a hard link needs a target"))?;
        let keys: Vec<String> = self
            .parse_entry_path(target)?
            .iter()
            .map(|n| self.rules.fold(n))
            .collect();
        let mut cur = ROOT;
        for k in &keys {
            cur = self
                .child(cur, k)
                .ok_or_else(|| entry_err("hard-link target is not an earlier entry"))?;
        }
        let t = self
            .nodes
            .get(cur.0 as usize)
            .ok_or_else(|| entry_err("internal: missing node"))?
            .clone();
        if !matches!(t.kind, BaseKind::File(_)) {
            return Err(entry_err("a hard link must name a regular file"));
        }
        let g = match t.link_group {
            Some(g) => g,
            None => {
                let g = u32::try_from(self.groups.len())
                    .map_err(|_| ManifestError::Rules("too many link groups".into()))?;
                self.groups.push(vec![cur]);
                if let Some(n) = self.nodes.get_mut(cur.0 as usize) {
                    n.link_group = Some(g);
                }
                g
            }
        };
        let primary = t.content_of.unwrap_or(cur);
        let mut meta = t.meta.clone();
        meta.short_name = e.short_name.clone();
        let id = self.push(
            parent,
            BaseNode {
                name: leaf.to_owned(),
                parent,
                meta,
                kind: t.kind.clone(),
                honeytoken: t.honeytoken.clone(),
                link_group: Some(g),
                content_of: Some(primary),
                streams: t.streams.clone(),
            },
            true,
        )?;
        if let Some(members) = self.groups.get_mut(g as usize) {
            members.push(id);
        }
        Ok(())
    }

    fn parse_entry_path(&self, path: &str) -> Result<Vec<String>, ManifestError> {
        let bad = |reason: String| ManifestError::Path {
            path: path.to_owned(),
            reason,
        };
        let mut ignored = BTreeSet::new();
        let parsed = self
            .rules
            .parse(path, usize::MAX, &mut ignored)
            .map_err(|e| bad(e.to_string()))?;
        let mut names = Vec::new();
        match parsed.anchor {
            Anchor::Root if !self.rules.has_drives() => {}
            Anchor::Drive(d) => names.push(d),
            _ => {
                return Err(bad(
                    "must be absolute (with a drive letter if the rules have drives)".into(),
                ));
            }
        }
        for c in parsed.comps {
            match c {
                Comp::Name(n) => names.push(n),
                Comp::Cur | Comp::Parent => return Err(bad("`.` and `..` are not allowed".into())),
            }
        }
        if names.len() > self.rules.max_depth {
            return Err(bad("deeper than max_depth".into()));
        }
        Ok(names)
    }

    fn add_entry(&mut self, e: &EntrySpec) -> Result<(), ManifestError> {
        let names = self.parse_entry_path(&e.path)?;
        let entry_err = |reason: &str| ManifestError::Entry {
            path: e.path.clone(),
            reason: reason.to_owned(),
        };
        // Parents.
        let mut cur = crate::base::ROOT;
        let (leaf, parents) = match names.split_last() {
            Some((l, p)) => (Some(l), p),
            None => (None, &[][..]),
        };
        for name in parents {
            let key = self.rules.fold(name);
            cur = match self.child(cur, &key) {
                Some(id) => {
                    let is_dir = matches!(
                        self.nodes.get(id.0 as usize).map(|n| &n.kind),
                        Some(BaseKind::Dir { .. })
                    );
                    if !is_dir {
                        return Err(ManifestError::ParentNotDirectory(e.path.clone()));
                    }
                    id
                }
                None => self.add_implicit_dir(cur, name.clone())?,
            };
        }
        let Some(leaf) = leaf else {
            // The root itself (or `\` on a share).
            if e.entry_type != EntryType::Dir {
                return Err(entry_err("the root must be a directory"));
            }
            return self.apply_dir_overrides(ROOT, e);
        };
        let key = self.rules.fold(leaf);
        if let Some(existing) = self.child(cur, &key) {
            let implicit_dir = !self
                .explicit
                .get(existing.0 as usize)
                .copied()
                .unwrap_or(true)
                && matches!(
                    self.nodes.get(existing.0 as usize).map(|n| &n.kind),
                    Some(BaseKind::Dir { .. })
                );
            if implicit_dir && e.entry_type == EntryType::Dir {
                if let Some(flag) = self.explicit.get_mut(existing.0 as usize) {
                    *flag = true;
                }
                return self.apply_dir_overrides(existing, e);
            }
            return Err(ManifestError::Duplicate(e.path.clone()));
        }
        if e.entry_type == EntryType::Hardlink {
            return self.add_hardlink(e, cur, leaf);
        }
        let streams = self.streams_of(e)?;
        let inode = match e.inode {
            Some(i) => i,
            None => self.take_inode(),
        };
        let d = &self.defaults;
        let mtime = e.mtime.unwrap_or(d.mtime);
        let (kind, default_mode, default_attrs) = match e.entry_type {
            EntryType::Dir => {
                if e.content.is_some() || e.target.is_some() {
                    return Err(entry_err("a directory has no content or target"));
                }
                (
                    BaseKind::Dir {
                        children: BTreeMap::new(),
                        size: e.size.unwrap_or(d.dir_size),
                    },
                    d.dir_mode,
                    d.dir_attributes,
                )
            }
            EntryType::File => {
                if e.target.is_some() || e.size.is_some() {
                    return Err(entry_err("a file has no target or size override"));
                }
                let content = match &e.content {
                    None => BaseContent::Inline(Bytes::new()),
                    Some(ContentSpec::Inline(s)) => BaseContent::Inline(Bytes::from(s.clone())),
                    Some(ContentSpec::InlineBase64(s)) => BaseContent::Inline(Bytes::from(
                        base64::engine::general_purpose::STANDARD
                            .decode(s)
                            .map_err(|_| entry_err("invalid base64 content"))?,
                    )),
                    Some(ContentSpec::Blob { sha256, size }) => BaseContent::Blob {
                        sha: *sha256,
                        size: *size,
                    },
                    Some(ContentSpec::Generated { provider, params }) => BaseContent::Generated {
                        provider: provider.clone(),
                        params: params.clone(),
                    },
                };
                (BaseKind::File(content), d.file_mode, d.file_attributes)
            }
            EntryType::Symlink => {
                if e.content.is_some() || e.size.is_some() {
                    return Err(entry_err("a symbolic link has no content or size"));
                }
                let target = e
                    .target
                    .clone()
                    .filter(|t| !t.is_empty() && !t.contains('\0'))
                    .ok_or_else(|| entry_err("a symbolic link needs a non-empty target"))?;
                (BaseKind::Symlink(target), d.symlink_mode, d.file_attributes)
            }
            EntryType::Hardlink => return Err(entry_err("internal: hard link")),
        };
        if e.honeytoken.is_some() && e.entry_type != EntryType::File {
            return Err(entry_err("only files can be honeytokens"));
        }
        let meta = Metadata {
            mode: e.mode.unwrap_or(default_mode),
            uid: e.uid.unwrap_or(d.uid),
            gid: e.gid.unwrap_or(d.gid),
            owner: e.owner.clone().or_else(|| d.owner.clone()),
            group: e.group.clone().or_else(|| d.group.clone()),
            attributes: e.attributes.unwrap_or(default_attrs),
            atime: e.atime.unwrap_or(mtime),
            mtime,
            ctime: e.ctime.unwrap_or(mtime),
            btime: e.btime.unwrap_or(mtime),
            inode,
            short_name: e.short_name.clone(),
            security: Self::security_of(e)?,
            security_by: None,
        };
        self.push(
            cur,
            BaseNode {
                name: leaf.clone(),
                parent: cur,
                meta,
                kind,
                honeytoken: e.honeytoken.clone(),
                link_group: None,
                content_of: None,
                streams,
            },
            true,
        )?;
        Ok(())
    }

    fn apply_dir_overrides(&mut self, id: NodeId, e: &EntrySpec) -> Result<(), ManifestError> {
        if e.content.is_some() || e.target.is_some() || e.honeytoken.is_some() {
            return Err(ManifestError::Entry {
                path: e.path.clone(),
                reason: "a directory has no content, target or honeytoken".into(),
            });
        }
        let streams = self.streams_of(e)?;
        if id == ROOT && !streams.is_empty() {
            return Err(ManifestError::Entry {
                path: e.path.clone(),
                reason: "the root above all paths has no streams".into(),
            });
        }
        let security = Self::security_of(e)?;
        let node = self
            .nodes
            .get_mut(id.0 as usize)
            .ok_or(ManifestError::Entry {
                path: e.path.clone(),
                reason: "internal: missing node".into(),
            })?;
        node.streams = streams;
        let m = &mut node.meta;
        m.security = security;
        if let Some(v) = e.mode {
            m.mode = v;
        }
        if let Some(v) = e.uid {
            m.uid = v;
        }
        if let Some(v) = e.gid {
            m.gid = v;
        }
        if e.owner.is_some() {
            m.owner.clone_from(&e.owner);
        }
        if e.group.is_some() {
            m.group.clone_from(&e.group);
        }
        if let Some(v) = e.attributes {
            m.attributes = v;
        }
        if let Some(v) = e.mtime {
            m.mtime = v;
            m.atime = v;
            m.ctime = v;
            m.btime = v;
        }
        if let Some(v) = e.atime {
            m.atime = v;
        }
        if let Some(v) = e.ctime {
            m.ctime = v;
        }
        if let Some(v) = e.btime {
            m.btime = v;
        }
        if let Some(v) = e.inode {
            m.inode = v;
        }
        if e.short_name.is_some() {
            m.short_name.clone_from(&e.short_name);
        }
        if let (Some(s), BaseKind::Dir { size, .. }) = (e.size, &mut node.kind) {
            *size = s;
        }
        Ok(())
    }

    fn assign_short_names(&mut self) -> Result<(), ManifestError> {
        if !self.rules.short_names {
            return Ok(());
        }
        for dir in 0..self.nodes.len() {
            let mut kids: Vec<NodeId> = match self.nodes.get(dir).map(|n| &n.kind) {
                Some(BaseKind::Dir { children, .. }) => children.values().copied().collect(),
                _ => continue,
            };
            // Creation order.
            kids.sort();
            let mut used: HashSet<String> = HashSet::new();
            for k in &kids {
                if let Some(n) = self.nodes.get(k.0 as usize) {
                    used.insert(self.rules.fold(&n.name));
                    if let Some(s) = &n.meta.short_name
                        && !used.insert(self.rules.fold(s))
                    {
                        return Err(ManifestError::Duplicate(format!("short name {s}")));
                    }
                }
            }
            for k in kids {
                let Some(name) = self
                    .nodes
                    .get(k.0 as usize)
                    .filter(|n| {
                        n.meta.short_name.is_none() && !PathRules::is_valid_short_name(&n.name)
                    })
                    .map(|n| n.name.clone())
                else {
                    continue;
                };
                let short = unused_short_name(&self.rules, &name, &used);
                used.insert(self.rules.fold(&short));
                if let Some(n) = self.nodes.get_mut(k.0 as usize) {
                    n.meta.short_name = Some(short);
                }
            }
        }
        Ok(())
    }
}

/// The first `BASE~n.EXT` candidate not in `used` (folded names).
pub(crate) fn unused_short_name(rules: &PathRules, name: &str, used: &HashSet<String>) -> String {
    let mut n: u32 = 1;
    loop {
        let c = PathRules::short_name_candidate(name, n);
        if !used.contains(&rules.fold(&c)) || n == u32::MAX {
            return c;
        }
        n = n.saturating_add(1);
    }
}
