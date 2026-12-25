//! Disk shares: one rsh-vfs world per share (the base tree of the descriptor's manifest plus
//! a copy-on-write overlay per actor) served to the engine as an [`SmbFilesystem`].
//!
//! Every path the client names reaches only the virtual filesystem: the engine has already
//! refused `.`/`..`, streams and forbidden characters, and rsh-vfs resolves what is left
//! inside its virtual root (reserved device names, trailing dots and spaces, 8.3 names, long
//! names). Writes change the actor's overlay only; the service stores written files in the
//! session's recording when the client closes them. Nothing touches the host filesystem.
//!
//! Open files are rsh-vfs handles ([`OpenFiles`]): a file the engine opens at `CREATE` is
//! opened in the overlay (for reading; for writing at its first write or truncation, so that
//! browsing never copies base files up), read, written and truncated through that handle,
//! and closed when the engine reports the open closed, or at the end of the connection. A
//! file renamed or deleted while open stays readable and writable through its handle, as on
//! NTFS. When no handle can be had (the world's handle limit, a stale handle), the path is
//! used, as before handles existed.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_proto_smb::persona::PathLimitsPersona;
use rsh_proto_smb::{BasicInfo, FileMeta, FsError, OpenIntent, SmbFilesystem, SmbPath, StreamInfo};
use rsh_vfs::{
    Actor, BaseTree, BlobStore, CreateOptions, FileHandle, FileType, Manifest, OpenOptions,
    RenameOptions, Stat, TemplateProvider, VPath, Vfs, VfsError, VfsEvent, VfsEventKind,
    VfsObserver, attr,
};
use sha2::{Digest, Sha256};

use super::descriptor::{ErrorMap, ListingOrder, ShareSpec};

/// Honey files remembered per session (the paths a client opened them under).
const MAX_TOKEN_HITS: usize = 1024;

/// A honey file of a share manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Token id (manifest `honeytoken.id`).
    pub id: String,
    /// Declared kind (manifest `honeytoken.kind`).
    pub kind: Option<String>,
    /// Path in the share, as the manifest writes it.
    pub path: String,
}

/// One disk share of a service instance.
pub struct ShareWorld {
    /// Share name as the engine persona writes it.
    pub name: String,
    vfs: Vfs,
    errors: ErrorMap,
    tokens: HashMap<String, Token>,
    listing: ListingOrder,
}

impl std::fmt::Debug for ShareWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareWorld")
            .field("name", &self.name)
            .field("fs_id", &self.vfs.fs_id())
            .finish_non_exhaustive()
    }
}

fn vfs_root() -> VPath {
    VPath::root()
}

/// The share path of an engine path (`\a\b`, `\` for the root).
pub fn share_path(p: &SmbPath) -> String {
    p.to_string()
}

/// Bytes a stream suffix (`:name:$DATA`) may add to a path as it arrives.
const STREAM_SUFFIX: usize = 512;

/// Most bytes of a persona path limit a filesystem follows.
const MAX_PATH_LIMIT: u32 = 64 * 1024;

/// Deepest tree a persona's limits make a share take: what the captured server takes.
const MAX_FOLLOWED_DEPTH: usize = 2049;
/// Deepest tree a worker thread is trusted with. `rsh-vfs` walks a tree by recursion, so a
/// deeper share is only worked on, and freed, on deeper stacks (`super::deep`).
const SHALLOW_DEPTH: usize = 512;

/// Widens a share's filesystem to what the persona's server accepts. That server bounds a
/// path by its bytes (`files.path_limits`), so neither the depth nor the length limit of the
/// filesystem may refuse a path those let through, up to [`MAX_FOLLOWED_DEPTH`] levels. A
/// manifest that sets more than that keeps its own depth.
fn follow_path_limits(
    paths: &PathLimitsPersona,
    rules: &mut rsh_vfs::PathRules,
    config: &mut rsh_vfs::VfsConfig,
) {
    let bytes = |n: u32| usize::try_from(n.min(MAX_PATH_LIMIT)).unwrap_or(usize::MAX);
    let parent = bytes(paths.max_parent_bytes);
    // Names of one byte and their separators, then the last name.
    let depth = (parent.saturating_add(1) / 2)
        .saturating_add(1)
        .min(MAX_FOLLOWED_DEPTH);
    // UTF-16 units are never more than the bytes: both parts, their separator, the root's.
    let length = parent
        .saturating_add(bytes(paths.max_name_bytes))
        .saturating_add(2);
    rules.max_depth = rules.max_depth.max(depth);
    rules.max_path_len = rules.max_path_len.max(length);
    let input = &mut config.limits.max_input_path_bytes;
    *input = (*input).max(length.saturating_add(STREAM_SUFFIX));
}

impl ShareWorld {
    /// [`Self::from_manifest`] over a manifest's text, for tests.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        name: &str,
        spec: &ShareSpec,
        manifest: &str,
        errors: ErrorMap,
        env: Arc<dyn Env>,
        observer: Arc<dyn VfsObserver>,
        store: Option<Arc<dyn rsh_vfs::OverlayStore>>,
        paths: Option<&PathLimitsPersona>,
    ) -> Result<Self, String> {
        let manifest =
            Manifest::from_yaml(manifest).map_err(|e| format!("share {name}: manifest: {e}"))?;
        Self::from_manifest(
            name, spec, manifest, None, errors, env, observer, store, paths,
        )
    }

    /// Builds the share `name` from its descriptor entry and parsed manifest (with what the
    /// decoy's world added to it) and the store of its files without text. With the
    /// persona's path limits, the filesystem takes every path they allow.
    #[allow(clippy::too_many_arguments)]
    pub fn from_manifest(
        name: &str,
        spec: &ShareSpec,
        mut manifest: Manifest,
        blobs: Option<Arc<dyn BlobStore>>,
        errors: ErrorMap,
        env: Arc<dyn Env>,
        observer: Arc<dyn VfsObserver>,
        store: Option<Arc<dyn rsh_vfs::OverlayStore>>,
        paths: Option<&PathLimitsPersona>,
    ) -> Result<Self, String> {
        if manifest.rules.flavor != rsh_vfs::Flavor::Windows {
            return Err(format!(
                "share {name}: the manifest must use the windows flavour"
            ));
        }
        if spec.alternate_streams {
            // `name:stream[:$DATA]` names a named data stream (NTFS) instead of being refused.
            manifest.rules.alternate_streams = true;
        }
        if !manifest.rules.drives.is_empty() {
            return Err(format!(
                "share {name}: a share manifest has no drive letters (paths start at the share root)"
            ));
        }
        if manifest.rules.max_depth > MAX_FOLLOWED_DEPTH {
            return Err(format!(
                "share {name}: manifest rules.max_depth {} is above {MAX_FOLLOWED_DEPTH}: a \
                 deeper tree could overflow the stack that frees it",
                manifest.rules.max_depth
            ));
        }
        let mut tokens = HashMap::new();
        for e in &manifest.entries {
            if let Some(h) = &e.honeytoken {
                tokens.insert(
                    fold_path(&manifest.rules, &e.path),
                    Token {
                        id: h.id.clone(),
                        kind: h.kind.clone(),
                        path: e.path.clone(),
                    },
                );
            }
        }
        let mut config = spec.config.clone();
        if let Some(paths) = paths {
            follow_path_limits(paths, &mut manifest.rules, &mut config);
        }
        let base = BaseTree::from_manifest(manifest).map_err(|e| format!("share {name}: {e}"))?;
        let mut builder = Vfs::builder(Arc::new(base), config, env).observer(observer);
        if let Some(store) = store {
            builder = builder.overlay_store(store);
        }
        if let Some(blobs) = blobs {
            builder = builder.blob_store(blobs);
        }
        for (provider, template) in &spec.providers {
            builder = builder.provider(provider.clone(), Arc::new(TemplateProvider::new(template)));
        }
        let vfs = builder
            .build()
            .map_err(|e| format!("share {name}: filesystem: {e}"))?;
        Ok(Self {
            name: name.to_owned(),
            vfs,
            errors,
            tokens,
            listing: spec.listing,
        })
    }

    /// The virtual filesystem.
    pub fn vfs(&self) -> &Vfs {
        &self.vfs
    }

    /// Whether the share takes trees too deep for a worker thread's stack.
    pub fn is_deep(&self) -> bool {
        self.vfs.rules().max_depth > SHALLOW_DEPTH
    }

    /// The honey file at canonical path `path`, if it is one.
    pub fn token_at(&self, path: &str) -> Option<&Token> {
        self.tokens.get(&fold_path(self.vfs.rules(), path))
    }

    /// Number of honey files.
    #[cfg(test)]
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    fn err(&self, e: rsh_vfs::VfsError) -> FsError {
        self.errors.map(e)
    }

    /// The comparison key of a share path (`\a\b`) under the share's rules (case folded as
    /// the manifest says): what [`OpenFiles`] files its handles under.
    pub fn path_key(&self, path: &str) -> String {
        fold_path(self.vfs.rules(), path)
    }

    /// Reads a file of `actor` back for storage: at most `keep` bytes, the full size, the
    /// SHA-256 of the whole content, and whether `keep` cut it.
    pub async fn read_back(&self, actor: &Actor, path: &str, keep: u64) -> Option<ReadBack> {
        let st = self.vfs.stat(actor, &vfs_root(), path, true).await.ok()?;
        self.read_back_from(actor, Source::Path(path), st, keep)
            .await
    }

    /// [`ShareWorld::read_back`] through an open handle: the file it opened, even when it was
    /// renamed or deleted since (delete on close).
    pub async fn read_back_handle(
        &self,
        actor: &Actor,
        handle: &FileHandle,
        keep: u64,
    ) -> Option<ReadBack> {
        let st = self.vfs.stat_handle(actor, handle).await.ok()?;
        self.read_back_from(actor, Source::Handle(handle), st, keep)
            .await
    }

    async fn read_back_from(
        &self,
        actor: &Actor,
        src: Source<'_>,
        st: Stat,
        keep: u64,
    ) -> Option<ReadBack> {
        if st.file_type != FileType::File {
            return None;
        }
        let mut hasher = Sha256::new();
        let mut kept = BytesMut::new();
        let mut offset = 0u64;
        let chunk = u64::try_from(self.vfs.config().limits.max_read_len)
            .unwrap_or(u64::MAX)
            .max(1);
        loop {
            let b = match src {
                Source::Path(path) => self.vfs.read(actor, &vfs_root(), path, offset, chunk).await,
                Source::Handle(h) => self.vfs.read_at(actor, h, offset, chunk).await,
            }
            .ok()?;
            if b.is_empty() {
                break;
            }
            hasher.update(&b);
            let room = keep.saturating_sub(kept.len() as u64);
            let take = usize::try_from(room.min(b.len() as u64)).unwrap_or(0);
            kept.extend_from_slice(b.get(..take).unwrap_or(&[]));
            offset = offset.saturating_add(b.len() as u64);
        }
        Some(ReadBack {
            truncated: (kept.len() as u64) < offset,
            data: kept.freeze(),
            size: offset,
            sha256: hex::encode(hasher.finalize()),
            canonical: st.path,
        })
    }
}

/// Where a read-back reads: a path of the actor's overlay, or an open handle.
#[derive(Clone, Copy)]
enum Source<'a> {
    Path(&'a str),
    Handle(&'a FileHandle),
}

/// A written file read back from the overlay.
#[derive(Clone, Debug)]
pub struct ReadBack {
    /// The bytes kept.
    pub data: Bytes,
    /// Full size.
    pub size: u64,
    /// SHA-256 (hex) of the whole content.
    pub sha256: String,
    /// The bytes kept are fewer than the content.
    pub truncated: bool,
    /// Canonical path.
    pub canonical: String,
}

/// Comparison key of a path under `rules`: components folded, `\`-joined, rooted.
fn fold_path(rules: &rsh_vfs::PathRules, path: &str) -> String {
    let mut out = String::new();
    for c in path.split(['\\', '/']).filter(|c| !c.is_empty()) {
        out.push('\\');
        out.push_str(&rules.fold(c));
    }
    if out.is_empty() {
        out.push('\\');
    }
    out
}

/// FILETIME of a virtual-filesystem time (0 before 1601).
fn filetime(t: rsh_vfs::Timestamp) -> u64 {
    t.to_filetime().unwrap_or(0)
}

/// The engine's metadata of a virtual-filesystem entry.
fn file_meta(st: &Stat) -> FileMeta {
    let directory = st.file_type == FileType::Dir;
    let mut attributes = st.meta.attributes.0 & !attr::DIRECTORY;
    if directory {
        attributes |= attr::DIRECTORY;
    } else if attributes == 0 {
        // MS-FSCC 2.6: FILE_ATTRIBUTE_NORMAL is reported when no other attribute is set.
        attributes = attr::NORMAL;
    }
    FileMeta {
        name: st.name.clone(),
        is_directory: directory,
        size: st.size,
        allocation_size: st.blocks.saturating_mul(512),
        creation_time: filetime(st.meta.btime),
        last_access_time: filetime(st.meta.atime),
        last_write_time: filetime(st.meta.mtime),
        change_time: filetime(st.meta.ctime),
        attributes,
        file_id: st.meta.inode,
        short_name: st.meta.short_name.clone(),
        ea_size: 0,
        security_descriptor: None,
    }
}

/// Honey files one session opened, by the share and path the engine names them with.
#[derive(Debug, Default)]
pub struct TokenHits {
    hits: Mutex<HashMap<(String, String), Token>>,
}

impl TokenHits {
    fn key(share: &str, path: &str) -> (String, String) {
        (share.to_uppercase(), path.to_uppercase())
    }

    fn remember(&self, share: &str, path: &str, token: &Token) {
        let mut h = self.hits.lock();
        if h.len() < MAX_TOKEN_HITS {
            h.insert(Self::key(share, path), token.clone());
        }
    }

    /// The honey file the session opened as `share` `path`.
    pub fn get(&self, share: &str, path: &str) -> Option<Token> {
        self.hits.lock().get(&Self::key(share, path)).cloned()
    }
}

// ---------------------------------------------------------------------------------------------
// Open handles of one session
// ---------------------------------------------------------------------------------------------

/// One rsh-vfs handle held for an engine open.
#[derive(Clone, Debug)]
struct OpenEntry {
    /// Share name, upper case.
    share: String,
    /// Comparison key of the path the engine names the open with ([`ShareWorld::path_key`]).
    key: String,
    /// That path, as rsh-vfs reads it.
    path: String,
    handle: FileHandle,
    /// Opened for writing.
    write: bool,
}

#[derive(Debug, Default)]
struct OpenInner {
    /// Opened by the `CREATE` in progress, until the engine reports its outcome.
    pending: Vec<OpenEntry>,
    /// Held by the engine's opens, oldest first.
    active: Vec<OpenEntry>,
    /// Released by the engine (`CLOSE`, refused `CREATE`) and not closed yet: share and
    /// handle.
    closing: Vec<(String, FileHandle)>,
}

/// The rsh-vfs handles of one SMB session's opens, by share and path.
///
/// The engine names opens by path, so handles are found by the path an open was made with
/// (renames move them along). A handle opened while the engine handles a `CREATE` is kept if
/// the engine reports the open made ([`OpenFiles::opened`]) and released otherwise; the
/// engine's report of a closed open releases one handle of its path
/// ([`OpenFiles::released`]). Released handles are closed by the session's telemetry task;
/// [`OpenFiles::drain`] gives every handle still held, to close at the end of the
/// connection. The number of entries is bounded by the worlds' `limits.max_open_handles`.
#[derive(Debug, Default)]
pub struct OpenFiles {
    inner: Mutex<OpenInner>,
}

impl OpenFiles {
    fn park(&self, entry: OpenEntry) {
        self.inner.lock().pending.push(entry);
    }

    /// The engine's outcome of a `CREATE` of `key` on `share` (upper case): the handles
    /// opened meanwhile are kept when it succeeded; the others are released and returned
    /// (share, handle), to be closed.
    pub fn opened(&self, share: &str, key: &str, ok: bool) -> Vec<(String, FileHandle)> {
        let mut g = self.inner.lock();
        let mut released = Vec::new();
        for e in std::mem::take(&mut g.pending) {
            if ok && e.share == share && e.key == key {
                g.active.push(e);
            } else {
                released.push((e.share, e.handle));
            }
        }
        g.closing.extend(released.iter().cloned());
        released
    }

    /// The engine closed an open of `key` on `share`: one handle of that path is released
    /// (one opened for writing when the open wrote) and returned, to be closed.
    pub fn released(&self, share: &str, key: &str, wrote: bool) -> Option<FileHandle> {
        let mut g = self.inner.lock();
        let mine = |e: &OpenEntry| e.share == share && e.key == key;
        let at = g
            .active
            .iter()
            .position(|e| mine(e) && e.write == wrote)
            .or_else(|| g.active.iter().position(mine))?;
        let e = g.active.remove(at);
        g.closing.push((e.share, e.handle.clone()));
        Some(e.handle)
    }

    /// A released handle was closed.
    pub fn closed(&self, share: &str, handle: &FileHandle) {
        let mut g = self.inner.lock();
        if let Some(at) = g
            .closing
            .iter()
            .position(|(s, h)| s == share && h == handle)
        {
            g.closing.remove(at);
        }
    }

    /// Every handle still held (share, handle), the table left empty.
    pub fn drain(&self) -> Vec<(String, FileHandle)> {
        let mut g = self.inner.lock();
        let mut out: Vec<(String, FileHandle)> = std::mem::take(&mut g.closing);
        out.extend(
            std::mem::take(&mut g.pending)
                .into_iter()
                .chain(std::mem::take(&mut g.active))
                .map(|e| (e.share, e.handle)),
        );
        out
    }

    /// The newest handle held for `key` on `share`, whether it writes and the path it was
    /// opened with; with `write`, one that writes when there is one.
    fn lookup(&self, share: &str, key: &str, write: bool) -> Option<(FileHandle, bool, String)> {
        let g = self.inner.lock();
        let all = || {
            g.pending
                .iter()
                .rev()
                .chain(g.active.iter().rev())
                .filter(|e| e.share == share && e.key == key)
        };
        let found = if write {
            all().find(|e| e.write).or_else(|| all().next())
        } else {
            all().next()
        };
        found.map(|e| (e.handle.clone(), e.write, e.path.clone()))
    }

    /// Replaces the read-only handle `old` by `new`, which writes. Returns the handle to
    /// close: `old`, or `new` when `old` is no longer held.
    fn upgrade(&self, old: &FileHandle, new: FileHandle) -> FileHandle {
        let mut g = self.inner.lock();
        let OpenInner {
            pending, active, ..
        } = &mut *g;
        match pending
            .iter_mut()
            .chain(active.iter_mut())
            .find(|e| e.handle == *old)
        {
            Some(e) => {
                e.write = true;
                std::mem::replace(&mut e.handle, new)
            }
            None => new,
        }
    }

    /// Drops a handle rsh-vfs no longer knows (its world was reloaded).
    fn forget(&self, handle: &FileHandle) {
        let mut g = self.inner.lock();
        g.pending.retain(|e| e.handle != *handle);
        g.active.retain(|e| e.handle != *handle);
    }

    /// `from_key` was renamed to `to_key` (`to_path`) on `share`. The engine names the
    /// renaming open by its new path from now on, so the handles of `from_key` follow. Opens
    /// of entries below a renamed directory keep the path the engine knows them by, and
    /// their handles keep reaching the file wherever it now is.
    fn renamed(&self, share: &str, from_key: &str, to_key: &str, to_path: &str) {
        let mut g = self.inner.lock();
        let OpenInner {
            pending, active, ..
        } = &mut *g;
        for e in pending.iter_mut().chain(active.iter_mut()) {
            if e.share == share && e.key == from_key {
                e.key = to_key.to_owned();
                e.path = to_path.to_owned();
            }
        }
    }
}

/// One session's view of a share: the actor's world.
pub struct ShareFs {
    world: Arc<ShareWorld>,
    actor: Actor,
    hits: Arc<TokenHits>,
    /// The session's open handles; `None`: every operation names the path.
    open: Option<Arc<OpenFiles>>,
    /// Upper-cased share name, as [`OpenFiles`] files it.
    share: String,
}

impl ShareFs {
    /// The view of `actor` on `world`; honey files it opens are noted in `hits`. Files are
    /// addressed by path until [`ShareFs::with_open_files`].
    pub fn new(world: Arc<ShareWorld>, actor: Actor, hits: Arc<TokenHits>) -> Self {
        let share = world.name.to_uppercase();
        Self {
            world,
            actor,
            hits,
            open: None,
            share,
        }
    }

    /// Opens files as rsh-vfs handles kept in `open` (the session's table).
    pub fn with_open_files(mut self, open: Arc<OpenFiles>) -> Self {
        self.open = Some(open);
        self
    }

    async fn stat_meta(&self, path: &SmbPath) -> Result<(FileMeta, String), FsError> {
        let p = share_path(path);
        let st = self
            .world
            .vfs
            .stat(&self.actor, &vfs_root(), &p, true)
            .await
            .map_err(|e| self.world.err(e))?;
        Ok((file_meta(&st), st.path))
    }

    /// Opens a handle on the file `path` names and files it as pending for the `CREATE` in
    /// progress. `canonical`: the world's own name of the file (as `stat` gave it), which
    /// rsh-vfs resolves without reporting the client's path anomalies a second time. Nothing
    /// is opened without a table; a failure leaves the path in use.
    async fn open_handle(&self, path: &SmbPath, canonical: &str, write: bool) {
        let Some(open) = &self.open else {
            return;
        };
        let opts = OpenOptions {
            read: true,
            write,
            ..OpenOptions::default()
        };
        if let Ok((handle, _)) = self
            .world
            .vfs
            .open(&self.actor, &vfs_root(), canonical, opts)
            .await
        {
            open.park(OpenEntry {
                share: self.share.clone(),
                key: self.world.path_key(&share_path(path)),
                path: canonical.to_owned(),
                handle,
                write,
            });
        }
    }

    /// A handle for reading `path`.
    fn read_handle(&self, path: &SmbPath) -> Option<FileHandle> {
        let open = self.open.as_ref()?;
        let key = self.world.path_key(&share_path(path));
        open.lookup(&self.share, &key, false).map(|(h, _, _)| h)
    }

    /// A handle for writing `path`: the open's handle, reopened for writing on first use
    /// (the file is copied up into the actor's overlay then, not at open).
    async fn write_handle(&self, path: &SmbPath) -> Option<FileHandle> {
        let open = self.open.as_ref()?;
        let key = self.world.path_key(&share_path(path));
        let (h, write, opened_as) = open.lookup(&self.share, &key, true)?;
        if write {
            return Some(h);
        }
        let opts = OpenOptions {
            read: true,
            write: true,
            ..OpenOptions::default()
        };
        let (new, _) = self
            .world
            .vfs
            .open(&self.actor, &vfs_root(), &opened_as, opts)
            .await
            .ok()?;
        let stale = open.upgrade(&h, new.clone());
        let _ = self.world.vfs.close(&self.actor, &stale).await;
        Some(new)
    }

    /// A handle rsh-vfs refused as unknown is dropped from the table (the path is used).
    fn stale(&self, h: &FileHandle) {
        if let Some(open) = &self.open {
            open.forget(h);
        }
    }

    async fn read_through(
        &self,
        h: &FileHandle,
        offset: u64,
        want: u64,
    ) -> Result<Bytes, VfsError> {
        let mut out = BytesMut::new();
        while (out.len() as u64) < want {
            let at = offset.saturating_add(out.len() as u64);
            let b = self
                .world
                .vfs
                .read_at(&self.actor, h, at, want.saturating_sub(out.len() as u64))
                .await?;
            if b.is_empty() {
                break;
            }
            out.extend_from_slice(&b);
        }
        Ok(out.freeze())
    }
}

impl SmbFilesystem for ShareFs {
    fn stat<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move { self.stat_meta(path).await.map(|(m, _)| m) })
    }

    fn has_streams(&self) -> bool {
        self.world.vfs.rules().alternate_streams
    }

    fn streams<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<Vec<StreamInfo>, FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let vfs = &self.world.vfs;
            let block = vfs
                .stat(&self.actor, &vfs_root(), &p, true)
                .await
                .map_err(|e| self.world.err(e))?
                .block_size
                .max(1);
            let streams = vfs
                .list_streams(&self.actor, &vfs_root(), &p)
                .await
                .map_err(|e| self.world.err(e))?;
            Ok(streams
                .into_iter()
                .map(|s| StreamInfo {
                    allocation_size: s.size.checked_next_multiple_of(block).unwrap_or(s.size),
                    name: s.name,
                    size: s.size,
                })
                .collect())
        })
    }

    fn open<'a>(
        &'a self,
        path: &'a SmbPath,
        _intent: OpenIntent,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move {
            let (meta, canonical) = self.stat_meta(path).await?;
            if let Some(t) = self.world.token_at(&canonical) {
                self.hits.remember(&self.world.name, &share_path(path), t);
            }
            if !meta.is_directory {
                self.open_handle(path, &canonical, false).await;
            }
            Ok(meta)
        })
    }

    fn list<'a>(
        &'a self,
        path: &'a SmbPath,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<FileMeta>, FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let mut entries = self
                .world
                .vfs
                .list(&self.actor, &vfs_root(), &p)
                .await
                .map_err(|e| self.world.err(e))?;
            if self.world.listing == ListingOrder::Creation {
                // Inodes are numbered in manifest order, then as entries are created.
                entries.sort_by_key(|e| e.stat.meta.inode);
            }
            let mut out = Vec::with_capacity(entries.len().min(limit));
            for e in entries {
                if out.len() >= limit {
                    break;
                }
                if e.stat.file_type == FileType::Symlink {
                    // Shown as what it points to, as a share client sees a junction's target;
                    // a dangling link is not listed.
                    if let Ok(st) = self
                        .world
                        .vfs
                        .stat(&self.actor, &vfs_root(), &e.stat.path, true)
                        .await
                    {
                        let mut m = file_meta(&st);
                        m.name = e.name.clone();
                        out.push(m);
                    }
                    continue;
                }
                out.push(file_meta(&e.stat));
            }
            Ok(out)
        })
    }

    fn read<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let want = u64::from(len);
            if let Some(h) = self.read_handle(path) {
                match self.read_through(&h, offset, want).await {
                    Ok(b) => return Ok(b),
                    Err(VfsError::InvalidArgument) => self.stale(&h),
                    Err(e) => return Err(self.world.err(e)),
                }
            }
            let mut out = BytesMut::new();
            // rsh-vfs caps one read at its `max_read_len`: read until `len` or the end.
            while (out.len() as u64) < want {
                let at = offset.saturating_add(out.len() as u64);
                let b = self
                    .world
                    .vfs
                    .read(
                        &self.actor,
                        &vfs_root(),
                        &p,
                        at,
                        want.saturating_sub(out.len() as u64),
                    )
                    .await
                    .map_err(|e| self.world.err(e))?;
                if b.is_empty() {
                    break;
                }
                out.extend_from_slice(&b);
            }
            Ok(out.freeze())
        })
    }

    fn writable(&self) -> bool {
        !self.world.vfs.config().read_only
    }

    fn create<'a>(
        &'a self,
        path: &'a SmbPath,
        directory: bool,
        _now: u64,
    ) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let vfs = &self.world.vfs;
            if directory {
                vfs.mkdir(&self.actor, &vfs_root(), &p, None)
                    .await
                    .map_err(|e| self.world.err(e))?;
            } else {
                vfs.create(
                    &self.actor,
                    &vfs_root(),
                    &p,
                    CreateOptions {
                        exclusive: true,
                        truncate: false,
                        mode: None,
                    },
                )
                .await
                .map_err(|e| self.world.err(e))?;
            }
            let (meta, canonical) = self.stat_meta(path).await?;
            if !directory {
                // A file the session made is an overlay file: writing through its handle
                // copies nothing up.
                self.open_handle(path, &canonical, true).await;
            }
            Ok(meta)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a SmbPath,
        offset: u64,
        data: &'a [u8],
        _now: u64,
    ) -> BoxFuture<'a, Result<u32, FsError>> {
        Box::pin(async move {
            let n = u32::try_from(data.len()).map_err(|_| FsError::NoSpace)?;
            if let Some(h) = self.write_handle(path).await {
                match self
                    .world
                    .vfs
                    .write_at(&self.actor, &h, Some(offset), data)
                    .await
                {
                    Ok(_) => return Ok(n),
                    Err(VfsError::InvalidArgument) => self.stale(&h),
                    Err(e) => return Err(self.world.err(e)),
                }
            }
            self.world
                .vfs
                .write(
                    &self.actor,
                    &vfs_root(),
                    &share_path(path),
                    offset,
                    data,
                    false,
                )
                .await
                .map_err(|e| self.world.err(e))?;
            Ok(n)
        })
    }

    fn set_len<'a>(
        &'a self,
        path: &'a SmbPath,
        len: u64,
        _now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if let Some(h) = self.write_handle(path).await {
                match self.world.vfs.set_len(&self.actor, &h, len).await {
                    Ok(_) => return Ok(()),
                    Err(VfsError::InvalidArgument) => self.stale(&h),
                    Err(e) => return Err(self.world.err(e)),
                }
            }
            self.world
                .vfs
                .truncate(&self.actor, &vfs_root(), &share_path(path), len)
                .await
                .map(|_| ())
                .map_err(|e| self.world.err(e))
        })
    }

    fn delete<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let vfs = &self.world.vfs;
            let st = vfs
                .stat(&self.actor, &vfs_root(), &p, false)
                .await
                .map_err(|e| self.world.err(e))?;
            let r = if st.file_type == FileType::Dir {
                vfs.rmdir(&self.actor, &vfs_root(), &p).await
            } else {
                vfs.unlink(&self.actor, &vfs_root(), &p).await
            };
            r.map_err(|e| self.world.err(e))
        })
    }

    /// `FileBasicInformation`: the times and attributes go to the actor's overlay (rsh-vfs
    /// keeps the change time itself and checks that the actor owns the entry).
    fn set_basic<'a>(
        &'a self,
        path: &'a SmbPath,
        info: BasicInfo,
        _now: u64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let p = share_path(path);
            let vfs = &self.world.vfs;
            let times = rsh_vfs::SetTimes {
                atime: info.last_access_time.map(rsh_vfs::Timestamp::from_filetime),
                mtime: info.last_write_time.map(rsh_vfs::Timestamp::from_filetime),
                btime: info.creation_time.map(rsh_vfs::Timestamp::from_filetime),
            };
            if times.atime.is_some() || times.mtime.is_some() || times.btime.is_some() {
                vfs.set_times(&self.actor, &vfs_root(), &p, times, true)
                    .await
                    .map_err(|e| self.world.err(e))?;
            }
            if let Some(a) = info.attributes {
                // FILE_ATTRIBUTE_NORMAL alone means "no other attribute" (MS-FSCC 2.6), which
                // is how an entry without attributes is reported back.
                let a = if a == attr::NORMAL { 0 } else { a };
                vfs.set_attributes(&self.actor, &vfs_root(), &p, a)
                    .await
                    .map_err(|e| self.world.err(e))?;
            }
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let (from_p, to_p) = (share_path(from), share_path(to));
            self.world
                .vfs
                .rename(
                    &self.actor,
                    &vfs_root(),
                    &from_p,
                    &to_p,
                    RenameOptions { replace },
                )
                .await
                .map_err(|e| self.world.err(e))?;
            if let Some(open) = &self.open {
                open.renamed(
                    &self.share,
                    &self.world.path_key(&from_p),
                    &self.world.path_key(&to_p),
                    &to_p,
                );
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Virtual-filesystem events, routed to their session
// ---------------------------------------------------------------------------------------------

/// A path anomaly rsh-vfs saw (reserved names, trailing dots, 8.3 lookups…).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathAnomaly {
    /// File-system id of the share.
    pub fs_id: String,
    /// The path as passed (bounded by the manifest's limits).
    pub path: String,
    /// Anomaly kinds, snake case.
    pub kinds: Vec<String>,
}

/// Where a session wants its path anomalies.
pub type AnomalySink = Arc<dyn Fn(PathAnomaly) + Send + Sync>;

/// The observer of every share of an instance: path anomalies go to the session that caused
/// them (by session id); everything else is logged only.
#[derive(Default)]
pub struct Router {
    sessions: Mutex<HashMap<String, AnomalySink>>,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("sessions", &self.sessions.lock().len())
            .finish()
    }
}

impl Router {
    /// Routes the anomalies of `session` to `sink` until [`Router::leave`].
    pub fn join(&self, session: &str, sink: AnomalySink) {
        self.sessions.lock().insert(session.to_owned(), sink);
    }

    /// Stops routing `session`.
    pub fn leave(&self, session: &str) {
        self.sessions.lock().remove(session);
    }
}

impl VfsObserver for Router {
    fn on_event(&self, event: &VfsEvent) {
        match &event.kind {
            VfsEventKind::Anomaly { path, anomalies } => {
                let sink = event
                    .session_id
                    .as_deref()
                    .and_then(|s| self.sessions.lock().get(s).cloned());
                if let Some(sink) = sink {
                    sink(PathAnomaly {
                        fs_id: event.fs_id.clone(),
                        path: path.clone(),
                        kinds: anomalies
                            .iter()
                            .map(crate::shared::windows::label)
                            .collect(),
                    });
                }
            }
            VfsEventKind::OverlayPersistFailed { reason }
            | VfsEventKind::OverlayRestoreFailed { reason } => {
                tracing::warn!(fs_id = %event.fs_id, %reason, "share overlay");
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::smb::descriptor::{ShareSpec, SmbDescriptor};
    use crate::shared::windows::parse_descriptor;
    use rsh_base::TestEnv;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-windows")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn world() -> Arc<ShareWorld> {
        world_listing(ListingOrder::Name)
    }

    fn world_listing(listing: ListingOrder) -> Arc<ShareWorld> {
        world_with(|s| s.listing = listing)
    }

    fn world_with(edit: impl FnOnce(&mut ShareSpec)) -> Arc<ShareWorld> {
        world_for(edit, None, None)
    }

    fn world_for(
        edit: impl FnOnce(&mut ShareSpec),
        store: Option<Arc<dyn rsh_vfs::OverlayStore>>,
        paths: Option<&PathLimitsPersona>,
    ) -> Arc<ShareWorld> {
        let d: SmbDescriptor = parse_descriptor(&fixture("illustrative-smb-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        let (name, spec) = d
            .shares
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("public"))
            .unwrap_or_else(|| panic!("no Public share"));
        let manifest = fixture("illustrative-share-public.yaml");
        let mut spec = spec.clone();
        edit(&mut spec);
        Arc::new(
            ShareWorld::build(
                name,
                &spec,
                &manifest,
                d.errors,
                Arc::new(TestEnv::default()),
                Arc::new(Router::default()),
                store,
                paths,
            )
            .unwrap_or_else(|e| panic!("{e}")),
        )
    }

    /// The reference Samba's limits let a path of 2,049 names through: the manifest's 64
    /// levels give way to them, up to what a tree can be freed at. Walked, saved, restored
    /// and freed on a small stack.
    #[test]
    fn a_manifest_too_deep_to_free_is_refused_at_build() {
        let d: SmbDescriptor = parse_descriptor(&fixture("illustrative-smb-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        let (name, spec) = d.shares.iter().next().unwrap_or_else(|| panic!("a share"));
        let manifest =
            fixture("illustrative-share-public.yaml").replace("max_depth: 64", "max_depth: 2050");
        let built = ShareWorld::build(
            name,
            spec,
            &manifest,
            d.errors,
            Arc::new(TestEnv::default()),
            Arc::new(Router::default()),
            None,
            None,
        );
        let why = built.err().unwrap_or_default();
        assert!(why.contains("max_depth 2050 is above 2049"), "{why}");
    }

    #[test]
    fn a_share_takes_the_depth_the_personas_server_takes() {
        takes_depth(MAX_FOLLOWED_DEPTH, crate::services::smb::deep::STACK);
    }

    /// What a worker thread is trusted with needs well under its 2 MiB.
    #[test]
    fn a_share_a_worker_serves_needs_little_stack() {
        takes_depth(SHALLOW_DEPTH, 768 * 1024);
    }

    /// Makes a tree `deepest` levels deep in a share whose persona takes paths that long, on a
    /// thread with `stack` bytes: saved, restored elsewhere, renamed, then freed.
    fn takes_depth(deepest: usize, stack: usize) {
        let limits = PathLimitsPersona {
            max_name_bytes: 255,
            max_parent_bytes: u32::try_from(2 * deepest - 3).unwrap_or(u32::MAX),
        };
        let path = |depth: usize| vec!["a"; depth].join("/");
        let test = move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap_or_else(|e| panic!("{e}"));
            runtime.block_on(async {
                let store: Arc<dyn rsh_vfs::OverlayStore> =
                    Arc::new(rsh_vfs::MemoryOverlayStore::new());
                let room = |s: &mut ShareSpec| s.config.quota.max_nodes = 4096;
                let world = world_for(room, Some(store.clone()), Some(&limits));
                assert_eq!(world.is_deep(), deepest > SHALLOW_DEPTH);
                let actor = Actor::new("deep").with_session("s");
                let vfs = world.vfs();
                for depth in 1..=deepest {
                    vfs.mkdir(&actor, &vfs_root(), &path(depth), None)
                        .await
                        .unwrap_or_else(|e| panic!("depth {depth}: {e:?}"));
                }
                let deeper = vfs
                    .mkdir(&actor, &vfs_root(), &path(deepest + 1), None)
                    .await;
                assert_eq!(deeper.map(|_| ()), Err(VfsError::PathTooLong));
                vfs.persist(&actor)
                    .await
                    .unwrap_or_else(|e| panic!("{e:?}"));

                // Restored by another node with the same limits.
                let other = world_for(room, Some(store), Some(&limits));
                let vfs = other.vfs();
                vfs.stat(&actor, &vfs_root(), &path(deepest), true)
                    .await
                    .unwrap_or_else(|e| panic!("restored: {e:?}"));
                vfs.rename(&actor, &vfs_root(), "a", "b", RenameOptions::default())
                    .await
                    .unwrap_or_else(|e| panic!("rename: {e:?}"));

                // Without the persona's limits the manifest's depth holds.
                let shallow = world_for(room, None, None);
                let vfs = shallow.vfs();
                for depth in 1..=64 {
                    vfs.mkdir(&actor, &vfs_root(), &path(depth), None)
                        .await
                        .unwrap_or_else(|e| panic!("depth {depth}: {e:?}"));
                }
                let deeper = vfs.mkdir(&actor, &vfs_root(), &path(65), None).await;
                assert_eq!(deeper.map(|_| ()), Err(VfsError::PathTooLong));
            });
        };
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn(test)
            .unwrap_or_else(|e| panic!("{e}"))
            .join()
            .unwrap_or_else(|_| panic!("the deep share test failed"));
    }

    fn fs(world: &Arc<ShareWorld>, actor: &str) -> ShareFs {
        ShareFs::new(
            world.clone(),
            Actor::new(actor).with_session("s"),
            Arc::new(TokenHits::default()),
        )
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn creation_order_is_manifest_order_then_new_entries() {
        let by_name = world();
        let by_creation = world_listing(ListingOrder::Creation);
        rt().block_on(async {
            let names = async |w: &Arc<ShareWorld>| {
                let a = fs(w, "actor");
                // Sorted before every name of the fixture, created after all of them.
                assert!(a.create(&SmbPath::parse("!new"), false, 0).await.is_ok());
                let listed = a.list(&SmbPath::root(), 100).await.unwrap_or_default();
                listed.into_iter().map(|m| m.name).collect::<Vec<_>>()
            };
            let sorted = names(&by_name).await;
            let created = names(&by_creation).await;
            assert_eq!(sorted.first().map(String::as_str), Some("!new"));
            assert_eq!(created.last().map(String::as_str), Some("!new"));
            assert_eq!(sorted.len(), created.len());
        });
    }

    #[test]
    fn named_streams_are_listed_and_written_apart_from_the_file() {
        let w = world_with(|s| s.alternate_streams = true);
        let off = world();
        rt().block_on(async {
            assert!(!fs(&off, "a").has_streams());
            let a = fs(&w, "a");
            assert!(a.has_streams());
            let file = SmbPath::parse("notes.txt");
            let stream = SmbPath::parse("notes.txt:payload");
            assert!(a.create(&file, false, 0).await.is_ok());
            assert_eq!(a.streams(&file).await.unwrap_or_default(), Vec::new());
            assert!(a.create(&stream, false, 0).await.is_ok());
            assert_eq!(a.write(&stream, 0, b"MZ", 0).await.ok(), Some(2));
            let listed = a.streams(&file).await.unwrap_or_default();
            assert_eq!(listed.len(), 1);
            assert_eq!((listed[0].name.as_str(), listed[0].size), ("payload", 2));
            assert!(listed[0].allocation_size >= 2);
            let read = a.read(&stream, 0, 16).await.unwrap_or_default();
            assert_eq!(&read[..], b"MZ");
            assert_eq!(a.stat(&file).await.map(|m| m.size).ok(), Some(0));
            // Another actor sees neither the file nor its stream.
            assert!(fs(&w, "b").streams(&file).await.is_err());
        });
    }

    #[test]
    fn listing_reading_and_per_actor_writes() {
        let w = world();
        rt().block_on(async {
            let a = fs(&w, "actor-a");
            let b = fs(&w, "actor-b");
            let root = a.list(&SmbPath::root(), 100).await.unwrap_or_default();
            assert!(!root.is_empty(), "the share root lists entries");
            let new = SmbPath::parse("dropped.bin");
            assert!(a.create(&new, false, 0).await.is_ok());
            assert_eq!(a.write(&new, 0, b"MZ\x90\x00", 0).await, Ok(4));
            assert_eq!(
                a.read(&new, 0, 16).await.ok(),
                Some(Bytes::from_static(b"MZ\x90\x00"))
            );
            assert_eq!(b.stat(&new).await.err(), Some(FsError::NotFound));
            let back = w
                .read_back(&Actor::new("actor-a"), "\\dropped.bin", 2)
                .await
                .unwrap_or_else(|| panic!("read back"));
            assert_eq!(back.size, 4);
            assert!(back.truncated);
            assert_eq!(&back.data[..], b"MZ");
            assert_eq!(back.sha256, hex::encode(Sha256::digest(b"MZ\x90\x00")));
        });
    }

    #[test]
    fn hostile_names_stay_inside_the_share() {
        let w = world();
        rt().block_on(async {
            let a = fs(&w, "actor-a");
            for name in [
                "CON",
                "nul.txt",
                "COM1",
                "a. . .",
                "..\\..\\etc\\passwd",
                "C:\\Windows\\win.ini",
                "\\\\server\\share\\x",
                "x:stream",
                &"A".repeat(300),
            ] {
                let p = SmbPath::from_components(vec![name.to_owned()]);
                let r = a.create(&p, false, 0).await;
                if let Ok(m) = &r {
                    assert!(!m.name.contains(['\\', '/', ':']), "{name:?} -> {m:?}");
                }
                let _ = a.stat(&p).await;
                let _ = a.read(&p, 0, 16).await;
            }
            // Nothing escaped: the root still lists only manifest entries and what was made.
            let names: Vec<String> = a
                .list(&SmbPath::root(), 1000)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|m| m.name)
                .collect();
            assert!(names.iter().all(|n| !n.contains(['\\', '/'])), "{names:?}");
        });
    }

    #[test]
    fn honey_files_are_found_by_canonical_path() {
        let w = world();
        assert!(w.token_count() > 0, "the public fixture has a honey file");
        let any = w
            .tokens
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| panic!());
        assert!(w.token_at(&any.path.to_uppercase()).is_some());
        assert!(w.token_at("\\no-such-file").is_none());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn arbitrary_components_never_panic(parts in proptest::collection::vec(".{0,40}", 1..6), data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64)) {
            let w = world();
            rt().block_on(async {
                let a = fs(&w, "p");
                let p = SmbPath::from_components(parts.clone());
                let _ = a.create(&p, false, 0).await;
                let _ = a.write(&p, 3, &data, 0).await;
                let _ = a.read(&p, 0, 64).await;
                let _ = a.list(&p, 8).await;
                let _ = a.set_len(&p, 1, 0).await;
                let _ = a.rename(&p, &SmbPath::parse("renamed"), true).await;
                let _ = a.delete(&p).await;
            });
        }
    }
}
