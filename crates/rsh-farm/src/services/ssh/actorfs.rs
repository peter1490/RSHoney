//! The per-actor filesystem of the shell services.
//!
//! The emulated shell works on a synchronous [`ShellFs`]; the actor's world lives in an
//! rsh-vfs [`Vfs`] (a base tree from the descriptor's manifest plus the actor's copy-on-write
//! overlay, saved in the node's state store). A session works on a copy:
//!
//! 1. **Load**: the actor's view of the world is walked through the `Vfs` and copied into an
//!    in-memory [`MemFs`] (bounded by the descriptor's `load` limits), on top of the optional
//!    special-file tree (device nodes, which rsh-vfs does not model).
//! 2. **Work**: every channel of the connection shares that copy through [`SharedFs`].
//! 3. **Persist**: at the end, the copy is compared with what was loaded and the difference
//!    (new, changed and removed entries, modes, owners, times) is applied to the `Vfs`, which
//!    saves the overlay. The world is then dropped from memory: the store is the source of
//!    truth, so the `ssh` and `telnet` services of a decoy (and other nodes sharing the store)
//!    see the same world.
//!
//! Renames are saved as a removal and a creation; inode numbers are the copy's own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_clishell::shell::fs::{
    Creator, DirEntry as ShellDirEntry, FileKind, FileMeta, FsError, FsSpec, MemFs, ShellFs,
    VPath as ShellPath,
};
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_vfs::{
    Actor, BaseTree, FileType, Flavor, Manifest, Mode, NullObserver, OverlaySnapshot, OverlayStore,
    Ownership, SetTimes, StoreError, TemplateProvider, Timestamp, VPath as VfsPath, Vfs,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use super::descriptor::{FilesystemSpec, LoadLimits};
use super::telemetry::HoneytokenPaths;

/// Raw bytes per stored chunk: 45 000 bytes are 60 000 base64 characters, under the state
/// store's 64 KiB value limit.
const CHUNK: usize = 45_000;
/// Name of the state-store profile the overlays are kept under.
const STATE_PROFILE: &str = "rsh-farm/vfs";

// ---------------------------------------------------------------------------------------------
// Overlay store over the node's state store
// ---------------------------------------------------------------------------------------------

/// An rsh-vfs [`OverlayStore`] over the node's [`StateStore`]: each snapshot is JSON, split
/// into base64 chunks, with a small record naming its digest. A snapshot that fails its
/// digest is treated as absent (the actor starts again from the base tree).
pub struct StateOverlayStore {
    state: Arc<dyn StateStore>,
    decoy: String,
    ttl: Option<Duration>,
    max_bytes: u64,
}

impl std::fmt::Debug for StateOverlayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateOverlayStore")
            .field("decoy", &self.decoy)
            .finish_non_exhaustive()
    }
}

fn backend(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

impl StateOverlayStore {
    /// A store for `decoy`'s overlays, kept `ttl` and at most `max_bytes` each.
    pub fn new(
        state: Arc<dyn StateStore>,
        decoy: &str,
        ttl: Option<Duration>,
        max_bytes: u64,
    ) -> Self {
        Self {
            state,
            decoy: decoy.to_owned(),
            ttl,
            max_bytes,
        }
    }

    fn key(&self, name: String) -> StateKey {
        StateKey {
            decoy: self.decoy.clone(),
            profile: STATE_PROFILE.to_owned(),
            scope: ScopeKey::Decoy,
            name,
        }
    }

    fn meta_key(&self, fs_id: &str, world: &str) -> StateKey {
        self.key(format!("{fs_id}/{world}/meta"))
    }

    fn chunk_key(&self, fs_id: &str, world: &str, digest: &str, i: u64) -> StateKey {
        let short = digest.get(..16).unwrap_or(digest);
        self.key(format!("{fs_id}/{world}/{short}/{i}"))
    }

    async fn record(&self, fs_id: &str, world: &str) -> Result<Option<Record>, StoreError> {
        let v = self
            .state
            .get(&self.meta_key(fs_id, world))
            .await
            .map_err(backend)?;
        Ok(v.and_then(|v| serde_json::from_value::<Record>(v).ok()))
    }

    async fn forget_chunks(&self, fs_id: &str, world: &str, r: &Record) {
        for i in 0..r.chunks {
            let k = self.chunk_key(fs_id, world, &r.sha256, i);
            let _ = self
                .state
                .put(&k, Value::Null, Some(Duration::from_secs(1)))
                .await;
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    sha256: String,
    len: u64,
    chunks: u64,
}

impl OverlayStore for StateOverlayStore {
    fn load<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<OverlaySnapshot>, StoreError>> {
        Box::pin(async move {
            let Some(r) = self.record(fs_id, world).await? else {
                return Ok(None);
            };
            let expected_chunks = r.len.div_ceil(CHUNK as u64);
            if r.len > self.max_bytes || r.chunks != expected_chunks {
                tracing::warn!(fs_id, world, "saved world refused (bounds)");
                return Ok(None);
            }
            let mut data = Vec::with_capacity(usize::try_from(r.len).unwrap_or(0));
            for i in 0..r.chunks {
                let k = self.chunk_key(fs_id, world, &r.sha256, i);
                let Some(Value::String(s)) = self.state.get(&k).await.map_err(backend)? else {
                    tracing::warn!(fs_id, world, "saved world incomplete");
                    return Ok(None);
                };
                match base64::engine::general_purpose::STANDARD.decode(s.as_bytes()) {
                    Ok(b) if b.len() <= CHUNK => data.extend_from_slice(&b),
                    _ => {
                        tracing::warn!(fs_id, world, "saved world corrupt");
                        return Ok(None);
                    }
                }
            }
            if data.len() as u64 != r.len || hex::encode(Sha256::digest(&data)) != r.sha256 {
                tracing::warn!(fs_id, world, "saved world fails its digest");
                return Ok(None);
            }
            match serde_json::from_slice::<OverlaySnapshot>(&data) {
                Ok(s) => Ok(Some(s)),
                Err(e) => {
                    tracing::warn!(fs_id, world, error = %e, "saved world does not decode");
                    Ok(None)
                }
            }
        })
    }

    fn save<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
        snapshot: &'a OverlaySnapshot,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let data = serde_json::to_vec(snapshot).map_err(backend)?;
            let len = data.len() as u64;
            if len > self.max_bytes {
                return Err(StoreError::Rejected(format!(
                    "world of {len} bytes exceeds the {} byte bound",
                    self.max_bytes
                )));
            }
            let sha256 = hex::encode(Sha256::digest(&data));
            let previous = self.record(fs_id, world).await?;
            let mut chunks = 0u64;
            for piece in data.chunks(CHUNK) {
                let k = self.chunk_key(fs_id, world, &sha256, chunks);
                let v = Value::String(base64::engine::general_purpose::STANDARD.encode(piece));
                self.state.put(&k, v, self.ttl).await.map_err(backend)?;
                chunks = chunks.saturating_add(1);
            }
            let record = Record {
                sha256: sha256.clone(),
                len,
                chunks,
            };
            let v = serde_json::to_value(&record).map_err(backend)?;
            self.state
                .put(&self.meta_key(fs_id, world), v, self.ttl)
                .await
                .map_err(backend)?;
            if let Some(old) = previous
                && old.sha256 != sha256
            {
                self.forget_chunks(fs_id, world, &old).await;
            }
            Ok(())
        })
    }

    fn delete<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if let Some(old) = self.record(fs_id, world).await? {
                self.forget_chunks(fs_id, world, &old).await;
            }
            self.state
                .put(
                    &self.meta_key(fs_id, world),
                    Value::Null,
                    Some(Duration::from_secs(1)),
                )
                .await
                .map_err(backend)
        })
    }

    fn list<'a>(&'a self, _fs_id: &'a str) -> BoxFuture<'a, Result<Vec<String>, StoreError>> {
        // The state store has no listing; expiry is the store's TTL.
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------------------------------------
// The world of a service instance
// ---------------------------------------------------------------------------------------------

/// The filesystem of one service instance: the `Vfs` and what a session needs to copy it.
pub struct World {
    vfs: Vfs,
    load: LoadLimits,
    special: Option<FsSpec>,
    honeytokens: Arc<HoneytokenPaths>,
    owners: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("World")
            .field("fs_id", &self.vfs.fs_id())
            .finish_non_exhaustive()
    }
}

impl World {
    /// Builds the world from the descriptor's filesystem section, the manifest text and the
    /// optional special-file tree (rsh-clishell `FsSpec` YAML).
    pub fn build(
        spec: &FilesystemSpec,
        manifest: &str,
        special: Option<&str>,
        decoy: &str,
        state: Arc<dyn StateStore>,
        env: Arc<dyn Env>,
    ) -> Result<Self, String> {
        let manifest = Manifest::from_yaml(manifest).map_err(|e| format!("manifest: {e}"))?;
        if manifest.rules.flavor != Flavor::Unix {
            return Err("manifest: the shell needs a unix-flavour filesystem".into());
        }
        let mut honeytokens = HoneytokenPaths::new();
        let mut owners = BTreeMap::new();
        let mut groups = BTreeMap::new();
        if let Some(o) = &manifest.defaults.owner {
            owners.insert(manifest.defaults.uid, o.clone());
        }
        if let Some(g) = &manifest.defaults.group {
            groups.insert(manifest.defaults.gid, g.clone());
        }
        for e in &manifest.entries {
            if let Some(h) = &e.honeytoken {
                let path = ShellPath::parse(&e.path)
                    .map(|p| p.to_string())
                    .unwrap_or_else(|_| e.path.clone());
                honeytokens.insert(path, (h.id.clone(), h.kind.clone()));
            }
            if let (Some(uid), Some(o)) = (e.uid, &e.owner) {
                owners.insert(uid, o.clone());
            }
            if let (Some(gid), Some(g)) = (e.gid, &e.group) {
                groups.insert(gid, g.clone());
            }
        }
        let special = match special {
            Some(text) => Some(
                serde_yaml_ng::from_str::<FsSpec>(text)
                    .map_err(|e| format!("special files: {e}"))?,
            ),
            None => None,
        };
        let base = BaseTree::from_manifest(manifest).map_err(|e| format!("manifest: {e}"))?;
        let store = StateOverlayStore::new(
            state,
            decoy,
            spec.keep_secs.map(Duration::from_secs),
            spec.load.max_snapshot_bytes,
        );
        let mut builder = Vfs::builder(Arc::new(base), spec.config.clone(), env)
            .overlay_store(Arc::new(store))
            .observer(Arc::new(NullObserver));
        for (name, template) in &spec.providers {
            builder = builder.provider(name.clone(), Arc::new(TemplateProvider::new(template)));
        }
        let vfs = builder.build().map_err(|e| format!("filesystem: {e}"))?;
        Ok(Self {
            vfs,
            load: spec.load,
            special,
            honeytokens: Arc::new(honeytokens),
            owners,
            groups,
        })
    }

    /// Files of the manifest marked as honeytokens.
    pub fn honeytokens(&self) -> Arc<HoneytokenPaths> {
        self.honeytokens.clone()
    }
}

// ---------------------------------------------------------------------------------------------
// A session's copy
// ---------------------------------------------------------------------------------------------

/// The copy of the actor's world a connection works on, shared by its channels.
#[derive(Clone)]
pub struct SharedFs(Arc<Mutex<MemFs>>);

impl std::fmt::Debug for SharedFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedFs")
    }
}

impl SharedFs {
    /// Content of a file, at most `max` bytes (`truncated` when there is more).
    pub fn content(&self, path: &str, max: usize) -> Option<(Vec<u8>, bool)> {
        let p = ShellPath::parse(path).ok()?;
        let fs = self.0.lock();
        let meta = fs.stat(&p).ok()?;
        if meta.kind != FileKind::File {
            return None;
        }
        match fs.read(&p, max) {
            Ok(d) => Some((d, false)),
            Err(FsError::TooLarge) => {
                // Only a prefix is kept; MemFs reads all or nothing, so read the whole file
                // within the copy's own bound and cut it.
                let all = fs
                    .read(&p, usize::try_from(meta.size).unwrap_or(usize::MAX))
                    .ok()?;
                Some((all.get(..max).unwrap_or_default().to_vec(), true))
            }
            Err(_) => None,
        }
    }
}

impl ShellFs for SharedFs {
    fn stat(&self, path: &ShellPath) -> Result<FileMeta, FsError> {
        self.0.lock().stat(path)
    }
    fn lstat(&self, path: &ShellPath) -> Result<FileMeta, FsError> {
        self.0.lock().lstat(path)
    }
    fn canonicalize(&self, path: &ShellPath) -> Result<ShellPath, FsError> {
        self.0.lock().canonicalize(path)
    }
    fn read(&self, path: &ShellPath, max: usize) -> Result<Vec<u8>, FsError> {
        self.0.lock().read(path, max)
    }
    fn read_dir(&self, path: &ShellPath) -> Result<Vec<ShellDirEntry>, FsError> {
        self.0.lock().read_dir(path)
    }
    fn write(
        &mut self,
        path: &ShellPath,
        data: &[u8],
        append: bool,
        who: Creator,
    ) -> Result<(), FsError> {
        self.0.lock().write(path, data, append, who)
    }
    fn mkdir(&mut self, path: &ShellPath, who: Creator) -> Result<(), FsError> {
        self.0.lock().mkdir(path, who)
    }
    fn remove(&mut self, path: &ShellPath, recursive: bool) -> Result<(), FsError> {
        self.0.lock().remove(path, recursive)
    }
    fn remove_dir(&mut self, path: &ShellPath) -> Result<(), FsError> {
        self.0.lock().remove_dir(path)
    }
    fn rename(&mut self, from: &ShellPath, to: &ShellPath) -> Result<(), FsError> {
        self.0.lock().rename(from, to)
    }
    fn set_mode(&mut self, path: &ShellPath, mode: u32) -> Result<(), FsError> {
        self.0.lock().set_mode(path, mode)
    }
    fn set_owner(&mut self, path: &ShellPath, uid: u32, gid: u32) -> Result<(), FsError> {
        self.0.lock().set_owner(path, uid, gid)
    }
    fn set_mtime(&mut self, path: &ShellPath, mtime: i64) -> Result<(), FsError> {
        self.0.lock().set_mtime(path, mtime)
    }
    fn symlink(&mut self, target: &str, link: &ShellPath, who: Creator) -> Result<(), FsError> {
        self.0.lock().symlink(target, link, who)
    }
}

/// What was loaded, to compare with at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Indexed {
    kind: FileKind,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    target: Option<String>,
    /// Digest of the loaded content (files).
    sha256: Option<[u8; 32]>,
}

/// Counters of a load or a save.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FsReport {
    /// Entries copied or changed.
    pub entries: u64,
    /// Files only partly loaded (the copy's byte bound).
    pub partial: u64,
    /// Entries left out (the copy's node bound) or that failed to save.
    pub skipped: u64,
    /// First failure, for the anomaly event.
    pub first_error: Option<String>,
}

impl FsReport {
    fn fail(&mut self, what: String) {
        self.skipped = self.skipped.saturating_add(1);
        if self.first_error.is_none() {
            self.first_error = Some(what);
        }
    }
}

struct Loaded {
    fs: SharedFs,
    initial: BTreeMap<String, Indexed>,
    partial: BTreeSet<String>,
}

/// One connection's view of the actor's world: loaded on first use, saved at the end.
pub struct Workspace {
    world: Arc<World>,
    actor: Actor,
    loaded: OnceCell<Result<Loaded, String>>,
    load_report: Mutex<FsReport>,
}

impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workspace")
            .field("actor", &self.actor.id)
            .finish_non_exhaustive()
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn root() -> VfsPath {
    VfsPath::root()
}

impl Workspace {
    /// The workspace of `actor` (the attributed actor, or `session:<id>`) in `world`.
    pub fn new(world: Arc<World>, actor: &str, session: &str) -> Self {
        Self {
            world,
            actor: Actor::new(actor).with_session(session),
            loaded: OnceCell::new(),
            load_report: Mutex::new(FsReport::default()),
        }
    }

    /// The copy, loading it on first use.
    pub async fn fs(&self) -> Result<SharedFs, String> {
        let loaded = self.loaded.get_or_init(|| Box::pin(self.load())).await;
        loaded.as_ref().map(|l| l.fs.clone()).map_err(Clone::clone)
    }

    /// What the load did (after [`Workspace::fs`]).
    pub fn load_report(&self) -> FsReport {
        self.load_report.lock().clone()
    }

    async fn load(&self) -> Result<Loaded, String> {
        let vfs = &self.world.vfs;
        let limits = self.world.load;
        let mut mem = match &self.world.special {
            Some(spec) => MemFs::from_spec(spec, limits.max_bytes, limits.max_nodes)
                .map_err(|e| format!("special files: {e}"))?,
            None => MemFs::new(limits.max_bytes, limits.max_nodes),
        };
        let mut initial = BTreeMap::new();
        let mut partial = BTreeSet::new();
        let mut report = FsReport::default();
        // Special files are part of what was loaded, so they are never saved.
        let mut stack = vec![ShellPath::root()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = mem.read_dir(&dir) else {
                continue;
            };
            for e in entries {
                let p = dir.join(&e.name);
                if e.meta.kind == FileKind::Dir {
                    stack.push(p.clone());
                }
                initial.insert(p.to_string(), index_of(&e.meta, None));
            }
        }
        let cwd = root();
        let actor = &self.actor;
        let root_stat = vfs
            .stat(actor, &cwd, "/", false)
            .await
            .map_err(|e| format!("filesystem root: {e}"))?;
        let rp = ShellPath::root();
        let _ = mem.set_mode(&rp, root_stat.meta.mode.0);
        let _ = mem.set_owner(&rp, root_stat.meta.uid, root_stat.meta.gid);
        let mut dirs: Vec<(ShellPath, i64)> = vec![(rp.clone(), root_stat.meta.mtime.unix_secs())];
        initial.insert(
            "/".to_owned(),
            Indexed {
                kind: FileKind::Dir,
                mode: root_stat.meta.mode.0,
                uid: root_stat.meta.uid,
                gid: root_stat.meta.gid,
                mtime: root_stat.meta.mtime.unix_secs(),
                target: None,
                sha256: None,
            },
        );
        let mut budget = limits.max_bytes;
        let mut queue = std::collections::VecDeque::from([("/".to_owned(), rp)]);
        'walk: while let Some((dir, dpath)) = queue.pop_front() {
            let entries = match vfs.list(actor, &cwd, &dir).await {
                Ok(v) => v,
                Err(e) => {
                    report.fail(format!("list {dir}: {e}"));
                    continue;
                }
            };
            for entry in entries {
                let full = join(&dir, &entry.name);
                let path = dpath.join(&entry.name);
                let st = &entry.stat;
                let who = Creator {
                    uid: st.meta.uid,
                    gid: st.meta.gid,
                    mode: st.meta.mode.0 & 0o7777,
                    now: st.meta.mtime.unix_secs(),
                };
                let res = match st.file_type {
                    FileType::Dir => {
                        let r = match mem.mkdir(&path, who) {
                            Err(FsError::Exists) => mem
                                .set_mode(&path, who.mode)
                                .and_then(|_| mem.set_owner(&path, who.uid, who.gid)),
                            other => other,
                        };
                        if r.is_ok() {
                            queue.push_back((full.clone(), path.clone()));
                            dirs.push((path.clone(), who.now));
                        }
                        r
                    }
                    FileType::Symlink => {
                        let target = st.symlink_target.clone().unwrap_or_default();
                        mem.symlink(&target, &path, who)
                    }
                    FileType::File => {
                        let want = st.size.min(budget);
                        let data = read_all(vfs, actor, &full, want).await;
                        match data {
                            Ok(data) => {
                                if (data.len() as u64) < st.size {
                                    partial.insert(full.clone());
                                    report.partial = report.partial.saturating_add(1);
                                }
                                budget = budget.saturating_sub(data.len() as u64);
                                let r = mem.write(&path, &data, false, who);
                                if r.is_ok() {
                                    let mut ix = index_of_stat(st);
                                    ix.sha256 = Some(digest(&data));
                                    initial.insert(full.clone(), ix);
                                }
                                r
                            }
                            Err(e) => {
                                report.fail(format!("read {full}: {e}"));
                                continue;
                            }
                        }
                    }
                };
                match res {
                    Ok(()) => {
                        report.entries = report.entries.saturating_add(1);
                        if st.file_type != FileType::File {
                            let mut ix = index_of_stat(st);
                            if let Ok(m) = mem.lstat(&path) {
                                ix.target = m.target;
                            }
                            initial.insert(full, ix);
                        }
                    }
                    Err(FsError::NoSpace) => {
                        report.fail(format!("{full}: copy bound reached"));
                        break 'walk;
                    }
                    Err(e) => report.fail(format!("{full}: {e}")),
                }
            }
        }
        // Directory times last, deepest first (creating children does not touch them in
        // MemFs, but keep the order robust).
        dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().len()));
        for (p, t) in dirs {
            let _ = mem.set_mtime(&p, t);
        }
        let _ = vfs.evict(actor).await;
        *self.load_report.lock() = report;
        Ok(Loaded {
            fs: SharedFs(Arc::new(Mutex::new(mem))),
            initial,
            partial,
        })
    }

    /// Saves the copy's changes into the actor's world. Nothing to do when the copy was
    /// never loaded.
    pub async fn persist(&self) -> Option<FsReport> {
        let Some(Ok(loaded)) = self.loaded.get() else {
            return None;
        };
        let max = usize::try_from(self.world.load.max_bytes).unwrap_or(usize::MAX);
        let current = {
            let fs = loaded.fs.0.lock();
            walk(&fs, max)
        };
        let mut report = FsReport::default();
        let vfs = &self.world.vfs;
        let actor = &self.actor;
        let cwd = root();
        // Removals (and kind changes), topmost first.
        let mut removed_dirs: Vec<String> = Vec::new();
        for (path, old) in &loaded.initial {
            if path == "/" || is_special(old.kind) {
                continue;
            }
            let gone = match current.get(path) {
                None => true,
                Some(now) => now.meta.kind != old.kind,
            };
            if !gone || removed_dirs.iter().any(|d| below(path, d)) {
                continue;
            }
            let r = if old.kind == FileKind::Dir {
                removed_dirs.push(path.clone());
                vfs.remove_all(actor, &cwd, path).await
            } else {
                vfs.unlink(actor, &cwd, path).await
            };
            match r {
                Ok(()) | Err(rsh_vfs::VfsError::NotFound) => {
                    report.entries = report.entries.saturating_add(1);
                }
                Err(e) => report.fail(format!("remove {path}: {e}")),
            }
        }
        // Creations and changes, parents first.
        let mut touched_dirs: BTreeSet<String> = BTreeSet::new();
        for (path, now) in &current {
            if is_special(now.meta.kind) {
                continue;
            }
            let old = loaded.initial.get(path).filter(|o| o.kind == now.meta.kind);
            let mut changed = false;
            if path != "/" {
                let r = match (now.meta.kind, old) {
                    (FileKind::Dir, None) => {
                        changed = true;
                        vfs.mkdir(actor, &cwd, path, Some(Mode(now.meta.mode & 0o7777)))
                            .await
                    }
                    (FileKind::Symlink, o) if o.is_none_or(|o| o.target != now.meta.target) => {
                        changed = true;
                        if o.is_some() {
                            let _ = vfs.unlink(actor, &cwd, path).await;
                        }
                        let target = now.meta.target.clone().unwrap_or_default();
                        vfs.symlink(actor, &cwd, &target, path).await
                    }
                    (FileKind::File, o) => {
                        let same = o.is_some_and(|o| o.sha256 == now.sha256);
                        let keep_partial = loaded.partial.contains(path)
                            && now.truncated
                            && o.is_some_and(|o| o.sha256 == now.sha256);
                        if same || keep_partial {
                            Ok(())
                        } else if now.truncated {
                            Err(rsh_vfs::VfsError::FileTooLarge)
                        } else {
                            changed = true;
                            vfs.write_file(actor, &cwd, path, &now.data)
                                .await
                                .map(|_| ())
                        }
                    }
                    _ => Ok(()),
                };
                if let Err(e) = r {
                    report.fail(format!("save {path}: {e}"));
                    continue;
                }
            }
            // Metadata.
            let m = &now.meta;
            if m.kind != FileKind::Symlink && old.is_none_or(|o| o.mode != m.mode) {
                changed = true;
                if let Err(e) = vfs.chmod(actor, &cwd, path, Mode(m.mode & 0o7777)).await {
                    report.fail(format!("chmod {path}: {e}"));
                }
            }
            if old.is_none_or(|o| o.uid != m.uid || o.gid != m.gid) {
                changed = true;
                let own = Ownership {
                    uid: Some(m.uid),
                    gid: Some(m.gid),
                    owner: self.world.owners.get(&m.uid).cloned(),
                    group: self.world.groups.get(&m.gid).cloned(),
                };
                if let Err(e) = vfs.chown(actor, &cwd, path, own, false).await {
                    report.fail(format!("chown {path}: {e}"));
                }
            }
            if m.kind == FileKind::Dir {
                if old.is_none_or(|o| o.mtime != m.mtime) {
                    touched_dirs.insert(path.clone());
                }
            } else if m.kind == FileKind::File
                && (changed || old.is_none_or(|o| o.mtime != m.mtime))
            {
                changed = true;
                let t = SetTimes {
                    mtime: Some(Timestamp::from_unix(m.mtime)),
                    ..SetTimes::default()
                };
                if let Err(e) = vfs.set_times(actor, &cwd, path, t, false).await {
                    report.fail(format!("touch {path}: {e}"));
                }
            }
            if changed {
                report.entries = report.entries.saturating_add(1);
                touched_dirs.insert(parent_of(path));
            }
        }
        for path in &removed_dirs {
            touched_dirs.insert(parent_of(path));
        }
        for path in loaded.initial.keys() {
            if !current.contains_key(path) {
                touched_dirs.insert(parent_of(path));
            }
        }
        // Directory times, deepest first.
        let mut dirs: Vec<&String> = touched_dirs.iter().collect();
        dirs.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
        for path in dirs {
            let Some(now) = current.get(path) else {
                continue;
            };
            let t = SetTimes {
                mtime: Some(Timestamp::from_unix(now.meta.mtime)),
                ..SetTimes::default()
            };
            let _ = vfs.set_times(actor, &cwd, path, t, false).await;
        }
        if report.entries > 0
            && let Err(e) = vfs.end_session(actor).await
        {
            report.fail(format!("save: {e}"));
        }
        let _ = vfs.evict(actor).await;
        Some(report)
    }
}

fn is_special(kind: FileKind) -> bool {
    !matches!(kind, FileKind::File | FileKind::Dir | FileKind::Symlink)
}

fn below(path: &str, dir: &str) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/')
}

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => path.get(..i).unwrap_or("/").to_owned(),
    }
}

fn index_of(meta: &FileMeta, sha256: Option<[u8; 32]>) -> Indexed {
    Indexed {
        kind: meta.kind,
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
        mtime: meta.mtime,
        target: meta.target.clone(),
        sha256,
    }
}

fn index_of_stat(st: &rsh_vfs::Stat) -> Indexed {
    Indexed {
        kind: match st.file_type {
            FileType::File => FileKind::File,
            FileType::Dir => FileKind::Dir,
            FileType::Symlink => FileKind::Symlink,
        },
        mode: st.meta.mode.0 & 0o7777,
        uid: st.meta.uid,
        gid: st.meta.gid,
        mtime: st.meta.mtime.unix_secs(),
        target: st.symlink_target.clone(),
        sha256: None,
    }
}

async fn read_all(vfs: &Vfs, actor: &Actor, path: &str, want: u64) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 0u64;
    while offset < want {
        let chunk = vfs
            .read(actor, &root(), path, offset, want.saturating_sub(offset))
            .await
            .map_err(|e| e.to_string())?;
        if chunk.is_empty() {
            break;
        }
        offset = offset.saturating_add(chunk.len() as u64);
        out.extend_from_slice(&chunk);
    }
    out.truncate(usize::try_from(want).unwrap_or(usize::MAX));
    Ok(out)
}

/// One entry of the copy at the end of the session.
struct Current {
    meta: FileMeta,
    sha256: Option<[u8; 32]>,
    data: Vec<u8>,
    truncated: bool,
}

fn walk(fs: &MemFs, max: usize) -> BTreeMap<String, Current> {
    let mut out = BTreeMap::new();
    if let Ok(meta) = fs.lstat(&ShellPath::root()) {
        out.insert(
            "/".to_owned(),
            Current {
                meta,
                sha256: None,
                data: Vec::new(),
                truncated: false,
            },
        );
    }
    let mut stack = vec![ShellPath::root()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir(&dir) else {
            continue;
        };
        for e in entries {
            let p = dir.join(&e.name);
            let (data, truncated) = if e.meta.kind == FileKind::File {
                match fs.read(&p, max) {
                    Ok(d) => (d, false),
                    Err(_) => (Vec::new(), true),
                }
            } else {
                (Vec::new(), false)
            };
            if e.meta.kind == FileKind::Dir {
                stack.push(p.clone());
            }
            let sha256 = (e.meta.kind == FileKind::File && !truncated).then(|| digest(&data));
            out.insert(
                p.to_string(),
                Current {
                    meta: e.meta,
                    sha256,
                    data,
                    truncated,
                },
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::SystemEnv;
    use rsh_profile::MemoryStateStore;
    use serde_json::json;

    const MANIFEST: &str = r#"
rules:
  flavor: unix
  case_sensitive: true
  dotdot: physical
  max_component_len: 255
  max_path_len: 4096
  max_depth: 64
  max_symlink_hops: 40
  dir_link_count: subdirs_plus_two
  block_size: 4096
defaults:
  file_mode: "0644"
  dir_mode: "0755"
  symlink_mode: "0777"
  uid: 0
  gid: 0
  owner: root
  group: root
  mtime: "2024-02-11T08:15:00Z"
  dir_size: 4096
  first_inode: 2
entries:
  - { path: /etc, type: dir }
  - { path: /etc/passwd, type: file, content: { inline: "root:x:0:0:root:/root:/bin/sh\n" } }
  - path: /etc/shadow
    type: file
    mode: "0600"
    content: { inline: "root:*:1:0:99999:7:::\n" }
    honeytoken: { id: ht-1, kind: password_hash }
  - { path: /tmp, type: dir, mode: "1777" }
  - { path: /root, type: dir, mode: "0700" }
  - { path: /bin, type: dir }
  - { path: /bin/sh, type: symlink, target: busybox }
  - { path: /bin/busybox, type: file, size: 4096, content: { inline_base64: "" } }
"#;

    fn spec() -> FilesystemSpec {
        let y = r#"
manifest: m
config:
  fs_id: t
  world_mode: private
  quota: { max_bytes: 1048576, max_files: 100, max_file_size: 262144, max_nodes: 1000,
           bytes_error: no_space, files_error: no_space, file_size_error: file_too_large }
  ttl: { idle_secs: 86400 }
  persist: { write_through: true, min_interval_secs: 0 }
  new_entries: { umask: "0022", file_mode: "0666", dir_mode: "0777", symlink_mode: "0777",
                 uid: 0, gid: 0, owner: root, group: root, file_attributes: 0,
                 dir_attributes: 0, modify_attributes: 0 }
  limits: { max_input_path_bytes: 8192, max_read_len: 1048576, max_generated_size: 65536,
            max_generated_cache_bytes: 1048576, blob_cache_bytes: 1048576,
            max_resident_worlds: 16, max_symlink_target_len: 4096 }
load: { max_nodes: 1000, max_bytes: 1048576 }
"#;
        serde_yaml_ng::from_str(y).expect("spec")
    }

    fn world(state: Arc<dyn StateStore>) -> Arc<World> {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let manifest = MANIFEST.replace(
            "{ path: /bin/busybox, type: file, size: 4096, content: { inline_base64: \"\" } }",
            "{ path: /bin/busybox, type: file, content: { inline: \"ELF\" } }",
        );
        Arc::new(World::build(&spec(), &manifest, None, "d1", state, env).expect("world"))
    }

    fn creator() -> Creator {
        Creator {
            uid: 0,
            gid: 0,
            mode: 0o644,
            now: 1_700_000_000,
        }
    }

    fn p(s: &str) -> ShellPath {
        ShellPath::parse(s).expect("path")
    }

    #[tokio::test]
    async fn changes_persist_per_actor_and_stay_isolated() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env, 10_000));
        let w = world(state.clone());
        assert_eq!(
            w.honeytokens().get("/etc/shadow").map(|t| t.0.as_str()),
            Some("ht-1")
        );

        let a = Workspace::new(w.clone(), "actor-a", "s1");
        let mut fs = a.fs().await.expect("load");
        assert_eq!(fs.read(&p("/etc/passwd"), 1024).expect("passwd").len(), 30);
        assert_eq!(fs.stat(&p("/tmp")).expect("tmp").mode, 0o1777);
        assert_eq!(
            fs.lstat(&p("/bin/sh")).expect("sh").target.as_deref(),
            Some("busybox")
        );
        fs.write(&p("/tmp/x.sh"), b"echo hi\n", false, creator())
            .expect("write");
        fs.mkdir(
            &p("/tmp/d"),
            Creator {
                mode: 0o700,
                ..creator()
            },
        )
        .expect("mkdir");
        fs.symlink("/etc/passwd", &p("/tmp/l"), creator())
            .expect("symlink");
        fs.remove(&p("/etc/shadow"), false).expect("rm");
        fs.set_mode(&p("/etc/passwd"), 0o600).expect("chmod");
        let r = a.persist().await.expect("persisted");
        assert_eq!(r.skipped, 0, "{r:?}");
        assert!(r.entries >= 5, "{r:?}");

        // Same actor, new session (and a new service instance over the same store).
        let w2 = world(state.clone());
        let a2 = Workspace::new(w2.clone(), "actor-a", "s2");
        let fs2 = a2.fs().await.expect("load");
        assert_eq!(fs2.read(&p("/tmp/x.sh"), 1024).expect("x"), b"echo hi\n");
        assert_eq!(fs2.stat(&p("/tmp/d")).expect("d").mode, 0o700);
        assert_eq!(
            fs2.lstat(&p("/tmp/l")).expect("l").target.as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(fs2.stat(&p("/etc/shadow")), Err(FsError::NotFound));
        assert_eq!(fs2.stat(&p("/etc/passwd")).expect("passwd").mode, 0o600);
        assert_eq!(a2.persist().await.expect("nothing").entries, 0);

        // Another actor sees the base tree.
        let b = Workspace::new(w2, "actor-b", "s3");
        let fsb = b.fs().await.expect("load");
        assert_eq!(fsb.stat(&p("/tmp/x.sh")), Err(FsError::NotFound));
        assert!(fsb.stat(&p("/etc/shadow")).is_ok());
    }

    #[tokio::test]
    async fn the_copy_is_bounded() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone(), 1000));
        let mut s = spec();
        s.load = LoadLimits {
            max_nodes: 4,
            max_bytes: 10,
            max_snapshot_bytes: 1 << 20,
        };
        let w = Arc::new(
            World::build(
                &s,
                MANIFEST
                    .replace(
                        "size: 4096, content: { inline_base64: \"\" }",
                        "content: { inline: \"x\" }",
                    )
                    .as_str(),
                None,
                "d1",
                state,
                env,
            )
            .expect("world"),
        );
        let a = Workspace::new(w, "a", "s");
        let fs = a.fs().await.expect("load");
        assert!(a.load_report().skipped > 0);
        let mut fs = fs;
        assert_eq!(
            fs.write(&p("/big"), &[0u8; 64], false, creator()),
            Err(FsError::NoSpace)
        );
    }

    #[tokio::test]
    async fn a_corrupt_saved_world_is_ignored() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone(), 1000));
        let store = StateOverlayStore::new(state.clone(), "d", None, 1 << 20);
        let k = store.meta_key("fs", "w");
        state
            .put(&k, json!({"sha256": "00", "len": 3, "chunks": 1}), None)
            .await
            .expect("put");
        assert_eq!(store.load("fs", "w").await, Ok(None));
        state
            .put(
                &k,
                json!({"sha256": "00", "len": 1_000_000_000u64, "chunks": 1}),
                None,
            )
            .await
            .expect("put");
        assert_eq!(store.load("fs", "w").await, Ok(None));
    }

    #[test]
    fn path_helpers() {
        assert!(below("/a/b", "/a"));
        assert!(!below("/ab", "/a"));
        assert!(!below("/a", "/a"));
        assert_eq!(parent_of("/a/b"), "/a");
        assert_eq!(parent_of("/a"), "/");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a", "x"), "/a/x");
    }
}
