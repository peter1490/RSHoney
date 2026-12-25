//! The per-actor filesystem of the shell services.
//!
//! The emulated shell works on a synchronous [`ShellFs`]; the actor's world lives in an
//! rsh-vfs [`Vfs`] (a base tree from the descriptor's manifest plus the actor's copy-on-write
//! overlay, saved in the node's state store through [`StateOverlayStore`]). A session works on
//! a copy:
//!
//! 1. **Load**: the actor's view of the world is walked through the `Vfs` and copied into an
//!    in-memory [`MemFs`] (bounded by the descriptor's `load` limits), on top of the optional
//!    special-file tree (device nodes, which rsh-vfs does not model). The bytes of a file
//!    the actor has not changed are not copied: the copy holds its name and metadata, and
//!    reading it takes the bytes every session shares (text of the manifest, or the
//!    generator of the world's files without text). `load.max_bytes` bounds what a session's
//!    copy holds of its own: what it reads into the copy, creates and changes.
//! 2. **Work**: every channel of the connection shares that copy through [`SharedFs`].
//! 3. **Persist**: at the end, the copy is compared with what was loaded and the difference
//!    (moved, new, changed and removed entries, modes, owners, times) is applied to the
//!    `Vfs`, which saves the overlay. The world is then dropped from memory: the store is the
//!    source of truth, so the `ssh` and `telnet` services of a decoy (and other nodes sharing
//!    the store) see the same world.
//!
//! An entry is the same one while it keeps the copy's inode number (its own, not the world's),
//! so what was renamed or moved is saved as a rename: nothing is written again, and a file
//! far larger than the write quota is not lost by it.
//!
//! Hard links: when the copy can link ([`ShellFs::supports_links`] of the in-memory tree),
//! the world's hard links are loaded as links of the copy, `ln` makes links in the copy, and
//! the save recreates the copy's link groups in the world with [`Vfs::link`] (a link that
//! the session broke is broken in the world too). When the copy cannot link, `ln` without
//! `-s` stays a miss and linked files are copied and saved as separate files, as before.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::Env;
use rsh_clishell::shell::fs::{
    Appended, Creator, DirEntry as ShellDirEntry, FileKind, FileMeta, FsError, FsSpec, MemFs,
    ShellFs, VPath as ShellPath,
};
use rsh_profile::StateStore;
use rsh_vfs::{
    Actor, BaseTree, ContentSpec, EntryType, FileType, Flavor, Manifest, Mode, NullObserver,
    Ownership, RenameOptions, SetTimes, Stat, TemplateProvider, Timestamp, VPath as VfsPath, Vfs,
    VfsError,
};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use super::descriptor::{FilesystemSpec, LoadLimits};
use super::telemetry::HoneytokenPaths;
use crate::catalog::world::content::{Filler, FillerStore, bytes_of};
use crate::shared::overlay::StateOverlayStore;

/// Who looks at the base tree as it is, without anybody's changes.
const BASE_ACTOR: &str = "rsh:base";

// ---------------------------------------------------------------------------------------------
// The world of a service instance
// ---------------------------------------------------------------------------------------------

/// Where the bytes of a file of the base tree come from.
enum BaseSource {
    /// Text of the manifest.
    Inline(Bytes),
    /// A file the world gives no text: made from its seed.
    Generated(Filler),
}

/// A file of the base tree whose bytes sessions share.
struct BaseFile {
    source: BaseSource,
    size: u64,
    sha256: [u8; 32],
}

impl BaseFile {
    fn bytes(&self) -> Bytes {
        match &self.source {
            BaseSource::Inline(b) => b.clone(),
            BaseSource::Generated(f) => bytes_of(f),
        }
    }
}

/// The files of `manifest` whose bytes need no copy, by path.
fn base_files(manifest: &Manifest, blobs: Option<&FillerStore>) -> HashMap<String, Arc<BaseFile>> {
    let mut out = HashMap::new();
    for e in &manifest.entries {
        if e.entry_type != EntryType::File {
            continue;
        }
        let file = match &e.content {
            Some(ContentSpec::Inline(text)) => BaseFile {
                size: text.len() as u64,
                sha256: digest(text.as_bytes()),
                source: BaseSource::Inline(Bytes::copy_from_slice(text.as_bytes())),
            },
            Some(ContentSpec::Blob { sha256, size }) => {
                let Some(filler) = blobs.and_then(|b| b.filler(sha256)) else {
                    continue;
                };
                BaseFile {
                    size: *size,
                    sha256: sha256.0,
                    source: BaseSource::Generated(filler.clone()),
                }
            }
            _ => continue,
        };
        if let Ok(path) = ShellPath::parse(&e.path) {
            out.insert(path.to_string(), Arc::new(file));
        }
    }
    out
}

/// The entries a session's copy of this tree holds: the root, what the manifest and the
/// special files name, and the directories above those.
fn nodes_of(manifest: &Manifest, special: Option<&FsSpec>) -> u64 {
    let named = manifest.entries.iter().map(|e| &e.path).chain(
        special
            .into_iter()
            .flat_map(|s| s.entries.iter().map(|e| &e.path)),
    );
    let mut paths: HashSet<String> = HashSet::from(["/".to_owned()]);
    for path in named {
        let Ok(path) = ShellPath::parse(path) else {
            continue;
        };
        let path = path.to_string();
        for (i, _) in path.match_indices('/').filter(|(i, _)| *i > 0) {
            paths.extend(path.get(..i).map(str::to_owned));
        }
        paths.insert(path);
    }
    paths.len() as u64
}

/// Whether `now` is the file of the base tree that `base` is: the same node, not written,
/// renamed over or touched since.
fn untouched(now: &Stat, base: &Stat) -> bool {
    now.file_type == FileType::File
        && base.file_type == FileType::File
        && now.size == base.size
        && now.meta.inode == base.meta.inode
        && now.meta.mtime == base.meta.mtime
        && now.meta.ctime == base.meta.ctime
}

/// The filesystem of one service instance: the `Vfs` and what a session needs to copy it.
pub struct World {
    vfs: Vfs,
    /// The base tree as it is, for telling which files of an actor are untouched.
    pristine: Vfs,
    base_files: HashMap<String, Arc<BaseFile>>,
    /// The same files by content, and the sizes they come in: a file that was moved is
    /// found by its bytes.
    base_content: HashMap<[u8; 32], Arc<BaseFile>>,
    base_sizes: HashSet<u64>,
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
    /// Builds the world from the descriptor's filesystem section, its manifest (with what
    /// the decoy's world added to it), the store of the files without text and the optional
    /// special-file tree (rsh-clishell `FsSpec` YAML).
    pub fn build(
        spec: &FilesystemSpec,
        manifest: Manifest,
        blobs: Option<Arc<FillerStore>>,
        special: Option<&str>,
        decoy: &str,
        state: Arc<dyn StateStore>,
        env: Arc<dyn Env>,
    ) -> Result<Self, String> {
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
        // A session holds every entry of a world's tree: one left out would contradict
        // what the other services show. The bytes are not copied.
        if spec.world.is_some() {
            let nodes = nodes_of(&manifest, special.as_ref());
            if nodes > spec.load.max_nodes {
                return Err(format!(
                    "the filesystem with the world's content holds {nodes} entries, more than \
                     filesystem.load holds ({} objects): take fewer roots or raise load.max_nodes",
                    spec.load.max_nodes
                ));
            }
        }
        let base_files = base_files(&manifest, blobs.as_deref());
        let base_content = base_files.values().map(|f| (f.sha256, f.clone())).collect();
        let base_sizes = base_files.values().map(|f| f.size).collect();
        let base =
            Arc::new(BaseTree::from_manifest(manifest).map_err(|e| format!("manifest: {e}"))?);
        let store = StateOverlayStore::new(
            state,
            decoy,
            spec.keep_secs.map(Duration::from_secs),
            spec.load.max_snapshot_bytes,
        );
        let builder = |base: &Arc<BaseTree>, env: &Arc<dyn Env>| {
            let mut builder = Vfs::builder(base.clone(), spec.config.clone(), env.clone())
                .observer(Arc::new(NullObserver));
            if let Some(blobs) = &blobs {
                builder = builder.blob_store(blobs.clone());
            }
            for (name, template) in &spec.providers {
                builder = builder.provider(name.clone(), Arc::new(TemplateProvider::new(template)));
            }
            builder
        };
        let vfs = builder(&base, &env)
            .overlay_store(Arc::new(store))
            .build()
            .map_err(|e| format!("filesystem: {e}"))?;
        // Never written to and without a store: what it shows is the base tree.
        let pristine = builder(&base, &env)
            .build()
            .map_err(|e| format!("filesystem: {e}"))?;
        Ok(Self {
            vfs,
            pristine,
            base_files,
            base_content,
            base_sizes,
            load: spec.load,
            special,
            honeytokens: Arc::new(honeytokens),
            owners,
            groups,
        })
    }

    /// Most bytes of file content a session's copy holds.
    pub fn max_bytes(&self) -> u64 {
        self.load.max_bytes
    }

    /// Files of the manifest marked as honeytokens.
    pub fn honeytokens(&self) -> Arc<HoneytokenPaths> {
        self.honeytokens.clone()
    }
}

// ---------------------------------------------------------------------------------------------
// A session's copy
// ---------------------------------------------------------------------------------------------

/// The tree a session works on: the in-memory copy, and the files of the base tree whose
/// bytes are not in it.
struct Tree {
    mem: MemFs,
    /// Copy inode → the shared bytes of a file the session has not written.
    shared: HashMap<u64, Arc<BaseFile>>,
}

/// Blocks of 1 KiB a file of `size` bytes takes, as the copy counts them.
fn blocks_for(size: u64) -> u64 {
    size.div_ceil(4096).saturating_mul(4)
}

impl Tree {
    /// The shared bytes `meta` stands for, when the copy does not hold them.
    fn shared_of(&self, meta: &FileMeta) -> Option<&Arc<BaseFile>> {
        (meta.kind == FileKind::File)
            .then(|| self.shared.get(&meta.inode))
            .flatten()
    }

    /// `meta` with the size of the shared bytes.
    fn shown(&self, mut meta: FileMeta) -> FileMeta {
        if let Some(f) = self.shared_of(&meta) {
            meta.size = f.size;
            meta.blocks = blocks_for(f.size);
        }
        meta
    }

    fn stat(&self, path: &ShellPath) -> Result<FileMeta, FsError> {
        self.mem.stat(path).map(|m| self.shown(m))
    }

    fn lstat(&self, path: &ShellPath) -> Result<FileMeta, FsError> {
        self.mem.lstat(path).map(|m| self.shown(m))
    }

    fn read(&self, path: &ShellPath, max: usize) -> Result<Vec<u8>, FsError> {
        if let Ok(meta) = self.mem.stat(path)
            && let Some(f) = self.shared_of(&meta)
        {
            if f.size > max as u64 {
                return Err(FsError::TooLarge);
            }
            return Ok(f.bytes().to_vec());
        }
        self.mem.read(path, max)
    }

    fn read_dir(&self, path: &ShellPath) -> Result<Vec<ShellDirEntry>, FsError> {
        let mut entries = self.mem.read_dir(path)?;
        for e in &mut entries {
            if let Some(f) = self.shared_of(&e.meta) {
                e.meta.size = f.size;
                e.meta.blocks = blocks_for(f.size);
            }
        }
        Ok(entries)
    }

    /// Takes the shared bytes of the file at `path` into the copy, before they are changed
    /// in part. Counted against the copy's bound like any write.
    fn take_in(&mut self, path: &ShellPath, who: Creator) -> Result<(), FsError> {
        let Ok(meta) = self.mem.stat(path) else {
            return Ok(());
        };
        let Some(f) = self.shared_of(&meta) else {
            return Ok(());
        };
        let bytes = f.bytes();
        let who = Creator {
            now: meta.mtime,
            ..who
        };
        self.mem.write(path, &bytes, false, who)?;
        self.shared.remove(&meta.inode);
        Ok(())
    }

    fn write(
        &mut self,
        path: &ShellPath,
        data: &[u8],
        append: bool,
        who: Creator,
    ) -> Result<(), FsError> {
        if append {
            self.take_in(path, who)?;
            return self.mem.write(path, data, true, who);
        }
        let written = self.mem.stat(path).map(|m| m.inode);
        self.mem.write(path, data, false, who)?;
        if let Ok(inode) = written {
            self.shared.remove(&inode);
        }
        Ok(())
    }

    fn append(
        &mut self,
        path: &ShellPath,
        data: &[u8],
        max: usize,
        who: Creator,
    ) -> Result<Appended, FsError> {
        if let Ok(meta) = self.mem.stat(path)
            && let Some(f) = self.shared_of(&meta)
        {
            if f.size.saturating_add(data.len() as u64) > max as u64 {
                return Err(FsError::TooLarge);
            }
            self.take_in(path, who)?;
        }
        self.mem.append(path, data, max, who)
    }
}

/// The copy of the actor's world a connection works on, shared by its channels.
#[derive(Clone)]
pub struct SharedFs(Arc<Mutex<Tree>>);

impl std::fmt::Debug for SharedFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedFs")
    }
}

impl SharedFs {
    /// The whole content of a file of at most `max` bytes: of a file the session has not
    /// written, the bytes every session shares, so that holding them costs no copy.
    pub fn read_shared(&self, path: &ShellPath, max: usize) -> Result<Bytes, FsError> {
        let fs = self.0.lock();
        if let Ok(meta) = fs.mem.stat(path)
            && let Some(f) = fs.shared_of(&meta)
        {
            if f.size > max as u64 {
                return Err(FsError::TooLarge);
            }
            return Ok(f.bytes());
        }
        fs.mem.read(path, max).map(Bytes::from)
    }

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
                // within its own size and cut it.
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
        self.0.lock().mem.canonicalize(path)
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
    fn append(
        &mut self,
        path: &ShellPath,
        data: &[u8],
        max: usize,
        who: Creator,
    ) -> Result<Appended, FsError> {
        self.0.lock().append(path, data, max, who)
    }
    fn mkdir(&mut self, path: &ShellPath, who: Creator) -> Result<(), FsError> {
        self.0.lock().mem.mkdir(path, who)
    }
    fn remove(&mut self, path: &ShellPath, recursive: bool) -> Result<(), FsError> {
        self.0.lock().mem.remove(path, recursive)
    }
    fn remove_dir(&mut self, path: &ShellPath) -> Result<(), FsError> {
        self.0.lock().mem.remove_dir(path)
    }
    fn rename(&mut self, from: &ShellPath, to: &ShellPath) -> Result<(), FsError> {
        self.0.lock().mem.rename(from, to)
    }
    fn set_mode(&mut self, path: &ShellPath, mode: u32) -> Result<(), FsError> {
        self.0.lock().mem.set_mode(path, mode)
    }
    fn set_owner(&mut self, path: &ShellPath, uid: u32, gid: u32) -> Result<(), FsError> {
        self.0.lock().mem.set_owner(path, uid, gid)
    }
    fn set_mtime(&mut self, path: &ShellPath, mtime: i64) -> Result<(), FsError> {
        self.0.lock().mem.set_mtime(path, mtime)
    }
    fn set_attributes(&mut self, path: &ShellPath, attributes: u32) -> Result<(), FsError> {
        self.0.lock().mem.set_attributes(path, attributes)
    }
    fn symlink(&mut self, target: &str, link: &ShellPath, who: Creator) -> Result<(), FsError> {
        self.0.lock().mem.symlink(target, link, who)
    }
    /// The copy is always loaded from the actor's rsh-vfs world, which links; links are
    /// offered when the in-memory copy can hold them too.
    fn supports_links(&self) -> bool {
        self.0.lock().mem.supports_links()
    }
    /// A link of the copy; [`Workspace::persist`] recreates it in the world with
    /// [`Vfs::link`].
    fn link(&mut self, existing: &ShellPath, new: &ShellPath) -> Result<(), FsError> {
        self.0.lock().mem.link(existing, new)
    }
}

/// What was loaded, to compare with at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Indexed {
    /// The copy's inode number: what the entry is followed by when it moves.
    inode: u64,
    kind: FileKind,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    target: Option<String>,
    /// Digest of the loaded content (files).
    sha256: Option<[u8; 32]>,
    /// Files: the world's inode number when the file had other names in the world and was
    /// loaded as a link of the copy (its link group at load).
    group: Option<u64>,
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
    /// The copy holds hard links: the save compares link groups (otherwise each name is a
    /// file of its own, as the copy shows it).
    links: bool,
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

    /// The copy when it is already loaded (synchronous callers: the SFTP/SCP upload sink).
    pub fn loaded(&self) -> Option<SharedFs> {
        match self.loaded.get() {
            Some(Ok(l)) => Some(l.fs.clone()),
            _ => None,
        }
    }

    /// What the load did (after [`Workspace::fs`]).
    pub fn load_report(&self) -> FsReport {
        self.load_report.lock().clone()
    }

    /// The shared bytes the file at `path`, as the actor sees it, is to be read from: those
    /// of an untouched base file, or of a base file of the same content (moved, or its mode
    /// changed).
    async fn shared_source(
        &self,
        base_actor: &Actor,
        path: &str,
        st: &Stat,
    ) -> Option<Arc<BaseFile>> {
        let cwd = root();
        if let Some(file) = self.world.base_files.get(path)
            && file.size == st.size
            && self
                .world
                .pristine
                .stat(base_actor, &cwd, path, false)
                .await
                .is_ok_and(|base| untouched(st, &base))
        {
            return Some(file.clone());
        }
        if st.size == 0 || !self.world.base_sizes.contains(&st.size) {
            return None;
        }
        let data = read_all(&self.world.vfs, &self.actor, path, st.size)
            .await
            .ok()?;
        self.world
            .base_content
            .get(&digest(&data))
            .filter(|f| f.size == st.size)
            .cloned()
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
                inode: mem.lstat(&ShellPath::root()).map_or(0, |m| m.inode),
                kind: FileKind::Dir,
                mode: root_stat.meta.mode.0,
                uid: root_stat.meta.uid,
                gid: root_stat.meta.gid,
                mtime: root_stat.meta.mtime.unix_secs(),
                target: None,
                sha256: None,
                group: None,
            },
        );
        let links = mem.supports_links();
        let mut shared: HashMap<u64, Arc<BaseFile>> = HashMap::new();
        let base_actor = Actor::new(BASE_ACTOR);
        // First name loaded of each world inode with several names: (copy path, world
        // path). Bounded by the copy's node bound.
        let mut first_names: HashMap<u64, (ShellPath, String)> = HashMap::new();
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
                        let linked = st.nlink > 1 && links;
                        // Another name of a file already loaded: a link of the copy.
                        if linked
                            && let Some((first, first_full)) = first_names.get(&st.meta.inode)
                            && mem.link(first, &path).is_ok()
                        {
                            let sha256 = initial.get(first_full).and_then(|ix| ix.sha256);
                            if partial.contains(first_full) {
                                partial.insert(full.clone());
                            }
                            let mut ix = index_of_stat(st);
                            ix.sha256 = sha256;
                            ix.group = Some(st.meta.inode);
                            ix.inode = mem.lstat(&path).map_or(0, |m| m.inode);
                            initial.insert(full.clone(), ix);
                            report.entries = report.entries.saturating_add(1);
                            continue;
                        }
                        // Bytes of the base tree stay where they are.
                        if let Some(file) = self.shared_source(&base_actor, &full, st).await {
                            let r = mem.write(&path, &[], false, who);
                            if let Ok(meta) = mem.lstat(&path)
                                && r.is_ok()
                            {
                                shared.insert(meta.inode, file.clone());
                                let mut ix = index_of_stat(st);
                                ix.inode = meta.inode;
                                ix.sha256 = Some(file.sha256);
                                if linked && !first_names.contains_key(&st.meta.inode) {
                                    first_names.insert(st.meta.inode, (path.clone(), full.clone()));
                                    ix.group = Some(st.meta.inode);
                                }
                                initial.insert(full.clone(), ix);
                            }
                            r
                        } else {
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
                                        ix.inode = mem.lstat(&path).map_or(0, |m| m.inode);
                                        ix.sha256 = Some(digest(&data));
                                        if linked && !first_names.contains_key(&st.meta.inode) {
                                            first_names.insert(
                                                st.meta.inode,
                                                (path.clone(), full.clone()),
                                            );
                                            ix.group = Some(st.meta.inode);
                                        }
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
                    }
                };
                match res {
                    Ok(()) => {
                        report.entries = report.entries.saturating_add(1);
                        if st.file_type != FileType::File {
                            let mut ix = index_of_stat(st);
                            if let Ok(m) = mem.lstat(&path) {
                                ix.inode = m.inode;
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
        let _ = self.world.pristine.evict(&base_actor).await;
        *self.load_report.lock() = report;
        Ok(Loaded {
            fs: SharedFs(Arc::new(Mutex::new(Tree { mem, shared }))),
            initial,
            partial,
            links,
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
        let Changes {
            mut before,
            mut moves,
            removed,
            found,
        } = compare(&loaded.initial, &current);
        // Directories whose entries changed; their times are set again at the end.
        let mut touched_dirs: BTreeSet<String> = BTreeSet::new();
        // Where a loaded entry that moved is in the world now.
        let mut moved: HashMap<&str, String> = HashMap::new();
        // Current path → loaded path, of the moves that wait under a name of their own.
        let mut parked: HashMap<String, &str> = HashMap::new();
        // Moves first, the deepest loaded entries first: what left a directory is then out
        // of it before the directory itself moves.
        moves.sort_by_key(|(from, _)| std::cmp::Reverse(depth(from)));
        let mut spare = 0u32;
        for (from, to) in moves {
            // Straight to where it goes when nothing can be in the way: its directory
            // there is one that stays, and the name is free. Else it waits aside, so that
            // names can be exchanged and new directories made first.
            let stays = ancestors(&to).all(|a| before.get(a).is_some_and(|b| b.same_place(a)));
            let free = stays
                && matches!(
                    vfs.stat(actor, &cwd, &to, false).await,
                    Err(VfsError::NotFound)
                );
            let target = if free {
                to.clone()
            } else {
                loop {
                    let name = format!("/.rsh-moving-{spare}");
                    spare = spare.saturating_add(1);
                    if vfs.stat(actor, &cwd, &name, false).await.is_err() || spare == u32::MAX {
                        break name;
                    }
                }
            };
            let keep = RenameOptions { replace: false };
            match vfs.rename(actor, &cwd, from, &target, keep).await {
                Ok(()) => {
                    report.entries = report.entries.saturating_add(1);
                    // Both directories: the one it left and the one it came to.
                    touched_dirs.insert(parent_of(&to));
                    if let Some(dir) = found.get(parent_of(from).as_str()) {
                        touched_dirs.insert(dir.clone());
                    }
                    if !free {
                        parked.insert(to, from);
                    }
                    moved.insert(from, target);
                }
                Err(e) => {
                    // It stays where it was; what is at the new name is written as new.
                    report.fail(format!("move {from} to {to}: {e}"));
                    before.retain(|path, _| *path != to && !below(path, &to));
                }
            }
        }
        // The content of files that are to be written: what is removed here and has the same
        // bytes is kept until that write worked.
        let written: HashSet<[u8; 32]> = current
            .iter()
            .filter(|(path, now)| before.get(*path).is_none_or(|old| old.sha256 != now.sha256))
            .filter_map(|(_, now)| now.sha256)
            .collect();
        // Removals, topmost first.
        let mut removed_dirs: Vec<&str> = Vec::new();
        let mut held: Vec<(&str, FileKind, Vec<[u8; 32]>)> = Vec::new();
        for &path in &removed {
            let Some(old) = loaded.initial.get(path) else {
                continue;
            };
            if let Some(dir) = found.get(parent_of(path).as_str()) {
                touched_dirs.insert(dir.clone());
            }
            if removed_dirs.iter().any(|d| below(path, d)) {
                continue;
            }
            if old.kind == FileKind::Dir {
                removed_dirs.push(path);
            }
            // Only an entry whose name stays free can be removed later.
            let wanted: Vec<[u8; 32]> = if current.contains_key(path) {
                Vec::new()
            } else {
                removed
                    .iter()
                    .filter(|r| **r == path || below(r, path))
                    .filter_map(|r| loaded.initial.get(*r)?.sha256)
                    .filter(|sha| written.contains(sha))
                    .collect()
            };
            if !wanted.is_empty() {
                held.push((path, old.kind, wanted));
                continue;
            }
            remove(vfs, actor, &now_at(&moved, path), old.kind, &mut report).await;
        }
        // Creations and changes, parents first.
        let links = LinkGroups::new(loaded.links, &before, &current);
        // Names whose save failed: never the target of a link made below.
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        // The content that could not be written.
        let mut unsaved: HashSet<[u8; 32]> = HashSet::new();
        for (path, now) in &current {
            if is_special(now.meta.kind) {
                continue;
            }
            let mut changed = false;
            // A move that waited aside takes its place.
            if let Some(from) = parked.remove(path) {
                let aside = now_at(&moved, from);
                let over = RenameOptions { replace: true };
                match vfs.rename(actor, &cwd, &aside, path, over).await {
                    Ok(()) => {
                        changed = true;
                        moved.insert(from, path.clone());
                    }
                    Err(e) => {
                        report.fail(format!("move {from} to {path}: {e}"));
                        let back = RenameOptions { replace: false };
                        if vfs.rename(actor, &cwd, &aside, from, back).await.is_ok() {
                            moved.remove(from);
                        }
                        before.retain(|p, _| p != path && !below(p, path));
                    }
                }
            }
            let old = before.get(path).filter(|o| o.kind == now.meta.kind);
            if path != "/" {
                let plan = match now.meta.kind {
                    FileKind::File => match links.plan(path, old.is_some()) {
                        LinkPlan::LinkTo(anchor)
                            if failed.contains(anchor)
                                || vfs.stat(actor, &cwd, anchor, false).await.is_err() =>
                        {
                            // The world has no file to link to: saved by content, as when
                            // the copy cannot link.
                            LinkPlan::Content
                        }
                        p => p,
                    },
                    _ => LinkPlan::Content,
                };
                let r = match (now.meta.kind, old, plan) {
                    (FileKind::File, _, LinkPlan::SharedWithAnchor) => Ok(()),
                    (FileKind::File, o, LinkPlan::LinkTo(anchor)) => {
                        changed = true;
                        if o.is_some() {
                            let _ = vfs.unlink(actor, &cwd, path).await;
                        }
                        vfs.link(actor, &cwd, anchor, path).await
                    }
                    (FileKind::File, _, LinkPlan::Fresh) if now.truncated => {
                        Err(rsh_vfs::VfsError::FileTooLarge)
                    }
                    (FileKind::File, o, LinkPlan::Fresh) => {
                        changed = true;
                        if o.is_some() {
                            let _ = vfs.unlink(actor, &cwd, path).await;
                        }
                        vfs.write_file(actor, &cwd, path, &now.bytes())
                            .await
                            .map(|_| ())
                    }
                    (kind, old, _) => match (kind, old) {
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
                                vfs.write_file(actor, &cwd, path, &now.bytes())
                                    .await
                                    .map(|_| ())
                            }
                        }
                        _ => Ok(()),
                    },
                };
                if let Err(e) = r {
                    report.fail(format!("save {path}: {e}"));
                    failed.insert(path.as_str());
                    unsaved.extend(now.sha256);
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
        // What was held back goes now, unless a copy of it could not be saved.
        for (path, kind, wanted) in held {
            if wanted.iter().any(|sha| unsaved.contains(sha)) {
                report.fail(format!(
                    "remove {path}: kept, a copy of it could not be saved"
                ));
                continue;
            }
            remove(vfs, actor, &now_at(&moved, path), kind, &mut report).await;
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

/// What became of the loaded entries: an entry is the same one while it has the copy's
/// inode number, wherever it is now.
struct Changes<'a> {
    /// Current path → what was loaded for the entry now there.
    before: BTreeMap<String, Was<'a>>,
    /// Entries that changed their directory or name: (loaded path, current path).
    moves: Vec<(&'a str, String)>,
    /// Loaded paths of entries that are nowhere any more, parents first.
    removed: Vec<&'a str>,
    /// Loaded path → current path of the entries still there.
    found: HashMap<&'a str, String>,
}

/// What was loaded for an entry, and under which name.
struct Was<'a> {
    path: &'a str,
    ix: &'a Indexed,
}

impl std::ops::Deref for Was<'_> {
    type Target = Indexed;

    fn deref(&self) -> &Indexed {
        self.ix
    }
}

impl Was<'_> {
    fn same_place(&self, now: &str) -> bool {
        self.path == now
    }
}

/// The directories above `path`, the root left out.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .filter(|(i, _)| *i > 0)
        .filter_map(|(i, _)| path.get(..i))
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

/// Compares the tree at the end with what was loaded. Directories are followed first, so
/// that a file is looked for where its directory went.
fn compare<'a>(
    initial: &'a BTreeMap<String, Indexed>,
    current: &BTreeMap<String, Current>,
) -> Changes<'a> {
    let followed = |p: &str, kind: FileKind| p != "/" && !is_special(kind);
    // The names each inode of the copy has now, and the inodes that were loaded.
    let mut names: HashMap<u64, Vec<&str>> = HashMap::new();
    for (path, now) in current {
        if followed(path, now.meta.kind) {
            names.entry(now.meta.inode).or_default().push(path);
        }
    }
    let known: HashSet<u64> = initial.values().map(|ix| ix.inode).collect();
    // Loaded path → current path.
    let mut found: HashMap<&'a str, String> = HashMap::from([("/", "/".to_owned())]);
    let mut taken: HashSet<String> = HashSet::new();
    // Where the entry would be had only directories above it moved.
    let expected = |found: &HashMap<&str, String>, path: &str| -> Option<String> {
        let dir = found.get(parent_of(path).as_str())?;
        let name = path.get(path.rfind('/')?.saturating_add(1)..)?;
        Some(join(dir, name))
    };
    // Directories first, then the rest: by name where it is expected, by inode anywhere,
    // and last as something new made where the old one was (`rm x; echo > x`, `sed -i`),
    // which is saved as a change of it.
    for directories in [true, false] {
        for way in 0..3 {
            for (path, ix) in initial {
                if !followed(path, ix.kind)
                    || (ix.kind == FileKind::Dir) != directories
                    || found.contains_key(path.as_str())
                {
                    continue;
                }
                let is = |at: &str, inode: bool| {
                    !taken.contains(at)
                        && current.get(at).is_some_and(|now| {
                            now.meta.kind == ix.kind
                                && if inode {
                                    now.meta.inode == ix.inode
                                } else {
                                    !known.contains(&now.meta.inode)
                                }
                        })
                };
                let at = match way {
                    0 => expected(&found, path).filter(|at| is(at, true)),
                    1 => names
                        .get(&ix.inode)
                        .and_then(|n| n.iter().find(|at| is(at, true)))
                        .map(|at| (*at).to_owned()),
                    _ => expected(&found, path).filter(|at| is(at, false)),
                };
                if let Some(at) = at {
                    taken.insert(at.clone());
                    found.insert(path, at);
                }
            }
        }
    }
    let mut before = BTreeMap::new();
    let mut moves = Vec::new();
    let mut removed = Vec::new();
    for (path, ix) in initial {
        if is_special(ix.kind) {
            continue;
        }
        let Some(at) = found.get(path.as_str()) else {
            removed.push(path.as_str());
            continue;
        };
        if path != "/" && expected(&found, path).as_ref() != Some(at) {
            moves.push((path.as_str(), at.clone()));
        }
        before.insert(at.clone(), Was { path, ix });
    }
    Changes {
        before,
        moves,
        removed,
        found,
    }
}

/// Where the loaded entry `path` is in the world now: under the closest of its directories
/// that moved, or where it was.
fn now_at(moved: &HashMap<&str, String>, path: &str) -> String {
    if let Some(at) = moved.get(path) {
        return at.clone();
    }
    for dir in ancestors(path).collect::<Vec<_>>().into_iter().rev() {
        if let Some(at) = moved.get(dir) {
            return format!("{at}{}", path.get(dir.len()..).unwrap_or_default());
        }
    }
    path.to_owned()
}

/// Removes what was at `path` in the world.
async fn remove(vfs: &Vfs, actor: &Actor, path: &str, kind: FileKind, report: &mut FsReport) {
    let r = if kind == FileKind::Dir {
        vfs.remove_all(actor, &root(), path).await
    } else {
        vfs.unlink(actor, &root(), path).await
    };
    match r {
        Ok(()) | Err(VfsError::NotFound) => report.entries = report.entries.saturating_add(1),
        Err(e) => report.fail(format!("remove {path}: {e}")),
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
        inode: meta.inode,
        kind: meta.kind,
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
        mtime: meta.mtime,
        target: meta.target.clone(),
        sha256,
        group: None,
    }
}

fn index_of_stat(st: &rsh_vfs::Stat) -> Indexed {
    Indexed {
        inode: 0,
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
        group: None,
    }
}

/// How the save treats one file of the copy with respect to hard links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkPlan<'a> {
    /// Saved by its content, as any file: no link is involved, or the file's world inode is
    /// still the right one.
    Content,
    /// Another name of the world inode its group's anchor keeps: the content is saved
    /// through the anchor.
    SharedWithAnchor,
    /// Made a link of the anchor of its group in the copy (a name the world already links,
    /// else the first name in path order), replacing what the world has under this name.
    LinkTo(&'a str),
    /// Separated from the world names it no longer shares its content with: removed, then
    /// written as a file of its own.
    Fresh,
}

/// Hard-link groups of the copy at the end of the session and of the world at load. Empty
/// when the copy cannot link (each name is then saved as a file of its own).
struct LinkGroups<'a> {
    enabled: bool,
    /// Copy inode → names of a file with several names.
    now: BTreeMap<u64, BTreeSet<&'a str>>,
    now_of: HashMap<&'a str, u64>,
    /// World inode → names loaded as links of the copy that are still files of the copy.
    then: BTreeMap<u64, BTreeSet<&'a str>>,
    then_of: HashMap<&'a str, u64>,
}

impl<'a> LinkGroups<'a> {
    /// `before`: what was loaded for the entry at each current path.
    fn new(
        links: bool,
        before: &BTreeMap<String, Was<'_>>,
        current: &'a BTreeMap<String, Current>,
    ) -> Self {
        let mut g = Self {
            enabled: links,
            now: BTreeMap::new(),
            now_of: HashMap::new(),
            then: BTreeMap::new(),
            then_of: HashMap::new(),
        };
        if !g.enabled {
            return g;
        }
        for (p, c) in current {
            if c.meta.kind == FileKind::File && c.meta.nlink > 1 {
                g.now.entry(c.meta.inode).or_default().insert(p.as_str());
            }
        }
        g.now.retain(|_, names| names.len() > 1);
        for (inode, names) in &g.now {
            for n in names {
                g.now_of.insert(*n, *inode);
            }
        }
        for (p, c) in current {
            let Some(old) = before.get(p) else {
                continue;
            };
            if let Some(group) = old.group
                && old.kind == FileKind::File
                && c.meta.kind == FileKind::File
            {
                g.then.entry(group).or_default().insert(p.as_str());
            }
        }
        for (inode, names) in &g.then {
            for n in names {
                g.then_of.insert(*n, *inode);
            }
        }
        g
    }

    /// Whether `path` was loaded as a link and still has every world name it had.
    fn kept(&self, path: &str) -> bool {
        self.then_of.contains_key(path) && !self.broken(path)
    }

    /// Whether `path` still shares its world inode with a name that is no longer one of its
    /// names in the copy.
    fn broken(&self, path: &str) -> bool {
        let Some(then) = self.then_of.get(path).and_then(|i| self.then.get(i)) else {
            return false;
        };
        let now = self.now_of.get(path).and_then(|i| self.now.get(i));
        then.iter()
            .any(|m| *m != path && !now.is_some_and(|n| n.contains(m)))
    }

    /// The plan of the file `path`; `loaded`: the world had a file under this name at load.
    fn plan(&self, path: &str, loaded: bool) -> LinkPlan<'a> {
        if !self.enabled {
            return LinkPlan::Content;
        }
        let own = || {
            if loaded && self.broken(path) {
                LinkPlan::Fresh
            } else {
                LinkPlan::Content
            }
        };
        let Some(names) = self.now_of.get(path).and_then(|i| self.now.get(i)) else {
            return own();
        };
        // The anchor: a name whose world inode is still right (it exists in the world
        // whatever the save order), else the first name, saved before the others.
        let Some(anchor) = names
            .iter()
            .copied()
            .find(|n| self.kept(n))
            .or_else(|| names.iter().next().copied())
        else {
            return own();
        };
        if anchor == path {
            return own();
        }
        let then = self.then_of.get(path);
        let shares = loaded
            && self.kept(anchor)
            && self.kept(path)
            && then.is_some()
            && then == self.then_of.get(anchor);
        if shares {
            LinkPlan::SharedWithAnchor
        } else {
            LinkPlan::LinkTo(anchor)
        }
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
    /// Set for a file whose bytes the session never wrote: they are made only if the save
    /// needs them (it moved or was linked).
    shared: Option<Arc<BaseFile>>,
    truncated: bool,
}

impl Current {
    fn bytes(&self) -> Cow<'_, [u8]> {
        match &self.shared {
            Some(f) => Cow::Owned(f.bytes().to_vec()),
            None => Cow::Borrowed(&self.data),
        }
    }
}

fn walk(fs: &Tree, max: usize) -> BTreeMap<String, Current> {
    let mut out = BTreeMap::new();
    if let Ok(meta) = fs.lstat(&ShellPath::root()) {
        out.insert(
            "/".to_owned(),
            Current {
                meta,
                sha256: None,
                data: Vec::new(),
                shared: None,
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
            let shared = fs.shared_of(&e.meta).cloned();
            let (data, truncated) = if e.meta.kind == FileKind::File && shared.is_none() {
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
            let sha256 = match &shared {
                Some(f) => Some(f.sha256),
                None => (e.meta.kind == FileKind::File && !truncated).then(|| digest(&data)),
            };
            out.insert(
                p.to_string(),
                Current {
                    meta: e.meta,
                    sha256,
                    data,
                    shared,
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
    use crate::catalog::world::content::FillerStore;
    use rsh_base::SystemEnv;
    use rsh_profile::MemoryStateStore;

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
        let manifest = Manifest::from_yaml(&manifest).expect("manifest");
        Arc::new(World::build(&spec(), manifest, None, None, "d1", state, env).expect("world"))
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
    async fn hard_links_persist_as_one_file() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env, 10_000));
        let w = world(state.clone());
        let a = Workspace::new(w, "actor-a", "s1");
        let mut fs = a.fs().await.expect("load");
        assert!(fs.supports_links());
        fs.write(&p("/tmp/a"), b"one", false, creator())
            .expect("write");
        fs.link(&p("/tmp/a"), &p("/tmp/b")).expect("ln");
        let r = a.persist().await.expect("persisted");
        assert_eq!(r.skipped, 0, "{r:?}");

        // Saved and loaded again, the two names are still one file.
        let w2 = world(state.clone());
        let a2 = Workspace::new(w2, "actor-a", "s2");
        let mut fs2 = a2.fs().await.expect("load");
        let (first, second) = (
            fs2.stat(&p("/tmp/a")).expect("a"),
            fs2.stat(&p("/tmp/b")).expect("b"),
        );
        assert_eq!((first.nlink, second.nlink), (2, 2));
        assert_eq!(first.inode, second.inode);
        fs2.write(&p("/tmp/b"), b" two", true, creator())
            .expect("append");
        assert_eq!(fs2.read(&p("/tmp/a"), 16).expect("a"), b"one two");
    }

    /// A world's tree has to fit the node bound whole: the directories a manifest only
    /// implies and the special files count too.
    #[tokio::test]
    async fn a_world_tree_too_large_for_the_copy_is_refused() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone(), 1000));
        let manifest = || {
            Manifest::from_yaml(&MANIFEST.replace(
                "  - { path: /bin/busybox, type: file, size: 4096, content: { inline_base64: \"\" } }\n",
                "  - { path: /srv/a/b/c, type: file, content: { inline: \"c\" } }\n",
            ))
            .expect("manifest")
        };
        let special = "entries:\n  - { path: /dev/null, kind: char_device, rdev: [1, 3] }\n";
        let build = |max_nodes: u64| {
            let mut s = spec();
            s.world = Some(
                serde_yaml_ng::from_str("{ roots: [file_trees], share: \"/srv/{name}\" }")
                    .expect("world"),
            );
            s.load.max_nodes = max_nodes;
            World::build(
                &s,
                manifest(),
                None,
                Some(special),
                "d1",
                state.clone(),
                env.clone(),
            )
        };
        // /, etc, passwd, shadow, tmp, root, bin, sh, srv, a, b, c, dev, null.
        let why = build(13).expect_err("one short");
        assert!(why.contains("14 entries"), "{why}");
        let w = Arc::new(build(14).expect("world"));
        let a = Workspace::new(w, "a", "s");
        a.fs().await.expect("load");
        assert_eq!(a.load_report().skipped, 0, "{:?}", a.load_report());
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
        let manifest = Manifest::from_yaml(&MANIFEST.replace(
            "size: 4096, content: { inline_base64: \"\" }",
            "content: { inline: \"x\" }",
        ))
        .expect("manifest");
        let w = Arc::new(World::build(&s, manifest, None, None, "d1", state, env).expect("world"));
        let a = Workspace::new(w, "a", "s");
        let fs = a.fs().await.expect("load");
        assert!(a.load_report().skipped > 0);
        let mut fs = fs;
        assert_eq!(
            fs.write(&p("/big"), &[0u8; 64], false, creator()),
            Err(FsError::NoSpace)
        );
    }

    /// A tree of a generated 8 MiB file and two small ones, for a copy that may hold 64 KiB.
    fn shared_world(state: Arc<dyn StateStore>) -> (Arc<World>, Vec<u8>) {
        shared_world_with(state, 16 << 20, 32 << 20)
    }

    /// The same, with the quota of what an actor may write.
    fn shared_world_with(
        state: Arc<dyn StateStore>,
        max_file_size: u64,
        max_bytes: u64,
    ) -> (Arc<World>, Vec<u8>) {
        let filler = crate::catalog::world::content::Filler {
            seed: crate::catalog::world::content::seed_of(&[b"actorfs", b"big.bin"]),
            size: 8 << 20,
            kind: crate::catalog::world::content::FillKind::Binary,
            magic: Arc::from(&b"PK\x03\x04"[..]),
        };
        let bytes = crate::catalog::world::content::generate(&filler);
        let mut store = FillerStore::new();
        let sha256 = store.add(filler);
        let mut manifest = Manifest::from_yaml(&MANIFEST.replace(
            "  - { path: /bin/busybox, type: file, size: 4096, content: { inline_base64: \"\" } }\n",
            "  - { path: /tmp/note, type: file, content: { inline: \"first\\n\" } }\n",
        ))
        .expect("manifest");
        let mut big = manifest.entries.last().cloned().expect("an entry");
        big.path = "/tmp/big.bin".to_owned();
        big.content = Some(ContentSpec::Blob {
            sha256,
            size: 8 << 20,
        });
        manifest.entries.push(big);
        let mut s = spec();
        s.load = LoadLimits {
            max_nodes: 1000,
            max_bytes: 64 << 10,
            // A moved file is saved with its bytes.
            max_snapshot_bytes: 32 << 20,
        };
        s.config.quota.max_file_size = max_file_size;
        s.config.quota.max_bytes = max_bytes;
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let w = World::build(&s, manifest, Some(Arc::new(store)), None, "d1", state, env)
            .expect("world");
        (Arc::new(w), bytes)
    }

    fn held(a: &Workspace) -> u64 {
        a.loaded().expect("loaded").0.lock().mem.used_bytes()
    }

    #[tokio::test]
    async fn untouched_files_are_not_copied_into_a_session() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env, 10_000));
        let (w, bytes) = shared_world(state.clone());

        let a = Workspace::new(w.clone(), "actor-a", "s1");
        let mut fs = a.fs().await.expect("load");
        let report = a.load_report();
        assert_eq!((report.skipped, report.partial), (0, 0), "{report:?}");
        // Far less than the tree holds is in the copy.
        assert!(held(&a) < 1024, "{}", held(&a));
        let big = fs.stat(&p("/tmp/big.bin")).expect("big");
        assert_eq!((big.size, big.blocks), (8 << 20, 8 << 10));
        assert_eq!(
            fs.read_dir(&p("/tmp"))
                .expect("tmp")
                .iter()
                .map(|e| (e.name.as_str(), e.meta.size))
                .collect::<Vec<_>>(),
            [("big.bin", 8 << 20), ("note", 6)]
        );
        assert_eq!(fs.read(&p("/tmp/big.bin"), 16 << 20).expect("read"), bytes);
        assert_eq!(fs.read(&p("/tmp/big.bin"), 1024), Err(FsError::TooLarge));
        assert!(held(&a) < 1024, "reading keeps nothing: {}", held(&a));
        // Sessions that hold its bytes hold the same ones.
        let other = Workspace::new(w.clone(), "actor-c", "s9");
        let one = a.loaded().expect("loaded");
        let two = other.fs().await.expect("load");
        let one = one.read_shared(&p("/tmp/big.bin"), 16 << 20).expect("read");
        let two = two.read_shared(&p("/tmp/big.bin"), 16 << 20).expect("read");
        assert_eq!(one.as_ptr(), two.as_ptr(), "no copy of its own");
        // Saved without a change: nothing is written.
        assert_eq!(a.persist().await.expect("saved").entries, 0);

        // Appending needs the bytes: a small file takes them in, one too large for the copy
        // is refused and stays as it was.
        let b = Workspace::new(w.clone(), "actor-b", "s2");
        let mut fsb = b.fs().await.expect("load");
        fsb.append(&p("/tmp/note"), b"second\n", 1 << 20, creator())
            .expect("append");
        assert_eq!(
            fsb.read(&p("/tmp/note"), 64).expect("note"),
            b"first\nsecond\n"
        );
        assert_eq!(
            fsb.write(&p("/tmp/big.bin"), b"x", true, creator()),
            Err(FsError::NoSpace)
        );
        assert_eq!(fsb.stat(&p("/tmp/big.bin")).expect("big").size, 8 << 20);
        let report = b.persist().await.expect("saved");
        assert_eq!(report.skipped, 0, "{report:?}");
        let b2 = Workspace::new(w.clone(), "actor-b", "s3");
        assert_eq!(
            b2.fs()
                .await
                .expect("load")
                .read(&p("/tmp/note"), 64)
                .expect("note"),
            b"first\nsecond\n"
        );
        // Truncated, it holds what was written and nothing of the base.
        fs.write(&p("/tmp/big.bin"), b"gone", false, creator())
            .expect("truncate");
        assert_eq!(fs.read(&p("/tmp/big.bin"), 64).expect("read"), b"gone");
        assert_eq!(fs.stat(&p("/tmp/big.bin")).expect("big").size, 4);
    }

    /// A move costs no quota: the world's files are not copied to be saved under a new name,
    /// and one larger than anything the actor may write stays whole.
    #[tokio::test]
    async fn a_move_is_saved_as_a_move() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env, 10_000));
        let (w, bytes) = shared_world_with(state.clone(), 262_144, 1 << 20);
        let a = Workspace::new(w.clone(), "actor-a", "s1");
        let mut fs = a.fs().await.expect("load");
        fs.mkdir(&p("/tmp/dir"), creator()).expect("mkdir");
        fs.rename(&p("/tmp/big.bin"), &p("/tmp/dir/big.bin"))
            .expect("mv");
        let report = a.persist().await.expect("saved");
        assert_eq!(report.skipped, 0, "{report:?}");

        // The directory that holds it, and names that change places.
        let a = Workspace::new(w.clone(), "actor-a", "s2");
        let mut fs = a.fs().await.expect("load");
        fs.rename(&p("/tmp/dir"), &p("/root/dir")).expect("mv dir");
        fs.rename(&p("/tmp/note"), &p("/root/spare"))
            .expect("mv note");
        fs.rename(&p("/root/dir/big.bin"), &p("/tmp/note"))
            .expect("mv into the name");
        let report = a.persist().await.expect("saved");
        assert_eq!(report.skipped, 0, "{report:?}");

        let again = Workspace::new(w, "actor-a", "s3");
        let fs = again.fs().await.expect("load");
        assert_eq!(fs.read(&p("/tmp/note"), 16 << 20).expect("big"), bytes);
        assert_eq!(fs.read(&p("/root/spare"), 64).expect("note"), b"first\n");
        assert_eq!(fs.stat(&p("/tmp/big.bin")), Err(FsError::NotFound));
        assert_eq!(fs.stat(&p("/tmp/dir")), Err(FsError::NotFound));
        assert!(fs.read_dir(&p("/root/dir")).expect("dir").is_empty());

        // A copy too large to save, and the original removed: the original stays.
        let (w, _) = shared_world_with(state, 4, 1 << 20);
        let b = Workspace::new(w.clone(), "actor-b", "s4");
        let mut fs = b.fs().await.expect("load");
        let content = fs.read(&p("/tmp/note"), 64).expect("note");
        fs.write(&p("/tmp/copy"), &content, false, creator())
            .expect("cp");
        fs.remove(&p("/tmp/note"), false).expect("rm");
        let report = b.persist().await.expect("saved");
        assert!(report.skipped > 0, "{report:?}");
        let after = Workspace::new(w, "actor-b", "s5");
        let fs = after.fs().await.expect("load");
        assert_eq!(fs.read(&p("/tmp/note"), 64).expect("kept"), b"first\n");
    }

    #[tokio::test]
    async fn a_moved_or_rewritten_file_is_saved_with_its_bytes() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env, 10_000));
        let (w, bytes) = shared_world(state.clone());

        let a = Workspace::new(w.clone(), "actor-a", "s1");
        let mut fs = a.fs().await.expect("load");
        fs.rename(&p("/tmp/big.bin"), &p("/root/moved.bin"))
            .expect("mv");
        // Rewritten at the same size: not to be mistaken for the base file.
        fs.write(&p("/tmp/note"), b"other\n", false, creator())
            .expect("write");
        let report = a.persist().await.expect("saved");
        assert_eq!(report.skipped, 0, "{report:?}");

        let again = Workspace::new(w, "actor-a", "s2");
        let fs = again.fs().await.expect("load");
        assert_eq!(fs.stat(&p("/tmp/big.bin")), Err(FsError::NotFound));
        // Too large for the copy, and still whole: the bytes are those of the base file.
        assert_eq!(again.load_report().partial, 0);
        assert_eq!(fs.stat(&p("/root/moved.bin")).expect("moved").size, 8 << 20);
        assert_eq!(
            fs.read(&p("/root/moved.bin"), 16 << 20).expect("read"),
            bytes
        );
        assert_eq!(fs.read(&p("/tmp/note"), 64).expect("note"), b"other\n");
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
