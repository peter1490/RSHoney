//! Disk shares: one rsh-vfs world per share (the base tree of the descriptor's manifest plus
//! a copy-on-write overlay per actor) served to the engine as an [`SmbFilesystem`].
//!
//! Every path the client names reaches only the virtual filesystem: the engine has already
//! refused `.`/`..`, streams and forbidden characters, and rsh-vfs resolves what is left
//! inside its virtual root (reserved device names, trailing dots and spaces, 8.3 names, long
//! names). Writes change the actor's overlay only; the service stores written files in the
//! session's recording when the client closes them. Nothing touches the host filesystem.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_proto_smb::{FileMeta, FsError, OpenIntent, SmbFilesystem, SmbPath};
use rsh_vfs::{
    Actor, BaseTree, CreateOptions, FileType, Manifest, RenameOptions, Stat, TemplateProvider,
    VPath, Vfs, VfsEvent, VfsEventKind, VfsObserver, attr,
};
use sha2::{Digest, Sha256};

use super::descriptor::{ErrorMap, ShareSpec};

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

impl ShareWorld {
    /// Builds the share `name` from its descriptor entry and manifest text.
    pub fn build(
        name: &str,
        spec: &ShareSpec,
        manifest: &str,
        errors: ErrorMap,
        env: Arc<dyn Env>,
        observer: Arc<dyn VfsObserver>,
        store: Option<Arc<dyn rsh_vfs::OverlayStore>>,
    ) -> Result<Self, String> {
        let manifest =
            Manifest::from_yaml(manifest).map_err(|e| format!("share {name}: manifest: {e}"))?;
        if manifest.rules.flavor != rsh_vfs::Flavor::Windows {
            return Err(format!(
                "share {name}: the manifest must use the windows flavour"
            ));
        }
        if !manifest.rules.drives.is_empty() {
            return Err(format!(
                "share {name}: a share manifest has no drive letters (paths start at the share root)"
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
        let base = BaseTree::from_manifest(manifest).map_err(|e| format!("share {name}: {e}"))?;
        let mut builder = Vfs::builder(Arc::new(base), spec.config.clone(), env).observer(observer);
        if let Some(store) = store {
            builder = builder.overlay_store(store);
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
        })
    }

    /// The virtual filesystem.
    pub fn vfs(&self) -> &Vfs {
        &self.vfs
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

    /// Reads a file of `actor` back for storage: at most `keep` bytes, the full size, the
    /// SHA-256 of the whole content, and whether `keep` cut it.
    pub async fn read_back(&self, actor: &Actor, path: &str, keep: u64) -> Option<ReadBack> {
        let st = self.vfs.stat(actor, &vfs_root(), path, true).await.ok()?;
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
            let b = self
                .vfs
                .read(actor, &vfs_root(), path, offset, chunk)
                .await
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

/// One session's view of a share: the actor's world.
pub struct ShareFs {
    world: Arc<ShareWorld>,
    actor: Actor,
    hits: Arc<TokenHits>,
}

impl ShareFs {
    /// The view of `actor` on `world`; honey files it opens are noted in `hits`.
    pub fn new(world: Arc<ShareWorld>, actor: Actor, hits: Arc<TokenHits>) -> Self {
        Self { world, actor, hits }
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
}

impl SmbFilesystem for ShareFs {
    fn stat<'a>(&'a self, path: &'a SmbPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move { self.stat_meta(path).await.map(|(m, _)| m) })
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
            let entries = self
                .world
                .vfs
                .list(&self.actor, &vfs_root(), &p)
                .await
                .map_err(|e| self.world.err(e))?;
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
            self.stat_meta(path).await.map(|(m, _)| m)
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

    fn rename<'a>(
        &'a self,
        from: &'a SmbPath,
        to: &'a SmbPath,
        replace: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.world
                .vfs
                .rename(
                    &self.actor,
                    &vfs_root(),
                    &share_path(from),
                    &share_path(to),
                    RenameOptions { replace },
                )
                .await
                .map_err(|e| self.world.err(e))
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
    use crate::services::smb::descriptor::SmbDescriptor;
    use crate::shared::windows::parse_descriptor;
    use rsh_base::TestEnv;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-windows")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn world() -> Arc<ShareWorld> {
        let d: SmbDescriptor = parse_descriptor(&fixture("illustrative-smb-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        let (name, spec) = d
            .shares
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("public"))
            .unwrap_or_else(|| panic!("no Public share"));
        let manifest = fixture("illustrative-share-public.yaml");
        Arc::new(
            ShareWorld::build(
                name,
                spec,
                &manifest,
                d.errors,
                Arc::new(TestEnv::default()),
                Arc::new(Router::default()),
                None,
            )
            .unwrap_or_else(|e| panic!("{e}")),
        )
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
