//! The engine's [`FtpFileSystem`] over an rsh-vfs [`Vfs`]: the decoy's base tree with the
//! actor's copy-on-write overlay.
//!
//! The engine resolves every path inside the session's jail and passes absolute
//! [`FtpPath`]s; rsh-vfs resolves them again inside its virtual root (`..`, symbolic links,
//! long and odd names cannot leave it) and enforces the descriptor's quotas. Nothing here
//! touches the host file system. Names that are not UTF-8 are decoded lossily (rsh-vfs names
//! are `&str`); the raw bytes stay in the engine's events and the recording.
//!
//! An upload is an rsh-vfs handle: opened (created, truncated) when the transfer starts,
//! written at its position while data arrives, closed when the engine finishes the transfer.
//! A transfer the engine abandons (refused data connection, write error, connection lost)
//! leaves its handle to the session, which closes it at the next upload and at the end of
//! the session ([`ActorFs::close_all`]). Downloads read by path: the engine reads in chunks
//! with no open or close of its own.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_proto_ftp::{
    DirEntry, FileKind, FileMeta, FileWriter, FsError, FtpFileSystem, FtpPath, WriteMode,
};
use rsh_vfs::{
    Actor, FileHandle, FileType, Mode, OpenOptions, Ownership, RenameOptions, Stat, VPath, Vfs,
    VfsError,
};
use std::collections::BTreeMap;

/// Largest number of bytes asked of the store in one read (the engine reads in chunks).
const MAX_READ: usize = 1024 * 1024;

/// The upload handles of one session.
#[derive(Debug, Default)]
struct Uploads {
    /// Handles of transfers in progress, by handle id.
    live: HashMap<u64, FileHandle>,
    /// Handles of transfers the engine abandoned, to close.
    orphans: Vec<FileHandle>,
}

/// One actor's view of the decoy's file system.
pub struct ActorFs {
    vfs: Arc<Vfs>,
    actor: Actor,
    /// Bounded by the world's `limits.max_open_handles` (rsh-vfs refuses more).
    uploads: Arc<Mutex<Uploads>>,
    /// What new entries of each account belong to (decoys that live in a world); without
    /// one, they belong to whoever the descriptor's `new_entries` names.
    owners: Arc<BTreeMap<String, Ownership>>,
    /// That of the account logged in.
    owner: Mutex<Option<Ownership>>,
}

impl std::fmt::Debug for ActorFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorFs")
            .field("fs_id", &self.vfs.fs_id())
            .field("actor", &self.actor.id)
            .finish()
    }
}

/// The rsh-vfs path text of an engine path: absolute, `/`-separated, lossy UTF-8.
pub fn vfs_path(p: &FtpPath) -> String {
    let mut out = String::from("/");
    for (i, c) in p.components().iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&String::from_utf8_lossy(c));
    }
    out
}

/// The engine error of an rsh-vfs error.
pub fn fs_error(e: VfsError) -> FsError {
    match e {
        VfsError::NotFound | VfsError::ParentNotFound | VfsError::NoSuchDrive => FsError::NotFound,
        VfsError::NotADirectory => FsError::NotADirectory,
        VfsError::IsADirectory => FsError::IsADirectory,
        VfsError::AlreadyExists => FsError::AlreadyExists,
        VfsError::DirectoryNotEmpty => FsError::NotEmpty,
        VfsError::PermissionDenied | VfsError::NotPermitted | VfsError::Busy => {
            FsError::PermissionDenied
        }
        VfsError::ReadOnlyFilesystem => FsError::ReadOnly,
        VfsError::NoSpace | VfsError::QuotaExceeded | VfsError::FileTooLarge => FsError::NoSpace,
        other => FsError::Other(other.to_string()),
    }
}

fn meta_of(s: &Stat) -> FileMeta {
    let kind = match s.file_type {
        FileType::File => FileKind::File,
        FileType::Dir => FileKind::Dir,
        FileType::Symlink => FileKind::Symlink {
            target: s
                .symlink_target
                .as_deref()
                .unwrap_or_default()
                .as_bytes()
                .to_vec(),
        },
    };
    let m = &s.meta;
    FileMeta {
        kind,
        size: s.size,
        mtime: m.mtime.unix_secs(),
        mode: m.mode.0 & 0o7777,
        nlink: u32::try_from(s.nlink).unwrap_or(u32::MAX),
        owner: m.owner.clone().unwrap_or_else(|| m.uid.to_string()),
        group: m.group.clone().unwrap_or_else(|| m.gid.to_string()),
        uid: m.uid,
        gid: m.gid,
    }
}

impl ActorFs {
    /// The view of `actor`.
    pub fn new(vfs: Arc<Vfs>, actor: Actor) -> Self {
        Self::with_owners(vfs, actor, Arc::default())
    }

    /// The same, with what the new entries of each account belong to.
    pub fn with_owners(
        vfs: Arc<Vfs>,
        actor: Actor,
        owners: Arc<BTreeMap<String, Ownership>>,
    ) -> Self {
        Self {
            owners,
            owner: Mutex::default(),
            vfs,
            actor,
            uploads: Arc::default(),
        }
    }

    /// `principal` logged in: what it makes from now on is its own.
    pub fn logged_in(&self, principal: &str) {
        *self.owner.lock() = self.owners.get(&principal.to_lowercase()).cloned();
    }

    /// Gives the entry just made at `path` to the account logged in.
    async fn take_ownership(&self, path: &str) {
        let Some(owner) = self.owner.lock().clone() else {
            return;
        };
        let made = self
            .vfs
            .chown(&self.actor, &Self::root(), path, owner, false)
            .await;
        if let Err(e) = made {
            tracing::debug!(error = %e, "ftp: the new entry keeps the default owner");
        }
    }

    fn root() -> VPath {
        VPath::root()
    }

    /// Closes the handles of transfers the engine abandoned.
    async fn close_orphans(&self) {
        let orphans = std::mem::take(&mut self.uploads.lock().orphans);
        for h in orphans {
            let _ = self.vfs.close(&self.actor, &h).await;
        }
    }

    /// Closes every upload handle still open (end of the session, after the engine
    /// returned): abandoned transfers and any the engine never finished.
    pub async fn close_all(&self) {
        let all: Vec<FileHandle> = {
            let mut g = self.uploads.lock();
            let mut v = std::mem::take(&mut g.orphans);
            v.extend(std::mem::take(&mut g.live).into_values());
            v
        };
        for h in all {
            if let Err(e) = self.vfs.close(&self.actor, &h).await {
                tracing::debug!(error = %e, "ftp: upload handle close");
            }
        }
    }
}

impl FtpFileSystem for ActorFs {
    fn stat<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<FileMeta, FsError>> {
        Box::pin(async move {
            self.vfs
                .stat(&self.actor, &Self::root(), &vfs_path(path), true)
                .await
                .map(|s| meta_of(&s))
                .map_err(fs_error)
        })
    }

    fn list<'a>(
        &'a self,
        dir: &'a FtpPath,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        Box::pin(async move {
            let entries = self
                .vfs
                .list(&self.actor, &Self::root(), &vfs_path(dir))
                .await
                .map_err(fs_error)?;
            Ok(entries
                .into_iter()
                .take(max)
                .map(|e| DirEntry {
                    name: e.name.into_bytes(),
                    meta: meta_of(&e.stat),
                })
                .collect())
        })
    }

    fn read<'a>(
        &'a self,
        path: &'a FtpPath,
        offset: u64,
        len: usize,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async move {
            let len = u64::try_from(len.min(MAX_READ)).unwrap_or(0);
            self.vfs
                .read(&self.actor, &Self::root(), &vfs_path(path), offset, len)
                .await
                .map_err(fs_error)
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FtpPath, _now: i64) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let path = vfs_path(path);
            self.vfs
                .mkdir(&self.actor, &Self::root(), &path, None)
                .await
                .map_err(fs_error)?;
            self.take_ownership(&path).await;
            Ok(())
        })
    }

    /// `SITE CHMOD`: the permission bits are kept in the actor's overlay (rsh-vfs checks
    /// that the actor owns the entry, as `chmod(2)` does).
    fn set_mode<'a>(&'a self, path: &'a FtpPath, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.vfs
                .chmod(
                    &self.actor,
                    &Self::root(),
                    &vfs_path(path),
                    Mode(mode & 0o7777),
                )
                .await
                .map_err(fs_error)
        })
    }

    fn remove_file<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.vfs
                .unlink(&self.actor, &Self::root(), &vfs_path(path))
                .await
                .map_err(fs_error)
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a FtpPath) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.vfs
                .rmdir(&self.actor, &Self::root(), &vfs_path(path))
                .await
                .map_err(fs_error)
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FtpPath,
        to: &'a FtpPath,
        _now: i64,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.vfs
                .rename(
                    &self.actor,
                    &Self::root(),
                    &vfs_path(from),
                    &vfs_path(to),
                    RenameOptions { replace: true },
                )
                .await
                .map_err(fs_error)
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a FtpPath,
        mode: WriteMode,
        offset: u64,
        _now: i64,
    ) -> BoxFuture<'a, Result<Box<dyn FileWriter>, FsError>> {
        Box::pin(async move {
            self.close_orphans().await;
            let p = vfs_path(path);
            let opts = OpenOptions {
                read: false,
                write: true,
                append: false,
                create: true,
                exclusive: mode == WriteMode::Unique,
                truncate: mode == WriteMode::Store && offset == 0,
                mode: None,
            };
            let new = matches!(
                self.vfs.stat(&self.actor, &Self::root(), &p, true).await,
                Err(VfsError::NotFound)
            );
            let (handle, stat) = self
                .vfs
                .open(&self.actor, &Self::root(), &p, opts)
                .await
                .map_err(fs_error)?;
            if new {
                self.take_ownership(&p).await;
            }
            let position = match mode {
                WriteMode::Append => stat.size,
                WriteMode::Store if offset > 0 => {
                    // REST + STOR keeps the first `offset` bytes.
                    let keep = offset.min(stat.size);
                    if let Err(e) = self.vfs.set_len(&self.actor, &handle, keep).await {
                        let _ = self.vfs.close(&self.actor, &handle).await;
                        return Err(fs_error(e));
                    }
                    keep
                }
                _ => 0,
            };
            self.uploads.lock().live.insert(handle.id(), handle.clone());
            Ok(Box::new(VfsWriter {
                vfs: self.vfs.clone(),
                actor: self.actor.clone(),
                path: p,
                handle: Some(handle),
                uploads: self.uploads.clone(),
                position,
            }) as Box<dyn FileWriter>)
        })
    }
}

/// One upload into the overlay, through its handle.
struct VfsWriter {
    vfs: Arc<Vfs>,
    actor: Actor,
    path: String,
    /// `None` once the transfer is finished.
    handle: Option<FileHandle>,
    uploads: Arc<Mutex<Uploads>>,
    position: u64,
}

impl Drop for VfsWriter {
    /// A transfer dropped without [`FileWriter::finish`] leaves its handle to the session.
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let mut g = self.uploads.lock();
            g.live.remove(&h.id());
            g.orphans.push(h);
        }
    }
}

impl FileWriter for VfsWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if chunk.is_empty() {
                return Ok(());
            }
            let Some(h) = &self.handle else {
                return Err(FsError::Other("upload finished".into()));
            };
            self.vfs
                .write_at(&self.actor, h, Some(self.position), chunk)
                .await
                .map_err(fs_error)?;
            self.position = self
                .position
                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            Ok(())
        })
    }

    /// Reports the upload (and saves the overlay, as before handles), then closes the
    /// handle.
    fn finish(self: Box<Self>) -> BoxFuture<'static, Result<(), FsError>> {
        let mut this = self;
        Box::pin(async move {
            let finished = this
                .vfs
                .finish_write(&this.actor, &VPath::root(), &this.path)
                .await;
            let closed = match this.handle.clone() {
                Some(h) => {
                    let r = this.vfs.close(&this.actor, &h).await;
                    this.uploads.lock().live.remove(&h.id());
                    this.handle = None;
                    r
                }
                None => Ok(()),
            };
            finished.and(closed).map_err(fs_error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::{Env, SystemEnv};
    use rsh_vfs::{BaseTree, Manifest};

    const MANIFEST: &str = r#"
rules: { flavor: unix, case_sensitive: true, dotdot: physical, max_component_len: 255,
  max_path_len: 4096, max_depth: 32, max_symlink_hops: 8, dir_link_count: subdirs_plus_two,
  block_size: 4096 }
defaults: { file_mode: "0644", dir_mode: "0755", symlink_mode: "0777", uid: 0, gid: 0,
  owner: root, group: root, mtime: "2026-01-01T00:00:00Z", dir_size: 4096, first_inode: 2 }
entries:
  - { path: /pub/readme.txt, type: file, content: { inline: "hello\n" } }
  - { path: /pub/link, type: symlink, target: /etc }
  - { path: /etc/secret, type: file, content: { inline: "s" } }
"#;

    const CONFIG: &str = r#"
fs_id: unit
world_mode: private
read_only: false
quota: { max_bytes: 4096, max_files: 16, max_file_size: 1024, max_nodes: 64,
  bytes_error: no_space, files_error: no_space, file_size_error: file_too_large }
ttl: { idle_secs: 3600 }
persist: { write_through: false, min_interval_secs: 0 }
new_entries: { umask: "0022", file_mode: "0666", dir_mode: "0777", symlink_mode: "0777",
  uid: 0, gid: 0, owner: root, group: root, file_attributes: 0, dir_attributes: 0,
  modify_attributes: 0 }
limits: { max_input_path_bytes: 4096, max_read_len: 65536, max_generated_size: 4096,
  max_generated_cache_bytes: 4096, blob_cache_bytes: 4096, max_resident_worlds: 8,
  max_symlink_target_len: 256 }
"#;

    fn vfs() -> Arc<Vfs> {
        let manifest = Manifest::from_yaml(MANIFEST).unwrap_or_else(|e| panic!("{e}"));
        let base = BaseTree::from_manifest(manifest).unwrap_or_else(|e| panic!("{e}"));
        let config = serde_yaml_ng::from_str(CONFIG).unwrap_or_else(|e| panic!("{e}"));
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        Arc::new(
            Vfs::builder(Arc::new(base), config, env)
                .build()
                .unwrap_or_else(|e| panic!("{e}")),
        )
    }

    fn path(s: &str) -> FtpPath {
        FtpPath::parse(s)
    }

    #[tokio::test]
    async fn reads_lists_and_writes_per_actor() {
        let v = vfs();
        let a = ActorFs::new(v.clone(), Actor::new("a"));
        let b = ActorFs::new(v, Actor::new("b"));
        let m = a
            .stat(&path("/pub/readme.txt"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.size, 6);
        assert_eq!(m.owner, "root");
        let data = a
            .read(&path("/pub/readme.txt"), 1, 3)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(&data[..], b"ell");
        let mut w = a
            .open_write(&path("/pub/up.bin"), WriteMode::Store, 0, 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        w.write(b"abc").await.unwrap_or_else(|e| panic!("{e}"));
        w.write(b"def").await.unwrap_or_else(|e| panic!("{e}"));
        w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        let mut w = a
            .open_write(&path("/pub/up.bin"), WriteMode::Append, 0, 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        w.write(b"!").await.unwrap_or_else(|e| panic!("{e}"));
        w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        let got = a
            .read(&path("/pub/up.bin"), 0, 100)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(&got[..], b"abcdef!");
        // REST 2 + STOR keeps the first two bytes.
        let mut w = a
            .open_write(&path("/pub/up.bin"), WriteMode::Store, 2, 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        w.write(b"Z").await.unwrap_or_else(|e| panic!("{e}"));
        w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        let got = a
            .read(&path("/pub/up.bin"), 0, 100)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(&got[..], b"abZ");
        // STOU refuses an existing name.
        let r = a
            .open_write(&path("/pub/up.bin"), WriteMode::Unique, 0, 0)
            .await;
        assert_eq!(r.err(), Some(FsError::AlreadyExists));
        // Another actor sees the base tree only.
        assert_eq!(
            b.stat(&path("/pub/up.bin")).await.err(),
            Some(FsError::NotFound)
        );
        let names: Vec<Vec<u8>> = a
            .list(&path("/pub"), 10)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&b"up.bin".to_vec()));
        assert!(a.list(&path("/pub"), 1).await.map(|v| v.len()) == Ok(1));
    }

    #[tokio::test]
    async fn quotas_and_odd_names_stay_inside() {
        let v = vfs();
        let a = ActorFs::new(v, Actor::new("a"));
        let mut w = a
            .open_write(&path("/pub/big"), WriteMode::Store, 0, 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let r = w.write(&[0u8; 2048]).await;
        assert_eq!(r.err(), Some(FsError::NoSpace));
        // Non-UTF-8, traversal-looking and absolute-looking names are names in the tree.
        let odd = FtpPath::from_components(vec![b"pub".to_vec(), vec![0xff, b'.', b'.', 0xfe]]);
        let mut w = a
            .open_write(&odd, WriteMode::Store, 0, 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        w.write(b"x").await.unwrap_or_else(|e| panic!("{e}"));
        w.finish().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(vfs_path(&odd), "/pub/\u{fffd}..\u{fffd}");
        // A symbolic link to an absolute path is re-rooted in the virtual tree.
        let m = a
            .stat(&path("/pub/link/secret"))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.size, 1);
    }
}
