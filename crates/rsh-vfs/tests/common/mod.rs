//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use rsh_base::{BoxFuture, TestEnv};
use rsh_vfs::*;

pub const UNIX: &str = include_str!("../fixtures/illustrative-unix.yaml");
pub const WINDOWS: &str = include_str!("../fixtures/illustrative-windows.yaml");
/// A Windows tree with alternate data streams.
pub const ADS: &str = r#"
# UNVERIFIED — not captured from a reference system
rules:
  flavor: windows
  case_sensitive: false
  dotdot: lexical
  max_component_len: 255
  max_path_len: 260
  max_depth: 64
  max_symlink_hops: 31
  drives: [C]
  alternate_streams: true
  strip_default_stream: true
  short_names: true
  dir_link_count: one
  block_size: 4096
defaults:
  file_mode: "0644"
  dir_mode: "0755"
  symlink_mode: "0777"
  uid: 0
  gid: 0
  file_attributes: [archive]
  mtime: "2023-06-01T10:00:00Z"
  dir_size: 0
  first_inode: 5
entries:
  - path: 'C:\data\download.exe'
    type: file
    content: { inline: "MZmain" }
    streams:
      - { name: Zone.Identifier, content: { inline: "[ZoneTransfer]\r\nZoneId=3\r\n" } }
  - { path: 'C:\data\plain.txt', type: file, content: { inline: "plain" } }
  - { path: 'C:\data\readonly.txt', type: file, attributes: [readonly], content: { inline: "ro" } }
  - { path: 'C:\temp', type: dir }
  - path: 'C:\shared'
    type: dir
    attributes: [readonly]
    streams:
      - { name: meta, content: { inline: "dirmeta" } }
"#;
/// Content of the blob the Unix fixture references.
pub const BLOB: &[u8] =
    b"-- MySQL dump 10.13  Distrib 5.7.42\n-- Host: localhost    Database: wordpress\n";

pub fn config(fs_id: &str, mode: WorldMode) -> VfsConfig {
    VfsConfig {
        fs_id: fs_id.into(),
        world_mode: mode,
        read_only: false,
        quota: QuotaConfig {
            max_bytes: 1 << 20,
            max_files: 100,
            max_file_size: 256 << 10,
            max_nodes: 1000,
            bytes_error: QuotaError::NoSpace,
            files_error: QuotaError::NoSpace,
            file_size_error: QuotaError::FileTooLarge,
        },
        ttl: TtlConfig {
            idle_secs: Some(7 * 86_400),
            max_age_secs: None,
        },
        persist: PersistConfig {
            write_through: true,
            min_interval_secs: 0,
            externalise_over: None,
            partial_restore: false,
        },
        new_entries: NewEntryDefaults {
            umask: Mode(0o022),
            file_mode: Mode(0o666),
            dir_mode: Mode(0o777),
            symlink_mode: Mode(0o777),
            uid: 0,
            gid: 0,
            owner: Some("root".into()),
            group: Some("root".into()),
            file_attributes: Attributes(0),
            dir_attributes: Attributes(0),
            modify_attributes: Attributes(0),
        },
        limits: Limits {
            max_input_path_bytes: 8192,
            max_read_len: 1 << 20,
            max_generated_size: 1 << 16,
            max_generated_cache_bytes: 1 << 20,
            blob_cache_bytes: 1 << 20,
            max_resident_worlds: 64,
            max_symlink_target_len: 4096,
            max_security_len: 64 * 1024,
            max_security_bytes: 1024 * 1024,
            max_security_bytes_per_actor: None,
            max_open_handles: 1024,
            max_open_handles_per_actor: None,
            max_streams_per_file: 64,
        },
        atime: Default::default(),
        actor_quota: None,
    }
}

/// Generates a wp-config with a secret unique to the world and to the call, so tests can tell
/// whether content was cached.
#[derive(Debug, Default)]
pub struct MintingProvider {
    pub calls: AtomicUsize,
}

impl ContentProvider for MintingProvider {
    fn generate<'a>(
        &'a self,
        req: &'a GenerateRequest,
    ) -> BoxFuture<'a, Result<Generated, ProviderError>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let db = req
            .params
            .get("db_name")
            .and_then(|v| v.as_str())
            .unwrap_or("db")
            .to_owned();
        let secret = format!(
            "pw-{}-{n}",
            &Sha256::digest(req.world.as_bytes()).to_hex()[..12]
        );
        let prefix = format!("<?php\ndefine('DB_NAME', '{db}');\ndefine('DB_PASSWORD', '");
        let content = format!("{prefix}{secret}');\n");
        let token = MintedToken {
            token_id: "ht-wpconfig".into(),
            kind: "db_password".into(),
            value: secret.clone(),
            offset: Some(prefix.len() as u64),
            len: Some(secret.len() as u64),
        };
        Box::pin(async move {
            Ok(Generated {
                content: Bytes::from(content),
                minted: vec![token],
            })
        })
    }
}

pub struct Fx {
    pub vfs: Arc<Vfs>,
    pub env: Arc<TestEnv>,
    pub obs: Arc<CollectingObserver>,
    pub store: Arc<MemoryOverlayStore>,
    pub blobs: Arc<MemoryBlobStore>,
    pub provider: Arc<MintingProvider>,
    pub manifest: String,
    pub config: VfsConfig,
}

impl Fx {
    pub fn unix(mode: WorldMode) -> Self {
        Self::with(UNIX, config("fs-unix", mode))
    }

    pub fn windows(mode: WorldMode) -> Self {
        Self::with(WINDOWS, config("fs-win", mode))
    }

    pub fn with(manifest: &str, config: VfsConfig) -> Self {
        let blobs = Arc::new(MemoryBlobStore::new(64 << 20));
        blobs.insert(BLOB).ok();
        Self::assemble(
            manifest,
            config,
            Arc::new(TestEnv::default()),
            Arc::new(MemoryOverlayStore::new()),
            blobs,
            Arc::new(MintingProvider::default()),
        )
    }

    fn assemble(
        manifest: &str,
        config: VfsConfig,
        env: Arc<TestEnv>,
        store: Arc<MemoryOverlayStore>,
        blobs: Arc<MemoryBlobStore>,
        provider: Arc<MintingProvider>,
    ) -> Self {
        let base = match Manifest::from_yaml(manifest).and_then(BaseTree::from_manifest) {
            Ok(b) => Arc::new(b),
            Err(e) => panic!("fixture manifest: {e}"),
        };
        let obs = Arc::new(CollectingObserver::new());
        let vfs = match Vfs::builder(base, config.clone(), env.clone())
            .blob_store(blobs.clone())
            .overlay_store(store.clone())
            .observer(obs.clone())
            .provider("wp-config", provider.clone())
            .build()
        {
            Ok(v) => Arc::new(v),
            Err(e) => panic!("build: {e}"),
        };
        Fx {
            vfs,
            env,
            obs,
            store,
            blobs,
            provider,
            manifest: manifest.to_owned(),
            config,
        }
    }

    /// A new filesystem over the same stores, clock and provider: a restart, or another farm
    /// node.
    pub fn restart(&self) -> Self {
        self.restart_with(self.config.clone())
    }

    pub fn restart_with(&self, config: VfsConfig) -> Self {
        Self::assemble(
            &self.manifest,
            config,
            self.env.clone(),
            self.store.clone(),
            self.blobs.clone(),
            self.provider.clone(),
        )
    }

    pub fn cwd(&self) -> VPath {
        self.vfs.default_cwd()
    }

    pub async fn read_all(&self, a: &Actor, path: &str) -> Result<Vec<u8>, VfsError> {
        self.vfs
            .read(a, &self.cwd(), path, 0, u64::MAX)
            .await
            .map(|b| b.to_vec())
    }

    pub async fn read_str(&self, a: &Actor, path: &str) -> Result<String, VfsError> {
        self.read_all(a, path)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    pub async fn names(&self, a: &Actor, path: &str) -> Result<Vec<String>, VfsError> {
        self.vfs
            .list(a, &self.cwd(), path)
            .await
            .map(|v| v.into_iter().map(|e| e.name).collect())
    }

    /// Every entry reachable from the root (links not followed): path, stat, and content of
    /// files.
    pub async fn dump(&self, a: &Actor) -> Vec<(String, Stat, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let root = self.vfs.display(&VPath::root());
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let entries = match self.vfs.list(a, &VPath::root(), &dir).await {
                Ok(e) => e,
                Err(e) => panic!("list {dir}: {e}"),
            };
            for e in entries {
                let content = if e.stat.file_type == FileType::File {
                    self.read_all(a, &e.stat.path).await.ok()
                } else {
                    None
                };
                if e.stat.file_type == FileType::Dir {
                    stack.push(e.stat.path.clone());
                }
                out.push((e.stat.path.clone(), e.stat, content));
            }
        }
        out.sort_by(|x, y| x.0.cmp(&y.0));
        out
    }
}

pub fn actor(id: &str) -> Actor {
    Actor::new(id).with_session(format!("ses-{id}"))
}

pub fn creds(uid: u32, gid: u32, name: &str) -> Creds {
    Creds {
        uid,
        gid,
        groups: vec![],
        user_name: Some(name.into()),
        group_name: Some(name.into()),
    }
}

/// Upload events in order.
pub fn uploads(obs: &CollectingObserver) -> Vec<(String, Sha256, u64, bool)> {
    obs.events()
        .into_iter()
        .filter_map(|e| match e.kind {
            VfsEventKind::Upload {
                path,
                sha256,
                size,
                created,
            } => Some((path, sha256, size, created)),
            _ => None,
        })
        .collect()
}
