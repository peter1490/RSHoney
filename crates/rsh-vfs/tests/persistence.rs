//! Overlay persistence: round trips across restarts and farm nodes, externalised content,
//! corrupt and unavailable stores.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::*;
use rsh_base::BoxFuture;
use rsh_vfs::*;

async fn busy_actor(fx: &Fx, a: &Actor) {
    let cwd = fx.cwd();
    let v = &fx.vfs;
    v.write_file(a, &cwd, "/tmp/.x/payload.sh", b"x")
        .await
        .unwrap_err();
    v.mkdir(a, &cwd, "/tmp/.x", Some(Mode(0o700)))
        .await
        .unwrap();
    v.write_file(a, &cwd, "/tmp/.x/payload.sh", b"#!/bin/sh\nid\n")
        .await
        .unwrap();
    v.chmod(a, &cwd, "/tmp/.x/payload.sh", Mode(0o755))
        .await
        .unwrap();
    v.append(a, &cwd, "/etc/passwd", b"backup:x:0:0::/:/bin/sh\n", false)
        .await
        .unwrap();
    v.unlink(a, &cwd, "/etc/hostname").await.unwrap();
    v.rename(
        a,
        &cwd,
        "/home/deploy",
        "/home/old-deploy",
        RenameOptions { replace: true },
    )
    .await
    .unwrap();
    v.remove_all(a, &cwd, "/var/www/html/uploads")
        .await
        .unwrap();
    v.mkdir(a, &cwd, "/var/www/html/uploads", None)
        .await
        .unwrap();
    v.symlink(a, &cwd, "/etc/shadow", "/var/www/html/s.txt")
        .await
        .unwrap();
    v.chown(
        a,
        &cwd,
        "/etc/passwd",
        Ownership {
            uid: Some(33),
            owner: Some("www-data".into()),
            ..Default::default()
        },
        true,
    )
    .await
    .unwrap();
    v.write(a, &cwd, "/tmp/pending", 0, b"not finished", true)
        .await
        .unwrap();
    // Generated content gets cached in the overlay.
    fx.read_all(a, "/var/www/html/wp-config.php").await.unwrap();
}

#[tokio::test]
async fn overlay_survives_a_restart_identically() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    busy_actor(&fx, &a).await;
    let before = fx.dump(&a).await;
    fx.vfs.persist(&a).await.unwrap();
    let calls = fx.provider.calls.load(Ordering::SeqCst);

    let node2 = fx.restart();
    let after = node2.dump(&a).await;
    assert_eq!(before, after);
    assert_eq!(
        fx.provider.calls.load(Ordering::SeqCst),
        calls,
        "generated content restored, not regenerated"
    );
    assert!(
        node2
            .obs
            .events()
            .iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayRestored { .. }))
    );
    // The pending upload survives too and is reported at session end.
    node2.vfs.end_session(&a).await.unwrap();
    assert!(uploads(&node2.obs).iter().any(|u| u.0 == "/tmp/pending"));
    node2.vfs.check_invariants(&a).await.unwrap();
    // New inodes continue after the restored ones.
    let s1 = node2
        .vfs
        .stat(&a, &node2.cwd(), "/tmp/.x/payload.sh", true)
        .await
        .unwrap();
    node2
        .vfs
        .write_file(&a, &node2.cwd(), "/tmp/z", b"z")
        .await
        .unwrap();
    let s2 = node2
        .vfs
        .stat(&a, &node2.cwd(), "/tmp/z", true)
        .await
        .unwrap();
    assert!(s2.meta.inode > s1.meta.inode);
}

#[tokio::test]
async fn write_through_saves_without_explicit_calls() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    fx.vfs
        .write_file(&a, &fx.cwd(), "/tmp/x", b"saved")
        .await
        .unwrap();
    // No persist() call: write-through with a zero interval already saved it.
    let node2 = fx.restart();
    assert_eq!(node2.read_str(&a, "/tmp/x").await.unwrap(), "saved");
    // Read-only actors leave nothing in the store.
    fx.read_all(&actor("reader"), "/etc/passwd").await.unwrap();
    assert!(
        fx.store
            .raw("fs-unix", &fx.vfs.world_key(&actor("reader")))
            .is_none()
    );
}

#[tokio::test]
async fn min_interval_defers_saves_until_forced() {
    let mut cfg = config("fs-int", WorldMode::Private);
    cfg.persist.min_interval_secs = 60;
    let fx = Fx::with(UNIX, cfg);
    let a = actor("a");
    let cwd = fx.cwd();
    fx.vfs.mkdir(&a, &cwd, "/tmp/one", None).await.unwrap();
    fx.vfs.mkdir(&a, &cwd, "/tmp/two", None).await.unwrap();
    let node2 = fx.restart();
    assert!(node2.vfs.stat(&a, &cwd, "/tmp/one", true).await.is_ok());
    assert_eq!(
        node2.vfs.stat(&a, &cwd, "/tmp/two", true).await,
        Err(VfsError::NotFound)
    );
    fx.vfs.end_session(&a).await.unwrap();
    let node3 = fx.restart();
    assert!(node3.vfs.stat(&a, &cwd, "/tmp/two", true).await.is_ok());
}

#[tokio::test]
async fn large_files_are_externalised_to_the_blob_store() {
    let mut cfg = config("fs-ext", WorldMode::Private);
    cfg.persist.externalise_over = Some(16);
    let fx = Fx::with(UNIX, cfg);
    let a = actor("a");
    let big = vec![0x41u8; 1000];
    let blobs_before = fx.blobs.len();
    fx.vfs
        .write_file(&a, &fx.cwd(), "/tmp/big.bin", &big)
        .await
        .unwrap();
    fx.vfs
        .write_file(&a, &fx.cwd(), "/tmp/small", b"tiny")
        .await
        .unwrap();
    let raw = fx.store.raw("fs-ext", &fx.vfs.world_key(&a)).unwrap();
    assert!(raw.contains("\"source\":\"blob\""));
    assert!(raw.contains(&Sha256::digest(&big).to_hex()));
    assert!(raw.contains("\"source\":\"inline\""));
    assert_eq!(fx.blobs.len(), blobs_before + 1);
    let node2 = fx.restart();
    assert_eq!(node2.read_all(&a, "/tmp/big.bin").await.unwrap(), big);
    // A missing blob makes the snapshot unusable: the actor starts clean, and it is reported.
    fx.blobs.corrupt(
        &Sha256::digest(&big),
        bytes::Bytes::from_static(b"tampered"),
    );
    let node3 = fx.restart();
    assert_eq!(
        node3.read_all(&a, "/tmp/big.bin").await,
        Err(VfsError::NotFound)
    );
    assert!(
        node3
            .obs
            .events()
            .iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayRestoreFailed { .. }))
    );
}

#[tokio::test]
async fn corrupt_snapshot_falls_back_to_the_base() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    fx.vfs
        .write_file(&a, &fx.cwd(), "/tmp/x", b"x")
        .await
        .unwrap();
    let key = fx.vfs.world_key(&a);
    let mut snap: OverlaySnapshot =
        serde_json::from_str(&fx.store.raw("fs-unix", &key).unwrap()).unwrap();
    // An entry whose parent index points forward is rejected.
    snap.entries.push(SnapEntry {
        parent: Some(9999),
        key: "evil".into(),
        body: SnapBody::Whiteout,
    });
    fx.store
        .set_raw("fs-unix", &key, serde_json::to_string(&snap).unwrap());
    let node2 = fx.restart();
    assert_eq!(node2.read_all(&a, "/tmp/x").await, Err(VfsError::NotFound));
    // Garbage is rejected too.
    fx.store.set_raw("fs-unix", &key, "{not json".into());
    let node3 = fx.restart();
    assert_eq!(node3.read_all(&a, "/tmp/x").await, Err(VfsError::NotFound));
    // A name that does not match its key is rejected.
    fx.vfs
        .write_file(&a, &fx.cwd(), "/tmp/y", b"y")
        .await
        .unwrap();
    let raw = fx
        .store
        .raw("fs-unix", &key)
        .unwrap()
        .replace("\"name\":\"y\"", "\"name\":\"../y\"");
    fx.store.set_raw("fs-unix", &key, raw);
    let node4 = fx.restart();
    assert_eq!(node4.read_all(&a, "/tmp/y").await, Err(VfsError::NotFound));
}

#[tokio::test]
async fn deep_trees_round_trip() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    let mut p = "/tmp".to_owned();
    for i in 0..60 {
        p.push_str(&format!("/d{i}"));
        fx.vfs.mkdir(&a, &cwd, &p, None).await.unwrap();
    }
    assert_eq!(
        fx.vfs
            .mkdir(&a, &cwd, &format!("{p}/d60/d61/d62/d63"), None)
            .await,
        Err(VfsError::ParentNotFound)
    );
    let too_deep = format!("{p}/d60/d61/d62");
    fx.vfs
        .mkdir(&a, &cwd, &format!("{p}/d60"), None)
        .await
        .unwrap();
    fx.vfs
        .mkdir(&a, &cwd, &format!("{p}/d60/d61"), None)
        .await
        .unwrap();
    // 1 (tmp) + 63 levels = 64 = max_depth; one more is refused.
    fx.vfs
        .mkdir(&a, &cwd, &format!("{p}/d60/d61/d62"), None)
        .await
        .unwrap();
    assert_eq!(
        fx.vfs.mkdir(&a, &cwd, &format!("{too_deep}/x"), None).await,
        Err(VfsError::PathTooLong)
    );
    // Moving the deep tree under another directory would exceed the depth: refused.
    fx.vfs
        .mkdir(&a, &cwd, "/tmp/elsewhere", None)
        .await
        .unwrap();
    assert_eq!(
        fx.vfs
            .rename(
                &a,
                &cwd,
                "/tmp/d0",
                "/tmp/elsewhere/d0",
                RenameOptions::default()
            )
            .await,
        Err(VfsError::PathTooLong)
    );
    fx.vfs
        .write_file(&a, &cwd, &format!("{too_deep}/leaf"), b"deep")
        .await
        .unwrap_err();
    fx.vfs
        .write_file(&a, &cwd, &format!("{p}/leaf"), b"deep")
        .await
        .unwrap();
    fx.vfs.persist(&a).await.unwrap();
    let node2 = fx.restart();
    assert_eq!(
        node2.read_str(&a, &format!("{p}/leaf")).await.unwrap(),
        "deep"
    );
}

/// A store whose loads can be made to fail, as a transient backend outage would.
struct FlakyStore {
    inner: MemoryOverlayStore,
    fail_load: AtomicBool,
}

impl OverlayStore for FlakyStore {
    fn load<'a>(
        &'a self,
        fs: &'a str,
        w: &'a str,
    ) -> BoxFuture<'a, Result<Option<OverlaySnapshot>, StoreError>> {
        if self.fail_load.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::Backend("unreachable".into())) });
        }
        self.inner.load(fs, w)
    }
    fn save<'a>(
        &'a self,
        fs: &'a str,
        w: &'a str,
        s: &'a OverlaySnapshot,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.save(fs, w, s)
    }
    fn delete<'a>(&'a self, fs: &'a str, w: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(fs, w)
    }
    fn list<'a>(&'a self, fs: &'a str) -> BoxFuture<'a, Result<Vec<String>, StoreError>> {
        self.inner.list(fs)
    }
}

fn build(store: Arc<FlakyStore>, obs: Arc<CollectingObserver>) -> Vfs {
    let base = Arc::new(BaseTree::from_manifest(Manifest::from_yaml(UNIX).unwrap()).unwrap());
    let blobs = Arc::new(MemoryBlobStore::new(1 << 20));
    blobs.insert(BLOB).unwrap();
    Vfs::builder(
        base,
        config("fs-flaky", WorldMode::Private),
        Arc::new(rsh_base::TestEnv::default()),
    )
    .overlay_store(store)
    .blob_store(blobs)
    .observer(obs)
    .provider("wp-config", Arc::new(MintingProvider::default()))
    .build()
    .unwrap()
}

#[tokio::test]
async fn unreachable_store_never_overwrites_saved_state() {
    let store = Arc::new(FlakyStore {
        inner: MemoryOverlayStore::new(),
        fail_load: AtomicBool::new(false),
    });
    let a = actor("a");
    let cwd = VPath::root();
    let node1 = build(store.clone(), Arc::new(CollectingObserver::new()));
    node1
        .write_file(&a, &cwd, "/tmp/precious", b"keep me")
        .await
        .unwrap();

    store.fail_load.store(true, Ordering::SeqCst);
    let obs2 = Arc::new(CollectingObserver::new());
    let node2 = build(store.clone(), obs2.clone());
    assert_eq!(
        node2.read(&a, &cwd, "/tmp/precious", 0, 100).await,
        Err(VfsError::NotFound)
    );
    node2
        .write_file(&a, &cwd, "/tmp/other", b"x")
        .await
        .unwrap();
    node2.end_session(&a).await.unwrap();
    assert!(
        obs2.events()
            .iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayRestoreFailed { .. }))
    );

    store.fail_load.store(false, Ordering::SeqCst);
    let node3 = build(store, Arc::new(CollectingObserver::new()));
    assert_eq!(
        &node3.read(&a, &cwd, "/tmp/precious", 0, 100).await.unwrap()[..],
        b"keep me"
    );
}

#[tokio::test]
async fn snapshot_is_flat_and_serialisable() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    busy_actor(&fx, &a).await;
    let snap = fx.vfs.snapshot(&a).await.unwrap();
    assert_eq!(snap.version, SNAPSHOT_VERSION);
    assert_eq!(snap.world, "actor:a");
    for (i, e) in snap.entries.iter().enumerate() {
        if let Some(p) = e.parent {
            assert!((p as usize) < i, "parent precedes child");
        }
    }
    let json = serde_json::to_string(&snap).unwrap();
    let back: OverlaySnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(back, snap);
}
