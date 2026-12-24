//! Reads of blob-backed files: the world is not held while a blob is fetched, and readers of
//! one blob share the fetch.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::{BoxFuture, TestEnv};
use rsh_vfs::*;
use tokio::sync::Semaphore;

/// A blob store whose reads wait until the test lets them pass.
struct GatedStore {
    inner: MemoryBlobStore,
    gate: Semaphore,
    gets: AtomicUsize,
}

impl BlobStore for GatedStore {
    fn get<'a>(&'a self, sha256: &'a Sha256) -> BoxFuture<'a, Result<Option<Bytes>, StoreError>> {
        Box::pin(async move {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.gate
                .acquire()
                .await
                .map_err(|_| StoreError::Rejected("closed".into()))?
                .forget();
            self.inner.get(sha256).await
        })
    }

    fn put(&self, data: Bytes) -> BoxFuture<'_, Result<Sha256, StoreError>> {
        self.inner.put(data)
    }
}

const DUMP: &str = "/var/backups/wordpress.sql";

/// A shared world over the Unix fixture whose one blob-backed file is behind the gate.
fn gated() -> (Arc<Vfs>, Arc<GatedStore>) {
    let store = Arc::new(GatedStore {
        inner: MemoryBlobStore::new(1 << 20),
        gate: Semaphore::new(0),
        gets: AtomicUsize::new(0),
    });
    store.inner.insert(BLOB).unwrap();
    let base = Manifest::from_yaml(UNIX)
        .and_then(BaseTree::from_manifest)
        .unwrap();
    let vfs = Vfs::builder(
        Arc::new(base),
        config("fs-blob", WorldMode::Shared),
        Arc::new(TestEnv::default()),
    )
    .blob_store(store.clone())
    .provider("wp-config", Arc::new(MintingProvider::default()))
    .build()
    .unwrap();
    (Arc::new(vfs), store)
}

async fn until_fetching(store: &GatedStore) {
    while store.gets.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
}

fn spawn_read(vfs: &Arc<Vfs>, who: &str) -> tokio::task::JoinHandle<Result<Bytes, VfsError>> {
    let vfs = vfs.clone();
    let a = actor(who);
    tokio::spawn(async move { vfs.read(&a, &VPath::root(), DUMP, 0, u64::MAX).await })
}

#[tokio::test]
async fn a_fetch_does_not_hold_the_world_and_is_shared() {
    let (vfs, store) = gated();
    let first = spawn_read(&vfs, "a");
    until_fetching(&store).await;
    let second = spawn_read(&vfs, "b");
    let by_handle = {
        let vfs = vfs.clone();
        let a = actor("c");
        tokio::spawn(async move {
            let o = OpenOptions {
                read: true,
                ..OpenOptions::default()
            };
            let (h, _) = vfs.open(&a, &VPath::root(), DUMP, o).await?;
            vfs.read_at(&a, &h, 0, u64::MAX).await
        })
    };
    // Others use the shared world meanwhile.
    let other = actor("d");
    let done = tokio::time::timeout(Duration::from_secs(10), async {
        vfs.write_file(&other, &VPath::root(), "/tmp/x", b"x")
            .await?;
        vfs.stat(&other, &VPath::root(), DUMP, true).await
    })
    .await
    .expect("the world is held during the fetch")
    .unwrap();
    assert_eq!(done.size, BLOB.len() as u64);
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    store.gate.add_permits(8);
    for reader in [first, second, by_handle] {
        assert_eq!(&reader.await.unwrap().unwrap()[..], BLOB);
    }
    assert_eq!(store.gets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_abandoned_fetch_is_taken_over() {
    let (vfs, store) = gated();
    let first = spawn_read(&vfs, "a");
    until_fetching(&store).await;
    let second = spawn_read(&vfs, "b");
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    first.abort();
    assert!(first.await.is_err());
    store.gate.add_permits(8);
    let out = tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .expect("the second reader is stuck");
    assert_eq!(&out.unwrap().unwrap()[..], BLOB);
}

#[tokio::test]
async fn a_failed_fetch_is_tried_again() {
    let (vfs, store) = gated();
    store
        .inner
        .corrupt(&Sha256::digest(BLOB), Bytes::from_static(b"bad"));
    store.gate.add_permits(8);
    assert_eq!(spawn_read(&vfs, "a").await.unwrap(), Err(VfsError::Io));
    store
        .inner
        .corrupt(&Sha256::digest(BLOB), Bytes::from_static(BLOB));
    assert_eq!(&spawn_read(&vfs, "a").await.unwrap().unwrap()[..], BLOB);
}

/// Two entries name one blob and one of them states a wrong size: that one never reads,
/// whether or not the blob is in the cache already.
#[tokio::test]
async fn an_entry_with_the_wrong_size_does_not_read() {
    let entry = "      blob: { sha256: 0b0c6ce93b3d796a3048348cab0f4e408b2e0ffabe13d67d8a7ce1d2c1ee6500, size: 78 }\n";
    assert!(UNIX.contains(entry), "the fixture's blob entry moved");
    let manifest = UNIX.replacen(
        entry,
        &format!(
            "{entry}  - path: /var/backups/short.sql\n    type: file\n    content:\n{}",
            entry.replace("size: 78", "size: 77")
        ),
        1,
    );
    let f = Fx::with(&manifest, config("fs-size", WorldMode::Shared));
    let a = actor("a");
    let short = "/var/backups/short.sql";
    assert_eq!(f.read_all(&a, short).await, Err(VfsError::Io));
    assert_eq!(f.read_all(&a, DUMP).await.unwrap(), BLOB);
    assert_eq!(f.read_all(&a, short).await, Err(VfsError::Io));
}

/// Writing into a blob-backed file copies it up: the blob is fetched with the shared world
/// released, for a write by path and through a handle.
#[tokio::test]
async fn a_copy_up_does_not_hold_the_world() {
    for through_handle in [false, true] {
        let (vfs, store) = gated();
        let writer = {
            let vfs = vfs.clone();
            let a = actor("w");
            tokio::spawn(async move {
                if through_handle {
                    let o = OpenOptions {
                        write: true,
                        ..OpenOptions::default()
                    };
                    let (h, _) = vfs.open(&a, &VPath::root(), DUMP, o).await?;
                    vfs.write_at(&a, &h, Some(0), b"##").await?;
                    vfs.close(&a, &h).await?;
                } else {
                    vfs.write(&a, &VPath::root(), DUMP, 0, b"##", false).await?;
                }
                vfs.read(&a, &VPath::root(), DUMP, 0, u64::MAX).await
            })
        };
        until_fetching(&store).await;
        let other = actor("d");
        tokio::time::timeout(Duration::from_secs(10), async {
            vfs.write_file(&other, &VPath::root(), "/tmp/x", b"x")
                .await?;
            vfs.stat(&other, &VPath::root(), DUMP, true).await
        })
        .await
        .expect("the world is held during the copy-up")
        .unwrap();
        store.gate.add_permits(8);
        let out = writer.await.unwrap().unwrap();
        assert_eq!(&out[..2], b"##", "handle: {through_handle}");
        assert_eq!(&out[2..], &BLOB[2..]);
        assert_eq!(store.gets.load(Ordering::SeqCst), 1);
        vfs.check_invariants(&other).await.unwrap();
    }
}

/// The copy-up also works when the blob is larger than the blob cache keeps.
#[tokio::test]
async fn a_blob_the_cache_refuses_is_fetched_once_for_a_write() {
    let store = Arc::new(GatedStore {
        inner: MemoryBlobStore::new(1 << 20),
        gate: Semaphore::new(8),
        gets: AtomicUsize::new(0),
    });
    store.inner.insert(BLOB).unwrap();
    let base = Manifest::from_yaml(UNIX)
        .and_then(BaseTree::from_manifest)
        .unwrap();
    let mut cfg = config("fs-nocache", WorldMode::Shared);
    cfg.limits.blob_cache_bytes = 0;
    let vfs = Vfs::builder(Arc::new(base), cfg, Arc::new(TestEnv::default()))
        .blob_store(store.clone())
        .provider("wp-config", Arc::new(MintingProvider::default()))
        .build()
        .unwrap();
    let a = actor("a");
    vfs.append(&a, &VPath::root(), DUMP, b"-- end\n", false)
        .await
        .unwrap();
    assert_eq!(store.gets.load(Ordering::SeqCst), 1);
}

/// A blob store whose writes wait until the test lets them pass.
struct GatedPut {
    inner: MemoryBlobStore,
    gate: Semaphore,
    puts: AtomicUsize,
}

impl BlobStore for GatedPut {
    fn get<'a>(&'a self, sha256: &'a Sha256) -> BoxFuture<'a, Result<Option<Bytes>, StoreError>> {
        self.inner.get(sha256)
    }

    fn put(&self, data: Bytes) -> BoxFuture<'_, Result<Sha256, StoreError>> {
        Box::pin(async move {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.gate
                .acquire()
                .await
                .map_err(|_| StoreError::Rejected("closed".into()))?
                .forget();
            self.inner.put(data).await
        })
    }
}

/// Saving a large file puts its content into the blob store with the world released, once.
#[tokio::test]
async fn saving_does_not_hold_the_world_while_a_blob_is_stored() {
    let store = Arc::new(GatedPut {
        inner: MemoryBlobStore::new(1 << 20),
        gate: Semaphore::new(0),
        puts: AtomicUsize::new(0),
    });
    let overlays = Arc::new(MemoryOverlayStore::default());
    let base = Manifest::from_yaml(UNIX)
        .and_then(BaseTree::from_manifest)
        .unwrap();
    let mut cfg = config("fs-save", WorldMode::Shared);
    cfg.persist.externalise_over = Some(16);
    let vfs = Arc::new(
        Vfs::builder(Arc::new(base), cfg, Arc::new(TestEnv::default()))
            .blob_store(store.clone())
            .overlay_store(overlays.clone())
            .provider("wp-config", Arc::new(MintingProvider::default()))
            .build()
            .unwrap(),
    );
    let writer = {
        let vfs = vfs.clone();
        let a = actor("w");
        tokio::spawn(async move {
            vfs.write(&a, &VPath::root(), "/tmp/big", 0, &[7u8; 64], true)
                .await
        })
    };
    while store.puts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let other = actor("d");
    let seen = tokio::time::timeout(Duration::from_secs(10), async {
        vfs.stat(&other, &VPath::root(), "/tmp/big", true).await
    })
    .await
    .expect("the world is held while the blob is stored")
    .unwrap();
    assert_eq!(seen.size, 64);
    store.gate.add_permits(8);
    assert_eq!(writer.await.unwrap(), Ok(64));
    assert_eq!(store.puts.load(Ordering::SeqCst), 1);
    let saved = overlays.load("fs-save", "shared").await;
    assert!(matches!(saved, Ok(Some(_))), "{saved:?}");
}
