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
