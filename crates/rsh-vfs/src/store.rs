//! Storage traits: content-addressed blobs and overlay snapshots, with in-memory
//! implementations.

use std::collections::HashMap;
use std::fmt;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Digest as _;

use crate::overlay::OverlaySnapshot;

/// A SHA-256 digest. Serialised as 64 lower-case hexadecimal characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    /// Digest of `data`.
    pub fn digest(data: &[u8]) -> Self {
        Sha256(sha2::Sha256::digest(data).into())
    }

    /// Lower-case hexadecimal form.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parses 64 hexadecimal characters.
    pub fn from_hex(s: &str) -> Option<Self> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).ok()?;
        Some(Sha256(out))
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256({})", self.to_hex())
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Sha256;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 hexadecimal characters")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Sha256, E> {
                Sha256::from_hex(v).ok_or_else(|| E::custom("invalid sha256"))
            }
        }
        d.deserialize_str(V)
    }
}

/// Failure of a backing store.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The store does not support the operation (a read-only blob store asked to `put`).
    #[error("operation not supported by this store")]
    Unsupported,
    /// The store refused the data (size limit, quota).
    #[error("store rejected the data: {0}")]
    Rejected(String),
    /// Transient or backend failure.
    #[error("store backend failure: {0}")]
    Backend(String),
}

/// Content-addressed storage for file bodies: base-layer blobs referenced by the manifest,
/// and (optionally) large overlay files when overlays are persisted.
pub trait BlobStore: Send + Sync + 'static {
    /// The blob with this digest, or `None` if absent. The filesystem verifies the digest of
    /// what it receives.
    fn get<'a>(&'a self, sha256: &'a Sha256) -> BoxFuture<'a, Result<Option<Bytes>, StoreError>>;

    /// Stores `data` and returns its digest.
    fn put(&self, data: Bytes) -> BoxFuture<'_, Result<Sha256, StoreError>>;
}

/// In-memory [`BlobStore`] with a total size limit.
#[derive(Debug)]
pub struct MemoryBlobStore {
    max_total_bytes: u64,
    inner: Mutex<(HashMap<Sha256, Bytes>, u64)>,
}

impl MemoryBlobStore {
    /// A store holding at most `max_total_bytes` of blob data.
    pub fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total_bytes,
            inner: Mutex::new((HashMap::new(), 0)),
        }
    }

    /// Stores `data` synchronously (seeding in tests and tools).
    pub fn insert(&self, data: impl Into<Bytes>) -> Result<Sha256, StoreError> {
        let data = data.into();
        let sha = Sha256::digest(&data);
        let mut guard = self.inner.lock();
        let (map, total) = &mut *guard;
        if map.contains_key(&sha) {
            return Ok(sha);
        }
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let new_total = total
            .checked_add(len)
            .filter(|t| *t <= self.max_total_bytes);
        let Some(new_total) = new_total else {
            return Err(StoreError::Rejected("blob store full".into()));
        };
        *total = new_total;
        map.insert(sha, data);
        Ok(sha)
    }

    /// Number of blobs held.
    pub fn len(&self) -> usize {
        self.inner.lock().0.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Replaces the bytes stored under `sha` without checking them (tests of corruption
    /// handling).
    pub fn corrupt(&self, sha: &Sha256, data: Bytes) {
        self.inner.lock().0.insert(*sha, data);
    }
}

impl BlobStore for MemoryBlobStore {
    fn get<'a>(&'a self, sha256: &'a Sha256) -> BoxFuture<'a, Result<Option<Bytes>, StoreError>> {
        let found = self.inner.lock().0.get(sha256).cloned();
        Box::pin(async move { Ok(found) })
    }

    fn put(&self, data: Bytes) -> BoxFuture<'_, Result<Sha256, StoreError>> {
        let r = self.insert(data);
        Box::pin(async move { r })
    }
}

/// Persistence of overlays, so per-actor state survives restarts and moves between farm
/// nodes. Keys are the filesystem identifier and the overlay ("world") key.
pub trait OverlayStore: Send + Sync + 'static {
    /// The stored snapshot, if any.
    fn load<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<OverlaySnapshot>, StoreError>>;

    /// Stores (replaces) a snapshot.
    fn save<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
        snapshot: &'a OverlaySnapshot,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Removes a snapshot. Removing an absent one is not an error.
    fn delete<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// World keys stored for a filesystem.
    fn list<'a>(&'a self, fs_id: &'a str) -> BoxFuture<'a, Result<Vec<String>, StoreError>>;
}

/// In-memory [`OverlayStore`]. Snapshots go through their JSON encoding, so tests exercise the
/// same serialisation a remote store would.
#[derive(Debug, Default)]
pub struct MemoryOverlayStore {
    inner: Mutex<HashMap<(String, String), String>>,
}

impl MemoryOverlayStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The stored JSON for a world (inspection in tests).
    pub fn raw(&self, fs_id: &str, world: &str) -> Option<String> {
        self.inner
            .lock()
            .get(&(fs_id.to_owned(), world.to_owned()))
            .cloned()
    }

    /// Replaces the stored JSON for a world (tests of corruption handling).
    pub fn set_raw(&self, fs_id: &str, world: &str, json: String) {
        self.inner
            .lock()
            .insert((fs_id.to_owned(), world.to_owned()), json);
    }
}

impl OverlayStore for MemoryOverlayStore {
    fn load<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<OverlaySnapshot>, StoreError>> {
        let raw = self.raw(fs_id, world);
        Box::pin(async move {
            match raw {
                None => Ok(None),
                Some(json) => serde_json::from_str(&json)
                    .map(Some)
                    .map_err(|e| StoreError::Backend(format!("decode: {e}"))),
            }
        })
    }

    fn save<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
        snapshot: &'a OverlaySnapshot,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let r = serde_json::to_string(snapshot)
            .map_err(|e| StoreError::Backend(format!("encode: {e}")))
            .map(|json| self.set_raw(fs_id, world, json));
        Box::pin(async move { r })
    }

    fn delete<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner
            .lock()
            .remove(&(fs_id.to_owned(), world.to_owned()));
        Box::pin(async { Ok(()) })
    }

    fn list<'a>(&'a self, fs_id: &'a str) -> BoxFuture<'a, Result<Vec<String>, StoreError>> {
        let mut keys: Vec<String> = self
            .inner
            .lock()
            .keys()
            .filter(|(f, _)| f == fs_id)
            .map(|(_, w)| w.clone())
            .collect();
        keys.sort();
        Box::pin(async move { Ok(keys) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blob_store_limits_and_dedup() {
        let s = MemoryBlobStore::new(10);
        let a = s.insert(&b"hello"[..]).unwrap_or(Sha256([0; 32]));
        assert_eq!(s.insert(&b"hello"[..]).ok(), Some(a));
        assert!(s.insert(&b"world!"[..]).is_err());
        assert_eq!(
            s.get(&a).await.ok().flatten().as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(
            a.to_hex(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(Sha256::from_hex(&a.to_hex()), Some(a));
        assert_eq!(Sha256::from_hex("zz"), None);
    }
}
