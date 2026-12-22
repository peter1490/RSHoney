//! In-memory object store double.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use futures::StreamExt;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ports::memory::ObjectStoreLimits;
use rsh_core::ports::{ObjectStore, PortError, StoredObject};

use super::{
    ByteStream, ObjectInfo, ObjectStoreExt, PutOptions, collect_bounded, len_u64, verifying,
};
use crate::error::{StoreError, StoreResult};
use crate::health::HealthReport;
use crate::observer::Backend;
use crate::retention::RetentionPolicy;

/// Size of the chunks `get_stream` yields.
const CHUNK: usize = 64 << 10;

#[derive(Clone, Debug)]
struct Entry {
    data: Bytes,
    created: Timestamp,
    legal_hold: bool,
}

#[derive(Debug, Default)]
struct Inner {
    objects: BTreeMap<Sha256Digest, Entry>,
    /// When an object was offered again while it was stored.
    seen: BTreeMap<Sha256Digest, Timestamp>,
    total: u64,
}

/// In-memory [`ObjectStoreExt`] with the semantics of [`super::S3ObjectStore`]: digests
/// verified on write and read, legal holds that block deletion, size limits.
pub struct MemoryObjects {
    inner: Mutex<Inner>,
    limits: ObjectStoreLimits,
    env: Arc<dyn Env>,
    /// The retention last applied (the double has no rules of its own).
    retention: Mutex<Option<RetentionPolicy>>,
    /// Refuses retention rules, to test what happens when a bucket does.
    refusing: AtomicBool,
    /// A rule that expires captures by itself is on the store (set by hand: nothing here
    /// sets one).
    expiry_rule: AtomicBool,
    /// Objects whose delete fails.
    broken: Mutex<BTreeSet<Sha256Digest>>,
}

impl std::fmt::Debug for MemoryObjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("MemoryObjects")
            .field("objects", &inner.objects.len())
            .field("total", &inner.total)
            .field("limits", &self.limits)
            .finish()
    }
}

impl MemoryObjects {
    /// An empty store with the default limits (64 MiB per object, 1 GiB in all).
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self::with_limits(env, ObjectStoreLimits::default())
    }

    /// An empty store with `limits`.
    pub fn with_limits(env: Arc<dyn Env>, limits: ObjectStoreLimits) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            limits,
            env,
            retention: Mutex::new(None),
            refusing: AtomicBool::new(false),
            expiry_rule: AtomicBool::new(false),
            broken: Mutex::new(BTreeSet::new()),
        }
    }

    /// Makes [`apply_retention`](ObjectStoreExt::apply_retention) fail while `on`, as a
    /// bucket that stopped answering would.
    pub fn refuse_retention(&self, on: bool) {
        self.refusing.store(on, Ordering::SeqCst);
    }

    /// Puts or removes a rule that expires captures, as an older version or a hand would.
    pub fn set_expiry_rule(&self, on: bool) {
        self.expiry_rule.store(on, Ordering::SeqCst);
    }

    /// Makes every delete of `sha256` fail, as a store that cannot remove that one would.
    pub fn refuse_delete(&self, sha256: Sha256Digest) {
        self.broken.lock().insert(sha256);
    }

    /// Total bytes held.
    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().total
    }

    /// Replaces the bytes stored under `sha256` without changing the address, to test
    /// integrity checks. Returns whether the object existed.
    pub fn corrupt(&self, sha256: &Sha256Digest, data: Bytes) -> bool {
        let mut inner = self.inner.lock();
        let Some(e) = inner.objects.get_mut(sha256) else {
            return false;
        };
        let old = len_u64(&e.data);
        let new = len_u64(&data);
        e.data = data;
        inner.total = inner.total.saturating_sub(old).saturating_add(new);
        true
    }

    fn store(&self, data: Bytes, opts: PutOptions) -> StoreResult<StoredObject> {
        let size = len_u64(&data);
        if size > self.limits.max_object_bytes {
            return Err(StoreError::LimitExceeded {
                what: "object size",
                limit: self.limits.max_object_bytes,
            });
        }
        let sha256 = Sha256Digest::of(&data);
        if let Some(expected) = opts.expected
            && expected != sha256
        {
            return Err(StoreError::Integrity(format!(
                "expected digest {expected}, received bytes with digest {sha256}"
            )));
        }
        let now = Timestamp::now(self.env.as_ref());
        let mut inner = self.inner.lock();
        if inner.objects.contains_key(&sha256) {
            inner.seen.insert(sha256, now);
        } else {
            let total = inner.total.saturating_add(size);
            if total > self.limits.max_total_bytes {
                return Err(StoreError::LimitExceeded {
                    what: "total bytes",
                    limit: self.limits.max_total_bytes,
                });
            }
            inner.objects.insert(
                sha256,
                Entry {
                    data,
                    created: now,
                    legal_hold: false,
                },
            );
            inner.total = total;
        }
        Ok(StoredObject { sha256, size })
    }

    fn with_entry<T>(
        &self,
        sha256: &Sha256Digest,
        f: impl FnOnce(&mut Entry) -> T,
    ) -> StoreResult<T> {
        let mut inner = self.inner.lock();
        match inner.objects.get_mut(sha256) {
            Some(e) => Ok(f(e)),
            None => Err(StoreError::NotFound {
                kind: "object",
                id: sha256.to_hex(),
            }),
        }
    }

    fn info(sha256: Sha256Digest, e: &Entry) -> ObjectInfo {
        ObjectInfo {
            sha256,
            size: len_u64(&e.data),
            last_modified: Some(e.created),
        }
    }
}

impl ObjectStore for MemoryObjects {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        Box::pin(async move { Ok(self.store(data, PutOptions::default())?) })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let Some(data) = self
                .inner
                .lock()
                .objects
                .get(sha256)
                .map(|e| e.data.clone())
            else {
                return Ok(None);
            };
            let got = Sha256Digest::of(&data);
            if &got != sha256 {
                return Err(PortError::Integrity(format!(
                    "object {sha256} read back with digest {got}"
                )));
            }
            Ok(Some(data))
        })
    }

    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { Ok(self.inner.lock().objects.contains_key(sha256)) })
    }
}

impl ObjectStoreExt for MemoryObjects {
    fn apply_retention<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            policy.validate().map_err(StoreError::invalid)?;
            if self.refusing.load(Ordering::SeqCst) {
                return Err(StoreError::invalid("the bucket refuses these rules"));
            }
            *self.retention.lock() = Some(policy.clone());
            self.expiry_rule.store(false, Ordering::SeqCst);
            Ok(())
        })
    }

    fn remove_delete_rules<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            // Removing a rule is a change of the lifecycle, which may be refused.
            if self.expiry_rule.load(Ordering::SeqCst) && self.refusing.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable(
                    "the bucket refuses lifecycle changes".into(),
                ));
            }
            self.expiry_rule.store(false, Ordering::SeqCst);
            Ok(())
        })
    }

    fn retention_drift<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move {
            let mut drift = match &*self.retention.lock() {
                Some(p) if p == policy => Vec::new(),
                Some(_) => vec!["the store holds other retention rules".to_owned()],
                None => vec!["no retention rules were applied".to_owned()],
            };
            if self.expiry_rule.load(Ordering::SeqCst) {
                drift.push("the store has a rule that expires captures by itself".to_owned());
            }
            Ok(drift)
        })
    }

    fn put_with<'a>(
        &'a self,
        data: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>> {
        Box::pin(async move { self.store(data, opts) })
    }

    fn put_stream<'a>(
        &'a self,
        body: ByteStream,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>> {
        Box::pin(async move {
            let data = collect_bounded(body, self.limits.max_object_bytes).await?;
            self.store(data, opts)
        })
    }

    fn get_stream<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ByteStream>>> {
        Box::pin(async move {
            let Some(data) = self
                .inner
                .lock()
                .objects
                .get(sha256)
                .map(|e| e.data.clone())
            else {
                return Ok(None);
            };
            let len = len_u64(&data);
            let mut chunks = Vec::new();
            let mut rest = data;
            while !rest.is_empty() {
                let n = CHUNK.min(rest.len());
                chunks.push(Ok(rest.split_to(n)));
            }
            let raw = futures::stream::iter(chunks).boxed();
            Ok(Some(verifying(raw, *sha256, Some(len), u64::MAX)))
        })
    }

    fn head<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ObjectInfo>>> {
        Box::pin(async move {
            Ok(self
                .inner
                .lock()
                .objects
                .get(sha256)
                .map(|e| Self::info(*sha256, e)))
        })
    }

    fn seen_again<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<Timestamp>>> {
        Box::pin(async move { Ok(self.inner.lock().seen.get(sha256).copied()) })
    }

    fn delete<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move {
            if self.broken.lock().contains(sha256) {
                return Err(StoreError::Unavailable(format!(
                    "object {sha256} could not be removed"
                )));
            }
            let mut inner = self.inner.lock();
            match inner.objects.get(sha256) {
                None => Ok(false),
                Some(e) if e.legal_hold => Err(StoreError::Forbidden(format!(
                    "object {sha256} is under legal hold"
                ))),
                Some(e) => {
                    let size = len_u64(&e.data);
                    inner.objects.remove(sha256);
                    inner.seen.remove(sha256);
                    inner.total = inner.total.saturating_sub(size);
                    Ok(true)
                }
            }
        })
    }

    fn list<'a>(
        &'a self,
        after: Option<Sha256Digest>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ObjectInfo>>> {
        Box::pin(async move {
            let inner = self.inner.lock();
            let lower = match after {
                Some(a) => Bound::Excluded(a),
                None => Bound::Unbounded,
            };
            Ok(inner
                .objects
                .range((lower, Bound::Unbounded))
                .take(limit)
                .map(|(d, e)| Self::info(*d, e))
                .collect())
        })
    }

    fn set_legal_hold<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
        on: bool,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move { self.with_entry(sha256, |e| e.legal_hold = on) })
    }

    fn legal_hold<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>> {
        Box::pin(async move { self.with_entry(sha256, |e| e.legal_hold) })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let mut r = HealthReport::new(Backend::Memory, std::time::Duration::ZERO);
            r.reachable = true;
            r.schema_current = true;
            r
        })
    }
}
