//! In-memory test doubles for the [ports](super). Bounded, deterministic under
//! [`rsh_base::TestEnv`], and faithful to the contracts (digest verification, expiry, context
//! binding). Not for production.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use sha2::Sha256;

use super::{
    ActorStateStore, EventSink, ObjectStore, PortError, Revisioned, SecretBox, StoredObject,
    SwapOutcome,
};
use crate::digest::Sha256Digest;
use crate::event::{Event, SealedSecret};

// ---------------------------------------------------------------------------------------------
// EventSink
// ---------------------------------------------------------------------------------------------

/// Collects published events in memory.
#[derive(Debug)]
pub struct MemoryEventSink {
    events: Mutex<Vec<Event>>,
    capacity: usize,
    unavailable: AtomicBool,
}

impl MemoryEventSink {
    /// A sink holding at most `capacity` events.
    pub fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            capacity,
            unavailable: AtomicBool::new(false),
        }
    }

    /// Copies of the events published so far.
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().clone()
    }

    /// Removes and returns the events published so far.
    pub fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.events.lock())
    }

    /// Number of events held.
    pub fn len(&self) -> usize {
        self.events.lock().len()
    }

    /// True when no event is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Makes every later `publish` fail with [`PortError::Unavailable`] (or succeed again).
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::SeqCst);
    }
}

impl Default for MemoryEventSink {
    /// Capacity of 100 000 events.
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl EventSink for MemoryEventSink {
    fn publish<'a>(&'a self, event: &'a Event) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            if self.unavailable.load(Ordering::SeqCst) {
                return Err(PortError::Unavailable("sink marked unavailable".into()));
            }
            let mut events = self.events.lock();
            if events.len() >= self.capacity {
                return Err(PortError::LimitExceeded {
                    what: "events held",
                    limit: u64::try_from(self.capacity).unwrap_or(u64::MAX),
                });
            }
            events.push(event.clone());
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// ObjectStore
// ---------------------------------------------------------------------------------------------

/// Limits of [`MemoryObjectStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectStoreLimits {
    /// Largest single object.
    pub max_object_bytes: u64,
    /// Total bytes held.
    pub max_total_bytes: u64,
}

impl Default for ObjectStoreLimits {
    /// 64 MiB per object, 1 GiB in all.
    fn default() -> Self {
        Self {
            max_object_bytes: 64 << 20,
            max_total_bytes: 1 << 30,
        }
    }
}

#[derive(Debug, Default)]
struct ObjectsInner {
    objects: HashMap<Sha256Digest, Bytes>,
    total: u64,
}

/// Content-addressed store in memory.
#[derive(Debug, Default)]
pub struct MemoryObjectStore {
    inner: Mutex<ObjectsInner>,
    limits: ObjectStoreLimits,
}

impl MemoryObjectStore {
    /// A store with `limits`.
    pub fn new(limits: ObjectStoreLimits) -> Self {
        Self {
            inner: Mutex::new(ObjectsInner::default()),
            limits,
        }
    }

    /// Total bytes held.
    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().total
    }

    /// Replaces the bytes under `sha256` without updating the key, to test integrity checks.
    pub fn corrupt(&self, sha256: &Sha256Digest, data: Bytes) {
        let mut inner = self.inner.lock();
        if let Some(slot) = inner.objects.get_mut(sha256) {
            *slot = data;
        }
    }
}

impl ObjectStore for MemoryObjectStore {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        Box::pin(async move {
            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if size > self.limits.max_object_bytes {
                return Err(PortError::LimitExceeded {
                    what: "object size",
                    limit: self.limits.max_object_bytes,
                });
            }
            let sha256 = Sha256Digest::of(&data);
            let mut inner = self.inner.lock();
            if !inner.objects.contains_key(&sha256) {
                let total = inner.total.saturating_add(size);
                if total > self.limits.max_total_bytes {
                    return Err(PortError::LimitExceeded {
                        what: "total bytes",
                        limit: self.limits.max_total_bytes,
                    });
                }
                inner.objects.insert(sha256, data);
                inner.total = total;
            }
            Ok(StoredObject { sha256, size })
        })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let data = self.inner.lock().objects.get(sha256).cloned();
            match data {
                Some(d) if Sha256Digest::of(&d) != *sha256 => Err(PortError::Integrity(format!(
                    "object {sha256} does not match its digest"
                ))),
                other => Ok(other),
            }
        })
    }

    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { Ok(self.inner.lock().objects.contains_key(sha256)) })
    }
}

// ---------------------------------------------------------------------------------------------
// ActorStateStore
// ---------------------------------------------------------------------------------------------

/// Limits of [`MemoryActorStateStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActorStateLimits {
    /// Longest namespace, bytes.
    pub max_namespace_bytes: usize,
    /// Longest key, bytes.
    pub max_key_bytes: usize,
    /// Largest value, bytes.
    pub max_value_bytes: usize,
    /// Most entries held.
    pub max_entries: usize,
}

impl Default for ActorStateLimits {
    /// 256-byte namespaces, 1 KiB keys, 1 MiB values, 100 000 entries.
    fn default() -> Self {
        Self {
            max_namespace_bytes: 256,
            max_key_bytes: 1024,
            max_value_bytes: 1 << 20,
            max_entries: 100_000,
        }
    }
}

#[derive(Debug)]
struct StateEntry {
    value: Bytes,
    /// Monotonic deadline; `None` never expires.
    expires_at: Option<Duration>,
    /// Revision of the write that produced the value.
    revision: u64,
}

impl StateEntry {
    fn live(&self, now: Duration) -> bool {
        self.expires_at.is_none_or(|t| t > now)
    }
}

#[derive(Debug, Default)]
struct StateInner {
    entries: BTreeMap<(String, String), StateEntry>,
    /// Last revision handed out (store-wide, so a key never reuses one).
    last_revision: u64,
}

impl StateInner {
    fn next_revision(&mut self) -> Result<u64, PortError> {
        let next = self
            .last_revision
            .checked_add(1)
            .ok_or_else(|| PortError::Unavailable("revision counter exhausted".into()))?;
        self.last_revision = next;
        Ok(next)
    }
}

/// Key-value store with expiry driven by [`Env::monotonic`], and revisions for
/// compare-and-swap ([`ActorStateStore::compare_and_swap`]).
pub struct MemoryActorStateStore {
    env: Arc<dyn Env>,
    limits: ActorStateLimits,
    inner: Mutex<StateInner>,
}

impl std::fmt::Debug for MemoryActorStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryActorStateStore")
            .field("limits", &self.limits)
            .field("entries", &self.inner.lock().entries.len())
            .finish()
    }
}

impl MemoryActorStateStore {
    /// A store whose clock is `env`.
    pub fn new(env: Arc<dyn Env>, limits: ActorStateLimits) -> Self {
        Self {
            env,
            limits,
            inner: Mutex::new(StateInner::default()),
        }
    }

    fn check(&self, namespace: &str, key: Option<&str>) -> Result<(), PortError> {
        if namespace.is_empty() || namespace.len() > self.limits.max_namespace_bytes {
            return Err(PortError::Invalid(format!(
                "namespace must be 1..={} bytes",
                self.limits.max_namespace_bytes
            )));
        }
        if let Some(key) = key
            && (key.is_empty() || key.len() > self.limits.max_key_bytes)
        {
            return Err(PortError::Invalid(format!(
                "key must be 1..={} bytes",
                self.limits.max_key_bytes
            )));
        }
        Ok(())
    }

    fn check_value(&self, value: &Bytes) -> Result<(), PortError> {
        if value.len() > self.limits.max_value_bytes {
            return Err(PortError::LimitExceeded {
                what: "value size",
                limit: u64::try_from(self.limits.max_value_bytes).unwrap_or(u64::MAX),
            });
        }
        Ok(())
    }

    /// Makes room for a new key, or fails when the store is full of live entries.
    fn reserve(&self, inner: &mut StateInner, k: &(String, String)) -> Result<(), PortError> {
        if !inner.entries.contains_key(k) && inner.entries.len() >= self.limits.max_entries {
            let now = self.env.monotonic();
            inner.entries.retain(|_, e| e.live(now));
            if inner.entries.len() >= self.limits.max_entries {
                return Err(PortError::LimitExceeded {
                    what: "entries",
                    limit: u64::try_from(self.limits.max_entries).unwrap_or(u64::MAX),
                });
            }
        }
        Ok(())
    }

    /// Writes under the lock already held.
    fn write(
        &self,
        inner: &mut StateInner,
        k: (String, String),
        value: Bytes,
        ttl: Option<Duration>,
    ) -> Result<u64, PortError> {
        self.reserve(inner, &k)?;
        let revision = inner.next_revision()?;
        let expires_at = ttl.and_then(|t| self.env.monotonic().checked_add(t));
        inner.entries.insert(
            k,
            StateEntry {
                value,
                expires_at,
                revision,
            },
        );
        Ok(revision)
    }

    /// Current live revision of `k`.
    fn live_revision(&self, inner: &StateInner, k: &(String, String)) -> Option<u64> {
        let now = self.env.monotonic();
        inner
            .entries
            .get(k)
            .filter(|e| e.live(now))
            .map(|e| e.revision)
    }
}

impl ActorStateStore for MemoryActorStateStore {
    fn get<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            let now = self.env.monotonic();
            let inner = self.inner.lock();
            Ok(inner
                .entries
                .get(&(namespace.to_owned(), key.to_owned()))
                .filter(|e| e.live(now))
                .map(|e| e.value.clone()))
        })
    }

    fn put<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            self.check_value(&value)?;
            let mut inner = self.inner.lock();
            let k = (namespace.to_owned(), key.to_owned());
            self.write(&mut inner, k, value, ttl).map(|_| ())
        })
    }

    fn delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            let now = self.env.monotonic();
            let removed = self
                .inner
                .lock()
                .entries
                .remove(&(namespace.to_owned(), key.to_owned()));
            Ok(removed.is_some_and(|e| e.live(now)))
        })
    }

    fn keys<'a>(
        &'a self,
        namespace: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        Box::pin(async move {
            self.check(namespace, None)?;
            let now = self.env.monotonic();
            let inner = self.inner.lock();
            Ok(inner
                .entries
                .range((namespace.to_owned(), String::new())..)
                .take_while(|((ns, _), _)| ns == namespace)
                .filter(|(_, e)| e.live(now))
                .map(|((_, k), _)| k.clone())
                .take(limit)
                .collect())
        })
    }

    fn supports_revisions(&self) -> bool {
        true
    }

    fn get_revisioned<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Revisioned>, PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            let now = self.env.monotonic();
            let inner = self.inner.lock();
            Ok(inner
                .entries
                .get(&(namespace.to_owned(), key.to_owned()))
                .filter(|e| e.live(now))
                .map(|e| Revisioned {
                    value: e.value.clone(),
                    revision: e.revision,
                }))
        })
    }

    fn compare_and_swap<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<u64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            self.check_value(&value)?;
            let mut inner = self.inner.lock();
            let k = (namespace.to_owned(), key.to_owned());
            let current = self.live_revision(&inner, &k);
            if current != expected {
                return Ok(SwapOutcome::Conflict { current });
            }
            let revision = self.write(&mut inner, k, value, ttl)?;
            Ok(SwapOutcome::Applied { revision })
        })
    }

    fn delete_if_revision<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: u64,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            self.check(namespace, Some(key))?;
            let mut inner = self.inner.lock();
            let k = (namespace.to_owned(), key.to_owned());
            let current = self.live_revision(&inner, &k);
            if current != Some(expected) {
                return Ok(SwapOutcome::Conflict { current });
            }
            inner.entries.remove(&k);
            Ok(SwapOutcome::Applied { revision: expected })
        })
    }
}

// ---------------------------------------------------------------------------------------------
// SecretBox
// ---------------------------------------------------------------------------------------------

type HmacSha256 = Hmac<Sha256>;

/// Algorithm name reported by [`MemorySecretBox`].
pub const MEMORY_SECRET_BOX_ALGORITHM: &str = "rsh-test-hmac-sha256-ctr-etm";

/// Field-level encryption double: HMAC-SHA256 in counter mode for the keystream,
/// encrypt-then-MAC with HMAC-SHA256, three sub-keys derived from one master key, nonces from
/// [`Env`]. Sound in construction but untested against side channels and without key rotation:
/// tests only.
pub struct MemorySecretBox {
    key_id: String,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
    hash_key: [u8; 32],
    env: Arc<dyn Env>,
    max_plaintext: usize,
}

impl std::fmt::Debug for MemorySecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySecretBox")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length, so this cannot fail; fall back to zeros defensively.
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(key) else {
        return [0u8; 32];
    };
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn len_prefix(s: &[u8]) -> [u8; 8] {
    u64::try_from(s.len()).unwrap_or(u64::MAX).to_be_bytes()
}

impl MemorySecretBox {
    /// Largest plaintext accepted by default (64 KiB).
    pub const DEFAULT_MAX_PLAINTEXT: usize = 64 << 10;

    /// A box keyed by `master_key`, reporting `key_id`, drawing nonces from `env`.
    pub fn new(master_key: [u8; 32], key_id: impl Into<String>, env: Arc<dyn Env>) -> Self {
        Self {
            key_id: key_id.into(),
            enc_key: hmac(&master_key, &[b"rsh-core memory secret box: encryption"]),
            mac_key: hmac(
                &master_key,
                &[b"rsh-core memory secret box: authentication"],
            ),
            hash_key: hmac(&master_key, &[b"rsh-core memory secret box: keyed hash"]),
            env,
            max_plaintext: Self::DEFAULT_MAX_PLAINTEXT,
        }
    }

    fn keystream_xor(&self, nonce: &[u8], data: &mut [u8]) {
        for (counter, chunk) in (0u64..).zip(data.chunks_mut(32)) {
            let block = hmac(&self.enc_key, &[nonce, &counter.to_be_bytes()]);
            for (byte, k) in chunk.iter_mut().zip(block.iter()) {
                *byte ^= k;
            }
        }
    }

    fn tag(&self, context: &[u8], nonce: &[u8], ciphertext: &[u8]) -> HmacSha256 {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.mac_key)
            .unwrap_or_else(|_| unreachable_hmac());
        mac.update(&len_prefix(context));
        mac.update(context);
        mac.update(nonce);
        mac.update(ciphertext);
        mac
    }
}

#[cold]
fn unreachable_hmac() -> HmacSha256 {
    // HMAC accepts keys of any length; this branch cannot be taken. Keep a value of the right
    // type rather than panicking.
    <HmacSha256 as KeyInit>::new(&Default::default())
}

impl SecretBox for MemorySecretBox {
    fn seal<'a>(
        &'a self,
        context: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedSecret, PortError>> {
        Box::pin(async move {
            if plaintext.len() > self.max_plaintext {
                return Err(PortError::LimitExceeded {
                    what: "plaintext size",
                    limit: u64::try_from(self.max_plaintext).unwrap_or(u64::MAX),
                });
            }
            let nonce: [u8; 16] = rsh_base::random_array(self.env.as_ref());
            let mut data = plaintext.to_vec();
            self.keystream_xor(&nonce, &mut data);
            let tag = self
                .tag(context.as_bytes(), &nonce, &data)
                .finalize()
                .into_bytes();
            data.extend_from_slice(&tag);
            Ok(SealedSecret {
                key_id: self.key_id.clone(),
                algorithm: MEMORY_SECRET_BOX_ALGORITHM.to_owned(),
                nonce: hex::encode(nonce),
                ciphertext: hex::encode(data),
            })
        })
    }

    fn open<'a>(
        &'a self,
        context: &'a str,
        sealed: &'a SealedSecret,
    ) -> BoxFuture<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async move {
            if sealed.key_id != self.key_id {
                return Err(PortError::Invalid(format!(
                    "sealed with key `{}`, this box holds `{}`",
                    sealed.key_id.chars().take(64).collect::<String>(),
                    self.key_id
                )));
            }
            if sealed.algorithm != MEMORY_SECRET_BOX_ALGORITHM {
                return Err(PortError::Invalid("unsupported algorithm".into()));
            }
            let max_hex = (self.max_plaintext + 32) * 2;
            if sealed.ciphertext.len() > max_hex || sealed.nonce.len() != 32 {
                return Err(PortError::Invalid("sealed secret has a bad size".into()));
            }
            let nonce = hex::decode(&sealed.nonce)
                .map_err(|_| PortError::Invalid("nonce is not hexadecimal".into()))?;
            let mut data = hex::decode(&sealed.ciphertext)
                .map_err(|_| PortError::Invalid("ciphertext is not hexadecimal".into()))?;
            let Some(body_len) = data.len().checked_sub(32) else {
                return Err(PortError::Integrity(
                    "ciphertext shorter than its tag".into(),
                ));
            };
            let tag = data.split_off(body_len);
            self.tag(context.as_bytes(), &nonce, &data)
                .verify_slice(&tag)
                .map_err(|_| PortError::Integrity("authentication tag mismatch".into()))?;
            self.keystream_xor(&nonce, &mut data);
            Ok(data)
        })
    }

    fn keyed_hash<'a>(
        &'a self,
        context: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let ctx = context.as_bytes();
            Ok(hex::encode(hmac(
                &self.hash_key,
                &[&len_prefix(ctx), ctx, data],
            )))
        })
    }
}
