//! Caching and request coalescing.
//!
//! * [`TtlCache`]: bounded in-memory LRU with a per-entry lifetime measured on
//!   [`rsh_base::Env`] monotonic time (so tests control expiry).
//! * [`CacheStore`]: an external cache shared between pipeline workers (implemented by an
//!   integration crate on Redis or similar); [`MemoryCacheStore`] for tests.
//! * [`Coalescer`]: one lookup per key in flight; concurrent callers share its result. The
//!   lookup runs in its own task, so it completes (and fills the cache) even when every
//!   caller has given up waiting.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::{BoxFuture as FBoxFuture, Shared};
use lru::LruCache;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};

struct Entry<V> {
    value: V,
    expires: Duration,
}

/// Bounded LRU cache with per-entry time-to-live.
pub struct TtlCache<K: Hash + Eq, V> {
    inner: Mutex<LruCache<K, Entry<V>>>,
    env: Arc<dyn Env>,
}

impl<K: Hash + Eq, V: Clone> TtlCache<K, V> {
    /// A cache holding at most `capacity` entries (at least 1).
    pub fn new(capacity: usize, env: Arc<dyn Env>) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            env,
        }
    }

    /// The live value for `key`, if any. Expired entries are removed.
    pub fn get(&self, key: &K) -> Option<V> {
        let now = self.env.monotonic();
        let mut inner = self.inner.lock();
        match inner.get(key) {
            Some(e) if e.expires > now => Some(e.value.clone()),
            Some(_) => {
                inner.pop(key);
                None
            }
            None => None,
        }
    }

    /// Stores `value` for `ttl`. A zero `ttl` stores nothing.
    pub fn insert(&self, key: K, value: V, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let expires = self.env.monotonic().saturating_add(ttl);
        self.inner.lock().put(key, Entry { value, expires });
    }

    /// Removes `key`.
    pub fn remove(&self, key: &K) {
        self.inner.lock().pop(key);
    }

    /// Number of entries, including expired ones not yet evicted.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes everything.
    pub fn clear(&self) {
        self.inner.lock().clear();
    }
}

/// Error from an external cache. Enrichment treats it as a miss.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cache store: {0}")]
pub struct CacheStoreError(pub String);

/// An external key-value cache with expiry, shared between workers.
///
/// Keys look like `rsh-enrich:v1:provider:<name>:<ip>`; values are JSON documents that carry
/// their own fetch time, so ages stay correct across processes.
pub trait CacheStore: Send + Sync + 'static {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, CacheStoreError>>;
    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), CacheStoreError>>;
}

/// In-memory [`CacheStore`] for tests and single-process deployments.
pub struct MemoryCacheStore {
    cache: TtlCache<String, Vec<u8>>,
}

impl MemoryCacheStore {
    /// A store holding at most `capacity` entries.
    pub fn new(capacity: usize, env: Arc<dyn Env>) -> Self {
        Self {
            cache: TtlCache::new(capacity, env),
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }
}

impl CacheStore for MemoryCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, CacheStoreError>> {
        let v = self.cache.get(&key.to_owned());
        Box::pin(async move { Ok(v) })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), CacheStoreError>> {
        self.cache.insert(key.to_owned(), value, ttl);
        Box::pin(async { Ok(()) })
    }
}

type SharedResult<V> = Shared<FBoxFuture<'static, Option<V>>>;

/// Runs at most one lookup per key at a time; concurrent callers share the result.
pub struct Coalescer<K, V: Clone> {
    inflight: Mutex<HashMap<K, SharedResult<V>>>,
}

impl<K, V> Default for Coalescer<K, V>
where
    K: Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self {
            inflight: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, V> Coalescer<K, V>
where
    K: Hash + Eq + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// An empty coalescer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Joins the lookup in flight for `key`, or starts `make()` in a new task. The returned
    /// future yields `None` only if the task panicked or the runtime is shutting down.
    /// Requires a Tokio runtime.
    pub fn run<F>(
        self: &Arc<Self>,
        key: K,
        make: impl FnOnce() -> F,
    ) -> impl Future<Output = Option<V>> + Send + 'static
    where
        F: Future<Output = V> + Send + 'static,
    {
        let mut map = self.inflight.lock();
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        let fut = make();
        let this = Arc::clone(self);
        let task_key = key.clone();
        // The task removes its own entry; it needs the lock we hold, so it cannot remove the
        // entry before it is inserted below.
        let handle = tokio::spawn(async move {
            let v = fut.await;
            this.inflight.lock().remove(&task_key);
            v
        });
        let shared: SharedResult<V> = async move { handle.await.ok() }.boxed().shared();
        map.insert(key, shared.clone());
        shared
    }

    /// Number of lookups in flight.
    pub fn in_flight(&self) -> usize {
        self.inflight.lock().len()
    }

    /// Whether a lookup for `key` is in flight.
    pub fn is_in_flight(&self, key: &K) -> bool {
        self.inflight.lock().contains_key(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn ttl_and_capacity() {
        let env = Arc::new(TestEnv::default());
        let c: TtlCache<u32, &str> = TtlCache::new(2, env.clone());
        c.insert(1, "a", Duration::from_secs(10));
        c.insert(2, "b", Duration::from_secs(20));
        assert_eq!(c.get(&1), Some("a"));
        c.insert(3, "c", Duration::from_secs(20));
        // 2 was least recently used.
        assert_eq!(c.get(&2), None);
        env.advance(Duration::from_secs(10));
        assert_eq!(c.get(&1), None);
        assert_eq!(c.get(&3), Some("c"));
        c.insert(4, "d", Duration::ZERO);
        assert_eq!(c.get(&4), None);
    }

    #[tokio::test]
    async fn coalesces_concurrent_lookups() {
        let co: Arc<Coalescer<u32, u32>> = Arc::new(Coalescer::new());
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut waiters = Vec::new();
        for _ in 0..10 {
            let runs = runs.clone();
            let gate = gate.clone();
            waiters.push(co.run(7, move || async move {
                runs.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                42
            }));
        }
        assert_eq!(co.in_flight(), 1);
        // Let the task start, then release it.
        while runs.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        gate.notify_one();
        for w in waiters {
            assert_eq!(w.await, Some(42));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(co.in_flight(), 0);
        // A new call after completion runs again.
        assert_eq!(co.run(7, || async { 43 }).await, Some(43));
    }

    #[tokio::test]
    async fn task_completes_when_callers_give_up() {
        let co: Arc<Coalescer<u32, u32>> = Arc::new(Coalescer::new());
        let done = Arc::new(AtomicUsize::new(0));
        let d = done.clone();
        let fut = co.run(1, move || async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            d.fetch_add(1, Ordering::SeqCst);
            1
        });
        drop(fut);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(done.load(Ordering::SeqCst), 1);
        assert_eq!(co.in_flight(), 0);
    }
}
