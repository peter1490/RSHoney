//! Per-actor state for the profile runtime: in memory, or in the bus key-value store so that
//! several nodes share what an actor did.
//!
//! Both kinds make [`StateStore::compare_and_swap`] atomic (the trait's default reads,
//! compares and writes in three steps): [`KvStateStore`] through the bus key-value
//! compare-and-set on the revision it read; the memory kind is rsh-profile's
//! `MemoryStateStore`, which compares and writes under its lock. Flow transitions and handler
//! variables are committed with it, so concurrent sessions of one actor (on one node or
//! several) cannot both apply a transition from the same state.
//!
//! [`HandlerStore`] wraps either kind: handler variables (`handler/<name>` keys) live for the
//! times of `http.handler_state`, and what the runtime reads of them while it answers a request
//! is remembered ([`observing_reads`]), so that the handler host can save the changes of a
//! reply without a response, which the runtime does not commit.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_bus::{BusError, KvStore};
use rsh_profile::{ScopeKey, StateError, StateKey, StateStore};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Largest stored value.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
const CAS_ATTEMPTS: usize = 8;

/// A [`StateStore`] over a bus [`KvStore`]. Keys are hashed (`st.<hex>`), values are JSON.
pub struct KvStateStore {
    kv: Arc<dyn KvStore>,
}

impl std::fmt::Debug for KvStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvStateStore").finish_non_exhaustive()
    }
}

fn kv_key(k: &StateKey) -> String {
    let raw = serde_json::to_vec(k).unwrap_or_default();
    format!("st.{}", hex::encode(Sha256::digest(&raw)))
}

fn unavailable(e: BusError) -> StateError {
    StateError::Unavailable(e.to_string())
}

fn encode(v: &Value) -> Result<Bytes, StateError> {
    let b = serde_json::to_vec(v).map_err(|e| StateError::Corrupt(e.to_string()))?;
    if b.len() > MAX_VALUE_BYTES {
        return Err(StateError::Full);
    }
    Ok(Bytes::from(b))
}

fn decode(b: &[u8]) -> Result<Value, StateError> {
    serde_json::from_slice(b).map_err(|e| StateError::Corrupt(e.to_string()))
}

impl KvStateStore {
    /// A store over `kv` (a bucket created with per-key TTLs).
    pub fn new(kv: Arc<dyn KvStore>) -> Self {
        Self { kv }
    }
}

impl StateStore for KvStateStore {
    fn get<'a>(&'a self, key: &'a StateKey) -> BoxFuture<'a, Result<Option<Value>, StateError>> {
        Box::pin(async move {
            match self.kv.get(&kv_key(key)).await.map_err(unavailable)? {
                Some(e) => decode(&e.value).map(Some),
                None => Ok(None),
            }
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a StateKey,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            let v = encode(&value)?;
            self.kv
                .put(&kv_key(key), v, ttl)
                .await
                .map(|_| ())
                .map_err(unavailable)
        })
    }

    fn put_if_absent<'a>(
        &'a self,
        key: &'a StateKey,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, StateError>> {
        Box::pin(async move {
            let k = kv_key(key);
            let v = encode(&value)?;
            for _ in 0..CAS_ATTEMPTS {
                match self.kv.compare_and_set(&k, v.clone(), None, ttl).await {
                    Ok(_) => return Ok(value),
                    Err(BusError::KvConflict(_)) => {
                        if let Some(e) = self.kv.get(&k).await.map_err(unavailable)? {
                            return decode(&e.value);
                        }
                    }
                    Err(e) => return Err(unavailable(e)),
                }
            }
            Err(StateError::Unavailable("contention".into()))
        })
    }

    fn increment<'a>(
        &'a self,
        key: &'a StateKey,
        delta: i64,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<i64, StateError>> {
        Box::pin(async move {
            let k = kv_key(key);
            for _ in 0..CAS_ATTEMPTS {
                let current = self.kv.get(&k).await.map_err(unavailable)?;
                let (old, rev) = match &current {
                    Some(e) => (
                        decode(&e.value)?.as_i64().ok_or_else(|| {
                            StateError::Corrupt("counter is not an integer".into())
                        })?,
                        Some(e.revision),
                    ),
                    None => (0, None),
                };
                let new = old.saturating_add(delta);
                match self
                    .kv
                    .compare_and_set(&k, encode(&Value::from(new))?, rev, ttl)
                    .await
                {
                    Ok(_) => return Ok(new),
                    Err(BusError::KvConflict(_)) => continue,
                    Err(e) => return Err(unavailable(e)),
                }
            }
            Err(StateError::Unavailable("contention".into()))
        })
    }

    /// Atomic through the bus's compare-and-set on the revision read: the write happens only
    /// if the value read equals `expected` *and* nobody wrote the key since (another node
    /// included); a concurrent writer makes it return `false`, as a changed value does. The
    /// trait's default (read, compare, write) would let two nodes both win.
    fn compare_and_swap<'a>(
        &'a self,
        key: &'a StateKey,
        expected: Option<&'a Value>,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        Box::pin(async move {
            let k = kv_key(key);
            let v = encode(&value)?;
            let current = self.kv.get(&k).await.map_err(unavailable)?;
            let revision = match (&current, expected) {
                (None, None) => None,
                (Some(entry), Some(exp)) => {
                    if decode(&entry.value)? != *exp {
                        return Ok(false);
                    }
                    Some(entry.revision)
                }
                _ => return Ok(false),
            };
            match self.kv.compare_and_set(&k, v, revision, ttl).await {
                Ok(_) => Ok(true),
                Err(BusError::KvConflict(_)) => Ok(false),
                Err(e) => Err(unavailable(e)),
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Handler variables
// ---------------------------------------------------------------------------------------------

/// Prefix of the keys the profile runtime keeps handler variables under.
const HANDLER_KEY: &str = "handler/";
/// Most handler reads remembered for one request.
const MAX_READS: usize = 8;

/// What one request's handler read, and what may be written for it.
#[derive(Debug)]
struct Observed {
    reads: Vec<(StateKey, Option<Value>)>,
    bounds: HandlerBounds,
    kept: bool,
}

/// The profile's bounds on the variables of one handler scope
/// (`limits.max_handler_state_keys` and `max_handler_state_bytes`).
#[derive(Clone, Copy, Debug)]
pub struct HandlerBounds {
    /// Most variables.
    pub max_keys: usize,
    /// Most bytes of their JSON.
    pub max_bytes: usize,
}

tokio::task_local! {
    static OBSERVED: RefCell<Observed>;
}

/// Runs `answer` (a call of the profile runtime) remembering the handler variables it reads,
/// and returns with it whether a handler's changes were kept without a response.
pub async fn observing_reads<F: std::future::Future>(
    bounds: HandlerBounds,
    answer: F,
) -> (F::Output, bool) {
    let observed = Observed {
        reads: Vec::new(),
        bounds,
        kept: false,
    };
    OBSERVED
        .scope(RefCell::new(observed), async {
            let out = answer.await;
            let kept = OBSERVED.try_with(|o| o.borrow().kept).unwrap_or(false);
            (out, kept)
        })
        .await
}

/// What a request read of a handler's variables: each key and the value it had.
pub(crate) type HandlerReads = Vec<(StateKey, Option<Value>)>;

/// The variables of `handler` the current request read, newest last, and the profile bounds.
pub(crate) fn handler_reads(handler: &str) -> Option<(HandlerReads, HandlerBounds)> {
    let name = format!("{HANDLER_KEY}{handler}");
    OBSERVED
        .try_with(|o| {
            let o = o.borrow();
            let reads = o
                .reads
                .iter()
                .filter(|(k, _)| k.name == name)
                .cloned()
                .collect();
            (reads, o.bounds)
        })
        .ok()
}

/// Records that changes of a reply without a response were saved.
pub(crate) fn note_kept() {
    let _ = OBSERVED.try_with(|o| o.borrow_mut().kept = true);
}

fn note_read(key: &StateKey, value: &Option<Value>) {
    let _ = OBSERVED.try_with(|o| {
        let mut o = o.borrow_mut();
        if o.reads.len() < MAX_READS {
            o.reads.push((key.clone(), value.clone()));
        }
    });
}

/// A [`StateStore`] that keeps handler variables for the configured times.
pub struct HandlerStore {
    inner: Arc<dyn StateStore>,
    session: Duration,
    actor: Duration,
}

impl std::fmt::Debug for HandlerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandlerStore")
            .field("session", &self.session)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

impl HandlerStore {
    /// `inner`, with handler variables of a session kept for `session` and of an actor for
    /// `actor` after their last change.
    pub fn new(inner: Arc<dyn StateStore>, session: Duration, actor: Duration) -> Self {
        Self {
            inner,
            session,
            actor,
        }
    }

    fn ttl(&self, key: &StateKey, ttl: Option<Duration>) -> Option<Duration> {
        if !key.name.starts_with(HANDLER_KEY) {
            return ttl;
        }
        match key.scope {
            ScopeKey::Session(_) => Some(self.session),
            ScopeKey::Actor(_) => Some(self.actor),
            ScopeKey::Decoy => ttl,
        }
    }
}

impl StateStore for HandlerStore {
    fn get<'a>(&'a self, key: &'a StateKey) -> BoxFuture<'a, Result<Option<Value>, StateError>> {
        Box::pin(async move {
            let value = self.inner.get(key).await?;
            if key.name.starts_with(HANDLER_KEY) {
                note_read(key, &value);
            }
            Ok(value)
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a StateKey,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        self.inner.put(key, value, self.ttl(key, ttl))
    }

    fn put_if_absent<'a>(
        &'a self,
        key: &'a StateKey,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<Value, StateError>> {
        self.inner.put_if_absent(key, value, self.ttl(key, ttl))
    }

    fn increment<'a>(
        &'a self,
        key: &'a StateKey,
        delta: i64,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<i64, StateError>> {
        self.inner.increment(key, delta, self.ttl(key, ttl))
    }

    fn compare_and_swap<'a>(
        &'a self,
        key: &'a StateKey,
        expected: Option<&'a Value>,
        value: Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        self.inner
            .compare_and_swap(key, expected, value, self.ttl(key, ttl))
    }
}

#[cfg(test)]
mod handler_store_tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_profile::MemoryStateStore;

    fn key(scope: ScopeKey, name: &str) -> StateKey {
        StateKey {
            decoy: "dcy".into(),
            profile: "p@1".into(),
            scope,
            name: name.into(),
        }
    }

    #[tokio::test]
    async fn handler_variables_live_for_the_configured_times() {
        let env = Arc::new(TestEnv::default());
        let store = HandlerStore::new(
            Arc::new(MemoryStateStore::new(env.clone(), 100)),
            Duration::from_secs(60),
            Duration::from_secs(600),
        );
        let session = key(ScopeKey::Session("s".into()), "handler/h");
        let actor = key(ScopeKey::Actor("a".into()), "handler/h");
        let other = key(ScopeKey::Actor("a".into()), "var/x/y");
        for k in [&session, &actor, &other] {
            store
                .put(k, Value::from(1), Some(Duration::from_secs(3600)))
                .await
                .unwrap();
        }
        env.advance(Duration::from_secs(61));
        assert_eq!(store.get(&session).await.unwrap(), None);
        assert!(store.get(&actor).await.unwrap().is_some());
        env.advance(Duration::from_secs(600));
        assert_eq!(store.get(&actor).await.unwrap(), None);
        // Other state keeps the time the runtime asks for.
        assert!(store.get(&other).await.unwrap().is_some());
        // A change starts the time again.
        assert!(
            store
                .compare_and_swap(&session, None, Value::from(2), None)
                .await
                .unwrap()
        );
        env.advance(Duration::from_secs(59));
        assert_eq!(store.get(&session).await.unwrap(), Some(Value::from(2)));
        env.advance(Duration::from_secs(2));
        assert_eq!(store.get(&session).await.unwrap(), None);
    }
}
