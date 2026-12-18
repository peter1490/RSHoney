//! Per-actor state for the profile runtime: in memory, or in the bus key-value store so that
//! several nodes share what an actor did.
//!
//! Both kinds make [`StateStore::compare_and_swap`] atomic (the trait's default reads,
//! compares and writes in three steps): [`KvStateStore`] through the bus key-value
//! compare-and-set on the revision it read; the memory kind is rsh-profile's
//! `MemoryStateStore`, which compares and writes under its lock. Flow transitions and handler
//! variables are committed with it, so concurrent sessions of one actor (on one node or
//! several) cannot both apply a transition from the same state.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_bus::{BusError, KvStore};
use rsh_profile::{StateError, StateKey, StateStore};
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
