//! `ActorState`: a namespaced key-value store with expiry for small per-actor facts —
//! accounts an attacker created, passwords they changed, flags a handler set — so that a
//! returning actor finds the decoy as they left it.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::timestamp::Timestamp;

/// Failure of an [`ActorStateStore`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    /// The key or namespace is longer than the store allows.
    #[error("key or namespace too long")]
    KeyTooLong,
    /// The value is larger than the store allows.
    #[error("value too large")]
    ValueTooLarge,
    /// The actor already has as many keys as the store allows.
    #[error("too many keys for this actor")]
    TooManyKeys,
    /// The stored value could not be decoded as the requested type.
    #[error("value is not valid JSON for the requested type: {0}")]
    Decode(String),
    /// The backing store failed.
    #[error("backend failure: {0}")]
    Backend(String),
}

/// Store of small per-actor facts. Keys are `(namespace, actor, key)`.
pub trait ActorStateStore: Send + Sync + 'static {
    /// The live value, if any.
    fn get<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, StateError>>;

    /// Sets a value. `ttl` overrides the store's default expiry; `None` uses the default.
    fn put<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>>;

    /// Removes a value. Returns whether it existed.
    fn delete<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, StateError>>;

    /// Live entries of an actor in a namespace, sorted by key.
    fn list<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, Bytes)>, StateError>>;
}

/// Reads a JSON value.
pub async fn get_json<T: DeserializeOwned>(
    store: &dyn ActorStateStore,
    ns: &str,
    actor: &str,
    key: &str,
) -> Result<Option<T>, StateError> {
    match store.get(ns, actor, key).await? {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| StateError::Decode(e.to_string())),
    }
}

/// Writes a JSON value.
pub async fn put_json<T: Serialize>(
    store: &dyn ActorStateStore,
    ns: &str,
    actor: &str,
    key: &str,
    value: &T,
    ttl: Option<Duration>,
) -> Result<(), StateError> {
    let bytes = serde_json::to_vec(value).map_err(|e| StateError::Decode(e.to_string()))?;
    store.put(ns, actor, key, Bytes::from(bytes), ttl).await
}

/// Limits of [`MemoryActorState`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateLimits {
    /// Maximum namespace length in bytes.
    pub max_namespace_len: usize,
    /// Maximum key length in bytes.
    pub max_key_len: usize,
    /// Maximum value length in bytes.
    pub max_value_len: usize,
    /// Keys per actor across namespaces.
    pub max_keys_per_actor: usize,
    /// Expiry applied when `put` gives none. `None`: keep until deleted.
    pub default_ttl_secs: Option<u64>,
}

#[derive(Clone, Debug)]
struct Entry {
    value: Bytes,
    expires: Option<Timestamp>,
}

/// Entries of one actor, keyed by (namespace, key).
type ActorEntries = BTreeMap<(String, String), Entry>;

/// In-memory [`ActorStateStore`], with time from [`Env`].
pub struct MemoryActorState {
    env: Arc<dyn Env>,
    limits: StateLimits,
    inner: Mutex<HashMap<String, ActorEntries>>,
}

impl std::fmt::Debug for MemoryActorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryActorState")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl MemoryActorState {
    /// An empty store with the given limits.
    pub fn new(env: Arc<dyn Env>, limits: StateLimits) -> Self {
        Self {
            env,
            limits,
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::from_system_time(self.env.now())
    }

    fn live(e: &Entry, now: Timestamp) -> bool {
        e.expires.is_none_or(|t| now < t)
    }

    /// Drops expired entries. Returns how many were removed.
    pub fn purge_expired(&self) -> usize {
        let now = self.now();
        let mut inner = self.inner.lock();
        let mut removed = 0usize;
        for entries in inner.values_mut() {
            let before = entries.len();
            entries.retain(|_, e| Self::live(e, now));
            removed = removed.saturating_add(before.saturating_sub(entries.len()));
        }
        inner.retain(|_, entries| !entries.is_empty());
        removed
    }

    fn check_key(&self, ns: &str, actor: &str, key: &str) -> Result<(), StateError> {
        if ns.len() > self.limits.max_namespace_len
            || key.len() > self.limits.max_key_len
            || actor.len() > self.limits.max_key_len
        {
            return Err(StateError::KeyTooLong);
        }
        Ok(())
    }

    fn put_sync(
        &self,
        ns: &str,
        actor: &str,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> Result<(), StateError> {
        self.check_key(ns, actor, key)?;
        if value.len() > self.limits.max_value_len {
            return Err(StateError::ValueTooLarge);
        }
        let now = self.now();
        let ttl = ttl.or(self.limits.default_ttl_secs.map(Duration::from_secs));
        let expires = ttl.map(|d| Timestamp {
            secs: now
                .secs
                .saturating_add(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
            nanos: now.nanos,
        });
        let mut inner = self.inner.lock();
        let entries = inner.entry(actor.to_owned()).or_default();
        entries.retain(|_, e| Self::live(e, now));
        let k = (ns.to_owned(), key.to_owned());
        if !entries.contains_key(&k) && entries.len() >= self.limits.max_keys_per_actor {
            return Err(StateError::TooManyKeys);
        }
        entries.insert(k, Entry { value, expires });
        Ok(())
    }
}

impl ActorStateStore for MemoryActorState {
    fn get<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, StateError>> {
        let now = self.now();
        let r = self.check_key(ns, actor, key).map(|()| {
            self.inner
                .lock()
                .get(actor)
                .and_then(|m| m.get(&(ns.to_owned(), key.to_owned())))
                .filter(|e| Self::live(e, now))
                .map(|e| e.value.clone())
        });
        Box::pin(async move { r })
    }

    fn put<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        let r = self.put_sync(ns, actor, key, value, ttl);
        Box::pin(async move { r })
    }

    fn delete<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        let now = self.now();
        let r = self.check_key(ns, actor, key).map(|()| {
            let mut inner = self.inner.lock();
            inner
                .get_mut(actor)
                .and_then(|m| m.remove(&(ns.to_owned(), key.to_owned())))
                .is_some_and(|e| Self::live(&e, now))
        });
        Box::pin(async move { r })
    }

    fn list<'a>(
        &'a self,
        ns: &'a str,
        actor: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, Bytes)>, StateError>> {
        let now = self.now();
        let r = self.check_key(ns, actor, "").map(|()| {
            self.inner
                .lock()
                .get(actor)
                .map(|m| {
                    m.iter()
                        .filter(|((n, _), e)| n == ns && Self::live(e, now))
                        .map(|((_, k), e)| (k.clone(), e.value.clone()))
                        .collect()
                })
                .unwrap_or_default()
        });
        Box::pin(async move { r })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn limits() -> StateLimits {
        StateLimits {
            max_namespace_len: 32,
            max_key_len: 64,
            max_value_len: 16,
            max_keys_per_actor: 3,
            default_ttl_secs: Some(100),
        }
    }

    #[tokio::test]
    async fn ttl_namespaces_and_limits() {
        let env = Arc::new(TestEnv::default());
        let s = MemoryActorState::new(env.clone(), limits());
        s.put("accounts", "a1", "evil", Bytes::from_static(b"pw1"), None)
            .await
            .ok();
        s.put(
            "flags",
            "a1",
            "evil",
            Bytes::from_static(b"x"),
            Some(Duration::from_secs(10)),
        )
        .await
        .ok();
        assert_eq!(
            s.get("accounts", "a1", "evil")
                .await
                .ok()
                .flatten()
                .as_deref(),
            Some(&b"pw1"[..])
        );
        assert_eq!(s.get("accounts", "a2", "evil").await.ok().flatten(), None);
        assert_eq!(s.list("flags", "a1").await.map(|v| v.len()).ok(), Some(1));
        env.advance(Duration::from_secs(11));
        assert_eq!(s.get("flags", "a1", "evil").await.ok().flatten(), None);
        assert!(
            s.get("accounts", "a1", "evil")
                .await
                .ok()
                .flatten()
                .is_some()
        );
        env.advance(Duration::from_secs(100));
        assert_eq!(s.get("accounts", "a1", "evil").await.ok().flatten(), None);
        assert_eq!(s.purge_expired(), 2);
        assert_eq!(
            s.put("n", "a1", "k", Bytes::from(vec![0u8; 17]), None)
                .await,
            Err(StateError::ValueTooLarge)
        );
        for k in ["a", "b", "c"] {
            assert!(s.put("n", "a1", k, Bytes::new(), None).await.is_ok());
        }
        assert_eq!(
            s.put("n", "a1", "d", Bytes::new(), None).await,
            Err(StateError::TooManyKeys)
        );
        // Overwriting an existing key is allowed at the limit.
        assert!(
            s.put("n", "a1", "a", Bytes::from_static(b"1"), None)
                .await
                .is_ok()
        );
        assert_eq!(s.delete("n", "a1", "a").await, Ok(true));
        assert_eq!(s.delete("n", "a1", "a").await, Ok(false));
        assert_eq!(
            s.get(&"x".repeat(33), "a1", "k").await,
            Err(StateError::KeyTooLong)
        );
    }

    #[tokio::test]
    async fn json_helpers() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Account {
            user: String,
        }
        let s = MemoryActorState::new(
            Arc::new(TestEnv::default()),
            StateLimits {
                max_value_len: 1024,
                ..limits()
            },
        );
        let acc = Account {
            user: "backup".into(),
        };
        put_json(&s, "accounts", "a1", "backup", &acc, None)
            .await
            .ok();
        let back: Option<Account> = get_json(&s, "accounts", "a1", "backup")
            .await
            .ok()
            .flatten();
        assert_eq!(back, Some(acc));
        s.put("accounts", "a1", "bad", Bytes::from_static(b"{"), None)
            .await
            .ok();
        assert!(matches!(
            get_json::<Account>(&s, "accounts", "a1", "bad").await,
            Err(StateError::Decode(_))
        ));
    }
}
