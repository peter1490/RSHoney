//! Session, actor and decoy state: the [`StateStore`] trait, an in-memory implementation,
//! and the stored shape of flow instances.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};

use crate::error::StateError;

/// Which instance a piece of state belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ScopeKey {
    /// Shared by every connection to the decoy.
    Decoy,
    /// One session (`ConnInfo::session_id`).
    Session(String),
    /// One actor (attributed attacker, or the peer address when unattributed).
    Actor(String),
}

/// Address of a stored value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StateKey {
    pub decoy: String,
    pub profile: String,
    pub scope: ScopeKey,
    /// `flow/<id>`, `var/<owner>/<name>` or `counter/<owner>/<name>`.
    pub name: String,
}

/// Storage for flow instances, stable variables and counters.
///
/// Implementations: [`MemoryStateStore`] here; a replicated key-value store in the farm.
pub trait StateStore: Send + Sync + 'static {
    /// Reads a value.
    fn get<'a>(
        &'a self,
        key: &'a StateKey,
    ) -> BoxFuture<'a, Result<Option<serde_json::Value>, StateError>>;

    /// Writes a value, replacing any previous one.
    fn put<'a>(
        &'a self,
        key: &'a StateKey,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>>;

    /// Writes `value` unless a value exists; returns the stored value either way.
    fn put_if_absent<'a>(
        &'a self,
        key: &'a StateKey,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<serde_json::Value, StateError>>;

    /// Atomically adds `delta` to an integer (absent counts as 0); returns the new value.
    fn increment<'a>(
        &'a self,
        key: &'a StateKey,
        delta: i64,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<i64, StateError>>;

    /// Writes `value` only when the stored value equals `expected` (`None`: no live value);
    /// returns whether the write happened.
    ///
    /// The default body reads, compares and writes in three steps, so it is atomic only
    /// when the store serialises writers itself; stores shared between nodes override it
    /// with a native compare-and-set ([`MemoryStateStore`] does it under its lock).
    fn compare_and_swap<'a>(
        &'a self,
        key: &'a StateKey,
        expected: Option<&'a serde_json::Value>,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        Box::pin(async move {
            let current = self.get(key).await?;
            if current.as_ref() != expected {
                return Ok(false);
            }
            self.put(key, value, ttl).await?;
            Ok(true)
        })
    }
}

struct Entry {
    value: serde_json::Value,
    expires: Option<Duration>,
    seq: u64,
}

struct Inner {
    map: HashMap<StateKey, Entry>,
    seq: u64,
}

/// In-memory [`StateStore`] with expiry (on the `Env` monotonic clock) and a capacity bound.
/// When full, expired entries are purged, then the oldest written entry is evicted.
pub struct MemoryStateStore {
    env: Arc<dyn Env>,
    capacity: usize,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for MemoryStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStateStore")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

impl MemoryStateStore {
    /// A store holding at most `capacity` entries (at least 1).
    pub fn new(env: Arc<dyn Env>, capacity: usize) -> Self {
        Self {
            env,
            capacity: capacity.max(1),
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                seq: 0,
            }),
        }
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        let now = self.env.monotonic();
        self.inner
            .lock()
            .map
            .values()
            .filter(|e| e.expires.is_none_or(|x| x > now))
            .count()
    }

    /// True when no live entry exists.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A snapshot of every live entry (tests and debugging).
    pub fn dump(&self) -> BTreeMap<StateKey, serde_json::Value> {
        let now = self.env.monotonic();
        self.inner
            .lock()
            .map
            .iter()
            .filter(|(_, e)| e.expires.is_none_or(|x| x > now))
            .map(|(k, e)| (k.clone(), e.value.clone()))
            .collect()
    }

    fn live<'m>(
        map: &'m HashMap<StateKey, Entry>,
        key: &StateKey,
        now: Duration,
    ) -> Option<&'m Entry> {
        map.get(key).filter(|e| e.expires.is_none_or(|x| x > now))
    }

    fn insert(
        &self,
        inner: &mut Inner,
        key: &StateKey,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) {
        let now = self.env.monotonic();
        if !inner.map.contains_key(key) && inner.map.len() >= self.capacity {
            inner.map.retain(|_, e| e.expires.is_none_or(|x| x > now));
            if inner.map.len() >= self.capacity
                && let Some(oldest) = inner
                    .map
                    .iter()
                    .min_by_key(|(_, e)| e.seq)
                    .map(|(k, _)| k.clone())
            {
                inner.map.remove(&oldest);
            }
        }
        inner.seq = inner.seq.wrapping_add(1);
        let seq = inner.seq;
        inner.map.insert(
            key.clone(),
            Entry {
                value,
                expires: ttl.and_then(|t| now.checked_add(t)),
                seq,
            },
        );
    }
}

impl StateStore for MemoryStateStore {
    fn get<'a>(
        &'a self,
        key: &'a StateKey,
    ) -> BoxFuture<'a, Result<Option<serde_json::Value>, StateError>> {
        let now = self.env.monotonic();
        let v = Self::live(&self.inner.lock().map, key, now).map(|e| e.value.clone());
        Box::pin(async move { Ok(v) })
    }

    fn put<'a>(
        &'a self,
        key: &'a StateKey,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        let mut inner = self.inner.lock();
        self.insert(&mut inner, key, value, ttl);
        Box::pin(async { Ok(()) })
    }

    fn put_if_absent<'a>(
        &'a self,
        key: &'a StateKey,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<serde_json::Value, StateError>> {
        let now = self.env.monotonic();
        let mut inner = self.inner.lock();
        let out = match Self::live(&inner.map, key, now) {
            Some(e) => e.value.clone(),
            None => {
                self.insert(&mut inner, key, value.clone(), ttl);
                value
            }
        };
        Box::pin(async move { Ok(out) })
    }

    fn increment<'a>(
        &'a self,
        key: &'a StateKey,
        delta: i64,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<i64, StateError>> {
        let now = self.env.monotonic();
        let mut inner = self.inner.lock();
        let current = match Self::live(&inner.map, key, now).map(|e| &e.value) {
            None => Ok(0),
            Some(v) => v.as_i64().ok_or_else(|| {
                StateError::Corrupt(format!("counter {} is not an integer", key.name))
            }),
        };
        let result = current.map(|c| {
            let n = c.saturating_add(delta);
            self.insert(&mut inner, key, serde_json::Value::from(n), ttl);
            n
        });
        Box::pin(async move { result })
    }

    fn compare_and_swap<'a>(
        &'a self,
        key: &'a StateKey,
        expected: Option<&'a serde_json::Value>,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        let now = self.env.monotonic();
        let mut inner = self.inner.lock();
        let current = Self::live(&inner.map, key, now).map(|e| &e.value);
        let swapped = current == expected;
        if swapped {
            self.insert(&mut inner, key, value, ttl);
        }
        Box::pin(async move { Ok(swapped) })
    }
}

// ---------------------------------------------------------------------------------------------
// Stored values
// ---------------------------------------------------------------------------------------------

/// Encodes bytes for storage: `{"text": …}` when UTF-8, `{"b64": …}` otherwise.
pub(crate) fn bytes_to_json(b: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(b) {
        Ok(s) => serde_json::json!({ "text": s }),
        Err(_) => serde_json::json!({ "b64": base64::engine::general_purpose::STANDARD.encode(b) }),
    }
}

/// Decodes [`bytes_to_json`].
pub(crate) fn json_to_bytes(v: &serde_json::Value) -> Option<Vec<u8>> {
    if let Some(s) = v.get("text").and_then(serde_json::Value::as_str) {
        return Some(s.as_bytes().to_vec());
    }
    let b = v.get("b64").and_then(serde_json::Value::as_str)?;
    base64::engine::general_purpose::STANDARD.decode(b).ok()
}

/// Value of a flow variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowValue {
    Int(i64),
    Text(Vec<u8>),
}

impl FlowValue {
    /// Rendered form (decimal for integers).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            FlowValue::Int(i) => i.to_string().into_bytes(),
            FlowValue::Text(t) => t.clone(),
        }
    }
}

impl Serialize for FlowValue {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            FlowValue::Int(i) => serde_json::json!({ "int": i }).serialize(s),
            FlowValue::Text(t) => bytes_to_json(t).serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for FlowValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        if let Some(i) = v.get("int").and_then(serde_json::Value::as_i64) {
            return Ok(FlowValue::Int(i));
        }
        json_to_bytes(&v)
            .map(FlowValue::Text)
            .ok_or_else(|| serde::de::Error::custom("expected {int}, {text} or {b64}"))
    }
}

/// A stored flow instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowInstance {
    pub state: String,
    pub vars: BTreeMap<String, FlowValue>,
    /// Unix seconds when the current state was entered.
    pub entered_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn key(n: &str) -> StateKey {
        StateKey {
            decoy: "d".into(),
            profile: "p".into(),
            scope: ScopeKey::Session("s".into()),
            name: n.into(),
        }
    }

    #[tokio::test]
    async fn memory_store_semantics() {
        let env = Arc::new(TestEnv::default());
        let s = MemoryStateStore::new(env.clone(), 2);
        assert_eq!(s.get(&key("a")).await, Ok(None));
        s.put(
            &key("a"),
            serde_json::json!(1),
            Some(Duration::from_secs(10)),
        )
        .await
        .expect("put");
        assert_eq!(s.get(&key("a")).await, Ok(Some(serde_json::json!(1))));
        assert_eq!(
            s.put_if_absent(&key("a"), serde_json::json!(2), None).await,
            Ok(serde_json::json!(1))
        );
        env.advance(Duration::from_secs(11));
        assert_eq!(s.get(&key("a")).await, Ok(None));
        assert_eq!(s.increment(&key("c"), 5, None).await, Ok(5));
        assert_eq!(s.increment(&key("c"), 1, None).await, Ok(6));
        s.put(&key("x"), serde_json::json!("x"), None)
            .await
            .expect("put");
        s.put(&key("y"), serde_json::json!("y"), None)
            .await
            .expect("put");
        assert_eq!(s.len(), 2);
        assert_eq!(s.get(&key("c")).await, Ok(None), "oldest evicted");
        s.put(&key("x"), serde_json::json!("not int"), None)
            .await
            .expect("put");
        assert!(s.increment(&key("x"), 1, None).await.is_err());
    }

    #[test]
    fn flow_value_roundtrip() {
        let mut vars = BTreeMap::new();
        vars.insert("n".into(), FlowValue::Int(3));
        vars.insert("t".into(), FlowValue::Text(b"abc".to_vec()));
        vars.insert("b".into(), FlowValue::Text(vec![0xff, 0]));
        let f = FlowInstance {
            state: "s".into(),
            vars,
            entered_at: 9,
        };
        let j = serde_json::to_value(&f).expect("ser");
        let back: FlowInstance = serde_json::from_value(j).expect("de");
        assert_eq!(back, f);
    }
}
