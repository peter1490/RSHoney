//! First-seen memory of the alert engine kept in rsh-store.
//!
//! The engine runs on a [`rsh_alert::CachedStateStore`] without a backend: its writes queue
//! inside the engine. At each checkpoint barrier the stage takes them
//! ([`rsh_alert::Engine::take_state_writes`]) and keeps them in its snapshot; once that
//! checkpoint is committed it writes them to rsh-store's keyed documents, in order, and puts
//! back what it could not write ([`rsh_alert::Engine::requeue_state_writes`]) so the next
//! checkpoint retries it. A lane that starts without a checkpoint (new pipeline name,
//! discarded checkpoint, cache entries evicted) reloads the memory from rsh-store
//! ([`rsh_alert::Engine::warm_state`]) in a background task started with the lane; the first
//! item waits for it up to `warm_wait_ms`.
//!
//! A write the store does not answer is retried, with everything behind it. A write it will
//! never take (a namespace at its entry limit, a value over its size limit) is counted and
//! left to the checkpoint, so that it holds up no other.
//!
//! Layout: namespace `rsh-workers/alert-state/<name>/<32 hex: SHA-256 of the engine
//! namespace>`, key the hex SHA-256 of the engine key, value `{"ns", "k", "v"}` (the engine's
//! namespace, key and value). Nothing a document holds chooses where it is written.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use rsh_alert::StateWrite;
use rsh_core::ports::{ActorStateStore, PortError};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The store of the alert engine's first-seen memory, handed to the alert stage through
/// [`crate::stage::Services`]. The binary inserts rsh-store's keyed documents when the store
/// is in use.
#[derive(Clone)]
pub struct AlertStateStore(pub Arc<dyn ActorStateStore>);

impl std::fmt::Debug for AlertStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertStateStore").finish_non_exhaustive()
    }
}

/// `stages.alert.state`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatePersistConfig {
    /// Keep the first-seen memory in rsh-store (needs an [`AlertStateStore`]; without one the
    /// memory lives in the checkpoints only).
    pub enabled: bool,
    /// Name of this pipeline's memory (`[A-Za-z0-9_.-]{1,64}`).
    pub name: String,
    /// The engine's cache in front of the store.
    pub cache: rsh_alert::CacheConfig,
    /// Writes sent to the store per committed checkpoint (the rest wait for the next one).
    pub max_writes_per_commit: usize,
    /// Entries reloaded per engine namespace at a cold start.
    pub warm_max_per_namespace: usize,
    /// Concurrent reads while reloading.
    pub warm_concurrency: usize,
    /// How long the first item waits for the reload.
    pub warm_wait_ms: u64,
    /// Deadline of one store call.
    pub store_timeout_ms: u64,
    /// Expiry of a stored entry after its last write, days (0 keeps it).
    pub ttl_days: u64,
    /// Largest stored entry, bytes (larger ones stay in the checkpoint only, and are counted).
    pub max_value_bytes: usize,
}

impl Default for StatePersistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            name: "workers".to_owned(),
            cache: rsh_alert::CacheConfig::default(),
            max_writes_per_commit: 2000,
            warm_max_per_namespace: 100_000,
            warm_concurrency: 16,
            warm_wait_ms: 1500,
            store_timeout_ms: 5000,
            ttl_days: 400,
            max_value_bytes: 65_536,
        }
    }
}

impl StatePersistConfig {
    /// Checks the ranges.
    pub fn validate(&self) -> Result<(), String> {
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !name_ok {
            return Err("state.name must match [A-Za-z0-9_.-]{1,64}".into());
        }
        let ranges: [(&str, u64, u64, u64); 6] = [
            (
                "max_writes_per_commit",
                self.max_writes_per_commit as u64,
                1,
                1_000_000,
            ),
            (
                "warm_max_per_namespace",
                self.warm_max_per_namespace as u64,
                0,
                10_000_000,
            ),
            ("warm_concurrency", self.warm_concurrency as u64, 1, 256),
            ("warm_wait_ms", self.warm_wait_ms, 0, 1900),
            ("store_timeout_ms", self.store_timeout_ms, 100, 600_000),
            ("max_value_bytes", self.max_value_bytes as u64, 256, 1 << 20),
        ];
        for (name, v, lo, hi) in ranges {
            if v < lo || v > hi {
                return Err(format!("state.{name} must be between {lo} and {hi}"));
            }
        }
        Ok(())
    }
}

/// One stored entry.
#[derive(Serialize, Deserialize)]
struct StoredEntry {
    ns: String,
    k: String,
    v: String,
}

fn hex_digest(s: &str, bytes: usize) -> String {
    let d = Sha256::digest(s.as_bytes());
    hex::encode(d.get(..bytes).unwrap_or(&d[..]))
}

/// Counters of one write or reload round.
#[derive(Default, Debug)]
pub(super) struct PersistTally {
    pub written: u64,
    pub too_large: u64,
    pub failed: u64,
    pub requeued: u64,
    /// Writes the store will never take.
    pub rejected: u64,
}

/// Why a write did not happen.
enum Unwritten {
    /// The store could not take it now (no answer, a failover, a schema or a grant in
    /// repair): tried again.
    Retry(String),
    /// The store will never take it.
    Refused(String),
}

impl Unwritten {
    fn no_answer() -> Self {
        Unwritten::Retry("timed out".to_owned())
    }
}

impl From<PortError> for Unwritten {
    fn from(e: PortError) -> Self {
        match e {
            // The write itself: over a limit, or not acceptable as it is.
            PortError::LimitExceeded { .. } | PortError::Invalid(_) => {
                Unwritten::Refused(e.to_string())
            }
            PortError::Unavailable(_) | PortError::Integrity(_) => Unwritten::Retry(e.to_string()),
        }
    }
}

/// Reloaded entries, by engine namespace.
pub(super) type Warm = Vec<(String, Vec<(String, String)>)>;

/// The stage's link to the store.
#[derive(Clone)]
pub(super) struct Persist {
    cfg: StatePersistConfig,
    store: Arc<dyn ActorStateStore>,
}

impl Persist {
    pub(super) fn new(cfg: StatePersistConfig, store: Arc<dyn ActorStateStore>) -> Self {
        Self { cfg, store }
    }

    fn namespace(&self, engine_ns: &str) -> String {
        format!(
            "rsh-workers/alert-state/{}/{}",
            self.cfg.name,
            hex_digest(engine_ns, 16)
        )
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.cfg.store_timeout_ms)
    }

    fn ttl(&self) -> Option<Duration> {
        (self.cfg.ttl_days > 0)
            .then(|| Duration::from_secs(self.cfg.ttl_days.saturating_mul(86_400)))
    }

    /// Most writes per commit.
    pub(super) fn max_writes(&self) -> usize {
        self.cfg.max_writes_per_commit
    }

    /// How long the first item waits for the reload.
    pub(super) fn warm_wait(&self) -> Duration {
        Duration::from_millis(self.cfg.warm_wait_ms)
    }

    /// Writes one engine write. `Ok(false)`: skipped (too large).
    async fn write(&self, w: &StateWrite) -> Result<bool, Unwritten> {
        let t = self.timeout();
        match w {
            StateWrite::Put {
                namespace,
                key,
                value,
            } => {
                let doc = serde_json::to_vec(&StoredEntry {
                    ns: namespace.clone(),
                    k: key.clone(),
                    v: value.clone(),
                })
                .map_err(|e| Unwritten::Refused(e.to_string()))?;
                if doc.len() > self.cfg.max_value_bytes {
                    return Ok(false);
                }
                let ns = self.namespace(namespace);
                let k = hex_digest(key, 32);
                tokio::time::timeout(t, self.store.put(&ns, &k, Bytes::from(doc), self.ttl()))
                    .await
                    .map_err(|_| Unwritten::no_answer())
                    .and_then(|r| r.map_err(Unwritten::from))?;
            }
            StateWrite::Remove { namespace, key } => {
                let ns = self.namespace(namespace);
                let k = hex_digest(key, 32);
                tokio::time::timeout(t, self.store.delete(&ns, &k))
                    .await
                    .map_err(|_| Unwritten::no_answer())
                    .and_then(|r| r.map_err(Unwritten::from))?;
            }
            StateWrite::ClearNamespace { namespace } => {
                let ns = self.namespace(namespace);
                // Bounded: at most 64 rounds of 1000 keys per write (the rest is retried).
                for _ in 0..64 {
                    let keys = tokio::time::timeout(t, self.store.keys(&ns, 1000))
                        .await
                        .map_err(|_| Unwritten::no_answer())
                        .and_then(|r| r.map_err(Unwritten::from))?;
                    if keys.is_empty() {
                        return Ok(true);
                    }
                    for k in keys {
                        tokio::time::timeout(t, self.store.delete(&ns, &k))
                            .await
                            .map_err(|_| Unwritten::no_answer())
                            .and_then(|r| r.map_err(Unwritten::from))?;
                    }
                }
                return Err(Unwritten::Retry("namespace not cleared yet".to_owned()));
            }
        }
        Ok(true)
    }

    /// Writes `writes` in order; returns those to try again (from the first one the store did
    /// not answer).
    pub(super) async fn write_all(
        &self,
        writes: Vec<StateWrite>,
        t: &mut PersistTally,
    ) -> Vec<StateWrite> {
        let mut it = writes.into_iter();
        let mut rest = Vec::new();
        let mut refusal = None;
        while let Some(w) = it.next() {
            match self.write(&w).await {
                Ok(true) => t.written += 1,
                Ok(false) => t.too_large += 1,
                Err(Unwritten::Refused(e)) => {
                    t.rejected += 1;
                    refusal = Some(e);
                }
                Err(Unwritten::Retry(e)) => {
                    t.failed += 1;
                    tracing::warn!(stage = super::NAME, error = %e, "alert state: store write failed (retried at the next checkpoint)");
                    rest.push(w);
                    rest.extend(it);
                    t.requeued = t.requeued.saturating_add(rest.len() as u64);
                    break;
                }
            }
        }
        // Once a round, not once a write: a full namespace refuses every new entry.
        if let Some(e) = refusal {
            tracing::warn!(stage = super::NAME, error = %e, writes = t.rejected, "alert state: the store refuses writes; kept in the checkpoints only");
        }
        rest
    }

    /// Reads back the memory of `namespaces` (bounded per namespace).
    pub(super) async fn load(&self, namespaces: Vec<String>) -> Warm {
        let mut out = Vec::new();
        for engine_ns in namespaces {
            let ns = self.namespace(&engine_ns);
            let keys = match tokio::time::timeout(
                self.timeout(),
                self.store.keys(&ns, self.cfg.warm_max_per_namespace),
            )
            .await
            {
                Ok(Ok(k)) => k,
                Ok(Err(e)) => {
                    tracing::warn!(stage = super::NAME, error = %e, "alert state: reload listing failed");
                    continue;
                }
                Err(_) => {
                    tracing::warn!(stage = super::NAME, "alert state: reload listing timed out");
                    continue;
                }
            };
            let store = self.store.clone();
            let timeout = self.timeout();
            let ns_ref = &ns;
            let mut entries: BTreeMap<String, String> = BTreeMap::new();
            let mut unread = 0u64;
            let mut reads = futures::stream::iter(keys)
                .map(|k| {
                    let store = store.clone();
                    async move {
                        tokio::time::timeout(timeout, store.get(ns_ref, &k))
                            .await
                            .ok()
                            .and_then(Result::ok)
                    }
                })
                .buffer_unordered(self.cfg.warm_concurrency);
            while let Some(doc) = reads.next().await {
                let Some(doc) = doc else {
                    unread += 1;
                    continue;
                };
                let Some(doc) = doc else { continue };
                let Ok(e) = serde_json::from_slice::<StoredEntry>(&doc) else {
                    continue;
                };
                if e.ns == engine_ns {
                    entries.insert(e.k, e.v);
                }
            }
            if unread > 0 {
                tracing::warn!(
                    stage = super::NAME,
                    unread,
                    "alert state: entries could not be reloaded"
                );
            }
            out.push((engine_ns, entries.into_iter().collect()));
        }
        out
    }
}

#[cfg(test)]
mod tests;
