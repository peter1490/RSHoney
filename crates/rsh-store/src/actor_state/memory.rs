//! In-memory double of [`CasActorStateStore`].

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::ports::{ActorStateStore, PortError, Revisioned, SwapOutcome};

use super::{
    ActorStateLimits, CasActorStateStore, CasOutcome, ScannedEntry, StateEntry, as_u64,
    expected_i64, expiry, revisioned, swap_outcome, validate,
};
use crate::error::{StoreError, StoreResult};
use crate::state::value::micros;

#[derive(Debug, Default)]
struct Inner {
    namespaces: BTreeMap<String, BTreeMap<String, StateEntry>>,
    last_revision: i64,
}

/// In-memory [`CasActorStateStore`] with the semantics of [`super::PgActorStateStore`].
pub struct MemoryCasActorStateStore {
    inner: Mutex<Inner>,
    env: Arc<dyn Env>,
    limits: ActorStateLimits,
}

impl std::fmt::Debug for MemoryCasActorStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryCasActorStateStore")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn live(e: &StateEntry, now: Timestamp) -> bool {
    e.expires_at.is_none_or(|t| t > now)
}

enum Write {
    Put(Bytes, Option<Timestamp>),
    Delete,
}

impl MemoryCasActorStateStore {
    /// An empty store with default limits.
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self::with_limits(env, ActorStateLimits::default())
    }

    /// An empty store with `limits`.
    pub fn with_limits(env: Arc<dyn Env>, limits: ActorStateLimits) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            env,
            limits,
        }
    }

    fn now(&self) -> Timestamp {
        micros(Timestamp::now(self.env.as_ref()))
    }

    /// The one write path: optional revision check, then put or delete.
    fn write(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<Option<i64>>,
        op: Write,
    ) -> StoreResult<(CasOutcome, bool)> {
        let now = self.now();
        let mut inner = self.inner.lock();
        let current = inner
            .namespaces
            .get(namespace)
            .and_then(|m| m.get(key))
            .filter(|e| live(e, now))
            .map(|e| e.revision);
        if let Some(exp) = expected
            && exp != current
        {
            return Ok((CasOutcome::Conflict { current }, current.is_some()));
        }
        match op {
            Write::Put(value, expires_at) => {
                if current.is_none() {
                    let ns = inner.namespaces.get(namespace);
                    let total = ns.map_or(0, BTreeMap::len);
                    // Counting live entries only matters once the map could be full.
                    if total >= self.limits.max_entries {
                        let live_count = ns.map_or(0, |m| {
                            m.iter()
                                .filter(|(k, e)| k.as_str() != key && live(e, now))
                                .count()
                        });
                        if live_count >= self.limits.max_entries {
                            return Err(StoreError::LimitExceeded {
                                what: "actor-state entries per namespace",
                                limit: as_u64(self.limits.max_entries),
                            });
                        }
                    }
                }
                inner.last_revision = inner.last_revision.saturating_add(1);
                let revision = inner.last_revision;
                inner
                    .namespaces
                    .entry(namespace.to_owned())
                    .or_default()
                    .insert(
                        key.to_owned(),
                        StateEntry {
                            value,
                            revision,
                            expires_at,
                        },
                    );
                Ok((CasOutcome::Applied { revision }, current.is_some()))
            }
            Write::Delete => {
                if let Some(m) = inner.namespaces.get_mut(namespace) {
                    m.remove(key);
                    if m.is_empty() {
                        inner.namespaces.remove(namespace);
                    }
                }
                Ok((
                    CasOutcome::Applied {
                        revision: current.unwrap_or(0),
                    },
                    current.is_some(),
                ))
            }
        }
    }

    /// Live keys after `after`, in order.
    fn page(&self, namespace: &str, after: Option<&str>, limit: usize) -> StoreResult<Vec<String>> {
        validate(&self.limits, namespace, after.unwrap_or(""), None)?;
        let now = self.now();
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        Ok(self
            .inner
            .lock()
            .namespaces
            .get(namespace)
            .map(|m| {
                m.range::<str, _>((from, Bound::Unbounded))
                    .filter(|(_, e)| live(e, now))
                    .take(limit.min(self.limits.max_entries))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default())
    }

    fn entry(&self, namespace: &str, key: &str) -> StoreResult<Option<StateEntry>> {
        validate(&self.limits, namespace, key, None)?;
        let now = self.now();
        Ok(self
            .inner
            .lock()
            .namespaces
            .get(namespace)
            .and_then(|m| m.get(key))
            .filter(|e| live(e, now))
            .cloned())
    }
}

impl ActorStateStore for MemoryCasActorStateStore {
    fn get<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move { Ok(self.entry(namespace, key)?.map(|e| e.value)) })
    }

    fn put<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, Some(&value))?;
            let expires_at = expiry(self.now(), ttl)?;
            self.write(namespace, key, None, Write::Put(value, expires_at))?;
            Ok(())
        })
    }

    fn delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, None)?;
            Ok(self.write(namespace, key, None, Write::Delete)?.1)
        })
    }

    fn keys<'a>(
        &'a self,
        namespace: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        Box::pin(async move { Ok(self.page(namespace, None, limit)?) })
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
            let e = CasActorStateStore::get_entry(self, namespace, key).await?;
            Ok(e.map(revisioned).transpose()?)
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
            let o = CasActorStateStore::compare_and_set(
                self,
                namespace,
                key,
                expected.map(expected_i64),
                value,
                ttl,
            )
            .await?;
            Ok(swap_outcome(o)?)
        })
    }

    fn delete_if_revision<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: u64,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            let o = CasActorStateStore::compare_and_delete(
                self,
                namespace,
                key,
                expected_i64(expected),
            )
            .await?;
            Ok(swap_outcome(o)?)
        })
    }
}

impl CasActorStateStore for MemoryCasActorStateStore {
    fn get_entry<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<StateEntry>>> {
        Box::pin(async move { self.entry(namespace, key) })
    }

    fn compare_and_set<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<i64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, Some(&value))?;
            let expires_at = expiry(self.now(), ttl)?;
            Ok(self
                .write(
                    namespace,
                    key,
                    Some(expected),
                    Write::Put(value, expires_at),
                )?
                .0)
        })
    }

    fn compare_and_delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: i64,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        Box::pin(async move {
            validate(&self.limits, namespace, key, None)?;
            Ok(self
                .write(namespace, key, Some(Some(expected)), Write::Delete)?
                .0)
        })
    }

    fn keys_after<'a>(
        &'a self,
        namespace: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move { self.page(namespace, after, limit) })
    }

    fn scan_after<'a>(
        &'a self,
        after: Option<(&'a str, &'a str)>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ScannedEntry>>> {
        Box::pin(async move {
            let now = self.now();
            let from = after.map_or(Bound::Unbounded, |(ns, _)| Bound::Included(ns));
            let inner = self.inner.lock();
            Ok(inner
                .namespaces
                .range::<str, _>((from, Bound::Unbounded))
                .flat_map(|(ns, keys)| {
                    let past = after.filter(|(a, _)| *a == ns).map(|(_, k)| k);
                    let from = past.map_or(Bound::Unbounded, Bound::Excluded);
                    keys.range::<str, _>((from, Bound::Unbounded))
                        .filter(|(_, e)| live(e, now))
                        .map(move |(key, entry)| ScannedEntry {
                            namespace: ns.clone(),
                            key: key.clone(),
                            entry: entry.clone(),
                        })
                })
                .take(limit)
                .collect())
        })
    }

    fn purge_expired(&self, limit: usize) -> BoxFuture<'_, StoreResult<u64>> {
        Box::pin(async move {
            let now = self.now();
            let mut inner = self.inner.lock();
            let mut removed = 0usize;
            for m in inner.namespaces.values_mut() {
                let expired: Vec<String> = m
                    .iter()
                    .filter(|(_, e)| !live(e, now))
                    .take(limit.saturating_sub(removed))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in expired {
                    m.remove(&k);
                    removed = removed.saturating_add(1);
                }
                if removed >= limit {
                    break;
                }
            }
            inner.namespaces.retain(|_, m| !m.is_empty());
            Ok(as_u64(removed))
        })
    }

    fn limits(&self) -> ActorStateLimits {
        self.limits
    }
}
