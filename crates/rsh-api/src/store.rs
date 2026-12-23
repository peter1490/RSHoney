//! The generic storage port of the control plane: a versioned, listable collection.
//!
//! Every editable resource is stored as a [`Versioned`] value: the revision increases on each
//! write, entity tags derive from it, and writes are compare-and-swap on the revision, so two
//! analysts editing the same object cannot silently overwrite each other. Lists take a
//! [`ListQuery`] (typed filter tree, sort, keyset position).
//!
//! [`MemoryRepository`] is the in-memory implementation used by tests and development; the
//! state-store adapter (PostgreSQL) implements the same trait in the integration crate.

use std::collections::BTreeMap;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ApiError, ErrorCode};
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};

/// A stored value and its revision (1 on creation).
#[derive(Clone, Debug, PartialEq)]
pub struct Versioned<V> {
    /// Revision.
    pub revision: u64,
    /// Value.
    pub value: V,
}

/// Why a store operation failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// No such object.
    #[error("not found")]
    NotFound,
    /// The revision changed since it was read.
    #[error("revision conflict (current {current})")]
    Conflict {
        /// Current revision.
        current: u64,
    },
    /// An object with this identifier exists.
    #[error("already exists")]
    AlreadyExists,
    /// The configured capacity is reached.
    #[error("capacity reached")]
    Full,
    /// The backend is unavailable.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// The audit records staged with the write could not be written: nothing was written.
    #[error("audit log unavailable: {0}")]
    AuditUnavailable(String),
    /// The request would read more than the configured bound of the backend.
    #[error("too broad: {0}")]
    TooBroad(String),
    /// The backend refused the query derived from the request (filter too large, value out of
    /// range); the caller can fix it.
    #[error("query refused: {0}")]
    InvalidQuery(String),
    /// The time range of the request is longer than the backend allows.
    #[error("time range refused: {0}")]
    InvalidTimeRange(String),
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => ApiError::new(ErrorCode::NotFound),
            StoreError::Conflict { .. } => ApiError::new(ErrorCode::PreconditionFailed)
                .detail("the object changed; read it again and retry with the new ETag"),
            StoreError::AlreadyExists => ApiError::new(ErrorCode::AlreadyExists),
            StoreError::Full => {
                ApiError::new(ErrorCode::Unavailable).detail("the store is at capacity")
            }
            StoreError::Unavailable(m) => {
                tracing::error!(error = %m, "store unavailable");
                ApiError::unavailable()
            }
            StoreError::AuditUnavailable(m) => {
                tracing::error!(error = %m, "audit write failed with the state write; action refused");
                ApiError::new(ErrorCode::AuditUnavailable).retry_after(5)
            }
            StoreError::TooBroad(m) => ApiError::new(ErrorCode::Unavailable).detail(format!(
                "the query reads more than this deployment allows ({m}); narrow the filter or the time range"
            )),
            StoreError::InvalidQuery(m) => ApiError::new(ErrorCode::InvalidFilter).detail(m),
            StoreError::InvalidTimeRange(m) => {
                ApiError::new(ErrorCode::InvalidTimeRange).detail(m)
            }
        }
    }
}

/// A value with its identifier.
pub type Keyed<V> = (String, Versioned<V>);

/// A versioned collection keyed by string identifiers.
pub trait Repository<V>: Send + Sync + 'static {
    /// The value under `id`.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>>;
    /// One page of values matching `query`, with their identifiers.
    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>>;
    /// Creates `id`; fails with `AlreadyExists` if present.
    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>>;
    /// Replaces `id` if its revision is still `expected`.
    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>>;
    /// Removes `id` if its revision is still `expected`.
    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Up to `limit` values in identifier order (internal scans: desired-state assembly).
    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>>;
    /// [`scan`](Self::scan) without the values that cannot be read, which are logged. For work
    /// that must go on for the others; not where a missing value changes the answer.
    fn scan_readable<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        self.scan(limit)
    }
}

struct Entry<V> {
    revision: u64,
    value: V,
    json: Value,
}

/// In-memory [`Repository`], bounded by a capacity.
pub struct MemoryRepository<V> {
    entries: RwLock<BTreeMap<String, Entry<V>>>,
    capacity: usize,
    unavailable: std::sync::atomic::AtomicBool,
}

impl<V> MemoryRepository<V> {
    /// A repository holding at most `capacity` values.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: RwLock::new(BTreeMap::new()),
            capacity,
            unavailable: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Makes every later call fail with `Unavailable` (tests).
    pub fn set_unavailable(&self, v: bool) {
        self.unavailable
            .store(v, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), StoreError> {
        if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) {
            Err(StoreError::Unavailable("marked unavailable".into()))
        } else {
            Ok(())
        }
    }

    /// Number of values.
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<V> Default for MemoryRepository<V> {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl<V> Repository<V> for MemoryRepository<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>> {
        Box::pin(async move {
            self.check()?;
            Ok(self.entries.read().get(id).map(|e| Versioned {
                revision: e.revision,
                value: e.value.clone(),
            }))
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>> {
        Box::pin(async move {
            self.check()?;
            let entries = self.entries.read();
            let sel = select(entries.iter().map(|(k, e)| (k.as_str(), &e.json)), query);
            let items = sel
                .ids
                .iter()
                .filter_map(|id| {
                    entries.get(id).map(|e| {
                        (
                            id.clone(),
                            Versioned {
                                revision: e.revision,
                                value: e.value.clone(),
                            },
                        )
                    })
                })
                .collect();
            Ok(PageOut {
                items,
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            self.check()?;
            let json = serde_json::to_value(&value)
                .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))?;
            let mut entries = self.entries.write();
            if entries.contains_key(id) {
                return Err(StoreError::AlreadyExists);
            }
            if entries.len() >= self.capacity {
                return Err(StoreError::Full);
            }
            entries.insert(
                id.to_owned(),
                Entry {
                    revision: 1,
                    value: value.clone(),
                    json,
                },
            );
            Ok(Versioned { revision: 1, value })
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            self.check()?;
            let json = serde_json::to_value(&value)
                .map_err(|e| StoreError::Unavailable(format!("serialisation: {e}")))?;
            let mut entries = self.entries.write();
            let Some(e) = entries.get_mut(id) else {
                return Err(StoreError::NotFound);
            };
            if e.revision != expected {
                return Err(StoreError::Conflict {
                    current: e.revision,
                });
            }
            e.revision = e.revision.saturating_add(1);
            e.value = value.clone();
            e.json = json;
            Ok(Versioned {
                revision: e.revision,
                value,
            })
        })
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.check()?;
            let mut entries = self.entries.write();
            match entries.get(id) {
                None => Err(StoreError::NotFound),
                Some(e) if e.revision != expected => Err(StoreError::Conflict {
                    current: e.revision,
                }),
                Some(_) => {
                    entries.remove(id);
                    Ok(())
                }
            }
        })
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        Box::pin(async move {
            self.check()?;
            Ok(self
                .entries
                .read()
                .iter()
                .take(limit)
                .map(|(k, e)| {
                    (
                        k.clone(),
                        Versioned {
                            revision: e.revision,
                            value: e.value.clone(),
                        },
                    )
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cas() {
        let r: MemoryRepository<u32> = MemoryRepository::new(2);
        r.insert("a", 1).await.unwrap();
        assert_eq!(r.insert("a", 1).await, Err(StoreError::AlreadyExists));
        let v = r.update("a", 1, 2).await.unwrap();
        assert_eq!(v.revision, 2);
        assert_eq!(
            r.update("a", 1, 3).await,
            Err(StoreError::Conflict { current: 2 })
        );
        r.insert("b", 1).await.unwrap();
        assert_eq!(r.insert("c", 1).await, Err(StoreError::Full));
        assert_eq!(
            r.delete("a", 1).await,
            Err(StoreError::Conflict { current: 2 })
        );
        r.delete("a", 2).await.unwrap();
    }
}
