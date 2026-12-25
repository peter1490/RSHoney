//! Per-actor state (rsh-core's [`ActorStateStore`] port) with expiry and compare-and-set.
//!
//! Both stores also implement the port's revision methods
//! ([`ActorStateStore::get_revisioned`], [`ActorStateStore::compare_and_swap`],
//! [`ActorStateStore::delete_if_revision`]) on the same atomic write path as
//! [`CasActorStateStore`], and report [`ActorStateStore::supports_revisions`] `true`.
//!
//! Decoys keep what an attacker uploaded, created or was told, keyed by actor cluster, so a
//! returning attacker sees a consistent machine. [`CasActorStateStore`] adds revisions, so two
//! sessions of the same actor updating the same key cannot lose each other's writes.
//!
//! - [`PgActorStateStore`]: the `actor_state` table of the state database.
//! - [`MemoryCasActorStateStore`]: the in-memory double, with the same semantics.
//!
//! Semantics shared by both:
//! - Expiry is wall-clock time from the store's [`rsh_base::Env`], at microsecond precision;
//!   an expired entry is absent for every operation and is removed by
//!   [`CasActorStateStore::purge_expired`] (or overwritten).
//! - Revisions come from one counter for the whole store, so they increase across writes of a
//!   key and a key deleted and written again never reuses a revision (no ABA).
//! - [`ActorStateLimits::max_entries`] bounds the live entries of each namespace (a
//!   store-wide count would need a full scan on every insert).
//! - Namespaces are non-empty; namespaces and keys must not contain NUL (PostgreSQL text
//!   cannot hold it): callers that key by attacker bytes should hex-encode them.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
pub use rsh_core::ports::memory::ActorStateLimits;
use rsh_core::ports::{ActorStateStore, Revisioned, SwapOutcome};
use serde::Serialize;

use crate::error::{StoreError, StoreResult};

mod memory;
mod pg;

pub use memory::MemoryCasActorStateStore;
pub use pg::PgActorStateStore;

/// A live entry and its revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateEntry {
    /// Value.
    pub value: Bytes,
    /// Revision of the write that produced it.
    pub revision: i64,
    /// When it expires, if ever.
    pub expires_at: Option<Timestamp>,
}

/// A live entry of the whole store, as [`CasActorStateStore::scan_after`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedEntry {
    /// Namespace.
    pub namespace: String,
    /// Key.
    pub key: String,
    /// The entry.
    pub entry: StateEntry,
}

/// Result of a conditional write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CasOutcome {
    /// The write happened. For a delete, `revision` is the revision deleted.
    Applied {
        /// New revision.
        revision: i64,
    },
    /// The current revision differs from the expected one; nothing was written.
    Conflict {
        /// Current revision (`None`: absent or expired).
        current: Option<i64>,
    },
}

impl CasOutcome {
    /// Whether the write happened.
    pub fn is_applied(self) -> bool {
        matches!(self, CasOutcome::Applied { .. })
    }
}

/// [`ActorStateStore`] with revisions and conditional writes.
pub trait CasActorStateStore: ActorStateStore {
    /// The live entry with its revision.
    fn get_entry<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<StateEntry>>>;

    /// Writes `value` if the current revision is `expected` (`None`: the key must be absent
    /// or expired).
    fn compare_and_set<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<i64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>>;

    /// Deletes the entry if its current revision is `expected`.
    fn compare_and_delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: i64,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>>;

    /// The listing of [`ActorStateStore::keys`] with a cursor: the unexpired keys of a
    /// namespace that sort after `after` in byte order (`None`: from the first), sorted, at
    /// most `limit` and at most [`ActorStateLimits::max_entries`].
    ///
    /// To walk a namespace, pass the last key of a page to get the next one; a page shorter
    /// than both bounds is the last. A key present for the whole walk is listed exactly once;
    /// keys written or removed during it appear or not according to where they sort.
    fn keys_after<'a>(
        &'a self,
        namespace: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>>;

    /// The unexpired entries of every namespace in one fixed order of the store over
    /// namespace and key, those after `after` (`None`: from the first), at most `limit`. A
    /// page shorter than `limit` is the last. An entry that is there for the whole walk is
    /// read exactly once. An erasure walks the store with it. The default refuses: a store
    /// that cannot be walked cannot be searched.
    fn scan_after<'a>(
        &'a self,
        after: Option<(&'a str, &'a str)>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ScannedEntry>>> {
        let _ = (after, limit);
        Box::pin(async { Err(StoreError::invalid("this store cannot be walked")) })
    }

    /// Removes up to `limit` expired entries; returns how many.
    fn purge_expired(&self, limit: usize) -> BoxFuture<'_, StoreResult<u64>>;

    /// Limits enforced.
    fn limits(&self) -> ActorStateLimits;
}

/// Checks a namespace, key and value against `limits`.
pub(crate) fn validate(
    limits: &ActorStateLimits,
    namespace: &str,
    key: &str,
    value: Option<&[u8]>,
) -> StoreResult<()> {
    if namespace.is_empty() {
        return Err(StoreError::invalid("empty actor-state namespace"));
    }
    if namespace.len() > limits.max_namespace_bytes {
        return Err(StoreError::LimitExceeded {
            what: "actor-state namespace bytes",
            limit: as_u64(limits.max_namespace_bytes),
        });
    }
    if key.len() > limits.max_key_bytes {
        return Err(StoreError::LimitExceeded {
            what: "actor-state key bytes",
            limit: as_u64(limits.max_key_bytes),
        });
    }
    if namespace.contains('\0') || key.contains('\0') {
        return Err(StoreError::invalid(
            "actor-state namespace or key contains NUL",
        ));
    }
    if let Some(v) = value
        && v.len() > limits.max_value_bytes
    {
        return Err(StoreError::LimitExceeded {
            what: "actor-state value bytes",
            limit: as_u64(limits.max_value_bytes),
        });
    }
    Ok(())
}

/// Expiry time of a write at `now` with `ttl`.
pub(crate) fn expiry(now: Timestamp, ttl: Option<Duration>) -> StoreResult<Option<Timestamp>> {
    match ttl {
        None => Ok(None),
        Some(d) => now
            .checked_add(d)
            .map(|t| Some(crate::state::value::micros(t)))
            .ok_or_else(|| StoreError::invalid("actor-state ttl out of range")),
    }
}

/// An expected revision that no entry ever carries (revisions are positive): an `expected`
/// beyond `i64::MAX` cannot match, so it maps to this and the write reports a conflict.
pub(crate) const NEVER_REVISION: i64 = -1;

/// The store-side form of a port-side expected revision.
pub(crate) fn expected_i64(expected: u64) -> i64 {
    i64::try_from(expected).unwrap_or(NEVER_REVISION)
}

/// The port-side form of a store revision.
pub(crate) fn revision_u64(revision: i64) -> StoreResult<u64> {
    u64::try_from(revision)
        .map_err(|_| StoreError::Integrity(format!("negative actor-state revision {revision}")))
}

/// The port-side form of a [`CasOutcome`].
pub(crate) fn swap_outcome(o: CasOutcome) -> StoreResult<SwapOutcome> {
    Ok(match o {
        CasOutcome::Applied { revision } => SwapOutcome::Applied {
            revision: revision_u64(revision)?,
        },
        CasOutcome::Conflict { current } => SwapOutcome::Conflict {
            current: current.map(revision_u64).transpose()?,
        },
    })
}

/// The port-side form of a [`StateEntry`].
pub(crate) fn revisioned(e: StateEntry) -> StoreResult<Revisioned> {
    Ok(Revisioned {
        value: e.value,
        revision: revision_u64(e.revision)?,
    })
}

pub(crate) fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        let l = ActorStateLimits {
            max_namespace_bytes: 4,
            max_key_bytes: 4,
            max_value_bytes: 4,
            max_entries: 4,
        };
        assert!(validate(&l, "ns", "k", Some(b"v")).is_ok());
        assert!(validate(&l, "ns", "", None).is_ok());
        assert!(matches!(
            validate(&l, "", "k", None),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            validate(&l, "toolong", "k", None),
            Err(StoreError::LimitExceeded { .. })
        ));
        assert!(matches!(
            validate(&l, "ns", "k\0", None),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            validate(&l, "ns", "k", Some(b"12345")),
            Err(StoreError::LimitExceeded { .. })
        ));
        assert!(expiry(Timestamp::UNIX_EPOCH, Some(Duration::MAX)).is_err());
    }
}
