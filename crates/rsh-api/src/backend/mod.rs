//! The API's ports on `rsh-store` (docs/05 §7): the state store (PostgreSQL, or its in-memory
//! double) holds every revisioned record and the one hash-chained audit log, the events store
//! (ClickHouse) answers session search, and the object stores (S3) hold the bytes.
//!
//! * [`audit::StateAuditLog`] — the API's [`AuditLog`](crate::audit::AuditLog) on the state
//!   store's audit chain. Records staged by [`Ctx::audit_write`](crate::app::Ctx::audit_write)
//!   are committed in the same transaction as the state write that follows.
//! * [`docs::DocRepository`] — [`Repository<V>`](crate::store::Repository) in the generic form
//!   (one `settings` row per record, see the module), with optional typed projections
//!   ([`projections`]) kept in step in the same transaction.
//! * [`sessions::EventSessionStore`] — the sessions module's `SessionStore` on `EventStore`,
//!   the API's list language translated to `rsh-store`'s typed `Filter`.
//! * [`objects`] — the object catalogue on the `objects` table.
//! * [`alert_config::ReportedAlertConfig`] — what the running alert engines report they run
//!   of the console's configuration (needs the workers' documents).
//! * [`StoreBackend::install`] injects all of them into an [`ApiBuilder`](crate::ApiBuilder).

pub mod actors;
pub mod alert_config;
pub mod alerts;
pub mod artifact_names;
pub mod artifacts;
pub mod audit;
pub mod audit_forward;
pub mod changes;
pub mod credentials;
pub mod credintel;
pub mod derived;
pub mod docs;
pub mod estate;
pub mod exploits;
pub mod feeds;
pub(crate) mod findings;
pub mod fleet_telemetry;
pub mod install;
pub mod lab;
pub mod lease;
pub mod live;
pub mod maintenance;
pub mod novelty;
pub mod objects;
pub mod overview;
pub mod projected;
pub mod projections;
pub mod retention;
pub(crate) mod rows;
pub mod sessions;
pub mod summaries;
pub mod trips;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use rsh_base::Env;
use rsh_store::state::StateStore;
use serde_json::Value;

use crate::store::StoreError;

pub use install::StoreBackend;

/// Bounds of the adapters (every scan the real stores cannot do server-side is bounded).
#[derive(Clone, Copy, Debug)]
pub struct BackendLimits {
    /// Most records read to answer one list request of a collection kept in the generic form.
    pub max_collection_scan: usize,
    /// Most audit records read (newest first) to answer one filtered audit-log request.
    pub max_audit_scan: usize,
    /// Most distinct sessions considered for one session search page.
    pub max_session_candidates: u32,
    /// Most events read to assemble the sessions of one search page.
    pub max_session_events: usize,
    /// Time window searched when a session search gives no `from`.
    pub default_session_window: Duration,
    /// Longest session (events of one session are read within this window of its id).
    pub max_session_duration: Duration,
    /// Longest time range a session search may cover (days).
    pub max_session_range_days: u32,
}

impl Default for BackendLimits {
    fn default() -> Self {
        Self {
            max_collection_scan: 100_000,
            max_audit_scan: 50_000,
            max_session_candidates: 2_000,
            max_session_events: 100_000,
            default_session_window: Duration::from_secs(30 * 24 * 3600),
            max_session_duration: Duration::from_secs(7 * 24 * 3600),
            max_session_range_days: 400,
        }
    }
}

/// What the state adapters share: the store, the clock, the audit failure switch (tests) and
/// the last audit sequence seen.
pub struct StateShared {
    pub(crate) state: Arc<dyn StateStore>,
    pub(crate) env: Arc<dyn Env>,
    pub(crate) limits: BackendLimits,
    audit_failing: AtomicBool,
    pub(crate) last_seq: AtomicI64,
}

impl StateShared {
    /// Shared state over `state`.
    pub fn new(state: Arc<dyn StateStore>, env: Arc<dyn Env>, limits: BackendLimits) -> Self {
        Self {
            state,
            env,
            limits,
            audit_failing: AtomicBool::new(false),
            last_seq: AtomicI64::new(0),
        }
    }

    /// The state store.
    pub fn state(&self) -> &Arc<dyn StateStore> {
        &self.state
    }

    /// Makes every audit write fail (tests of the fail-closed rule).
    pub fn set_audit_failing(&self, v: bool) {
        self.audit_failing.store(v, Ordering::SeqCst);
    }

    pub(crate) fn audit_failing(&self) -> bool {
        self.audit_failing.load(Ordering::SeqCst)
    }

    pub(crate) fn note_seq(&self, seq: i64) {
        self.last_seq.fetch_max(seq, Ordering::SeqCst);
    }
}

/// Maps a store error to the API's.
pub(crate) fn store_error(e: rsh_store::StoreError) -> StoreError {
    use rsh_store::StoreError as S;
    match e {
        S::NotFound { .. } => StoreError::NotFound,
        S::Conflict {
            actual: Some(a), ..
        } => StoreError::Conflict {
            current: u64::try_from(a).unwrap_or(0),
        },
        S::Conflict { actual: None, .. } => StoreError::NotFound,
        S::Constraint(_) => StoreError::AlreadyExists,
        S::LimitExceeded { what, limit } if what.starts_with("audit") => {
            StoreError::AuditUnavailable(format!("{what} (limit {limit})"))
        }
        S::LimitExceeded { what, limit } => StoreError::TooBroad(format!("{what} (limit {limit})")),
        other => StoreError::Unavailable(other.to_string()),
    }
}

/// Text the state store accepts: no NUL (replaced by U+FFFD), at most `max` bytes.
pub(crate) fn clean_text(s: &str, max: usize) -> String {
    let s = if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s.to_owned()
    };
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("").to_owned()
}

/// Whether a JSON value holds a NUL in a key or a string.
pub(crate) fn json_has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(json_has_nul),
        Value::Object(m) => m.iter().any(|(k, v)| k.contains('\0') || json_has_nul(v)),
        _ => false,
    }
}

/// A JSON value PostgreSQL accepts (`jsonb` refuses U+0000): NULs become U+FFFD.
pub(crate) fn clean_json(v: Value) -> Value {
    if !json_has_nul(&v) {
        return v;
    }
    fn walk(v: Value) -> Value {
        match v {
            Value::String(s) => Value::String(s.replace('\0', "\u{FFFD}")),
            Value::Array(a) => Value::Array(a.into_iter().map(walk).collect()),
            Value::Object(m) => Value::Object(
                m.into_iter()
                    .map(|(k, v)| (k.replace('\0', "\u{FFFD}"), walk(v)))
                    .collect(),
            ),
            other => other,
        }
    }
    walk(v)
}

/// Revision conversions (the API counts in `u64`, the store in `i64`).
pub(crate) fn rev_in(r: u64) -> i64 {
    i64::try_from(r).unwrap_or(i64::MAX)
}

pub(crate) fn rev_out(r: i64) -> u64 {
    u64::try_from(r).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaning() {
        assert_eq!(clean_text("a\0b", 10), "a\u{FFFD}b");
        assert_eq!(clean_text("ééé", 3), "é");
        let v = clean_json(serde_json::json!({"k\0": ["x\0", 1]}));
        assert!(!json_has_nul(&v));
    }
}
