//! Typed telemetry: twin lifecycle, qualification decisions, relay summaries, limit hits and
//! health failures.

use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::id::{TwinId, TwinKind};
use crate::policy::Qualification;
use crate::relay::RelaySummary;

/// Why a twin was destroyed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestroyReason {
    /// The session ended normally.
    SessionEnded,
    /// The session reached its time limit.
    SessionTimeLimit,
    /// The session was idle for longer than its idle limit.
    SessionIdleLimit,
    /// An analyst or the farm revoked the session (session kill switch).
    Revoked,
    /// The twin failed a health check.
    Unhealthy,
    /// A warm twin reached its maximum age and was recycled.
    Recycled,
    /// Creation failed; partial resources were cleaned up.
    PrepareFailed,
    /// The pool froze and the twin could not be paused, so it was destroyed instead.
    Frozen,
    /// Twins paused by a freeze are destroyed when the pool is unfrozen.
    Unfrozen,
    /// The pool shut down.
    Shutdown,
    /// A warm twin beyond its kind's (resized) warm target or twin cap was drained.
    Drained,
}

/// A limit that was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    /// Per-session wall time.
    SessionTime,
    /// Per-session inactivity.
    SessionIdle,
    /// Per-relay wall time.
    RelayDuration,
    /// Per-relay inactivity.
    RelayIdle,
    /// Bytes sent from the attacker to the twin.
    BytesToTwin,
    /// Bytes sent from the twin to the attacker.
    BytesFromTwin,
    /// Exchange-mode response size.
    ResponseBytes,
    /// Exchange-mode total time.
    ExchangeTime,
    /// Pool or per-kind capacity.
    Capacity,
    /// A per-actor or per-source quota.
    Quota,
}

/// Why a session was refused a twin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RefusalReason {
    /// The qualification policy denied it.
    NotQualified { rule: Option<String> },
    /// The pool is frozen.
    Frozen { detail: String },
    /// Containment has not been confirmed recently.
    NotReady { detail: String },
    /// No warm twin and no capacity to create one.
    NoCapacity,
    /// The kind is not configured.
    UnknownKind,
    /// Creating an on-demand twin failed.
    CreateFailed { detail: String },
    /// A per-actor or per-source quota refused it.
    Quota { detail: String },
    /// The session was revoked.
    Revoked,
}

/// What failed a health check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "subject", rename_all = "snake_case")]
pub enum HealthSubject {
    /// A containment or recorder probe.
    Probe { name: String },
    /// A twin.
    Twin { twin_id: TwinId, kind: TwinKind },
    /// The driver could not destroy a twin: containment can no longer be guaranteed.
    Destroy { twin_id: TwinId, kind: TwinKind },
}

/// One telemetry event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TwinEvent {
    /// A twin was created, started and passed its first health check.
    TwinCreated {
        twin_id: TwinId,
        kind: TwinKind,
        driver: String,
        /// Time from the start of creation to ready.
        ready_ms: u64,
    },
    /// Creating a twin failed.
    TwinCreateFailed {
        twin_id: TwinId,
        kind: TwinKind,
        detail: String,
    },
    /// A twin was pinned to a session.
    TwinAssigned {
        twin_id: TwinId,
        kind: TwinKind,
        session_id: String,
    },
    /// A twin was destroyed.
    TwinDestroyed {
        twin_id: TwinId,
        kind: TwinKind,
        session_id: Option<String>,
        reason: DestroyReason,
    },
    /// A twin was paused by a freeze.
    TwinPaused { twin_id: TwinId, kind: TwinKind },
    /// A qualification decision.
    QualificationDecided {
        session_id: String,
        kind: Option<TwinKind>,
        qualification: Qualification,
    },
    /// A session was refused a twin.
    SessionRefused {
        session_id: String,
        kind: TwinKind,
        refusal: RefusalReason,
    },
    /// A relay finished.
    RelayFinished { summary: RelaySummary },
    /// A limit was reached.
    LimitHit {
        limit: LimitKind,
        session_id: Option<String>,
        twin_id: Option<TwinId>,
        kind: Option<TwinKind>,
    },
    /// A health check failed.
    HealthFailure {
        subject: HealthSubject,
        detail: String,
    },
    /// The pool was frozen: no new sessions, active ones revoked, twins paused.
    PoolFrozen { reason: String },
    /// The pool was unfrozen by an operator after containment checks passed.
    PoolUnfrozen,
    /// A kind's warm target and twin cap were changed on the running pool.
    KindResized {
        kind: TwinKind,
        /// New warm target.
        warm: usize,
        /// New cap on twins of the kind.
        max_twins: usize,
        /// Warm target before.
        previous_warm: usize,
        /// Cap before.
        previous_max_twins: usize,
    },
    /// Objects of a twin the pool does not know (left by an earlier run, or by a destroy
    /// that was interrupted) were destroyed by the orphan sweep.
    OrphanDestroyed { twin_id: TwinId },
    /// An orphan twin could not be destroyed; the pool freezes.
    OrphanDestroyFailed { twin_id: TwinId, detail: String },
}

/// An event with its wall-clock timestamp (from [`rsh_base::Env`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TwinEventRecord {
    /// Milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
    #[serde(flatten)]
    pub event: TwinEvent,
}

impl TwinEventRecord {
    /// Stamps `event` with `now`.
    pub fn new(now: SystemTime, event: TwinEvent) -> Self {
        Self {
            at_unix_ms: unix_ms(now),
            event,
        }
    }
}

pub(crate) fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Receives events. Implementations must be quick (queue and return).
pub trait TwinObserver: Send + Sync + 'static {
    /// Called once per event.
    fn on_event(&self, record: &TwinEventRecord);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl TwinObserver for NullObserver {
    fn on_event(&self, _record: &TwinEventRecord) {}
}

/// Keeps events in memory, bounded. For tests and small tools.
#[derive(Debug)]
pub struct RecordingObserver {
    max: usize,
    events: Mutex<Vec<TwinEventRecord>>,
}

impl RecordingObserver {
    /// Keeps at most `max` events; later ones are dropped.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            events: Mutex::new(Vec::new()),
        }
    }

    /// A copy of the recorded events.
    pub fn events(&self) -> Vec<TwinEventRecord> {
        self.events.lock().clone()
    }

    /// Recorded events matching `pred`.
    pub fn count(&self, pred: impl Fn(&TwinEvent) -> bool) -> usize {
        self.events.lock().iter().filter(|r| pred(&r.event)).count()
    }
}

impl Default for RecordingObserver {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl TwinObserver for RecordingObserver {
    fn on_event(&self, record: &TwinEventRecord) {
        let mut events = self.events.lock();
        if events.len() < self.max {
            events.push(record.clone());
        }
    }
}
