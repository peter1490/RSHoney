//! The twin pool: warm twins per kind, session pinning, limits, destroy-and-replace, health
//! monitoring and the fail-closed freeze.
//!
//! # Fail-closed rules
//!
//! * A new pool refuses sessions until [`TwinPool::maintain`] has run every containment probe
//!   successfully, and again whenever the last success is older than `probe_max_age_ms`
//!   (a dead maintenance loop therefore stops twin sessions).
//! * A failing, erroring or slow probe freezes the pool: active sessions are revoked, every
//!   twin is paused (or destroyed when it cannot be paused) and no session is granted until an
//!   operator calls [`TwinPool::unfreeze`], which re-runs the probes and destroys the paused
//!   twins.
//! * A twin that cannot be destroyed is a containment failure: the pool freezes.
//! * Every session ends with its twin destroyed; a twin is never handed to a second session.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::driver::{ServiceEndpoint, TwinDriver, TwinHealth};
use crate::error::TwinError;
use crate::events::{
    DestroyReason, HealthSubject, LimitKind, RefusalReason, TwinEvent, TwinEventRecord,
    TwinObserver,
};
use crate::id::{TwinId, TwinKind};
use crate::policy::{QualificationPolicy, SessionFacts};
use crate::probe::{ContainmentProbe, ProbeStatus};
use crate::spec::{ResourceLimits, TwinSpec};

const MAX_SESSION_ID_LEN: usize = 128;

fn d_probe_max_age() -> u64 {
    30_000
}
fn d_probe_timeout() -> u64 {
    5_000
}
fn d_destroy_attempts() -> u32 {
    3
}

/// Pool configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    /// One entry per twin kind.
    pub kinds: Vec<KindConfig>,
    /// Hard cap on twins of all kinds and states (including ones being created or destroyed).
    pub max_total_twins: usize,
    /// Sessions are refused when the last successful probe round is older than this.
    #[serde(default = "d_probe_max_age")]
    pub probe_max_age_ms: u64,
    /// A probe taking longer than this counts as failed.
    #[serde(default = "d_probe_timeout")]
    pub probe_timeout_ms: u64,
    /// Allow a pool with no probe at all. Off by default: containment must be watched.
    #[serde(default)]
    pub allow_without_probes: bool,
    /// Attempts before a destroy is declared failed (and the pool frozen).
    #[serde(default = "d_destroy_attempts")]
    pub destroy_attempts: u32,
    /// Bounds on driver operations.
    #[serde(default)]
    pub timeouts: DriverTimeouts,
}

/// Bounds on driver operations, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DriverTimeouts {
    pub prepare_ms: u64,
    pub start_ms: u64,
    /// Time from start until the first passing health check.
    pub ready_ms: u64,
    /// Interval between health checks while waiting for ready.
    pub ready_poll_ms: u64,
    pub health_ms: u64,
    pub pause_ms: u64,
    pub destroy_ms: u64,
}

impl Default for DriverTimeouts {
    fn default() -> Self {
        Self {
            prepare_ms: 120_000,
            start_ms: 60_000,
            ready_ms: 60_000,
            ready_poll_ms: 250,
            health_ms: 10_000,
            pause_ms: 30_000,
            destroy_ms: 60_000,
        }
    }
}

/// Configuration of one twin kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindConfig {
    /// The twin descriptor.
    pub spec: TwinSpec,
    /// Warm twins kept ready ahead of demand.
    pub warm: usize,
    /// Cap on twins of this kind in every state.
    pub max_twins: usize,
    /// A session's twin is destroyed after this long, active or not.
    pub session_time_limit_ms: u64,
    /// A session's twin is destroyed after this long without relayed traffic.
    pub session_idle_limit_ms: u64,
    /// Warm twins older than this are recycled.
    #[serde(default)]
    pub max_warm_age_ms: Option<u64>,
    /// Create a twin on demand when none is warm (slower; off by default).
    #[serde(default)]
    pub on_demand: bool,
}

impl PoolConfig {
    /// Validates every kind and the global bounds.
    pub fn validate(&self) -> Result<(), TwinError> {
        if self.max_total_twins == 0 {
            return Err(TwinError::config("max_total_twins must be at least 1"));
        }
        if self.probe_max_age_ms == 0 || self.probe_timeout_ms == 0 || self.destroy_attempts == 0 {
            return Err(TwinError::config(
                "probe_max_age_ms, probe_timeout_ms and destroy_attempts must be positive",
            ));
        }
        let t = &self.timeouts;
        if [
            t.prepare_ms,
            t.start_ms,
            t.ready_ms,
            t.ready_poll_ms,
            t.health_ms,
            t.pause_ms,
            t.destroy_ms,
        ]
        .contains(&0)
        {
            return Err(TwinError::config("driver timeouts must be positive"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for k in &self.kinds {
            k.spec.validate()?;
            if !seen.insert(&k.spec.kind) {
                return Err(TwinError::config(format!("duplicate kind {}", k.spec.kind)));
            }
            if k.max_twins == 0 || k.warm > k.max_twins {
                return Err(TwinError::config(format!(
                    "kind {}: need 1 <= max_twins and warm <= max_twins",
                    k.spec.kind
                )));
            }
            if k.session_time_limit_ms == 0 || k.session_idle_limit_ms == 0 {
                return Err(TwinError::config(format!(
                    "kind {}: session limits must be positive",
                    k.spec.kind
                )));
            }
            if k.max_warm_age_ms == Some(0) {
                return Err(TwinError::config(format!(
                    "kind {}: max_warm_age_ms must be positive",
                    k.spec.kind
                )));
            }
        }
        Ok(())
    }
}

/// Pool counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCounters {
    pub twins_created: u64,
    pub twin_create_failures: u64,
    pub twins_destroyed: u64,
    pub twin_destroy_failures: u64,
    pub sessions_granted: u64,
    pub sessions_refused: u64,
    pub limit_hits: u64,
    pub health_failures: u64,
    pub freezes: u64,
}

/// Twins of one kind by state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindMetrics {
    pub preparing: usize,
    pub warm: usize,
    pub assigned: usize,
    pub paused: usize,
    pub destroying: usize,
    /// Twins whose destruction failed (containment no longer guaranteed).
    pub zombie: usize,
}

/// Operating mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PoolMode {
    /// Containment not yet confirmed; sessions refused.
    Starting,
    /// Normal operation.
    Running,
    /// Frozen; sessions refused until an operator unfreezes.
    Frozen { reason: String },
    /// Shut down for good.
    ShutDown,
}

/// A snapshot of the pool for dashboards and metrics exporters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolMetrics {
    pub mode: PoolMode,
    pub total_twins: usize,
    pub kinds: BTreeMap<TwinKind, KindMetrics>,
    pub counters: PoolCounters,
    /// Age of the last successful probe round.
    pub last_probe_ok_age_ms: Option<u64>,
}

/// What one [`TwinPool::maintain`] round did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub probes_ok: bool,
    pub frozen: bool,
    pub limit_hits: usize,
    pub unhealthy: usize,
    pub recycled: usize,
    pub created: usize,
}

#[derive(Debug, Clone)]
enum TwinState {
    Preparing {
        for_session: Option<String>,
    },
    Warm {
        ready_at: Duration,
        reserved_for: Option<String>,
    },
    Assigned {
        session_id: String,
        assigned_at: Duration,
    },
    Paused,
    Destroying,
    Zombie,
}

#[derive(Debug)]
struct TwinEntry {
    kind: TwinKind,
    state: TwinState,
    endpoints: Vec<ServiceEndpoint>,
    cancel: CancellationToken,
    /// Monotonic nanoseconds of the last relayed byte.
    activity: Arc<AtomicU64>,
}

#[derive(Debug)]
struct State {
    mode: PoolMode,
    twins: BTreeMap<TwinId, TwinEntry>,
    pins: BTreeMap<(String, TwinKind), TwinId>,
    last_probe_ok: Option<Duration>,
    counters: PoolCounters,
}

struct Inner {
    config: PoolConfig,
    kinds: BTreeMap<TwinKind, KindConfig>,
    driver: Arc<dyn TwinDriver>,
    env: Arc<dyn Env>,
    observer: Arc<dyn TwinObserver>,
    probes: Vec<Arc<dyn ContainmentProbe>>,
    state: Mutex<State>,
    wake: Notify,
}

/// Records relayed activity on a lease, for the session idle limit.
#[derive(Clone)]
pub struct ActivityHandle {
    last: Arc<AtomicU64>,
    env: Arc<dyn Env>,
}

impl ActivityHandle {
    /// Records activity now.
    pub fn touch(&self) {
        self.last
            .store(nanos(self.env.monotonic()), Ordering::Relaxed);
    }
}

impl std::fmt::Debug for ActivityHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityHandle")
            .field("last_ns", &self.last.load(Ordering::Relaxed))
            .finish()
    }
}

/// A twin pinned to a session. Cloneable; every clone refers to the same twin.
#[derive(Clone, Debug)]
pub struct TwinLease {
    twin_id: TwinId,
    kind: TwinKind,
    session_id: String,
    endpoints: Vec<ServiceEndpoint>,
    limits: ResourceLimits,
    cancel: CancellationToken,
    activity: ActivityHandle,
}

impl TwinLease {
    /// The twin.
    pub fn twin_id(&self) -> &TwinId {
        &self.twin_id
    }

    /// Its kind.
    pub fn kind(&self) -> &TwinKind {
        &self.kind
    }

    /// The session it is pinned to.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// All service endpoints.
    pub fn endpoints(&self) -> &[ServiceEndpoint] {
        &self.endpoints
    }

    /// Address of one service.
    pub fn endpoint(&self, service: &str) -> Option<std::net::SocketAddr> {
        self.endpoints
            .iter()
            .find(|e| e.name == service)
            .map(|e| e.addr)
    }

    /// The twin's resource limits (the relay applies the bandwidth limit).
    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Cancelled when the session is ended, revoked, times out, or the pool freezes. Relays
    /// stop when it fires.
    pub fn revoked(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Whether the lease is still valid.
    pub fn is_revoked(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Handle for recording activity.
    pub fn activity(&self) -> ActivityHandle {
        self.activity.clone()
    }

    /// Records activity now.
    pub fn touch(&self) {
        self.activity.touch();
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The twin pool. Cheap to clone; clones share the pool.
#[derive(Clone)]
pub struct TwinPool {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for TwinPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinPool")
            .field("driver", &self.inner.driver.name())
            .field("mode", &self.inner.state.lock().mode)
            .finish()
    }
}

enum AcquireStep {
    Lease(TwinLease, bool),
    OnDemand(TwinId),
    Refuse(TwinError, RefusalReason),
}

impl TwinPool {
    /// Creates a pool. Nothing is created until [`maintain`](Self::maintain) runs and the
    /// probes pass.
    pub fn new(
        config: PoolConfig,
        driver: Arc<dyn TwinDriver>,
        env: Arc<dyn Env>,
        observer: Arc<dyn TwinObserver>,
        probes: Vec<Arc<dyn ContainmentProbe>>,
    ) -> Result<Self, TwinError> {
        config.validate()?;
        if probes.is_empty() && !config.allow_without_probes {
            return Err(TwinError::config(
                "no containment probe configured (set allow_without_probes to override)",
            ));
        }
        let mut kinds = BTreeMap::new();
        for k in &config.kinds {
            let backend = k.spec.backend.driver_name();
            if driver.name() != "memory" && backend != driver.name() {
                return Err(TwinError::config(format!(
                    "kind {} is described for driver {backend}, pool uses {}",
                    k.spec.kind,
                    driver.name()
                )));
            }
            let caps = driver.capabilities(&k.spec);
            if k.spec.network.gateway.is_some() && !caps.default_route {
                warn!(
                    kind = %k.spec.kind,
                    driver = driver.name(),
                    "driver cannot set a default route: the twin will have none (egress unreachable)"
                );
            }
            kinds.insert(k.spec.kind.clone(), k.clone());
        }
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                kinds,
                driver,
                env,
                observer,
                probes,
                state: Mutex::new(State {
                    mode: PoolMode::Starting,
                    twins: BTreeMap::new(),
                    pins: BTreeMap::new(),
                    last_probe_ok: None,
                    counters: PoolCounters::default(),
                }),
                wake: Notify::new(),
            }),
        })
    }

    fn emit(&self, event: TwinEvent) {
        let record = TwinEventRecord::new(self.inner.env.now(), event);
        self.inner.observer.on_event(&record);
    }

    fn now(&self) -> Duration {
        self.inner.env.monotonic()
    }

    fn t(&self, ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Current mode.
    pub fn mode(&self) -> PoolMode {
        self.inner.state.lock().mode.clone()
    }

    /// The driver in use.
    pub fn driver(&self) -> &Arc<dyn TwinDriver> {
        &self.inner.driver
    }

    // -----------------------------------------------------------------------------------------
    // Sessions
    // -----------------------------------------------------------------------------------------

    /// Evaluates `policy` on `facts`, records the decision, and acquires a twin if granted.
    pub async fn qualify_and_acquire(
        &self,
        policy: &QualificationPolicy,
        facts: &SessionFacts,
        kind: &TwinKind,
    ) -> Result<TwinLease, TwinError> {
        let q = policy.evaluate(facts, Some(kind));
        self.emit(TwinEvent::QualificationDecided {
            session_id: facts.session_id.clone(),
            kind: Some(kind.clone()),
            qualification: q.clone(),
        });
        if !q.granted() {
            self.inner.state.lock().counters.sessions_refused += 1;
            self.emit(TwinEvent::SessionRefused {
                session_id: facts.session_id.clone(),
                kind: kind.clone(),
                refusal: RefusalReason::NotQualified {
                    rule: q.rule.clone(),
                },
            });
            return Err(TwinError::NotQualified {
                rule: q.rule,
                reason: q.reason,
            });
        }
        self.acquire(kind, &facts.session_id).await
    }

    /// Pins a twin of `kind` to `session_id`. A session asking again for the same kind gets
    /// the same twin. Refused when the pool is not ready, frozen, or out of capacity.
    pub async fn acquire(&self, kind: &TwinKind, session_id: &str) -> Result<TwinLease, TwinError> {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
            return Err(TwinError::config(format!(
                "session id must be 1..={MAX_SESSION_ID_LEN} bytes"
            )));
        }
        let Some(kcfg) = self.inner.kinds.get(kind) else {
            self.refuse(kind, session_id, RefusalReason::UnknownKind);
            return Err(TwinError::UnknownKind(kind.to_string()));
        };
        let now = self.now();
        let step = {
            let mut st = self.inner.state.lock();
            if let Err((err, why)) = self.check_ready(&st, now) {
                AcquireStep::Refuse(err, why)
            } else if let Some(lease) = self.pinned_lease(&st, kind, session_id) {
                AcquireStep::Lease(lease, false)
            } else if let Some(id) = Self::pick_warm(&st, kind, session_id) {
                AcquireStep::Lease(self.assign(&mut st, &id, kind, session_id, now), true)
            } else if kcfg.on_demand && self.capacity_ok(&st, kind) {
                let id = self.new_id(&st);
                st.twins.insert(
                    id.clone(),
                    TwinEntry {
                        kind: kind.clone(),
                        state: TwinState::Preparing {
                            for_session: Some(session_id.to_owned()),
                        },
                        endpoints: Vec::new(),
                        cancel: CancellationToken::new(),
                        activity: Arc::new(AtomicU64::new(nanos(now))),
                    },
                );
                AcquireStep::OnDemand(id)
            } else {
                AcquireStep::Refuse(
                    TwinError::NoCapacity {
                        kind: kind.to_string(),
                        reason: "no warm twin available".into(),
                    },
                    RefusalReason::NoCapacity,
                )
            }
        };
        match step {
            AcquireStep::Lease(lease, fresh) => {
                if fresh {
                    self.emit(TwinEvent::TwinAssigned {
                        twin_id: lease.twin_id.clone(),
                        kind: kind.clone(),
                        session_id: session_id.to_owned(),
                    });
                    self.inner.wake.notify_one();
                }
                Ok(lease)
            }
            AcquireStep::Refuse(err, why) => {
                if matches!(why, RefusalReason::NoCapacity) {
                    self.inner.state.lock().counters.limit_hits += 1;
                    self.emit(TwinEvent::LimitHit {
                        limit: LimitKind::Capacity,
                        session_id: Some(session_id.to_owned()),
                        twin_id: None,
                        kind: Some(kind.clone()),
                    });
                }
                self.refuse(kind, session_id, why);
                Err(err)
            }
            AcquireStep::OnDemand(id) => {
                if let Err(detail) = self.create_twin(&id, kind).await {
                    let why = RefusalReason::CreateFailed {
                        detail: detail.clone(),
                    };
                    self.refuse(kind, session_id, why);
                    return Err(TwinError::NoCapacity {
                        kind: kind.to_string(),
                        reason: format!("on-demand twin failed: {detail}"),
                    });
                }
                let now = self.now();
                let lease = {
                    let mut st = self.inner.state.lock();
                    match self.check_ready(&st, now) {
                        Err((err, why)) => Err((err, why)),
                        Ok(()) => {
                            let ok = st
                                .twins
                                .get(&id)
                                .is_some_and(|e| matches!(e.state, TwinState::Warm { .. }));
                            if ok {
                                Ok(self.assign(&mut st, &id, kind, session_id, now))
                            } else {
                                Err((
                                    TwinError::NoCapacity {
                                        kind: kind.to_string(),
                                        reason: "on-demand twin was lost".into(),
                                    },
                                    RefusalReason::NoCapacity,
                                ))
                            }
                        }
                    }
                };
                match lease {
                    Ok(lease) => {
                        self.emit(TwinEvent::TwinAssigned {
                            twin_id: lease.twin_id.clone(),
                            kind: kind.clone(),
                            session_id: session_id.to_owned(),
                        });
                        Ok(lease)
                    }
                    Err((err, why)) => {
                        self.refuse(kind, session_id, why);
                        Err(err)
                    }
                }
            }
        }
    }

    fn refuse(&self, kind: &TwinKind, session_id: &str, refusal: RefusalReason) {
        self.inner.state.lock().counters.sessions_refused += 1;
        self.emit(TwinEvent::SessionRefused {
            session_id: session_id.to_owned(),
            kind: kind.clone(),
            refusal,
        });
    }

    fn check_ready(&self, st: &State, now: Duration) -> Result<(), (TwinError, RefusalReason)> {
        match &st.mode {
            PoolMode::Running => {}
            PoolMode::Starting => {
                let d = "containment not yet confirmed".to_owned();
                return Err((
                    TwinError::NotReady(d.clone()),
                    RefusalReason::NotReady { detail: d },
                ));
            }
            PoolMode::Frozen { reason } => {
                return Err((
                    TwinError::Frozen(reason.clone()),
                    RefusalReason::Frozen {
                        detail: reason.clone(),
                    },
                ));
            }
            PoolMode::ShutDown => {
                let d = "pool shut down".to_owned();
                return Err((
                    TwinError::NotReady(d.clone()),
                    RefusalReason::NotReady { detail: d },
                ));
            }
        }
        let fresh = st
            .last_probe_ok
            .is_some_and(|t| now.saturating_sub(t) <= self.t(self.inner.config.probe_max_age_ms));
        if !fresh {
            let d = "last containment check is too old".to_owned();
            return Err((
                TwinError::NotReady(d.clone()),
                RefusalReason::NotReady { detail: d },
            ));
        }
        Ok(())
    }

    fn pinned_lease(&self, st: &State, kind: &TwinKind, session_id: &str) -> Option<TwinLease> {
        let id = st.pins.get(&(session_id.to_owned(), kind.clone()))?;
        let entry = st.twins.get(id)?;
        if !matches!(entry.state, TwinState::Assigned { .. }) || entry.cancel.is_cancelled() {
            return None;
        }
        Some(self.lease_from(id, entry, session_id))
    }

    fn lease_from(&self, id: &TwinId, entry: &TwinEntry, session_id: &str) -> TwinLease {
        let limits = self
            .inner
            .kinds
            .get(&entry.kind)
            .map(|k| k.spec.limits)
            .unwrap_or(ResourceLimits::conservative());
        TwinLease {
            twin_id: id.clone(),
            kind: entry.kind.clone(),
            session_id: session_id.to_owned(),
            endpoints: entry.endpoints.clone(),
            limits,
            cancel: entry.cancel.clone(),
            activity: ActivityHandle {
                last: entry.activity.clone(),
                env: self.inner.env.clone(),
            },
        }
    }

    fn pick_warm(st: &State, kind: &TwinKind, session_id: &str) -> Option<TwinId> {
        st.twins
            .iter()
            .filter_map(|(id, e)| match &e.state {
                TwinState::Warm {
                    ready_at,
                    reserved_for,
                } if &e.kind == kind && reserved_for.as_deref().is_none_or(|s| s == session_id) => {
                    Some((*ready_at, id))
                }
                _ => None,
            })
            .min()
            .map(|(_, id)| id.clone())
    }

    fn assign(
        &self,
        st: &mut State,
        id: &TwinId,
        kind: &TwinKind,
        session_id: &str,
        now: Duration,
    ) -> TwinLease {
        st.counters.sessions_granted += 1;
        st.pins
            .insert((session_id.to_owned(), kind.clone()), id.clone());
        if let Some(entry) = st.twins.get_mut(id) {
            entry.state = TwinState::Assigned {
                session_id: session_id.to_owned(),
                assigned_at: now,
            };
            entry.activity.store(nanos(now), Ordering::Relaxed);
        }
        match st.twins.get(id) {
            Some(entry) => self.lease_from(id, entry, session_id),
            // Not reachable: callers found the entry under the same lock. A revoked lease
            // with no endpoint is the fail-closed answer anyway.
            None => {
                let cancel = CancellationToken::new();
                cancel.cancel();
                TwinLease {
                    twin_id: id.clone(),
                    kind: kind.clone(),
                    session_id: session_id.to_owned(),
                    endpoints: Vec::new(),
                    limits: ResourceLimits::conservative(),
                    cancel,
                    activity: ActivityHandle {
                        last: Arc::new(AtomicU64::new(0)),
                        env: self.inner.env.clone(),
                    },
                }
            }
        }
    }

    fn capacity_ok(&self, st: &State, kind: &TwinKind) -> bool {
        let Some(kcfg) = self.inner.kinds.get(kind) else {
            return false;
        };
        let of_kind = st.twins.values().filter(|e| &e.kind == kind).count();
        st.twins.len() < self.inner.config.max_total_twins && of_kind < kcfg.max_twins
    }

    fn new_id(&self, st: &State) -> TwinId {
        loop {
            let id = TwinId::generate(self.inner.env.as_ref());
            if !st.twins.contains_key(&id) {
                return id;
            }
        }
    }

    /// Ends every twin pinned to `session_id`: the leases are revoked and the twins destroyed
    /// and replaced. Returns how many twins were ended.
    pub async fn end_session(&self, session_id: &str, reason: DestroyReason) -> usize {
        let victims: Vec<(TwinId, TwinKind)> = {
            let mut st = self.inner.state.lock();
            let keys: Vec<(String, TwinKind)> = st
                .pins
                .keys()
                .filter(|(s, _)| s == session_id)
                .cloned()
                .collect();
            let mut out = Vec::new();
            for key in keys {
                if let Some(id) = st.pins.remove(&key)
                    && let Some(entry) = st.twins.get_mut(&id)
                    && matches!(entry.state, TwinState::Assigned { .. })
                {
                    entry.state = TwinState::Destroying;
                    entry.cancel.cancel();
                    out.push((id, entry.kind.clone()));
                }
            }
            out
        };
        let n = victims.len();
        for (id, kind) in victims {
            self.destroy_twin(&id, &kind, Some(session_id.to_owned()), reason.clone())
                .await;
        }
        self.inner.wake.notify_one();
        n
    }

    /// Session kill switch: revokes the session and destroys its twins.
    pub async fn revoke_session(&self, session_id: &str) -> usize {
        self.end_session(session_id, DestroyReason::Revoked).await
    }

    // -----------------------------------------------------------------------------------------
    // Creation and destruction
    // -----------------------------------------------------------------------------------------

    async fn bounded<T>(
        &self,
        op: &'static str,
        ms: u64,
        fut: impl std::future::Future<Output = Result<T, TwinError>>,
    ) -> Result<T, TwinError> {
        match tokio::time::timeout(self.t(ms), fut).await {
            Ok(r) => r,
            Err(_) => Err(TwinError::Timeout {
                op,
                after: self.t(ms),
            }),
        }
    }

    async fn bring_up(&self, id: &TwinId, spec: &TwinSpec) -> Result<Vec<ServiceEndpoint>, String> {
        let d = &self.inner.driver;
        let t = self.inner.config.timeouts;
        self.bounded("prepare", t.prepare_ms, d.prepare(id, spec))
            .await
            .map_err(|e| e.to_string())?;
        self.bounded("start", t.start_ms, d.start(id))
            .await
            .map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + self.t(t.ready_ms);
        loop {
            let last = match self.bounded("health", t.health_ms, d.health(id)).await {
                Ok(TwinHealth::Healthy) => break,
                Ok(TwinHealth::Unhealthy { reason }) => reason,
                Err(e) => e.to_string(),
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("not ready in time: {last}"));
            }
            tokio::time::sleep(self.t(t.ready_poll_ms)).await;
        }
        let endpoints = self
            .bounded("endpoints", t.health_ms, d.endpoints(id))
            .await
            .map_err(|e| e.to_string())?;
        for s in &spec.services {
            if !endpoints.iter().any(|e| e.name == s.name) {
                return Err(format!(
                    "driver reported no endpoint for service {}",
                    s.name
                ));
            }
        }
        Ok(endpoints)
    }

    /// Creates the twin reserved under `id`. On success it is `Warm` (reserved for the
    /// session when created on demand).
    async fn create_twin(&self, id: &TwinId, kind: &TwinKind) -> Result<(), String> {
        let Some(kcfg) = self.inner.kinds.get(kind) else {
            return Err("unknown kind".into());
        };
        let t0 = self.now();
        let result = self.bring_up(id, &kcfg.spec).await;
        match result {
            Ok(endpoints) => {
                let now = self.now();
                let still_wanted = {
                    let mut st = self.inner.state.lock();
                    let running = st.mode == PoolMode::Running;
                    match st.twins.get_mut(id) {
                        Some(entry) if running => {
                            let reserved_for = match &entry.state {
                                TwinState::Preparing { for_session } => for_session.clone(),
                                _ => None,
                            };
                            entry.state = TwinState::Warm {
                                ready_at: now,
                                reserved_for,
                            };
                            entry.endpoints = endpoints;
                            st.counters.twins_created += 1;
                            true
                        }
                        Some(entry) => {
                            entry.state = TwinState::Destroying;
                            st.counters.twins_created += 1;
                            false
                        }
                        None => false,
                    }
                };
                self.emit(TwinEvent::TwinCreated {
                    twin_id: id.clone(),
                    kind: kind.clone(),
                    driver: self.inner.driver.name().to_owned(),
                    ready_ms: ms(now.saturating_sub(t0)),
                });
                if still_wanted {
                    Ok(())
                } else {
                    // The pool froze or shut down while the twin was being created.
                    let reason = if self.mode() == PoolMode::ShutDown {
                        DestroyReason::Shutdown
                    } else {
                        DestroyReason::Frozen
                    };
                    self.destroy_twin(id, kind, None, reason).await;
                    Err("pool stopped while the twin was created".into())
                }
            }
            Err(detail) => {
                warn!(twin = %id, kind = %kind, %detail, "twin creation failed");
                {
                    let mut st = self.inner.state.lock();
                    st.counters.twin_create_failures += 1;
                    if let Some(entry) = st.twins.get_mut(id) {
                        entry.state = TwinState::Destroying;
                    }
                }
                self.emit(TwinEvent::TwinCreateFailed {
                    twin_id: id.clone(),
                    kind: kind.clone(),
                    detail: detail.clone(),
                });
                self.destroy_twin(id, kind, None, DestroyReason::PrepareFailed)
                    .await;
                Err(detail)
            }
        }
    }

    async fn try_destroy(&self, id: &TwinId) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..self.inner.config.destroy_attempts {
            match self
                .bounded(
                    "destroy",
                    self.inner.config.timeouts.destroy_ms,
                    self.inner.driver.destroy(id),
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(twin = %id, attempt, error = %e, "destroy attempt failed");
                    last = e.to_string();
                }
            }
        }
        Err(last)
    }

    /// Destroys a twin. On failure the twin becomes a zombie and the pool freezes.
    async fn destroy_twin(
        &self,
        id: &TwinId,
        kind: &TwinKind,
        session_id: Option<String>,
        reason: DestroyReason,
    ) -> bool {
        match self.try_destroy(id).await {
            Ok(()) => {
                {
                    let mut st = self.inner.state.lock();
                    if let Some(entry) = st.twins.remove(id) {
                        entry.cancel.cancel();
                    }
                    st.counters.twins_destroyed += 1;
                }
                self.emit(TwinEvent::TwinDestroyed {
                    twin_id: id.clone(),
                    kind: kind.clone(),
                    session_id,
                    reason,
                });
                true
            }
            Err(detail) => {
                self.mark_zombie(id, kind, &detail);
                self.freeze(format!("twin {id} could not be destroyed: {detail}"))
                    .await;
                false
            }
        }
    }

    fn mark_zombie(&self, id: &TwinId, kind: &TwinKind, detail: &str) {
        {
            let mut st = self.inner.state.lock();
            if let Some(entry) = st.twins.get_mut(id) {
                entry.state = TwinState::Zombie;
                entry.cancel.cancel();
            }
            st.counters.twin_destroy_failures += 1;
            st.counters.health_failures += 1;
        }
        warn!(twin = %id, %detail, "twin could not be destroyed");
        self.emit(TwinEvent::HealthFailure {
            subject: HealthSubject::Destroy {
                twin_id: id.clone(),
                kind: kind.clone(),
            },
            detail: detail.to_owned(),
        });
    }

    // -----------------------------------------------------------------------------------------
    // Freeze (fail closed)
    // -----------------------------------------------------------------------------------------

    /// Freezes the pool (twin-farm kill switch): refuses new sessions, revokes active ones and
    /// pauses every twin; a twin that cannot be paused is destroyed. Idempotent.
    pub async fn freeze(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let to_pause: Vec<(TwinId, TwinKind)> = {
            let mut st = self.inner.state.lock();
            if matches!(st.mode, PoolMode::Frozen { .. } | PoolMode::ShutDown) {
                return;
            }
            st.mode = PoolMode::Frozen {
                reason: reason.clone(),
            };
            st.counters.freezes += 1;
            st.pins.clear();
            let mut out = Vec::new();
            for (id, entry) in st.twins.iter_mut() {
                if matches!(
                    entry.state,
                    TwinState::Warm { .. } | TwinState::Assigned { .. }
                ) {
                    entry.cancel.cancel();
                    entry.state = TwinState::Paused;
                    out.push((id.clone(), entry.kind.clone()));
                }
            }
            out
        };
        warn!(%reason, "twin pool frozen");
        self.emit(TwinEvent::PoolFrozen {
            reason: reason.clone(),
        });
        for (id, kind) in to_pause {
            let paused = self
                .bounded(
                    "pause",
                    self.inner.config.timeouts.pause_ms,
                    self.inner.driver.pause(&id),
                )
                .await;
            match paused {
                Ok(()) => self.emit(TwinEvent::TwinPaused {
                    twin_id: id.clone(),
                    kind: kind.clone(),
                }),
                Err(e) => {
                    debug!(twin = %id, error = %e, "pause failed; destroying instead");
                    match self.try_destroy(&id).await {
                        Ok(()) => {
                            {
                                let mut st = self.inner.state.lock();
                                st.twins.remove(&id);
                                st.counters.twins_destroyed += 1;
                            }
                            self.emit(TwinEvent::TwinDestroyed {
                                twin_id: id.clone(),
                                kind: kind.clone(),
                                session_id: None,
                                reason: DestroyReason::Frozen,
                            });
                        }
                        Err(detail) => self.mark_zombie(&id, &kind, &detail),
                    }
                }
            }
        }
    }

    /// Operator action after a freeze: retries destroying zombies, re-runs every probe and,
    /// if all pass, destroys the paused twins and resumes normal operation.
    pub async fn unfreeze(&self) -> Result<(), TwinError> {
        match self.mode() {
            PoolMode::Frozen { .. } => {}
            PoolMode::ShutDown => return Err(TwinError::NotReady("pool shut down".into())),
            _ => return Ok(()),
        }
        self.retry_zombies().await;
        if let Err(reason) = self.run_probes().await {
            return Err(TwinError::Frozen(reason));
        }
        let paused: Vec<(TwinId, TwinKind)> = {
            let st = self.inner.state.lock();
            st.twins
                .iter()
                .filter(|(_, e)| matches!(e.state, TwinState::Paused))
                .map(|(id, e)| (id.clone(), e.kind.clone()))
                .collect()
        };
        for (id, kind) in paused {
            {
                let mut st = self.inner.state.lock();
                if let Some(entry) = st.twins.get_mut(&id) {
                    entry.state = TwinState::Destroying;
                }
            }
            self.destroy_twin(&id, &kind, None, DestroyReason::Unfrozen)
                .await;
        }
        let now = self.now();
        {
            let mut st = self.inner.state.lock();
            let zombies = st
                .twins
                .values()
                .filter(|e| matches!(e.state, TwinState::Zombie))
                .count();
            if zombies > 0 {
                return Err(TwinError::Frozen(format!(
                    "{zombies} twin(s) could not be destroyed"
                )));
            }
            st.mode = PoolMode::Running;
            st.last_probe_ok = Some(now);
        }
        self.emit(TwinEvent::PoolUnfrozen);
        self.inner.wake.notify_one();
        Ok(())
    }

    async fn retry_zombies(&self) {
        let zombies: Vec<TwinId> = {
            let st = self.inner.state.lock();
            st.twins
                .iter()
                .filter(|(_, e)| matches!(e.state, TwinState::Zombie))
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in zombies {
            if self.try_destroy(&id).await.is_ok() {
                let kind = {
                    let mut st = self.inner.state.lock();
                    st.counters.twins_destroyed += 1;
                    st.twins.remove(&id).map(|e| e.kind)
                };
                if let Some(kind) = kind {
                    self.emit(TwinEvent::TwinDestroyed {
                        twin_id: id,
                        kind,
                        session_id: None,
                        reason: DestroyReason::Frozen,
                    });
                }
            }
        }
    }

    /// Runs every probe; emits a health failure for each failing one. `Err` carries the
    /// combined reason.
    async fn run_probes(&self) -> Result<(), String> {
        let mut failures = Vec::new();
        for probe in &self.inner.probes {
            let status = match tokio::time::timeout(
                self.t(self.inner.config.probe_timeout_ms),
                probe.check(),
            )
            .await
            {
                Ok(s) => s,
                Err(_) => ProbeStatus::Failed {
                    reason: "probe timed out".into(),
                },
            };
            if let ProbeStatus::Failed { reason } = status {
                self.inner.state.lock().counters.health_failures += 1;
                self.emit(TwinEvent::HealthFailure {
                    subject: HealthSubject::Probe {
                        name: probe.name().to_owned(),
                    },
                    detail: reason.clone(),
                });
                failures.push(format!("probe {}: {reason}", probe.name()));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    // -----------------------------------------------------------------------------------------
    // Maintenance
    // -----------------------------------------------------------------------------------------

    /// One maintenance round: probes (freeze on failure), session limits, twin health, warm
    /// recycling, then replenishment of warm pools. Call it periodically, or use
    /// [`run`](Self::run).
    pub async fn maintain(&self) -> MaintenanceReport {
        let mut report = MaintenanceReport::default();
        match self.run_probes().await {
            Ok(()) => {
                report.probes_ok = true;
                let now = self.now();
                let mut st = self.inner.state.lock();
                st.last_probe_ok = Some(now);
                if st.mode == PoolMode::Starting {
                    st.mode = PoolMode::Running;
                }
            }
            Err(reason) => {
                self.freeze(reason).await;
            }
        }
        self.retry_zombies().await;
        if self.mode() != PoolMode::Running {
            report.frozen = matches!(self.mode(), PoolMode::Frozen { .. });
            return report;
        }
        report.limit_hits = self.enforce_session_limits().await;
        report.unhealthy = self.check_twin_health().await;
        report.recycled = self.recycle_old_warm().await;
        report.created = self.replenish().await;
        report.frozen = matches!(self.mode(), PoolMode::Frozen { .. });
        report
    }

    async fn enforce_session_limits(&self) -> usize {
        let now = self.now();
        let expired: Vec<(TwinId, TwinKind, String, LimitKind)> = {
            let mut st = self.inner.state.lock();
            let mut out = Vec::new();
            for (id, entry) in st.twins.iter() {
                let TwinState::Assigned {
                    session_id,
                    assigned_at,
                } = &entry.state
                else {
                    continue;
                };
                let Some(kcfg) = self.inner.kinds.get(&entry.kind) else {
                    continue;
                };
                let last = Duration::from_nanos(entry.activity.load(Ordering::Relaxed));
                let limit =
                    if now.saturating_sub(*assigned_at) >= self.t(kcfg.session_time_limit_ms) {
                        Some(LimitKind::SessionTime)
                    } else if now.saturating_sub(last) >= self.t(kcfg.session_idle_limit_ms) {
                        Some(LimitKind::SessionIdle)
                    } else {
                        None
                    };
                if let Some(limit) = limit {
                    out.push((id.clone(), entry.kind.clone(), session_id.clone(), limit));
                }
            }
            for (id, kind, session, _) in &out {
                st.pins.remove(&(session.clone(), kind.clone()));
                if let Some(entry) = st.twins.get_mut(id) {
                    entry.state = TwinState::Destroying;
                    entry.cancel.cancel();
                }
                st.counters.limit_hits += 1;
            }
            out
        };
        let n = expired.len();
        for (id, kind, session, limit) in expired {
            self.emit(TwinEvent::LimitHit {
                limit,
                session_id: Some(session.clone()),
                twin_id: Some(id.clone()),
                kind: Some(kind.clone()),
            });
            let reason = if limit == LimitKind::SessionTime {
                DestroyReason::SessionTimeLimit
            } else {
                DestroyReason::SessionIdleLimit
            };
            self.destroy_twin(&id, &kind, Some(session), reason).await;
        }
        n
    }

    async fn check_twin_health(&self) -> usize {
        let candidates: Vec<TwinId> = {
            let st = self.inner.state.lock();
            st.twins
                .iter()
                .filter(|(_, e)| {
                    matches!(e.state, TwinState::Warm { .. } | TwinState::Assigned { .. })
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        let mut n = 0;
        for id in candidates {
            let health = self
                .bounded(
                    "health",
                    self.inner.config.timeouts.health_ms,
                    self.inner.driver.health(&id),
                )
                .await;
            let reason = match health {
                Ok(TwinHealth::Healthy) => continue,
                Ok(TwinHealth::Unhealthy { reason }) => reason,
                Err(e) => e.to_string(),
            };
            let victim = {
                let mut st = self.inner.state.lock();
                let mut session = None;
                let kind = match st.twins.get_mut(&id) {
                    Some(entry)
                        if matches!(
                            entry.state,
                            TwinState::Warm { .. } | TwinState::Assigned { .. }
                        ) =>
                    {
                        if let TwinState::Assigned { session_id, .. } = &entry.state {
                            session = Some(session_id.clone());
                        }
                        entry.state = TwinState::Destroying;
                        entry.cancel.cancel();
                        Some(entry.kind.clone())
                    }
                    _ => None,
                };
                if let (Some(kind), Some(s)) = (&kind, &session) {
                    st.pins.remove(&(s.clone(), kind.clone()));
                }
                if kind.is_some() {
                    st.counters.health_failures += 1;
                }
                kind.map(|k| (k, session))
            };
            if let Some((kind, session)) = victim {
                n += 1;
                self.emit(TwinEvent::HealthFailure {
                    subject: HealthSubject::Twin {
                        twin_id: id.clone(),
                        kind: kind.clone(),
                    },
                    detail: reason,
                });
                self.destroy_twin(&id, &kind, session, DestroyReason::Unhealthy)
                    .await;
            }
        }
        n
    }

    async fn recycle_old_warm(&self) -> usize {
        let now = self.now();
        let old: Vec<(TwinId, TwinKind)> = {
            let mut st = self.inner.state.lock();
            let mut out = Vec::new();
            for (id, entry) in st.twins.iter_mut() {
                let TwinState::Warm {
                    ready_at,
                    reserved_for: None,
                } = entry.state
                else {
                    continue;
                };
                let Some(max) = self
                    .inner
                    .kinds
                    .get(&entry.kind)
                    .and_then(|k| k.max_warm_age_ms)
                else {
                    continue;
                };
                if now.saturating_sub(ready_at) >= self.t(max) {
                    entry.state = TwinState::Destroying;
                    out.push((id.clone(), entry.kind.clone()));
                }
            }
            out
        };
        let n = old.len();
        for (id, kind) in old {
            self.destroy_twin(&id, &kind, None, DestroyReason::Recycled)
                .await;
        }
        n
    }

    /// Creates warm twins until every kind reaches its warm target or a capacity limit.
    /// Returns the number created.
    pub async fn replenish(&self) -> usize {
        let mut created = 0;
        let mut failed: std::collections::BTreeSet<TwinKind> = Default::default();
        loop {
            let next = {
                let mut st = self.inner.state.lock();
                if st.mode != PoolMode::Running {
                    None
                } else {
                    let mut pick = None;
                    for (kind, kcfg) in &self.inner.kinds {
                        if failed.contains(kind) {
                            continue;
                        }
                        let ready_or_coming = st
                            .twins
                            .values()
                            .filter(|e| {
                                &e.kind == kind
                                    && matches!(
                                        e.state,
                                        TwinState::Warm {
                                            reserved_for: None,
                                            ..
                                        } | TwinState::Preparing { for_session: None }
                                    )
                            })
                            .count();
                        if ready_or_coming < kcfg.warm && self.capacity_ok(&st, kind) {
                            pick = Some(kind.clone());
                            break;
                        }
                    }
                    pick.map(|kind| {
                        let id = self.new_id(&st);
                        let now = self.now();
                        st.twins.insert(
                            id.clone(),
                            TwinEntry {
                                kind: kind.clone(),
                                state: TwinState::Preparing { for_session: None },
                                endpoints: Vec::new(),
                                cancel: CancellationToken::new(),
                                activity: Arc::new(AtomicU64::new(nanos(now))),
                            },
                        );
                        (id, kind)
                    })
                }
            };
            let Some((id, kind)) = next else {
                break;
            };
            if self.create_twin(&id, &kind).await.is_ok() {
                created += 1;
            } else {
                failed.insert(kind);
            }
        }
        created
    }

    /// Runs [`maintain`](Self::maintain) every `interval` (and soon after each new session)
    /// until `shutdown` fires, then [`shutdown`](Self::shutdown)s the pool.
    pub async fn run(&self, interval: Duration, shutdown: CancellationToken) {
        loop {
            self.maintain().await;
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(interval) => {}
                () = self.inner.wake.notified() => {}
            }
        }
        self.shutdown().await;
    }

    /// Revokes every session and destroys every twin. The pool refuses sessions afterwards.
    pub async fn shutdown(&self) {
        let all: Vec<(TwinId, TwinKind, Option<String>)> = {
            let mut st = self.inner.state.lock();
            st.mode = PoolMode::ShutDown;
            st.pins.clear();
            let mut out = Vec::new();
            for (id, entry) in st.twins.iter_mut() {
                entry.cancel.cancel();
                if matches!(entry.state, TwinState::Preparing { .. }) {
                    // Its creator sees the shutdown and destroys it.
                    continue;
                }
                let session = match &entry.state {
                    TwinState::Assigned { session_id, .. } => Some(session_id.clone()),
                    _ => None,
                };
                entry.state = TwinState::Destroying;
                out.push((id.clone(), entry.kind.clone(), session));
            }
            out
        };
        for (id, kind, session) in all {
            self.destroy_twin(&id, &kind, session, DestroyReason::Shutdown)
                .await;
        }
    }

    /// Current metrics.
    pub fn metrics(&self) -> PoolMetrics {
        let now = self.now();
        let st = self.inner.state.lock();
        let mut kinds: BTreeMap<TwinKind, KindMetrics> = self
            .inner
            .kinds
            .keys()
            .map(|k| (k.clone(), KindMetrics::default()))
            .collect();
        for entry in st.twins.values() {
            let m = kinds.entry(entry.kind.clone()).or_default();
            match entry.state {
                TwinState::Preparing { .. } => m.preparing += 1,
                TwinState::Warm { .. } => m.warm += 1,
                TwinState::Assigned { .. } => m.assigned += 1,
                TwinState::Paused => m.paused += 1,
                TwinState::Destroying => m.destroying += 1,
                TwinState::Zombie => m.zombie += 1,
            }
        }
        PoolMetrics {
            mode: st.mode.clone(),
            total_twins: st.twins.len(),
            kinds,
            counters: st.counters,
            last_probe_ok_age_ms: st.last_probe_ok.map(|t| ms(now.saturating_sub(t))),
        }
    }
}
