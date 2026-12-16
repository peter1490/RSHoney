//! Twins: the pool, the fail-closed gate, containment probes and the per-decoy hand-over.
//!
//! **Fail closed** (docs/02 §8, docs/07 §2): a recorder storage failure or a failing
//! containment probe trips the [`TwinGate`]. A tripped gate freezes the pool (which revokes
//! every lease, so running relays stop) and refuses new twin sessions. Replica traffic is not
//! affected. The gate stays closed until an operator re-arms it (or `twins.auto_rearm`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::AttackStage;
use rsh_core::fleet::Decoy;
use rsh_recorder::{ObjectSink, ObjectWriter, RecorderEvent, RecorderObserver};
use rsh_twin::{
    Condition, ContainmentProbe, Decision, DestroyReason, ExploitStage, MemoryDriver, PoolMetrics,
    ProbeStatus, QualificationPolicy, Rule, SessionFacts, TwinDriver, TwinError, TwinEventRecord,
    TwinKind, TwinLease, TwinObserver, TwinPool,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::config::{FakeNetSection, TwinDriverConfig, TwinsSection};
use crate::error::FarmError;
use crate::metrics::Metrics;

/// The node's twin gate.
#[derive(Debug, Default)]
pub struct TwinGate {
    closed: AtomicBool,
    recorder_failed: AtomicBool,
    reason: Mutex<Option<String>>,
    changed: Notify,
}

impl TwinGate {
    /// An open gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Whether new twin sessions may start.
    pub fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    /// Why the gate is closed.
    pub fn reason(&self) -> Option<String> {
        self.reason.lock().clone()
    }

    /// Closes the gate.
    pub fn trip(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let first = !self.closed.swap(true, Ordering::AcqRel);
        if first {
            tracing::error!(%reason, "twin gate closed: twin sessions stopped, replica traffic continues");
            *self.reason.lock() = Some(reason);
        }
        self.changed.notify_waiters();
    }

    /// Marks a recorder failure and closes the gate.
    pub fn recorder_failed(&self, detail: &str) {
        self.recorder_failed.store(true, Ordering::Release);
        self.trip(format!("recorder storage failure: {detail}"));
    }

    /// Re-opens the gate (operator action).
    pub fn rearm(&self) {
        self.recorder_failed.store(false, Ordering::Release);
        self.closed.store(false, Ordering::Release);
        *self.reason.lock() = None;
        self.changed.notify_waiters();
    }

    /// Completes at the next change.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

/// Watches recorder events: storage failures close the twin gate.
pub struct FarmRecorderObserver {
    gate: Arc<TwinGate>,
    metrics: Arc<Metrics>,
}

impl FarmRecorderObserver {
    /// An observer feeding `gate`.
    pub fn new(gate: Arc<TwinGate>, metrics: Arc<Metrics>) -> Self {
        Self { gate, metrics }
    }
}

impl RecorderObserver for FarmRecorderObserver {
    fn on_event(&self, event: &RecorderEvent) {
        if let RecorderEvent::StorageFailure { operation, .. } = event {
            Metrics::inc(&self.metrics.recorder_failures);
            self.gate.recorder_failed(operation);
        }
    }
}

/// Probe: the recorder can store an object and has not failed.
pub struct RecorderProbe {
    sink: Arc<dyn ObjectSink>,
    gate: Arc<TwinGate>,
}

impl RecorderProbe {
    /// A probe writing a small object to `sink`.
    pub fn new(sink: Arc<dyn ObjectSink>, gate: Arc<TwinGate>) -> Self {
        Self { sink, gate }
    }
}

impl ContainmentProbe for RecorderProbe {
    fn name(&self) -> &str {
        "recorder"
    }

    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        Box::pin(async move {
            if self.gate.recorder_failed.load(Ordering::Acquire) {
                return ProbeStatus::Failed {
                    reason: "recorder storage failure".into(),
                };
            }
            let res = async {
                let mut w = ObjectWriter::begin(&*self.sink, "text/plain", 64).await?;
                w.write(b"rsh-farm recorder probe").await?;
                w.finish().await
            }
            .await;
            match res {
                Ok(_) => ProbeStatus::Healthy,
                Err(e) => {
                    self.gate.recorder_failed(&e.to_string());
                    ProbeStatus::Failed {
                        reason: format!("recorder sink: {e}"),
                    }
                }
            }
        })
    }
}

/// Probe: the fake internet answers on its loopback listener.
pub struct FakeNetProbe {
    addr: SocketAddr,
    timeout: Duration,
}

impl ContainmentProbe for FakeNetProbe {
    fn name(&self) -> &str {
        "fakenet"
    }

    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, tokio::net::TcpStream::connect(self.addr))
                .await
            {
                Ok(Ok(_)) => ProbeStatus::Healthy,
                Ok(Err(e)) => ProbeStatus::Failed {
                    reason: format!("fake internet unreachable: {e}"),
                },
                Err(_) => ProbeStatus::Failed {
                    reason: "fake internet probe timed out".into(),
                },
            }
        })
    }
}

/// Probe that mirrors the gate (a tripped gate fails the probe round, so the pool freezes).
struct GateProbe(Arc<TwinGate>);

impl ContainmentProbe for GateProbe {
    fn name(&self) -> &str {
        "twin-gate"
    }

    fn check(&self) -> BoxFuture<'_, ProbeStatus> {
        let s = if self.0.is_open() {
            ProbeStatus::Healthy
        } else {
            ProbeStatus::Failed {
                reason: self.0.reason().unwrap_or_else(|| "gate closed".into()),
            }
        };
        Box::pin(async move { s })
    }
}

struct LogObserver;

impl TwinObserver for LogObserver {
    fn on_event(&self, record: &TwinEventRecord) {
        tracing::debug!(event = ?record.event, "twin pool event");
    }
}

/// Maps a desired-state attack stage to the pool's exploit stage.
pub fn exploit_stage(s: AttackStage) -> ExploitStage {
    match s {
        AttackStage::Check => ExploitStage::Detect,
        AttackStage::Trigger => ExploitStage::Trigger,
        _ => ExploitStage::PostExploitation,
    }
}

/// The hand-over settings of one decoy.
#[derive(Debug)]
pub struct DecoyTwin {
    /// Decoy id.
    pub decoy_id: String,
    /// Pool name (desired state).
    pub pool: String,
    /// Twin kind (pool configuration).
    pub kind: TwinKind,
    /// Node rules then the decoy's grants.
    pub policy: QualificationPolicy,
    /// Concurrent twin sessions on this decoy.
    pub max_concurrent: usize,
    /// Longest twin session.
    pub max_session: Duration,
    /// Exposure class label.
    pub exposure: String,
}

/// Why a hand-over did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The gate is closed (fail closed).
    GateClosed(String),
    /// The decoy already has its maximum of twin sessions.
    DecoyCap,
    /// The pool refused (not qualified, frozen, no capacity…).
    Pool(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::GateClosed(r) => write!(f, "twin gate closed: {r}"),
            Refusal::DecoyCap => write!(f, "decoy twin cap reached"),
            Refusal::Pool(r) => write!(f, "{r}"),
        }
    }
}

/// A twin session slot; releases the per-decoy count and ends the pool session on drop.
pub struct TwinSlot {
    manager: Arc<TwinManager>,
    decoy: String,
    session: String,
    /// The lease.
    pub lease: TwinLease,
}

impl std::fmt::Debug for TwinSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinSlot")
            .field("decoy", &self.decoy)
            .field("twin", &self.lease.twin_id())
            .finish()
    }
}

impl Drop for TwinSlot {
    fn drop(&mut self) {
        {
            let mut a = self.manager.active.lock();
            if let Some(n) = a.get_mut(&self.decoy) {
                *n = n.saturating_sub(1);
            }
        }
        let pool = self.manager.pool.clone();
        let session = self.session.clone();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                pool.end_session(&session, DestroyReason::SessionEnded)
                    .await;
            });
        }
    }
}

/// The node's twin pool and hand-over policy.
pub struct TwinManager {
    pool: Arc<TwinPool>,
    gate: Arc<TwinGate>,
    cfg: TwinsSection,
    watchlist: HashSet<String>,
    active: Mutex<HashMap<String, usize>>,
    fakenet: tokio::sync::Mutex<Option<rsh_fakenet::FakeNetHandle>>,
    cancel: CancellationToken,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for TwinManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwinManager")
            .field("gate_open", &self.gate.is_open())
            .finish_non_exhaustive()
    }
}

impl TwinManager {
    /// Builds the driver, fake internet and probes, starts pool maintenance and the gate
    /// watcher.
    pub async fn start(
        cfg: TwinsSection,
        fakenet: Option<FakeNetSection>,
        env: Arc<dyn Env>,
        gate: Arc<TwinGate>,
        recorder_sink: Arc<dyn ObjectSink>,
        extra_probes: Vec<Arc<dyn ContainmentProbe>>,
    ) -> Result<Arc<Self>, FarmError> {
        let driver: Arc<dyn TwinDriver> = match &cfg.driver {
            TwinDriverConfig::Memory { targets } => {
                let d = MemoryDriver::new();
                for (name, addr) in targets {
                    d.set_service_target(name, *addr);
                }
                Arc::new(d)
            }
            TwinDriverConfig::Docker { config } => Arc::new(
                rsh_twin::driver::docker::DockerDriver::new(config.clone())
                    .map_err(|e| FarmError::Twin(e.to_string()))?,
            ),
        };
        let mut probes: Vec<Arc<dyn ContainmentProbe>> = vec![
            Arc::new(GateProbe(gate.clone())),
            Arc::new(RecorderProbe::new(recorder_sink, gate.clone())),
        ];
        probes.extend(extra_probes);
        let mut fakenet_handle = None;
        if let Some(f) = fakenet {
            let handle = rsh_fakenet::FakeNet::start(
                f.config.clone(),
                rsh_fakenet::FakeNetDeps::default(),
                env.clone(),
            )
            .await
            .map_err(|e| FarmError::Twin(format!("fake internet: {e}")))?;
            let target = handle
                .bound()
                .tcp
                .first()
                .or_else(|| handle.bound().dns_tcp.first())
                .copied();
            match target {
                Some(addr) => probes.push(Arc::new(FakeNetProbe {
                    addr,
                    timeout: Duration::from_millis(f.probe_timeout_ms),
                })),
                None => tracing::warn!("the fake internet has no TCP listener to probe"),
            }
            fakenet_handle = Some(handle);
        }
        let pool = TwinPool::new(
            cfg.pool.clone(),
            driver,
            env.clone(),
            Arc::new(LogObserver),
            probes,
        )
        .map_err(|e| FarmError::Twin(e.to_string()))?;
        let pool = Arc::new(pool);
        let cancel = CancellationToken::new();
        let watchlist = cfg.watchlist.iter().cloned().collect();
        let me = Arc::new(Self {
            pool: pool.clone(),
            gate: gate.clone(),
            cfg,
            watchlist,
            active: Mutex::new(HashMap::new()),
            fakenet: tokio::sync::Mutex::new(fakenet_handle),
            cancel: cancel.clone(),
            env,
        });
        // First maintenance round now, so that tests and fast starts have a ready pool.
        let _ = pool.maintain().await;
        let interval = Duration::from_millis(me.cfg.maintain_interval_ms);
        let p = pool.clone();
        let c = cancel.clone();
        tokio::spawn(async move { p.run(interval, c).await });
        let p = pool.clone();
        let g = gate.clone();
        let c = cancel.clone();
        let auto_rearm = me.cfg.auto_rearm;
        tokio::spawn(async move {
            loop {
                let wait = g.changed();
                if !g.is_open() {
                    p.freeze(g.reason().unwrap_or_else(|| "gate closed".into()))
                        .await;
                } else if auto_rearm {
                    let _ = p.unfreeze().await;
                }
                tokio::select! {
                    () = c.cancelled() => return,
                    () = wait => {}
                    () = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
        });
        Ok(me)
    }

    /// The gate.
    pub fn gate(&self) -> &Arc<TwinGate> {
        &self.gate
    }

    /// The pool.
    pub fn pool(&self) -> &Arc<TwinPool> {
        &self.pool
    }

    /// Pool metrics.
    pub fn metrics(&self) -> PoolMetrics {
        self.pool.metrics()
    }

    /// Re-arms the gate and unfreezes the pool (operator action).
    pub async fn rearm(&self) -> Result<(), TwinError> {
        self.gate.rearm();
        self.pool.unfreeze().await
    }

    /// The hand-over settings of `decoy`, when its policy enables twins and the pool has a
    /// kind for it.
    pub fn decoy_twin(&self, decoy: &Decoy) -> Option<Arc<DecoyTwin>> {
        let p = &decoy.twin_policy;
        if !p.enabled {
            return None;
        }
        let pool = p.pool.clone()?;
        let kind_name = self
            .cfg
            .kind_by_pool
            .get(&pool)
            .cloned()
            .unwrap_or_else(|| pool.clone());
        let kind = TwinKind::new(kind_name).ok()?;
        if !self.cfg.pool.kinds.iter().any(|k| k.spec.kind == kind) {
            tracing::warn!(decoy = %decoy.id, %pool, "no twin kind configured for this pool");
            return None;
        }
        let mut rules = self.cfg.node_rules.clone();
        if let Some(stage) = p.min_stage {
            rules.push(Rule {
                name: "decoy-min-stage".into(),
                effect: Decision::Grant,
                when: Condition {
                    min_exploit_stage: Some(exploit_stage(stage)),
                    ..Condition::default()
                },
            });
        }
        if p.on_honey_credential {
            rules.push(Rule {
                name: "decoy-honey-credential".into(),
                effect: Decision::Grant,
                when: Condition {
                    honey_credential_used: Some(true),
                    ..Condition::default()
                },
            });
        }
        if p.on_watched_actor {
            rules.push(Rule {
                name: "decoy-watched-actor".into(),
                effect: Decision::Grant,
                when: Condition {
                    actor_watchlisted: Some(true),
                    ..Condition::default()
                },
            });
        }
        let policy = QualificationPolicy { rules };
        if let Err(e) = policy.validate() {
            tracing::warn!(decoy = %decoy.id, error = %e, "twin policy refused");
            return None;
        }
        Some(Arc::new(DecoyTwin {
            decoy_id: decoy.id.to_string(),
            pool,
            kind,
            policy,
            max_concurrent: usize::try_from(p.max_concurrent).unwrap_or(usize::MAX),
            max_session: Duration::from_secs(p.max_session_seconds.max(1)),
            exposure: decoy.exposure.as_str().to_owned(),
        }))
    }

    /// The network attachment of twin kind `kind` (pool configuration), to check it against
    /// a decoy's egress policy.
    pub fn kind_network(&self, kind: &TwinKind) -> Option<&rsh_twin::NetworkAttachment> {
        self.cfg
            .pool
            .kinds
            .iter()
            .find(|k| k.spec.kind == *kind)
            .map(|k| &k.spec.network)
    }

    /// Stream hand-over settings (`twins.stream`).
    pub fn stream_handover(&self) -> Option<&crate::handover::StreamHandoverConfig> {
        self.cfg.stream.as_ref()
    }

    /// Whether the actor or source is on the watch list.
    pub fn watchlisted(&self, actor: Option<&str>, peer: IpAddr) -> bool {
        actor.is_some_and(|a| self.watchlist.contains(a))
            || self.watchlist.contains(&peer.to_string())
    }

    /// Qualifies the session and pins a twin to it.
    pub async fn acquire(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
    ) -> Result<TwinSlot, Refusal> {
        if !self.gate.is_open() {
            return Err(Refusal::GateClosed(
                self.gate.reason().unwrap_or_else(|| "closed".into()),
            ));
        }
        {
            let mut a = self.active.lock();
            let n = a.entry(dt.decoy_id.clone()).or_insert(0);
            if *n >= dt.max_concurrent {
                return Err(Refusal::DecoyCap);
            }
            *n += 1;
        }
        match self
            .pool
            .qualify_and_acquire(&dt.policy, facts, &dt.kind)
            .await
        {
            Ok(lease) => Ok(TwinSlot {
                manager: self.clone(),
                decoy: dt.decoy_id.clone(),
                session: facts.session_id.clone(),
                lease,
            }),
            Err(e) => {
                let mut a = self.active.lock();
                if let Some(n) = a.get_mut(&dt.decoy_id) {
                    *n = n.saturating_sub(1);
                }
                Err(Refusal::Pool(e.to_string()))
            }
        }
    }

    /// The node's exchange limits.
    pub fn exchange_limits(&self) -> &rsh_twin::ExchangeLimits {
        &self.cfg.exchange
    }

    /// Replay budget: (requests, bytes).
    pub fn replay_budget(&self) -> (usize, usize) {
        (self.cfg.replay_max_requests, self.cfg.replay_max_bytes)
    }

    /// Time and randomness.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.env
    }

    /// Stops maintenance, freezes the pool and stops the fake internet.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        self.pool.freeze("node shutdown").await;
        if let Some(f) = self.fakenet.lock().await.take() {
            f.shutdown().await;
        }
    }
}
