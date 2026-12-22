//! Twins: the pool, the fail-closed gate, containment probes and the per-decoy hand-over.
//!
//! **Fail closed** (docs/02 §8, docs/07 §2): a recorder storage failure or a failing
//! containment probe trips the [`TwinGate`]. A tripped gate freezes the pool (which revokes
//! every lease, so running relays stop) and refuses new twin sessions. Replica traffic is not
//! affected. The gate stays closed until an operator re-arms it (or `twins.auto_rearm`).
//!
//! **Default route** (Docker driver with `gateway`): twins reach the fake internet through
//! a per-twin gateway that relays with PROXY headers to rsh-fakenet's `listen.gateway`. The
//! node refuses to start when no such listener matches the gateway's upstream. After each
//! lease the driver's `network_identity` names the twin's gateway (its PROXY unique-id) and
//! the source addresses of what it forwards without a header (DNS); both are registered in
//! the session directory for the session's life and removed when it ends. A twin whose
//! gateway the driver cannot name is not used (its traffic could not be attributed).
//!
//! **Quotas**: `twins.pool.quotas` (per actor and per source) apply to
//! [`TwinManager::acquire_for`], which hands the pool the session's actor key and source
//! address.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::AttackStage;
use rsh_core::fleet::{
    ApprovalScope, Decoy, DesiredState, EgressMode, FetchProxyPolicy, TwinPoolSpec,
};
use rsh_recorder::{ObjectSink, ObjectWriter, RecorderEvent, RecorderObserver};
use rsh_twin::{
    Condition, ContainmentProbe, Decision, DestroyReason, ExploitStage, MemoryDriver, PoolMetrics,
    ProbeStatus, QualificationPolicy, Requester, Rule, SessionFacts, TwinDriver, TwinError,
    TwinEventRecord, TwinKind, TwinLease, TwinNetworkIdentity, TwinObserver, TwinPool,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::config::{FakeNetSection, TwinDriverConfig, TwinsSection};
use crate::error::FarmError;
use crate::metrics::Metrics;
use rsh_fakenet::{FetchPolicy, FetchProxy, Selector, SessionDirectory, SessionTag};

/// The node's twin gate: closed when it has [tripped](Self::trip) (an operator re-arms it) or
/// while a kill switch [disables](Self::set_disabled) the twins.
#[derive(Debug, Default)]
pub struct TwinGate {
    closed: AtomicBool,
    recorder_failed: AtomicBool,
    reason: Mutex<Option<String>>,
    switched_off: AtomicBool,
    switch: Mutex<Option<String>>,
    changed: Notify,
}

impl TwinGate {
    /// An open gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Whether new twin sessions may start.
    pub fn is_open(&self) -> bool {
        !self.tripped() && !self.switched_off.load(Ordering::Acquire)
    }

    /// Whether the gate waits for an operator to re-arm it.
    pub fn tripped(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Why the gate is closed.
    pub fn reason(&self) -> Option<String> {
        self.reason
            .lock()
            .clone()
            .or_else(|| self.switch.lock().clone())
    }

    /// Closes the gate for as long as a kill switch lasts (`Some`), or ends that (`None`).
    /// A gate that also tripped stays closed.
    pub fn set_disabled(&self, reason: Option<String>) {
        let mut switch = self.switch.lock();
        if *switch == reason {
            return;
        }
        match &reason {
            Some(r) => tracing::warn!(reason = %r, "twins switched off"),
            None => tracing::info!("twins switched on again"),
        }
        self.switched_off.store(reason.is_some(), Ordering::Release);
        *switch = reason;
        drop(switch);
        self.changed.notify_waiters();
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
#[derive(Clone, Debug)]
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
    /// Whether twins of this kind respect the decoy's egress policy (the refusal reason
    /// otherwise): every hand-over of the decoy is refused when they do not.
    pub egress: Result<(), String>,
    /// What of the decoy's egress policy its twins cannot have (an unreachable fetch proxy,
    /// a controlled callback the farm does not provide), for build warnings.
    pub egress_notes: Vec<String>,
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
    /// Twins of the decoy's kind would allow what its egress policy denies.
    Egress(String),
    /// The desired state's pool size (`twin_pools[].max_size`) is reached.
    PoolSize(String),
    /// A kill switch stopped the session.
    Killed,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::GateClosed(r) => write!(f, "twin gate closed: {r}"),
            Refusal::DecoyCap => write!(f, "decoy twin cap reached"),
            Refusal::Pool(r) => write!(f, "{r}"),
            Refusal::Egress(r) => write!(f, "egress policy: {r}"),
            Refusal::PoolSize(p) => write!(f, "twin pool {p} is at its desired maximum size"),
            Refusal::Killed => write!(f, "a kill switch stopped the session"),
        }
    }
}

/// A twin session slot; releases the per-decoy count and ends the pool session on drop.
pub struct TwinSlot {
    manager: Arc<TwinManager>,
    decoy: String,
    pool: String,
    session: String,
    /// The twin addresses registered for the fake internet's session directory (the kind's
    /// network address, and the sources the driver's network identity names).
    addresses: Vec<IpAddr>,
    /// The gateway name (PROXY unique-id) registered for the session.
    gateway_tag: String,
    /// The session may use the fetch proxy.
    fetch: bool,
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
        self.manager.release_pool(&self.pool);
        for ip in &self.addresses {
            self.manager.directory.remove(*ip, &self.session);
        }
        self.manager.directory.remove_twin(&self.gateway_tag);
        if self.fetch {
            self.manager.fetch_session_ended(&self.session);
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
    qualified: Mutex<QualifiedActors>,
    /// Desired-state sizing by pool name ([`TwinManager::set_desired`]).
    sizing: Mutex<BTreeMap<String, PoolSizing>>,
    /// Decoys with twin settings ([`TwinManager::decoy_twin`]): the only ones whose actors'
    /// facts are remembered.
    twin_decoys: parking_lot::RwLock<HashSet<String>>,
    /// Twin sessions in use, by pool name.
    in_use: Mutex<HashMap<String, usize>>,
    /// Twin addresses of running sessions, for the fake internet.
    directory: Arc<TwinDirectory>,
    /// The fake internet's fetch proxy and the node's fetch policy (its upper bound).
    fetch: Option<(Arc<FetchProxy>, FetchPolicy)>,
    /// Desired-state fetch grants and the sessions they cover.
    fetch_state: Mutex<FetchState>,
    /// Sessions a kill switch stopped.
    killed: Mutex<KilledSessions>,
}

/// Most stopped sessions remembered. A session outlives its switch by its stop grace only, so
/// this bounds memory without letting a live one be forgotten.
const MAX_KILLED_SESSIONS: usize = 65_536;

#[derive(Debug, Default)]
struct KilledSessions {
    set: HashSet<String>,
    oldest: VecDeque<String>,
}

impl KilledSessions {
    /// Remembers `session`; false when it was already.
    fn insert(&mut self, session: &str) -> bool {
        if !self.set.insert(session.to_owned()) {
            return false;
        }
        self.oldest.push_back(session.to_owned());
        if self.oldest.len() > MAX_KILLED_SESSIONS
            && let Some(old) = self.oldest.pop_front()
        {
            self.set.remove(&old);
        }
        true
    }
}

/// What the desired state says of one twin pool, as this node applies it
/// ([`TwinManager::set_desired`], [`apply_pool_sizing`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSizing {
    /// The twin kind backing the pool.
    pub kind: TwinKind,
    /// Warm twins wanted (`min_warm`).
    pub min_warm: usize,
    /// Twins of the pool in use at once (`max_size`).
    pub max_size: usize,
    /// Longest twin session (`max_session_seconds`; `None`: the node's).
    pub max_session: Option<Duration>,
    /// Idle time before a twin session ends (`idle_timeout_seconds`; `None`: the node's).
    pub idle_timeout: Option<Duration>,
}

impl PoolSizing {
    fn of(spec: &TwinPoolSpec, kind: TwinKind) -> Self {
        let secs = |s: u64| (s > 0).then(|| Duration::from_secs(s));
        Self {
            kind,
            min_warm: usize::try_from(spec.min_warm).unwrap_or(usize::MAX),
            max_size: usize::try_from(spec.max_size).unwrap_or(usize::MAX),
            max_session: secs(spec.max_session_seconds),
            idle_timeout: secs(spec.idle_timeout_seconds),
        }
    }
}

/// The twin kind of desired-state pool `pool` (`kind_by_pool`, else the same name).
fn pool_kind(cfg: &TwinsSection, pool: &str) -> Option<TwinKind> {
    let name = cfg
        .kind_by_pool
        .get(pool)
        .cloned()
        .unwrap_or_else(|| pool.to_owned());
    TwinKind::new(name).ok()
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Sizes the pool's kinds from the desired state's `twin_pools` before the pool is built
/// (the node's configuration stays the upper bound): warm twins `min(min_warm, max_twins)`,
/// twins of the kind `min(max_twins, max_size)`, session and idle limits and per-twin
/// resource limits the smaller of the two. Returns what could not be applied.
pub fn apply_pool_sizing(cfg: &mut TwinsSection, pools: &[TwinPoolSpec]) -> Vec<String> {
    let mut notes = Vec::new();
    for spec in pools {
        let Some(kind) = pool_kind(cfg, &spec.name) else {
            notes.push(format!(
                "twin pool {}: not a valid twin kind name",
                spec.name
            ));
            continue;
        };
        let Some(k) = cfg.pool.kinds.iter_mut().find(|k| k.spec.kind == kind) else {
            notes.push(format!(
                "twin pool {}: no twin kind {kind} on this node (twins.pool.kinds)",
                spec.name
            ));
            continue;
        };
        let size = PoolSizing::of(spec, kind);
        // A pool of size 0 keeps one twin slot (the pool needs one) and no warm twin; its
        // sessions are refused at acquisition.
        k.max_twins = k.max_twins.min(size.max_size.max(1));
        k.warm = size.min_warm.min(k.max_twins).min(size.max_size);
        if let Some(d) = size.max_session {
            k.session_time_limit_ms = k.session_time_limit_ms.min(ms(d)).max(1);
        }
        if let Some(d) = size.idle_timeout {
            k.session_idle_limit_ms = k.session_idle_limit_ms.min(ms(d)).max(1);
        }
        let l = &spec.limits;
        let r = &mut k.spec.limits;
        if l.vcpus > 0 {
            r.cpu_millis = r.cpu_millis.min(l.vcpus.saturating_mul(1000));
        }
        if l.memory_mib > 0 {
            r.memory_mib = r.memory_mib.min(l.memory_mib);
        }
        if l.disk_mib > 0 {
            r.disk_mib = r.disk_mib.min(l.disk_mib);
        }
        if l.bandwidth_kbps > 0 {
            r.bandwidth_kbit = r.bandwidth_kbit.min(l.bandwidth_kbps);
        }
        let backend = k.spec.backend.driver_name();
        if backend != spec.hypervisor.as_str() && backend != "docker" {
            notes.push(format!(
                "twin pool {}: the desired state names hypervisor {} but kind {} runs on {backend}",
                spec.name,
                spec.hypervisor.as_str(),
                k.spec.kind
            ));
        }
    }
    notes
}

/// Desired-state fetch grants (`egress.fetch_proxy`) and the twin sessions they cover.
#[derive(Debug, Default)]
struct FetchState {
    decoys: BTreeMap<String, FetchProxyPolicy>,
    sessions: BTreeMap<String, String>,
    /// A switch stops the node or the twins: nothing is fetched.
    halted: bool,
}

/// Leaves the fetch proxy with nothing it may fetch. A policy refused here would leave the old
/// one, so this one is built to be valid whatever the node's is.
fn fetching_off(proxy: &FetchProxy, base: &FetchPolicy) {
    let mut off = base.clone();
    off.enabled = false;
    off.decoys = Selector::None;
    off.sessions = Selector::None;
    if let Err(e) = proxy.set_policy(off) {
        tracing::error!(error = %e, "fake internet fetch policy could not be disabled");
    }
    if let Err(e) = proxy.set_decoy_policies(BTreeMap::new()) {
        tracing::error!(error = %e, "fake internet decoy fetch policies could not be removed");
    }
}

/// The fake internet's fetch policies: the node policy ([`fetch_policy`]: the node's own
/// selectors and limits narrowed to the granted decoys and their sessions on a twin), and
/// one policy per granted decoy ([`decoy_fetch_policy`]: its own size, count and scheme
/// limits, its own sessions), so that one decoy's grant never widens or narrows another's.
/// A fetch the fake internet cannot attribute to a granted decoy's session falls under the
/// strictest of them all (rsh-fakenet's fallback scope).
pub fn fetch_policies(
    base: &FetchPolicy,
    grants: &BTreeMap<String, FetchProxyPolicy>,
    sessions: &BTreeMap<String, String>,
) -> (FetchPolicy, BTreeMap<String, FetchPolicy>) {
    let mut node = base.clone();
    let allowed: Vec<String> = grants
        .keys()
        .filter(|d| base.decoys.allows(d))
        .cloned()
        .collect();
    node.enabled = base.enabled && !allowed.is_empty();
    node.sessions = Selector::Only(
        sessions
            .iter()
            .filter(|(s, d)| allowed.contains(d) && base.sessions.allows(s))
            .map(|(s, _)| s.clone())
            .collect(),
    );
    node.decoys = Selector::Only(allowed.clone());
    let per_decoy = allowed
        .iter()
        .filter_map(|d| {
            grants
                .get(d)
                .map(|g| (d.clone(), decoy_fetch_policy(base, d, g, sessions)))
        })
        .collect();
    (node, per_decoy)
}

/// The fetch policy of granted decoy `decoy`: the node's policy narrowed to the decoy, its
/// sessions on a twin, and its grant's size, count and scheme limits.
pub fn decoy_fetch_policy(
    base: &FetchPolicy,
    decoy: &str,
    grant: &FetchProxyPolicy,
    sessions: &BTreeMap<String, String>,
) -> FetchPolicy {
    let mut p = base.clone();
    p.enabled = base.enabled && base.decoys.allows(decoy);
    p.decoys = Selector::Only(vec![decoy.to_owned()]);
    p.sessions = Selector::Only(
        sessions
            .iter()
            .filter(|(s, d)| d.as_str() == decoy && base.sessions.allows(s))
            .map(|(s, _)| s.clone())
            .collect(),
    );
    p.max_bytes = p.max_bytes.min(grant.max_bytes);
    p.max_fetches_per_session = p.max_fetches_per_session.min(grant.max_fetches_per_session);
    p.schemes
        .retain(|s| grant.schemes.iter().any(|x| x.eq_ignore_ascii_case(s)));
    p
}

/// The fake internet's fetch policy as one policy: the node's policy (`fakenet.config.fetch`)
/// narrowed to the decoys the desired state grants a fetch proxy and to their sessions now
/// on a twin, with the most restrictive of their size, count and scheme limits. A decoy
/// without `egress.fetch_proxy` is never selected, whatever the node's policy says. (The
/// node installs [`fetch_policies`]; this is their strictest combination.)
pub fn fetch_policy(
    base: &FetchPolicy,
    grants: &BTreeMap<String, FetchProxyPolicy>,
    sessions: &BTreeMap<String, String>,
) -> FetchPolicy {
    let allowed: Vec<String> = grants
        .keys()
        .filter(|d| base.decoys.allows(d))
        .cloned()
        .collect();
    let mut p = base.clone();
    p.enabled = base.enabled && !allowed.is_empty();
    p.sessions = Selector::Only(
        sessions
            .iter()
            .filter(|(s, d)| allowed.contains(d) && base.sessions.allows(s))
            .map(|(s, _)| s.clone())
            .collect(),
    );
    for d in &allowed {
        if let Some(g) = grants.get(d) {
            p.max_bytes = p.max_bytes.min(g.max_bytes);
            p.max_fetches_per_session = p.max_fetches_per_session.min(g.max_fetches_per_session);
            p.schemes
                .retain(|s| g.schemes.iter().any(|x| x.eq_ignore_ascii_case(s)));
        }
    }
    p.decoys = Selector::Only(allowed);
    p
}

/// Running twin sessions as the fake internet sees them: by the kind's fixed
/// `network.twin_address`, and by twin identifier for connections a twin gateway relays
/// (it names the twin in its PROXY header). An address two running sessions share names
/// neither: their traffic stays untagged (and fetches are refused).
#[derive(Debug, Default)]
pub struct TwinDirectory {
    map: parking_lot::RwLock<HashMap<IpAddr, Vec<SessionTag>>>,
    twins: parking_lot::RwLock<HashMap<String, SessionTag>>,
}

/// What would stop [`TwinManager::start`] that the configuration alone shows: the driver's
/// settings, the pool's kinds against that driver, and the fake internet's settings. Nothing
/// is started and no driver is asked for anything.
pub(crate) fn check_start(
    cfg: &TwinsSection,
    fakenet: Option<&FakeNetSection>,
    env: Arc<dyn Env>,
) -> Result<(), String> {
    let driver: Arc<dyn TwinDriver> = match &cfg.driver {
        TwinDriverConfig::Memory { .. } => Arc::new(MemoryDriver::new()),
        TwinDriverConfig::Docker { config } => Arc::new(
            rsh_twin::driver::docker::DockerDriver::new(config.clone())
                .map_err(|e| format!("twins.driver: {e}"))?,
        ),
    };
    // Start gives the pool these probes among others; here they only have to be there.
    let probes: Vec<Arc<dyn ContainmentProbe>> = vec![Arc::new(GateProbe(TwinGate::new()))];
    TwinPool::new(cfg.pool.clone(), driver, env, Arc::new(LogObserver), probes)
        .map_err(|e| format!("twins.pool: {e}"))?;
    if let Some(f) = fakenet {
        f.config.validate().map_err(|e| format!("fakenet: {e}"))?;
    }
    Ok(())
}

/// Checks that a Docker gateway (`twins.driver.config.gateway`) has its fake-internet side:
/// a `fakenet.config.listen.gateway` listener on the gateway's `upstream` port (an error
/// otherwise: twins would have a default route to nowhere, or to a listener that does not
/// take PROXY headers), and a DNS listener on its `dns_upstream` port (a warning otherwise).
/// Returns the warnings.
pub fn gateway_wiring(
    cfg: &TwinsSection,
    fakenet: Option<&FakeNetSection>,
) -> Result<Vec<String>, String> {
    let TwinDriverConfig::Docker { config } = &cfg.driver else {
        return Ok(Vec::new());
    };
    let Some(g) = &config.gateway else {
        return Ok(Vec::new());
    };
    let Some(f) = fakenet else {
        return Err("twins.driver.config.gateway needs a fake internet (fakenet)".into());
    };
    let matches = |bind: &SocketAddr, want: &SocketAddr| {
        bind.port() == want.port() && (bind.ip().is_unspecified() || bind.ip() == want.ip())
    };
    let listen = &f.config.listen;
    if !listen
        .gateway
        .iter()
        .any(|l| matches(&l.address, &g.upstream))
    {
        return Err(format!(
            "twins.driver.config.gateway.upstream {} has no fakenet.config.listen.gateway listener (PROXY protocol, with trusted_peers naming the gateways)",
            g.upstream
        ));
    }
    let mut warnings = Vec::new();
    if !listen.dns_udp.iter().any(|a| matches(a, &g.dns_upstream)) {
        warnings.push(format!(
            "twins.driver.config.gateway.dns_upstream {} matches no fakenet.config.listen.dns_udp listener: twins will not resolve names",
            g.dns_upstream
        ));
    }
    Ok(warnings)
}

/// Most sessions registered under one twin address.
const MAX_TAGS_PER_ADDRESS: usize = 64;

impl TwinDirectory {
    fn add(&self, ip: IpAddr, tag: SessionTag) {
        let mut m = self.map.write();
        let v = m.entry(ip).or_default();
        if v.len() < MAX_TAGS_PER_ADDRESS {
            v.push(tag);
        }
    }

    fn remove(&self, ip: IpAddr, session: &str) {
        let mut m = self.map.write();
        if let Some(v) = m.get_mut(&ip) {
            v.retain(|t| t.session_id != session);
            if v.is_empty() {
                m.remove(&ip);
            }
        }
    }

    fn add_twin(&self, twin: &str, tag: SessionTag) {
        self.twins.write().insert(twin.to_owned(), tag);
    }

    fn remove_twin(&self, twin: &str) {
        self.twins.write().remove(twin);
    }
}

impl SessionDirectory for TwinDirectory {
    fn lookup(&self, client: IpAddr) -> Option<SessionTag> {
        match self.map.read().get(&client).map(Vec::as_slice) {
            Some([only]) => Some(only.clone()),
            _ => None,
        }
    }

    fn lookup_via(&self, client: IpAddr, gateway: Option<&str>) -> Option<SessionTag> {
        match gateway {
            // A gateway this node does not know names no session (twin addresses repeat).
            Some(g) => self.twins.read().get(g).cloned(),
            None => self.lookup(client),
        }
    }
}

/// Most actors remembered as qualified for a twin ([`TwinManager::qualify_actor`]).
pub const MAX_QUALIFIED_ACTORS: usize = 4096;

/// What earlier sessions of an actor showed on a decoy with twin settings (a honey login, a
/// command, an exploit stage; a MySQL statement the persona cannot answer after a honey
/// login), so that its next connection qualifies at the first byte; per decoy, oldest
/// forgotten first.
#[derive(Debug, Default)]
struct QualifiedActors {
    next: u64,
    map: HashMap<(String, String), (u64, QualifiedActor)>,
}

/// Why an actor qualifies for a twin on its next connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QualifiedActor {
    /// The actor logged in with a honey credential.
    pub honey_credential_used: bool,
    /// What the engine could not answer, or what was seen (for the decision record and
    /// events).
    pub reason: String,
    /// Furthest exploit stage its sessions reached (a command in a shell, CLI or webshell is
    /// post-exploitation activity).
    pub exploit_stage: ExploitStage,
}

impl QualifiedActor {
    fn merge(&mut self, other: QualifiedActor) {
        self.honey_credential_used |= other.honey_credential_used;
        self.exploit_stage = self.exploit_stage.max(other.exploit_stage);
        if !other.reason.is_empty() {
            self.reason = other.reason;
        }
    }

    fn worth_keeping(&self) -> bool {
        self.honey_credential_used || self.exploit_stage > ExploitStage::None
    }
}

/// Feeds what every session shows to [`TwinManager::note_actor`] on its way to the bus:
/// accepted credentials (a honey login) and commands (post-exploitation), by decoy and actor
/// key (`rshoney.decoy.id`, `rshoney.actor.key`). Events pass through unchanged.
pub struct ActorFactsSink {
    inner: Arc<dyn rsh_core::ports::EventSink>,
    twins: Arc<TwinManager>,
}

impl std::fmt::Debug for ActorFactsSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorFactsSink").finish_non_exhaustive()
    }
}

impl ActorFactsSink {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn rsh_core::ports::EventSink>, twins: Arc<TwinManager>) -> Self {
        Self { inner, twins }
    }

    fn observe(&self, event: &rsh_core::event::Event) {
        use rsh_core::event::{AuthResult, Dataset};
        let r = &event.rshoney;
        let Some(decoy) = r.decoy.as_ref().and_then(|d| d.id.as_deref()) else {
            return;
        };
        let Some(actor) = r
            .actor
            .as_ref()
            .and_then(|a| a.extra.get("key"))
            .and_then(serde_json::Value::as_str)
        else {
            return;
        };
        let fact = match event.dataset() {
            Dataset::Credential
                if r.credential.as_ref().and_then(|c| c.result) == Some(AuthResult::Accepted) =>
            {
                QualifiedActor {
                    honey_credential_used: true,
                    reason: "honey credential accepted".into(),
                    ..QualifiedActor::default()
                }
            }
            Dataset::Command => QualifiedActor {
                exploit_stage: ExploitStage::PostExploitation,
                reason: "command executed".into(),
                ..QualifiedActor::default()
            },
            _ => return,
        };
        self.twins.note_actor(decoy, actor, fact);
    }
}

impl rsh_core::ports::EventSink for ActorFactsSink {
    fn publish<'a>(
        &'a self,
        event: &'a rsh_core::event::Event,
    ) -> BoxFuture<'a, Result<(), rsh_core::ports::PortError>> {
        self.observe(event);
        self.inner.publish(event)
    }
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
        driver: Option<Arc<dyn TwinDriver>>,
    ) -> Result<Arc<Self>, FarmError> {
        for w in gateway_wiring(&cfg, fakenet.as_ref()).map_err(FarmError::Twin)? {
            tracing::warn!(target: "rsh_farm::twin", "{w}");
        }
        let configured = || -> Result<Arc<dyn TwinDriver>, FarmError> {
            Ok(match &cfg.driver {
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
            })
        };
        let driver = match driver {
            Some(d) => d,
            None => configured()?,
        };
        let mut probes: Vec<Arc<dyn ContainmentProbe>> = vec![
            Arc::new(GateProbe(gate.clone())),
            Arc::new(RecorderProbe::new(recorder_sink, gate.clone())),
        ];
        probes.extend(extra_probes);
        let mut fakenet_handle = None;
        let directory = Arc::new(TwinDirectory::default());
        let mut fetch = None;
        if let Some(f) = fakenet {
            let handle = rsh_fakenet::FakeNet::start(
                f.config.clone(),
                rsh_fakenet::FakeNetDeps {
                    sessions: directory.clone(),
                    ..rsh_fakenet::FakeNetDeps::default()
                },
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
            // No decoy is granted a fetch proxy until the desired state says so.
            let proxy = handle.fetch_proxy();
            let base = f.config.fetch.clone();
            if let Err(e) =
                proxy.set_policy(fetch_policy(&base, &BTreeMap::new(), &BTreeMap::new()))
            {
                return Err(FarmError::Twin(format!("fake internet fetch policy: {e}")));
            }
            fetch = Some((proxy, base));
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
            qualified: Mutex::new(QualifiedActors::default()),
            sizing: Mutex::new(BTreeMap::new()),
            twin_decoys: parking_lot::RwLock::new(HashSet::new()),
            in_use: Mutex::new(HashMap::new()),
            directory,
            fetch,
            fetch_state: Mutex::new(FetchState::default()),
            killed: Mutex::new(KilledSessions::default()),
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
            // Frozen only because a switch was on: unfreeze when it is released.
            let mut by_switch = false;
            loop {
                let wait = g.changed();
                if !g.is_open() {
                    by_switch |= !g.tripped();
                    p.freeze(g.reason().unwrap_or_else(|| "gate closed".into()))
                        .await;
                } else if auto_rearm || by_switch {
                    // A probe that still fails leaves it for the next round.
                    by_switch &= p.unfreeze().await.is_err();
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

    /// Re-arms the gate and unfreezes the pool (operator action). While a kill switch
    /// disables the twins the pool stays frozen until it is released.
    pub async fn rearm(&self) -> Result<(), TwinError> {
        self.gate.rearm();
        if !self.gate.is_open() {
            return Ok(());
        }
        self.pool.unfreeze().await
    }

    /// Destroys the twins of session `session`, which a kill switch stopped, refuses it any
    /// further twin, and takes it out of the fetch policy: a download under way for it is
    /// abandoned.
    pub fn kill_session(&self, session: &str) {
        if !self.killed.lock().insert(session) {
            return;
        }
        // After the set above: a session starting now sees it and gets no grant.
        self.fetch_session_ended(session);
        let pool = self.pool.clone();
        let session = session.to_owned();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                pool.revoke_session(&session).await;
            });
        }
    }

    fn session_killed(&self, session: &str) -> bool {
        self.killed.lock().set.contains(session)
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
        let mut max_session = Duration::from_secs(p.max_session_seconds.max(1));
        if let Some(d) = self.pool_sizing(&pool).and_then(|s| s.max_session) {
            max_session = max_session.min(d);
        }
        let (egress, egress_notes) = self.egress_check(decoy, &kind);
        if let Err(e) = &egress {
            tracing::warn!(decoy = %decoy.id, %pool, reason = %e, "twin hand-over refused by the egress policy");
        }
        for n in &egress_notes {
            tracing::warn!(decoy = %decoy.id, %pool, note = %n, "twin egress");
        }
        self.twin_decoys.write().insert(decoy.id.to_string());
        Some(Arc::new(DecoyTwin {
            decoy_id: decoy.id.to_string(),
            pool,
            kind,
            policy,
            max_concurrent: usize::try_from(p.max_concurrent).unwrap_or(usize::MAX),
            max_session,
            exposure: decoy.exposure.as_str().to_owned(),
            egress,
            egress_notes,
        }))
    }

    /// Maps `decoy`'s egress policy onto the network of twin kind `kind`: the refusal
    /// reason when its twins would allow what the policy denies, and what of the policy
    /// they cannot have.
    ///
    /// * `deny_all`: the kind must have no default route (`network.gateway`).
    /// * `fake_internet`: a kind with a default route needs the node's fake internet
    ///   (`fakenet`), where every outbound flow of a twin ends; a kind without one keeps
    ///   its twins from reaching anything (noted).
    /// * `fetch_proxy`: served by the fake internet's fetch proxy, narrowed to the decoys
    ///   that have the grant ([`fetch_policy`]); noted when the twins cannot reach it (no
    ///   route, `deny_all`, no fake internet), when the node's policy does not fetch for
    ///   the decoy, or when the kind has no fixed `network.twin_address` (a fetch cannot be
    ///   tied to its session and is refused).
    /// * `controlled_callback`: never provided (the farm opens no path out of a twin
    ///   network); noted.
    pub fn egress_check(
        &self,
        decoy: &Decoy,
        kind: &TwinKind,
    ) -> (Result<(), String>, Vec<String>) {
        let mut notes = Vec::new();
        let Some(net) = self.kind_network(kind) else {
            return (Err(format!("twin kind {kind} is not configured")), notes);
        };
        let routed = net.gateway.is_some();
        let e = &decoy.egress;
        let mode = e.mode;
        if mode == EgressMode::DenyAll && routed {
            return (
                Err(format!(
                    "twin kind {kind} has a default route but the decoy's egress policy is deny_all"
                )),
                notes,
            );
        }
        if mode == EgressMode::FakeInternet {
            if routed && self.fetch.is_none() {
                return (
                    Err(format!(
                        "twin kind {kind} has a default route but this node runs no fake internet \
                         (fakenet): its twins' egress would not end in the fake internet"
                    )),
                    notes,
                );
            }
            if !routed {
                notes.push(format!(
                    "twin kind {kind} has no default route: the fake internet is unreachable \
                     from its twins (their egress is dropped)"
                ));
            }
        }
        if e.fetch_proxy.is_some() {
            let reachable = routed && mode == EgressMode::FakeInternet;
            match &self.fetch {
                _ if !reachable => notes.push(format!(
                    "fetch_proxy: twins of kind {kind} cannot reach the fake internet \
                     (egress {} with{} default route)",
                    mode.as_str(),
                    if routed { "" } else { "out a" }
                )),
                None => notes.push("fetch_proxy: this node runs no fake internet".to_owned()),
                Some((_, base)) if !base.enabled || !base.decoys.allows(&decoy.id.to_string()) => {
                    notes.push(
                        "fetch_proxy: the node's fetch policy (fakenet.config.fetch) does not \
                         fetch for this decoy"
                            .to_owned(),
                    );
                }
                Some(_) if net.twin_address.is_none() => notes.push(format!(
                    "fetch_proxy: twin kind {kind} has no fixed network.twin_address: its \
                     fetches are tied to a session only through a twin gateway that names the \
                     twin (PROXY header), and refused otherwise"
                )),
                Some(_) => {}
            }
        }
        if let Some(cb) = &e.controlled_callback {
            notes.push(format!(
                "controlled_callback to {} not provided: the farm opens no path out of a twin \
                 network",
                cb.destination
            ));
        }
        (Ok(()), notes)
    }

    /// Applies the desired state's twin pools and egress grants: pool sizes, session and idle
    /// limits take effect for new sessions; warm counts change on the running pool
    /// (`TwinPool::resize`: growing at the next replenishment, shrinking drains surplus warm
    /// twins at once, leased twins are never ended), and a kind no desired pool names returns
    /// to its configured warm count; the fake internet's fetch policy is narrowed to the
    /// decoys with `egress.fetch_proxy`, each under its own limits. Returns what could not be
    /// applied (a pool with no kind on this node, a resize the pool refused).
    pub async fn set_desired(&self, state: &DesiredState) -> Vec<String> {
        let mut notes = Vec::new();
        let mut sizing = BTreeMap::new();
        // Warm twins wanted per kind: the largest of the desired pools backed by it.
        let mut warm: BTreeMap<TwinKind, usize> = BTreeMap::new();
        for spec in &state.twin_pools {
            let Some(kind) = pool_kind(&self.cfg, &spec.name) else {
                notes.push(format!(
                    "twin pool {}: not a valid twin kind name",
                    spec.name
                ));
                continue;
            };
            let Some(k) = self.cfg.pool.kinds.iter().find(|k| k.spec.kind == kind) else {
                notes.push(format!(
                    "twin pool {}: no twin kind {kind} on this node (twins.pool.kinds)",
                    spec.name
                ));
                continue;
            };
            let size = PoolSizing::of(spec, kind.clone());
            let wanted = size.min_warm.min(k.max_twins).min(size.max_size);
            if wanted < size.min_warm {
                notes.push(format!(
                    "twin pool {}: {} warm twins wanted, at most {wanted} kept (twins.pool.kinds max_twins, max_size)",
                    spec.name, size.min_warm
                ));
            }
            let w = warm.entry(kind).or_insert(0);
            *w = (*w).max(wanted);
            sizing.insert(spec.name.clone(), size);
        }
        *self.sizing.lock() = sizing;
        for k in &self.cfg.pool.kinds {
            let kind = &k.spec.kind;
            let Some(current) = self.pool.kind_size(kind) else {
                continue;
            };
            let target = rsh_twin::KindSize {
                warm: warm
                    .get(kind)
                    .copied()
                    .unwrap_or(k.warm)
                    .min(current.max_twins),
                max_twins: current.max_twins,
            };
            if target == current {
                continue;
            }
            match self.pool.resize(kind, target).await {
                Ok(r) => tracing::info!(
                    %kind,
                    warm = r.current.warm,
                    previous = r.previous.warm,
                    drained = r.drained,
                    "twin kind resized"
                ),
                Err(e) => notes.push(format!("twin kind {kind}: warm count not changed: {e}")),
            }
        }
        {
            let with_twin: HashSet<String> = state
                .decoys
                .iter()
                .filter(|d| d.twin_policy.enabled)
                .map(|d| d.id.to_string())
                .collect();
            self.twin_decoys.write().retain(|d| with_twin.contains(d));
            let mut q = self.qualified.lock();
            q.map.retain(|(d, _), _| with_twin.contains(d));
        }
        for n in &notes {
            tracing::warn!(note = %n, "twin pools");
        }
        if self.fetch.is_some() {
            // Only an approved proxy (FR-53): the decoy of an unapproved one is refused,
            // and its grant must not exist either.
            let grants: BTreeMap<String, FetchProxyPolicy> = state
                .decoys
                .iter()
                .filter(|d| d.approvers(ApprovalScope::Egress).len() >= 2)
                .filter_map(|d| d.egress.fetch_proxy.clone().map(|f| (d.id.to_string(), f)))
                .collect();
            let mut st = self.fetch_state.lock();
            st.decoys = grants;
            let live: BTreeSet<&String> = st.decoys.keys().collect();
            let keep: BTreeMap<String, String> = st
                .sessions
                .iter()
                .filter(|(_, d)| live.contains(d))
                .map(|(s, d)| (s.clone(), d.clone()))
                .collect();
            st.sessions = keep;
            self.install_fetch_policy(&st);
        }
        notes
    }

    /// The desired-state sizing of pool `pool`, if the desired state lists it.
    pub fn pool_sizing(&self, pool: &str) -> Option<PoolSizing> {
        self.sizing.lock().get(pool).cloned()
    }

    fn install_fetch_policy(&self, st: &FetchState) {
        let Some((proxy, base)) = &self.fetch else {
            return;
        };
        if st.halted {
            fetching_off(proxy, base);
            return;
        }
        let (node, per_decoy) = fetch_policies(base, &st.decoys, &st.sessions);
        // Each policy is narrow on its own (a decoy policy carries the node's selectors and
        // limits too), so a fetch between the two calls sees no grant wider than either the
        // old or the new state.
        let installed = proxy
            .set_decoy_policies(per_decoy)
            .and_then(|()| proxy.set_policy(node));
        if let Err(e) = installed {
            // Never leave a wider policy in place: fetching stops instead.
            tracing::error!(error = %e, "fake internet fetch policy refused; fetching disabled");
            fetching_off(proxy, base);
        }
    }

    /// Switches the fetch proxy off (and abandons what it is fetching) while a kill switch
    /// stops the node or the twins; restores the grants when that ends.
    pub fn set_fetch_halted(&self, halted: bool) {
        let mut st = self.fetch_state.lock();
        if st.halted != halted {
            st.halted = halted;
            self.install_fetch_policy(&st);
        }
    }

    /// Lets `session` of `decoy` fetch, when the desired state grants the decoy a fetch proxy.
    fn fetch_session_started(&self, decoy: &str, session: &str) -> bool {
        if self.fetch.is_none() {
            return false;
        }
        let mut st = self.fetch_state.lock();
        if st.halted || !st.decoys.contains_key(decoy) || self.session_killed(session) {
            return false;
        }
        st.sessions.insert(session.to_owned(), decoy.to_owned());
        self.install_fetch_policy(&st);
        true
    }

    fn fetch_session_ended(&self, session: &str) {
        let mut st = self.fetch_state.lock();
        if st.sessions.remove(session).is_some() {
            self.install_fetch_policy(&st);
        }
        drop(st);
        if let Some((proxy, _)) = &self.fetch {
            proxy.forget_session(session);
        }
    }

    fn release_pool(&self, pool: &str) {
        let mut u = self.in_use.lock();
        if let Some(n) = u.get_mut(pool) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                u.remove(pool);
            }
        }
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

    /// Remembers that `actor` qualifies for a twin of `decoy` on its next connection
    /// (bounded: the oldest actor is forgotten beyond [`MAX_QUALIFIED_ACTORS`]). The stream
    /// hand-over (`twins.stream`) adds these facts to the session's qualification.
    pub fn qualify_actor(&self, decoy: &str, actor: &str, why: QualifiedActor) {
        let mut q = self.qualified.lock();
        let order = q.next;
        q.next = q.next.wrapping_add(1);
        let key = (decoy.to_owned(), actor.to_owned());
        let merged = match q.map.remove(&key) {
            Some((_, mut known)) => {
                known.merge(why);
                known
            }
            None => why,
        };
        q.map.insert(key, (order, merged));
        if q.map.len() > MAX_QUALIFIED_ACTORS
            && let Some(oldest) = q
                .map
                .iter()
                .min_by_key(|(_, (o, _))| *o)
                .map(|(k, _)| k.clone())
        {
            q.map.remove(&oldest);
        }
    }

    /// Remembers what a session of `actor` showed on `decoy` ([`ActorFactsSink`], the HTTP
    /// service's exploit stages), when the decoy has twin settings and the fact can qualify
    /// (merged with what is known: a honey login stays, the furthest stage wins).
    pub fn note_actor(&self, decoy: &str, actor: &str, fact: QualifiedActor) {
        if !fact.worth_keeping() || !self.twin_decoys.read().contains(decoy) {
            return;
        }
        self.qualify_actor(decoy, actor, fact);
    }

    /// The facts a session of `actor` from `peer` brings to its qualification before it
    /// sent a byte: the watch list and what earlier sessions on `decoy` showed.
    pub fn first_byte_facts(
        &self,
        decoy: &str,
        actor: Option<&str>,
        peer: IpAddr,
        session_id: &str,
        exposure: Option<String>,
    ) -> SessionFacts {
        let earlier = actor.and_then(|a| self.qualified_actor(decoy, a));
        SessionFacts {
            session_id: session_id.to_owned(),
            actor_watchlisted: self.watchlisted(actor, peer),
            honey_credential_used: earlier.as_ref().is_some_and(|q| q.honey_credential_used),
            exploit_stage: earlier.map(|q| q.exploit_stage).unwrap_or_default(),
            exposure_class: exposure,
            ..SessionFacts::default()
        }
    }

    /// What [`Self::qualify_actor`] remembered of `actor` on `decoy`.
    pub fn qualified_actor(&self, decoy: &str, actor: &str) -> Option<QualifiedActor> {
        self.qualified
            .lock()
            .map
            .get(&(decoy.to_owned(), actor.to_owned()))
            .map(|(_, q)| q.clone())
    }

    /// Whether the actor or source is on the watch list.
    pub fn watchlisted(&self, actor: Option<&str>, peer: IpAddr) -> bool {
        actor.is_some_and(|a| self.watchlist.contains(a))
            || self.watchlist.contains(&peer.to_string())
    }

    /// Qualifies the session and pins a twin to it, for an unknown requester: the per-actor
    /// and per-source quotas cannot count it (with `quotas.require_identity` the pool
    /// refuses). Prefer [`Self::acquire_for`].
    pub async fn acquire(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
    ) -> Result<TwinSlot, Refusal> {
        self.acquire_detached(dt, facts, None).await
    }

    /// Qualifies the session and pins a twin to it; `twins.pool.quotas` count it against its
    /// actor key and source address.
    pub async fn acquire_for(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: &Requester,
    ) -> Result<TwinSlot, Refusal> {
        self.acquire_detached(dt, facts, Some(requester)).await
    }

    /// Acquires in a task of its own. A caller that is aborted meanwhile (a kill switch)
    /// leaves the acquisition to finish; the slot it then yields is dropped, which gives
    /// back the counts and destroys the twin. Dropping the future half way would leak both.
    async fn acquire_detached(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: Option<&Requester>,
    ) -> Result<TwinSlot, Refusal> {
        let manager = self.clone();
        let (dt, facts, requester) = (dt.clone(), facts.clone(), requester.cloned());
        tokio::spawn(async move { manager.acquire_inner(&dt, &facts, requester.as_ref()).await })
            .await
            .unwrap_or_else(|e| Err(Refusal::Pool(format!("twin acquisition failed: {e}"))))
    }

    /// The requester of a session: its actor key (bounded by the pool) and source address.
    pub fn requester(actor: Option<&str>, source: IpAddr) -> Requester {
        let actor = actor
            .filter(|a| !a.is_empty() && a.len() <= rsh_twin::quota::MAX_ACTOR_LEN)
            .map(str::to_owned);
        Requester::new(actor, Some(source))
    }

    async fn acquire_inner(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: Option<&Requester>,
    ) -> Result<TwinSlot, Refusal> {
        if !self.gate.is_open() {
            return Err(Refusal::GateClosed(
                self.gate.reason().unwrap_or_else(|| "closed".into()),
            ));
        }
        if self.session_killed(&facts.session_id) {
            return Err(Refusal::Killed);
        }
        if let Err(e) = &dt.egress {
            return Err(Refusal::Egress(e.clone()));
        }
        let sizing = self.pool_sizing(&dt.pool);
        {
            let mut u = self.in_use.lock();
            let n = u.entry(dt.pool.clone()).or_insert(0);
            if sizing.as_ref().is_some_and(|s| *n >= s.max_size) {
                return Err(Refusal::PoolSize(dt.pool.clone()));
            }
            *n += 1;
        }
        {
            let mut a = self.active.lock();
            let n = a.entry(dt.decoy_id.clone()).or_insert(0);
            if *n >= dt.max_concurrent {
                drop(a);
                self.release_pool(&dt.pool);
                return Err(Refusal::DecoyCap);
            }
            *n += 1;
        }
        let leased = match requester {
            Some(r) => {
                self.pool
                    .qualify_and_acquire_for(&dt.policy, facts, &dt.kind, r)
                    .await
            }
            None => {
                self.pool
                    .qualify_and_acquire(&dt.policy, facts, &dt.kind)
                    .await
            }
        };
        let leased = match leased {
            Ok(lease) => {
                let identity = self.pool.driver().network_identity(lease.twin_id()).await;
                match self.identity_check(identity) {
                    Ok(identity) => Ok((lease, identity)),
                    Err(why) => {
                        // The lease is dropped unused: its twin is destroyed with the session.
                        let pool = self.pool.clone();
                        let session = facts.session_id.clone();
                        drop(lease);
                        pool.end_session(&session, DestroyReason::SessionEnded)
                            .await;
                        Err(TwinError::Config(why))
                    }
                }
            }
            Err(e) => Err(e),
        };
        // A switch engaged while the twin was being acquired: freezing the pool or revoking
        // the session may have run before the lease existed.
        let stopped = !self.gate.is_open() || self.session_killed(&facts.session_id);
        if stopped && let Ok((lease, _)) = &leased {
            tracing::warn!(twin = %lease.twin_id(), "twin discarded: stopped during acquisition");
            self.pool
                .end_session(&facts.session_id, DestroyReason::Revoked)
                .await;
            {
                let mut a = self.active.lock();
                if let Some(n) = a.get_mut(&dt.decoy_id) {
                    *n = n.saturating_sub(1);
                }
            }
            self.release_pool(&dt.pool);
            return Err(if self.session_killed(&facts.session_id) {
                Refusal::Killed
            } else {
                Refusal::GateClosed(self.gate.reason().unwrap_or_else(|| "closed".into()))
            });
        }
        match leased {
            Ok((lease, identity)) => {
                // The desired pool's session limit, when it is shorter than the kind's.
                if let Some(limit) = sizing.and_then(|s| s.max_session) {
                    let pool = self.pool.clone();
                    let revoked = lease.revoked();
                    let session = facts.session_id.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            () = tokio::time::sleep(limit) => {
                                pool.end_session(&session, DestroyReason::SessionTimeLimit).await;
                            }
                            () = revoked.cancelled() => {}
                        }
                    });
                }
                let mut addresses: Vec<IpAddr> = self
                    .kind_network(&dt.kind)
                    .and_then(|n| n.twin_address)
                    .map(IpAddr::V4)
                    .into_iter()
                    .collect();
                let mut gateway_tag = lease.twin_id().to_string();
                if let Some(id) = identity {
                    if let Some(t) = id.gateway_tag.filter(|t| !t.is_empty()) {
                        gateway_tag = t;
                    }
                    for ip in id.source_addresses.into_iter().take(MAX_TAGS_PER_ADDRESS) {
                        if !addresses.contains(&ip) {
                            addresses.push(ip);
                        }
                    }
                }
                let tag = SessionTag {
                    decoy_id: dt.decoy_id.clone(),
                    session_id: facts.session_id.clone(),
                };
                for ip in &addresses {
                    self.directory.add(*ip, tag.clone());
                }
                self.directory.add_twin(&gateway_tag, tag);
                let fetch = self.fetch_session_started(&dt.decoy_id, &facts.session_id);
                Ok(TwinSlot {
                    manager: self.clone(),
                    decoy: dt.decoy_id.clone(),
                    pool: dt.pool.clone(),
                    session: facts.session_id.clone(),
                    addresses,
                    gateway_tag,
                    fetch,
                    lease,
                })
            }
            Err(e) => {
                {
                    let mut a = self.active.lock();
                    if let Some(n) = a.get_mut(&dt.decoy_id) {
                        *n = n.saturating_sub(1);
                    }
                }
                self.release_pool(&dt.pool);
                Err(Refusal::Pool(e.to_string()))
            }
        }
    }

    /// With a Docker gateway, a twin's traffic is attributed only by its gateway's name: a
    /// twin whose network identity does not give one is refused (fail closed).
    fn identity_check(
        &self,
        identity: Option<TwinNetworkIdentity>,
    ) -> Result<Option<TwinNetworkIdentity>, String> {
        let gateway = matches!(
            &self.cfg.driver,
            TwinDriverConfig::Docker { config } if config.gateway.is_some()
        );
        if !gateway {
            return Ok(identity);
        }
        match identity {
            Some(id) if id.gateway_tag.as_deref().is_some_and(|t| !t.is_empty()) => Ok(Some(id)),
            _ => Err(
                "the twin's gateway is unknown to the driver; its traffic could not be attributed"
                    .into(),
            ),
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

#[cfg(test)]
mod tests {
    use rsh_base::TestEnv;
    use rsh_recorder::MemorySink;

    use super::*;
    use crate::config::SafetySection;
    use crate::safety::Safety;

    fn grant() -> FetchProxyPolicy {
        serde_json::from_value(serde_json::json!({
            "max_bytes": 1024, "max_fetches_per_session": 4, "schemes": ["http"]
        }))
        .unwrap_or_else(|e| panic!("{e}"))
    }

    /// Whether the node's policy lets `session` of `decoy` fetch.
    fn may_fetch(t: &TwinManager, decoy: &str, session: &str) -> bool {
        let Some((proxy, _)) = &t.fetch else {
            panic!("no fetch proxy");
        };
        let p = proxy.policy();
        p.enabled && p.decoys.allows(decoy) && p.sessions.allows(session)
    }

    #[tokio::test]
    async fn a_kill_takes_the_session_and_then_everything_out_of_the_fetch_policy() {
        let cfg: TwinsSection = serde_json::from_value(serde_json::json!({
            "driver": { "kind": "memory", "targets": {} },
            "pool": {
                "kinds": [], "max_total_twins": 1, "probe_max_age_ms": 30_000,
                "probe_timeout_ms": 1_000, "allow_without_probes": false, "destroy_attempts": 1,
                "timeouts": { "ready_poll_ms": 10 },
            },
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let mut fakenet = rsh_fakenet::FakeNetConfig::default();
        fakenet.fetch.enabled = true;
        fakenet.fetch.decoys = Selector::All;
        fakenet.fetch.sessions = Selector::All;
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let gate = TwinGate::new();
        let twins = TwinManager::start(
            cfg,
            Some(FakeNetSection {
                config: fakenet,
                probe_timeout_ms: 100,
            }),
            env,
            gate.clone(),
            Arc::new(MemorySink::new()),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        let safety = Safety::new(&SafetySection::default(), gate);
        safety.set_twins(twins.clone());
        twins.fetch_state.lock().decoys.insert("d1".into(), grant());
        assert!(twins.fetch_session_started("d1", "s1"));
        assert!(twins.fetch_session_started("d1", "s2"));
        assert!(may_fetch(&twins, "d1", "s1") && may_fetch(&twins, "d1", "s2"));

        // One session: its grant goes, at once, and does not come back.
        twins.kill_session("s1");
        assert!(!may_fetch(&twins, "d1", "s1"));
        assert!(may_fetch(&twins, "d1", "s2"), "the other keeps it");
        assert!(!twins.fetch_session_started("d1", "s1"));
        assert!(!may_fetch(&twins, "d1", "s1"));

        // A switch over the node: nothing is fetched at all while it lasts.
        safety.kill_node("test");
        assert!(!may_fetch(&twins, "d1", "s2"));
        assert!(!twins.fetch_session_started("d1", "s3"));
        safety.release_node();
        assert!(may_fetch(&twins, "d1", "s2"), "the grant is back");
        assert!(
            !may_fetch(&twins, "d1", "s1"),
            "the killed session's is not"
        );

        twins.shutdown().await;
    }
}
