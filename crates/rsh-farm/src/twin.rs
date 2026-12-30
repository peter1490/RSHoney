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
//!
//! **Desired pools** (`twin_pools`) size the kinds, and their `hypervisor`, `image`,
//! `image_sha256`, `profile` and `dressed` fields are applied or refused ([`pool_conflicts`]):
//! a pool the node's kind cannot honour gives no twin, is logged as an error, counted
//! (`twin_pools_refused`) and fails `--check`.
//!
//! **Twin-first memory**: what earlier sessions of an actor showed ([`QualifiedActor`]) is
//! kept in the process and in the node's state store. The store is read and written by tasks
//! of their own: publishing an event never waits for it, and only the places that take a twin
//! decision wait for a read ([`TwinManager::recall_actor`]), for a bounded time.

mod causes;
mod keep;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::AttackStage;
use rsh_core::fleet::{
    ApprovalScope, Decoy, DesiredState, EgressMode, FetchProxyPolicy, TwinPoolSpec,
};
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_recorder::{ObjectSink, ObjectWriter, RecorderEvent, RecorderObserver};
use rsh_twin::{
    Condition, ContainmentProbe, Decision, DestroyReason, ExploitStage, MemoryDriver, PoolMetrics,
    ProbeStatus, QualificationPolicy, Requester, Rule, SessionFacts, TwinDriver, TwinError,
    TwinEventRecord, TwinKind, TwinLease, TwinNetworkIdentity, TwinObserver, TwinPool,
};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

use crate::config::{FakeNetSection, KindIdentity, TwinDriverConfig, TwinsSection};
use crate::error::FarmError;
use crate::metrics::Metrics;
use crate::outbound::{Attachment, Outbound};
use causes::{Causes, Noting};
use keep::{Keeper, Shortage};
use rsh_fakenet::{FetchPolicy, FetchProxy, Selector, SessionDirectory, SessionTag};

pub use keep::TwinShare;

/// How the reason of a gate tripped by the node's kill switch starts.
pub(crate) const NODE_KILL_SWITCH: &str = "node kill switch";
/// How long the cause of a take-back is waited for: the pool says it just after it takes a
/// twin, which a connection may see first.
#[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
const CAUSE_WAIT: Duration = Duration::from_millis(10);
#[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
const CAUSE_ROUNDS: u32 = 10;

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

    /// Why the gate is closed, in the words of a session's events.
    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    fn cause(&self) -> Option<&'static str> {
        if self.recorder_failed.load(Ordering::Acquire) {
            return Some("recorder failure");
        }
        let switched = self.switched_off.load(Ordering::Acquire)
            || self
                .reason
                .lock()
                .as_deref()
                .is_some_and(|r| r.starts_with(NODE_KILL_SWITCH));
        if switched {
            return Some("kill switch");
        }
        self.tripped().then_some("freeze")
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
    /// Told the probe's own connections, which are not twin traffic.
    outbound: Arc<Outbound>,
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
                Ok(Ok(stream)) => {
                    // Before the connection is closed, which is when it is reported.
                    if let Ok(local) = stream.local_addr() {
                        self.outbound.ignore(local);
                    }
                    ProbeStatus::Healthy
                }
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
    /// The node's kind cannot honour the desired pool (see [`pool_conflicts`]).
    PoolRefused(String),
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
            Refusal::PoolRefused(r) => write!(f, "twin pool refused: {r}"),
        }
    }
}

/// A twin session slot; releases the per-decoy count and ends the pool session on drop.
pub struct TwinSlot {
    manager: Arc<TwinManager>,
    decoy: String,
    pool: String,
    /// The session the lease is pinned to in the pool: the connection's, or the kept twin's
    /// own ([`TwinManager::share_for`]).
    session: String,
    /// The twin addresses registered for the fake internet's session directory (the kind's
    /// network address, and the sources the driver's network identity names).
    addresses: Vec<IpAddr>,
    /// The gateway name (PROXY unique-id) registered for the session.
    gateway_tag: String,
    /// Who holds the twin.
    holding: Mutex<Holding>,
    /// The lease.
    pub lease: TwinLease,
}

/// Who holds a twin now: what the record of its traffic, the fake internet's session
/// directory and the fetch policy are told.
struct Holding {
    /// The session the directory names for the twin's address: the latest that holds it, and
    /// the last one while none does.
    tagged: String,
    /// The sessions that may fetch through the twin.
    fetching: Vec<String>,
    /// The record's attachment of each session that holds the twin ([`Outbound`] names the
    /// traffic from these, and marks what comes while there is none).
    attached: Vec<(String, Attachment)>,
}

/// Most connections of one kept twin whose fetch grants last with it; the oldest goes first.
const MAX_FETCHING: usize = 64;

impl TwinSlot {
    /// The session the directory names for the twin.
    fn tagged(&self) -> String {
        self.holding.lock().tagged.clone()
    }

    /// The sessions that hold the twin now, in the order they came, `latest` being the one
    /// whose traffic it is. The one place that says so.
    fn held_by(&self, sessions: &[&str], latest: Option<&str>) {
        let mut h = self.holding.lock();
        for session in sessions {
            if !h.attached.iter().any(|(s, _)| s == session) {
                let attachment = self.attach(session);
                h.attached.push(((*session).to_owned(), attachment));
            }
        }
        h.attached.retain(|(s, _)| sessions.contains(&s.as_str()));
        let Some(latest) = latest.filter(|l| *l != h.tagged) else {
            return;
        };
        let twin = self.lease.twin_id().to_string();
        let tag = SessionTag {
            decoy_id: self.decoy.clone(),
            session_id: latest.to_owned(),
            twin_id: Some(twin.clone()),
        };
        // Only entries still there: a twin that was taken back has none any more.
        for ip in &self.addresses {
            self.manager.directory.replace(*ip, &twin, tag.clone());
        }
        self.manager
            .directory
            .replace_twin(&self.gateway_tag, &twin, tag);
        // A download an earlier connection started goes on: its grant lasts with the twin.
        if !h.fetching.iter().any(|s| s == latest)
            && self.manager.fetch_session_started(&self.decoy, latest)
        {
            if h.fetching.len() >= MAX_FETCHING {
                let old = h.fetching.remove(0);
                self.manager.fetch_session_ended(&old);
            }
            h.fetching.push(latest.to_owned());
        }
        h.tagged = latest.to_owned();
    }

    fn attach(&self, session: &str) -> Attachment {
        self.manager
            .outbound
            .attach(&self.lease.twin_id().to_string(), &self.decoy, session)
    }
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
        self.manager.directory.forget(
            &self.addresses,
            &self.gateway_tag,
            &self.lease.twin_id().to_string(),
        );
        let holding = self.holding.get_mut();
        for session in std::mem::take(&mut holding.fetching) {
            self.manager.fetch_session_ended(&session);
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
    /// What earlier sessions of actors showed, and the state store's copy.
    memory: Arc<ActorMemory>,
    /// Desired-state sizing by pool name ([`TwinManager::set_desired`]).
    sizing: Mutex<BTreeMap<String, PoolSizing>>,
    /// Desired pools this node's kinds cannot honour, and why: they give no twin.
    refused: Mutex<BTreeMap<String, String>>,
    /// Whether the twin agent answered when last asked; `None` without one.
    agent_answers: Option<Arc<AtomicBool>>,
    /// Decoys with twin settings ([`TwinManager::decoy_twin`]): the only ones whose actors'
    /// facts are remembered.
    twin_decoys: parking_lot::RwLock<HashSet<String>>,
    /// Twin sessions in use, by pool name.
    in_use: Mutex<HashMap<String, usize>>,
    /// Twin addresses of running sessions, for the fake internet.
    directory: Arc<TwinDirectory>,
    /// What the twins do on the network.
    outbound: Arc<Outbound>,
    /// The fake internet's fetch proxy and the node's fetch policy (its upper bound).
    fetch: Option<(Arc<FetchProxy>, FetchPolicy)>,
    /// Desired-state fetch grants and the sessions they cover.
    fetch_state: Mutex<FetchState>,
    /// Sessions a kill switch stopped.
    killed: Mutex<KilledSessions>,
    /// The twins kept for actors ([`TwinManager::share_for`]).
    keeper: Keeper,
    /// Why twins were taken back.
    causes: Arc<Causes>,
    /// The node is cancelling what is left of its sessions, on its way to stop.
    draining: AtomicBool,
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

/// An image reference in parts: name, tag and digest (`sha256` hex). `sha256:<hex>` alone
/// (an image id) has no name.
fn image_ref(reference: &str) -> (Option<&str>, Option<&str>, Option<&str>) {
    if let Some(hex) = reference.strip_prefix("sha256:") {
        return (None, None, Some(hex));
    }
    let (rest, digest) = match reference.split_once('@') {
        Some((rest, digest)) => (rest, Some(digest.strip_prefix("sha256:").unwrap_or(digest))),
        None => (reference, None),
    };
    // A tag is after a `:` in the last path component (a registry port is before one).
    let (path, last) = match rest.rsplit_once('/') {
        Some((path, last)) => (path.len() + 1, last),
        None => (0, rest),
    };
    match last.split_once(':') {
        Some((name, tag)) => (rest.get(..path + name.len()), Some(tag), digest),
        None => (Some(rest), None, digest),
    }
}

/// Whether two references name the same image, digests aside. A tag only one of them has
/// says nothing against the other: the digest decides.
fn same_name(a: &str, b: &str) -> bool {
    let ((an, at, _), (bn, bt, _)) = (image_ref(a), image_ref(b));
    let names = match (an, bn) {
        (Some(a), Some(b)) => a == b,
        // An image id names no repository: its digest is compared.
        _ => true,
    };
    names
        && match (at, bt) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
}

/// Whether the desired pool's `hypervisor`, `image`, `image_sha256`, `profile` and `dressed`
/// can be checked for kind `k`: the in-memory driver (development and tests) runs no image,
/// so a kind without a declared identity (`twins.identities`) has nothing to compare.
fn checkable(cfg: &TwinsSection, k: &rsh_twin::KindConfig) -> bool {
    !matches!(cfg.driver, TwinDriverConfig::Memory { .. })
        || cfg.identities.contains_key(k.spec.kind.as_str())
}

/// What of the desired pool `spec` the node's kind `k` cannot honour, one line per field.
/// Empty: the pool is served. A container kind stands in for a virtual machine only when
/// `twins.identities.<kind>.stands_in_for` says so; its image must have the pool's name and
/// be pinned by the pool's digest ([`apply_pool_sizing`] pins an unpinned one at start). A
/// virtual-machine kind states its image and digest in `twins.identities`.
pub fn pool_conflicts(
    cfg: &TwinsSection,
    spec: &TwinPoolSpec,
    k: &rsh_twin::KindConfig,
) -> Vec<String> {
    if !checkable(cfg, k) {
        return Vec::new();
    }
    let kind = k.spec.kind.as_str();
    let none = KindIdentity::default();
    let identity = cfg.identities.get(kind).unwrap_or(&none);
    let wanted = spec.image_sha256.to_hex();
    let mut conflicts = Vec::new();
    let (_, _, pool_digest) = image_ref(&spec.image);
    if pool_digest.is_some_and(|d| d != wanted) {
        conflicts.push("image: the pool's reference and its image_sha256 disagree".to_owned());
    }
    match &k.spec.backend {
        rsh_twin::BackendSpec::Docker(d) => {
            if identity.stands_in_for != Some(spec.hypervisor) {
                conflicts.push(format!(
                    "hypervisor: the pool wants {}, kind {kind} is a container \
                     (twins.identities.{kind}.stands_in_for: {} accepts that, for development)",
                    spec.hypervisor.as_str(),
                    spec.hypervisor.as_str()
                ));
            }
            if !same_name(&d.image, &spec.image) {
                conflicts.push(format!(
                    "image: the pool wants {}, kind {kind} runs {}",
                    spec.image, d.image
                ));
            }
            match image_ref(&d.image).2 {
                Some(digest) if digest == wanted => {}
                Some(_) => conflicts.push(format!(
                    "image_sha256: kind {kind} is pinned to another digest than {wanted}"
                )),
                None => conflicts.push(format!(
                    "image_sha256: the image of kind {kind} is not pinned by digest (write \
                     {}@sha256:{wanted} in twins.pool.kinds, or restart the node so that it \
                     pins it)",
                    d.image
                )),
            }
        }
        backend => {
            let monitor = backend.driver_name();
            if monitor != spec.hypervisor.as_str() {
                conflicts.push(format!(
                    "hypervisor: the pool wants {}, kind {kind} runs on {monitor}",
                    spec.hypervisor.as_str()
                ));
            }
            match &identity.image {
                Some(image) if *image == spec.image => {}
                Some(image) => conflicts.push(format!(
                    "image: the pool wants {}, kind {kind} declares {image}",
                    spec.image
                )),
                None => conflicts.push(format!(
                    "image: kind {kind} declares none (twins.identities.{kind}.image)"
                )),
            }
            match identity.image_sha256 {
                Some(digest) if digest == spec.image_sha256 => {}
                Some(_) => conflicts.push(format!(
                    "image_sha256: kind {kind} declares another digest than {wanted}"
                )),
                None => conflicts.push(format!(
                    "image_sha256: kind {kind} declares none (twins.identities.{kind}.image_sha256)"
                )),
            }
        }
    }
    if let Some(profile) = &spec.profile
        && identity.profile.as_ref() != Some(profile)
    {
        conflicts.push(format!(
            "profile: the pool backs {profile}, kind {kind} declares {}",
            identity
                .profile
                .as_ref()
                .map_or_else(|| "none".to_owned(), ToString::to_string)
        ));
    }
    if spec.dressed != identity.dressed {
        conflicts.push(format!(
            "dressed: the pool wants {}, kind {kind} declares {}",
            spec.dressed, identity.dressed
        ));
    }
    conflicts
}

/// The image of a container kind, pinned to the pool's digest when it has the pool's name
/// and no digest of its own: the container engine then refuses any other content.
fn pin_image(spec: &TwinPoolSpec, k: &mut rsh_twin::KindConfig) {
    if let rsh_twin::BackendSpec::Docker(d) = &mut k.spec.backend
        && image_ref(&d.image).2.is_none()
        && same_name(&d.image, &spec.image)
        && image_ref(&spec.image)
            .2
            .is_none_or(|x| x == spec.image_sha256.to_hex())
    {
        d.image = format!("{}@sha256:{}", d.image, spec.image_sha256.to_hex());
    }
}

/// Every desired pool this node's configuration cannot serve as stated, one line per field:
/// for `--check`. Pools with no kind here are not conflicts (another node serves them).
pub fn desired_conflicts(cfg: &TwinsSection, pools: &[TwinPoolSpec]) -> Vec<String> {
    let mut cfg = cfg.clone();
    let mut out = Vec::new();
    for spec in pools {
        let Some(kind) = pool_kind(&cfg, &spec.name) else {
            continue;
        };
        let Some(at) = cfg.pool.kinds.iter().position(|k| k.spec.kind == kind) else {
            continue;
        };
        // As the start pins it: the first pool of a kind decides.
        if checkable(&cfg, &cfg.pool.kinds[at])
            && let Some(k) = cfg.pool.kinds.get_mut(at)
        {
            pin_image(spec, k);
        }
        let conflicts = cfg
            .pool
            .kinds
            .get(at)
            .map(|k| pool_conflicts(&cfg, spec, k))
            .unwrap_or_default();
        out.extend(
            conflicts
                .into_iter()
                .map(|c| format!("twin pool {}: {c}", spec.name)),
        );
    }
    out
}

/// Sizes the pool's kinds from the desired state's `twin_pools` before the pool is built
/// (the node's configuration stays the upper bound): warm twins `min(min_warm, max_twins)`,
/// twins of the kind `min(max_twins, max_size)`, session and idle limits and per-twin
/// resource limits the smaller of the two (but a `disk_mib` the kind's disks do not take
/// their size from is kept, [`rsh_twin::TwinSpec::disk_held_above`]). A container kind's unpinned image is pinned to
/// its pool's digest; a pool the kind cannot honour ([`pool_conflicts`]) sizes nothing, and
/// a kind whose every pool is refused keeps no warm twin. Returns what could not be applied.
pub fn apply_pool_sizing(cfg: &mut TwinsSection, pools: &[TwinPoolSpec]) -> Vec<String> {
    let mut notes = Vec::new();
    let mut refused: BTreeSet<TwinKind> = BTreeSet::new();
    let mut served: BTreeSet<TwinKind> = BTreeSet::new();
    for spec in pools {
        let Some(kind) = pool_kind(cfg, &spec.name) else {
            notes.push(format!(
                "twin pool {}: not a valid twin kind name",
                spec.name
            ));
            continue;
        };
        let Some(at) = cfg.pool.kinds.iter().position(|k| k.spec.kind == kind) else {
            notes.push(format!(
                "twin pool {}: no twin kind {kind} on this node (twins.pool.kinds)",
                spec.name
            ));
            continue;
        };
        if let Some(k) = cfg
            .pool
            .kinds
            .get(at)
            .filter(|k| checkable(cfg, k))
            .cloned()
        {
            let mut pinned = k;
            pin_image(spec, &mut pinned);
            if let Some(slot) = cfg.pool.kinds.get_mut(at) {
                *slot = pinned;
            }
        }
        let conflicts = cfg
            .pool
            .kinds
            .get(at)
            .map(|k| pool_conflicts(cfg, spec, k))
            .unwrap_or_default();
        if !conflicts.is_empty() {
            notes.extend(
                conflicts
                    .iter()
                    .map(|c| format!("twin pool {} refused: {c}", spec.name)),
            );
            refused.insert(kind);
            continue;
        }
        served.insert(kind.clone());
        let Some(k) = cfg.pool.kinds.get_mut(at) else {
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
        // A limit under a disk the kind does not size from it would refuse every twin.
        let held = Some(l.disk_mib)
            .filter(|d| *d > 0)
            .and_then(|d| k.spec.disk_held_above(d));
        if let Some(why) = &held {
            notes.push(format!(
                "twin pool {}: disk_mib stays {}, not the pool's {}: {why}",
                spec.name, k.spec.limits.disk_mib, l.disk_mib
            ));
        }
        let r = &mut k.spec.limits;
        if l.vcpus > 0 {
            r.cpu_millis = r.cpu_millis.min(l.vcpus.saturating_mul(1000));
        }
        if l.memory_mib > 0 {
            r.memory_mib = r.memory_mib.min(l.memory_mib);
        }
        if l.disk_mib > 0 && held.is_none() {
            r.disk_mib = r.disk_mib.min(l.disk_mib);
        }
        if l.bandwidth_kbps > 0 {
            r.bandwidth_kbit = r.bandwidth_kbit.min(l.bandwidth_kbps);
        }
    }
    for k in &mut cfg.pool.kinds {
        if refused.contains(&k.spec.kind) && !served.contains(&k.spec.kind) {
            k.warm = 0;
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

/// Asks the twin agent whether it is there, now and then every `every_ms`: a pool that wants no
/// twin calls it for nothing else, and would say nothing of its absence. Ends with `cancel`.
async fn ask_agent(
    config: &rsh_twin::driver::agent::AgentDriverConfig,
    every_ms: u64,
    cancel: CancellationToken,
) -> Result<Arc<AtomicBool>, FarmError> {
    let agent = rsh_twin::driver::agent::AgentDriver::new(config.clone())
        .map_err(|e| FarmError::Twin(format!("twins.driver: {e}")))?;
    let answers = Arc::new(AtomicBool::new(agent.describe().await.is_ok()));
    let seen = answers.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(Duration::from_millis(every_ms)) => {}
            }
            seen.store(agent.describe().await.is_ok(), Ordering::Relaxed);
        }
    });
    Ok(answers)
}

/// The driver the configuration names. Nothing is started.
fn configured_driver(driver: &TwinDriverConfig) -> Result<Arc<dyn TwinDriver>, String> {
    Ok(match driver {
        TwinDriverConfig::Memory { targets } => {
            let d = MemoryDriver::new();
            for (name, addr) in targets {
                d.set_service_target(name, *addr);
            }
            Arc::new(d)
        }
        TwinDriverConfig::Docker { config } => Arc::new(
            rsh_twin::driver::docker::DockerDriver::new(config.clone())
                .map_err(|e| e.to_string())?,
        ),
        // Nothing is connected yet: the agent need not be there.
        TwinDriverConfig::Agent { config } => Arc::new(
            rsh_twin::driver::agent::AgentDriver::new(config.clone()).map_err(|e| e.to_string())?,
        ),
        #[cfg(target_os = "linux")]
        TwinDriverConfig::Firecracker { config } => Arc::new(
            rsh_twin::driver::firecracker::FirecrackerDriver::new(config.clone())
                .map_err(|e| e.to_string())?,
        ),
        #[cfg(not(target_os = "linux"))]
        TwinDriverConfig::Firecracker { config } => {
            config.validate().map_err(|e| e.to_string())?;
            return Err("firecracker runs on Linux with KVM only".into());
        }
    })
}

/// The driver a configuration is checked against. The Firecracker driver creates and locks its
/// directories when it is made to run twins; a check does neither, for it may run as another
/// user, and beside the farm that holds them.
fn driver_to_check(driver: &TwinDriverConfig) -> Result<Arc<dyn TwinDriver>, String> {
    #[cfg(target_os = "linux")]
    if let TwinDriverConfig::Firecracker { config } = driver {
        return Ok(Arc::new(
            rsh_twin::driver::firecracker::FirecrackerDriver::for_check(config.clone())
                .map_err(|e| e.to_string())?,
        ));
    }
    configured_driver(driver)
}

/// What would stop [`TwinManager::start`] that the configuration alone shows: the driver's
/// settings, the pool's kinds against that driver, and the fake internet's settings. Nothing
/// is started and no driver is asked for anything.
pub(crate) fn check_start(
    cfg: &TwinsSection,
    fakenet: Option<&FakeNetSection>,
    env: Arc<dyn Env>,
) -> Result<(), String> {
    let driver = driver_to_check(&cfg.driver).map_err(|e| format!("twins.driver: {e}"))?;
    // Start gives the pool these probes among others; here they only have to be there.
    let probes: Vec<Arc<dyn ContainmentProbe>> = vec![Arc::new(GateProbe(TwinGate::new()))];
    TwinPool::new(cfg.pool.clone(), driver, env, Arc::new(LogObserver), probes)
        .map_err(|e| format!("twins.pool: {e}"))?;
    if let Some(f) = fakenet {
        f.config.validate().map_err(|e| format!("fakenet: {e}"))?;
    }
    Ok(())
}

/// Why a gateway listener's `trusted_peers` cannot be what the operator meant: no gateway
/// could connect from them, or nearly anyone could (a header from a trusted peer names the
/// twin its traffic is attributed to). Docker twin networks are IPv4.
fn trusted_peers_mistake(peers: &[rsh_fakenet::Cidr]) -> Option<String> {
    if peers.is_empty() {
        return Some("is empty: it must name the gateways' addresses".to_owned());
    }
    if let Some(c) = peers.iter().find(|c| c.network.is_ipv4() && c.prefix < 8) {
        return Some(format!(
            "holds {c}, which trusts a large part of the Internet"
        ));
    }
    if let Some(c) = peers.iter().find(|c| c.network.is_ipv6() && c.prefix == 0) {
        return Some(format!("holds {c}, which trusts every peer"));
    }
    let usable = |c: &rsh_fakenet::Cidr| match c.network {
        IpAddr::V4(a) => {
            // A block inside loopback, "this network", link-local or multicast holds no
            // address a gateway container has.
            !((a.is_loopback() && c.prefix >= 8)
                || (a.octets()[0] == 0 && c.prefix >= 8)
                || (a.is_link_local() && c.prefix >= 16)
                || (a.is_multicast() && c.prefix >= 4))
        }
        IpAddr::V6(_) => false,
    };
    (!peers.iter().any(usable))
        .then(|| "names no IPv4 address a gateway can have: every header would be refused".into())
}

/// Whether the twins are Firecracker machines in network slots, run here or by the agent.
fn in_slots(driver: &TwinDriverConfig) -> bool {
    match driver {
        TwinDriverConfig::Firecracker { .. } => true,
        TwinDriverConfig::Agent { config } => {
            config.driver == rsh_twin::driver::agent::AgentBackend::Firecracker
        }
        _ => false,
    }
}

/// Checks that what a Firecracker slot's traffic is redirected to exists: a catch-all TCP
/// listener that reads the original destination and a DNS listener. Without them twins would
/// reach nothing, or every connection would look like one to the listener itself. No fake
/// internet at all is a choice (twins reach nothing) and is noted.
fn slot_wiring(fakenet: Option<&FakeNetSection>) -> Result<Vec<String>, String> {
    use rsh_fakenet::OriginalDestination;
    let Some(f) = fakenet else {
        return Ok(vec![
            "twins.driver firecracker without a fake internet (fakenet): what twins send ends \
             nowhere"
                .into(),
        ]);
    };
    let listen = &f.config.listen;
    if !listen
        .tcp
        .iter()
        .any(|l| l.original_destination != OriginalDestination::Local)
    {
        return Err(
            "twins.driver firecracker: fakenet.config.listen.tcp has no listener with \
             original_destination netfilter, which the slots' TCP is redirected to \
             (deploy/twinhost/fakenet-listen.yaml)"
                .into(),
        );
    }
    if listen.dns_udp.is_empty() {
        return Err(
            "twins.driver firecracker: fakenet.config.listen.dns_udp is empty: twins would not \
             resolve names (deploy/twinhost/fakenet-listen.yaml)"
                .into(),
        );
    }
    Ok(Vec::new())
}

/// Checks that the driver's twins have their fake-internet side: for Firecracker slots see
/// [`slot_wiring`].
///
/// A Docker gateway (`twins.driver.config.gateway`) needs a stream `fakenet.config.listen.gateway` listener on its `upstream`, a datagram one on its
/// `udp_upstream`, each with `trusted_peers` a gateway can connect from and not nearly
/// everyone, and `dns_udp` and `dns_tcp` listeners on its `dns_upstream`. Each mistake is an
/// error (twins would have a default route to nowhere, resolve nothing, or be attributed to
/// whoever says so). Returns warnings.
pub fn gateway_wiring(
    cfg: &TwinsSection,
    fakenet: Option<&FakeNetSection>,
) -> Result<Vec<String>, String> {
    let config = match &cfg.driver {
        TwinDriverConfig::Docker { config } => config,
        d if in_slots(d) => return slot_wiring(fakenet),
        _ => return Ok(Vec::new()),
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
    let mut mistakes = Vec::new();
    let udp = g.udp_upstream.map(|a| ("udp_upstream", a, true));
    for (what, address, datagrams) in [("upstream", g.upstream, false)].into_iter().chain(udp) {
        let listener = listen
            .gateway
            .iter()
            .find(|l| l.datagrams == datagrams && matches(&l.address, &address));
        match listener {
            None => mistakes.push(format!(
                "twins.driver.config.gateway.{what} {address} has no fakenet.config.listen.gateway \
                 listener (PROXY protocol, datagrams: {datagrams}, with trusted_peers naming the \
                 gateways)"
            )),
            Some(l) => {
                if let Some(why) = trusted_peers_mistake(&l.trusted_peers) {
                    mistakes.push(format!(
                        "fakenet.config.listen.gateway {}: trusted_peers {why}",
                        l.address
                    ));
                }
            }
        }
    }
    for (transport, listeners) in [("dns_udp", &listen.dns_udp), ("dns_tcp", &listen.dns_tcp)] {
        if !listeners.iter().any(|a| matches(a, &g.dns_upstream)) {
            mistakes.push(format!(
                "twins.driver.config.gateway.dns_upstream {} matches no fakenet.config.listen.{transport} \
                 listener: twins would not resolve names",
                g.dns_upstream
            ));
        }
    }
    if mistakes.is_empty() {
        Ok(Vec::new())
    } else {
        Err(mistakes.join("; "))
    }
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

    /// Takes out the entries of twin `twin`, under its addresses and its gateway's name:
    /// never another twin's.
    fn forget(&self, addresses: &[IpAddr], gateway: &str, twin: &str) {
        let is_its = |t: &SessionTag| t.twin_id.as_deref() == Some(twin);
        {
            let mut m = self.map.write();
            for ip in addresses {
                if let Some(v) = m.get_mut(ip) {
                    v.retain(|t| !is_its(t));
                    if v.is_empty() {
                        m.remove(ip);
                    }
                }
            }
        }
        let mut gateways = self.twins.write();
        if gateways.get(gateway).is_some_and(is_its) {
            gateways.remove(gateway);
        }
    }

    /// Gives the entry of twin `twin` another tag; never without one meanwhile.
    fn replace(&self, ip: IpAddr, twin: &str, tag: SessionTag) {
        if let Some(entry) = self
            .map
            .write()
            .get_mut(&ip)
            .and_then(|v| v.iter_mut().find(|t| t.twin_id.as_deref() == Some(twin)))
        {
            *entry = tag;
        }
    }

    fn add_twin(&self, gateway: &str, tag: SessionTag) {
        self.twins.write().insert(gateway.to_owned(), tag);
    }

    /// As [`Self::replace`], for the entry under a gateway's name.
    fn replace_twin(&self, gateway: &str, twin: &str, tag: SessionTag) {
        if let Some(entry) = self
            .twins
            .write()
            .get_mut(gateway)
            .filter(|t| t.twin_id.as_deref() == Some(twin))
        {
            *entry = tag;
        }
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
/// forgotten first. Kept in memory and, once [`TwinManager::remember_actors_in`] is called,
/// in the node's state store.
#[derive(Debug, Default)]
struct QualifiedActors {
    next: u64,
    map: HashMap<(String, String), Remembered>,
}

impl QualifiedActors {
    /// Adds an actor not remembered yet, forgetting the one seen longest ago when full.
    fn insert(&mut self, id: (String, String), actor: QualifiedActor, saved: Option<Duration>) {
        let order = self.next;
        self.next = order.wrapping_add(1);
        self.map.insert(
            id,
            Remembered {
                order,
                actor,
                saved,
                writing: false,
            },
        );
        if self.map.len() > MAX_QUALIFIED_ACTORS
            && let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, r)| r.order)
                .map(|(k, _)| k.clone())
        {
            self.map.remove(&oldest);
        }
    }
}

#[derive(Debug)]
struct Remembered {
    order: u64,
    actor: QualifiedActor,
    /// When the state store last took it (monotonic). `None`: it has not, and the actor's
    /// next fact writes it.
    saved: Option<Duration>,
    /// A write is running; what changes meanwhile goes with it.
    writing: bool,
}

/// Where the memory of qualified actors is kept across restarts, and for how long.
struct ActorStore {
    store: Arc<dyn StateStore>,
    ttl: Duration,
}

/// An unchanged memory is written again after this long, so that an active actor is not
/// forgotten.
const SAVE_AGAIN_AFTER: Duration = Duration::from_secs(3600);
/// The store is asked about one actor of one decoy at most this often.
const RECALL_AFTER: Duration = Duration::from_secs(30);
/// Longest wait for one operation of the store, and for a decision that waits for a read.
const STORE_TIMEOUT: Duration = Duration::from_secs(2);
/// After a read that failed or was not answered in time, the store is not read for this long:
/// no decision waits for it meanwhile.
const STORE_RETRY_AFTER: Duration = Duration::from_secs(10);
/// Most reads of the store in flight; beyond it an actor is not read, and its connection is
/// not qualified by what the store holds.
const MAX_READS: usize = 256;
/// Most writes to the store in flight; beyond it a memory is written at the actor's next fact.
const MAX_WRITES: u32 = 64;
/// Longest a node that stops waits for the writes in flight.
const WRITE_FLUSH: Duration = Duration::from_secs(5);
/// How long the start of the node, and so every decoy, waits for the first twins.
const FIRST_ROUND: Duration = Duration::from_secs(5);
/// How long the end of the node waits for its twins to be destroyed.
const DESTROY_GRACE: Duration = Duration::from_secs(15);
/// Writes of one memory tried against concurrent ones.
const SAVE_ATTEMPTS: usize = 4;

/// The state-store key of what `actor` showed on `decoy`.
fn actor_key_of(decoy: &str, actor: &str) -> StateKey {
    StateKey {
        decoy: decoy.to_owned(),
        profile: String::new(),
        scope: ScopeKey::Actor(actor.to_owned()),
        name: "farm/twin-first".to_owned(),
    }
}

/// Merges `why` into what the store holds for `key`; whether the store has it.
async fn save_actor(
    store: &dyn StateStore,
    key: &StateKey,
    why: &QualifiedActor,
    ttl: Duration,
) -> bool {
    for _ in 0..SAVE_ATTEMPTS {
        let current = match tokio::time::timeout(STORE_TIMEOUT, store.get(key)).await {
            Ok(Ok(current)) => current,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "twin-first memory not saved");
                return false;
            }
            Err(_) => {
                tracing::warn!("twin-first memory not saved: the state store does not answer");
                return false;
            }
        };
        let mut next: QualifiedActor = current
            .clone()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        next.merge(why.clone());
        let Ok(value) = serde_json::to_value(&next) else {
            return false;
        };
        let swap = store.compare_and_swap(key, current.as_ref(), value, Some(ttl));
        match tokio::time::timeout(STORE_TIMEOUT, swap).await {
            Ok(Ok(true)) => return true,
            Ok(Ok(false)) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "twin-first memory not saved");
                return false;
            }
            Err(_) => {
                tracing::warn!("twin-first memory not saved: the state store does not answer");
                return false;
            }
        }
    }
    tracing::warn!("twin-first memory not saved: concurrent changes");
    false
}

/// What the node remembers of actors: in this process and, once a store is set, there too.
struct ActorMemory {
    env: Arc<dyn Env>,
    qualified: Mutex<QualifiedActors>,
    /// Where `qualified` is kept across restarts.
    kept: OnceLock<ActorStore>,
    reads: Mutex<Reads>,
    /// One permit per write in flight.
    writes: Arc<Semaphore>,
}

/// Reads of the store, running and done.
#[derive(Default)]
struct Reads {
    by_actor: HashMap<(String, String), Read>,
    in_flight: usize,
    /// Until when the store is left alone after a failed read (monotonic).
    left_alone_until: Option<Duration>,
}

struct Read {
    /// `true` once the store has answered, failed or been given up on.
    done: watch::Receiver<bool>,
    /// When the store may be asked about this actor again, once `done`.
    again_at: Duration,
}

impl ActorMemory {
    fn new(env: Arc<dyn Env>) -> Self {
        Self {
            env,
            qualified: Mutex::new(QualifiedActors::default()),
            kept: OnceLock::new(),
            reads: Mutex::new(Reads::default()),
            writes: Arc::new(Semaphore::new(MAX_WRITES as usize)),
        }
    }

    /// Starts reading what the store holds of `actor` on `decoy` into memory, when that is
    /// due, and returns what tells when it is in. Never waits.
    fn start_read(self: &Arc<Self>, decoy: &str, actor: &str) -> Option<watch::Receiver<bool>> {
        let kept = self.kept.get()?;
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let id = (decoy.to_owned(), actor.to_owned());
        let now = self.env.monotonic();
        let (answered, done) = watch::channel(false);
        {
            let mut reads = self.reads.lock();
            // One read at a time for an actor: whoever asks meanwhile waits for it.
            if let Some(read) = reads.by_actor.get(&id)
                && (!*read.done.borrow() || now < read.again_at)
            {
                return Some(read.done.clone());
            }
            if reads.left_alone_until.is_some_and(|until| now < until)
                || reads.in_flight >= MAX_READS
            {
                return None;
            }
            if reads.by_actor.len() >= MAX_QUALIFIED_ACTORS {
                reads.by_actor.clear();
            }
            reads.in_flight = reads.in_flight.saturating_add(1);
            let read = Read {
                done: done.clone(),
                again_at: now.saturating_add(RECALL_AFTER),
            };
            reads.by_actor.insert(id.clone(), read);
        }
        let memory = self.clone();
        let store = kept.store.clone();
        runtime.spawn(async move {
            let key = actor_key_of(&id.0, &id.1);
            let failure = match tokio::time::timeout(STORE_TIMEOUT, store.get(&key)).await {
                Ok(Ok(value)) => {
                    if let Some(known) = value.and_then(|v| serde_json::from_value(v).ok()) {
                        memory.recalled(&id, known);
                    }
                    None
                }
                Ok(Err(e)) => Some(e.to_string()),
                Err(_) => Some("the state store does not answer".to_owned()),
            };
            memory.read_done(&id, failure);
            let _ = answered.send(true);
        });
        Some(done)
    }

    fn read_done(&self, id: &(String, String), failure: Option<String>) {
        let now = self.env.monotonic();
        let mut reads = self.reads.lock();
        reads.in_flight = reads.in_flight.saturating_sub(1);
        let Some(why) = failure else {
            return;
        };
        let said = reads.left_alone_until.is_some_and(|until| now < until);
        let until = now.saturating_add(STORE_RETRY_AFTER);
        reads.left_alone_until = Some(until);
        if let Some(read) = reads.by_actor.get_mut(id) {
            read.again_at = until;
        }
        drop(reads);
        if !said {
            tracing::warn!(error = %why, "twin-first memory not read; the store is left alone for a while");
        }
    }

    /// Merges what the store holds into memory; what this process saw since stays.
    fn recalled(&self, id: &(String, String), mut known: QualifiedActor) {
        let now = self.env.monotonic();
        let mut q = self.qualified.lock();
        if let Some(here) = q.map.get_mut(id) {
            known.merge(here.actor.clone());
            here.actor = known;
        } else {
            q.insert(id.clone(), known, Some(now));
        }
    }

    /// Merges `why` into the memory in this process; whether it is to be written to the store:
    /// a fact changed, the store does not have it, or it is old.
    fn remember(&self, id: &(String, String), why: QualifiedActor) -> bool {
        let now = self.env.monotonic();
        let mut q = self.qualified.lock();
        let order = q.next;
        if let Some(here) = q.map.get_mut(id) {
            let before = here.actor.facts();
            here.actor.merge(why);
            here.order = order;
            let save = here.actor.facts() != before
                || here
                    .saved
                    .is_none_or(|at| now.saturating_sub(at) >= SAVE_AGAIN_AFTER);
            q.next = order.wrapping_add(1);
            return save;
        }
        q.insert(id.clone(), why, None);
        true
    }

    /// Writes what is remembered of `id` to the store, in a task of its own.
    fn write(self: &Arc<Self>, id: (String, String)) {
        let Some(kept) = self.kept.get() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Too many in flight: the actor's next fact writes it.
        let Ok(permit) = self.writes.clone().try_acquire_owned() else {
            return;
        };
        let mut why = {
            let mut q = self.qualified.lock();
            let Some(here) = q.map.get_mut(&id) else {
                return;
            };
            if here.writing {
                return;
            }
            here.writing = true;
            here.actor.clone()
        };
        let memory = self.clone();
        let (store, ttl) = (kept.store.clone(), kept.ttl);
        runtime.spawn(async move {
            let key = actor_key_of(&id.0, &id.1);
            loop {
                let saved = save_actor(store.as_ref(), &key, &why, ttl).await;
                let now = memory.env.monotonic();
                let mut q = memory.qualified.lock();
                let Some(here) = q.map.get_mut(&id) else {
                    break;
                };
                // What changed while it was written goes too.
                if saved && here.actor.facts() != why.facts() {
                    why = here.actor.clone();
                    continue;
                }
                here.writing = false;
                here.saved = saved.then_some(now);
                break;
            }
            drop(permit);
        });
    }

    /// Waits, for at most [`WRITE_FLUSH`], until no write is in flight.
    async fn flush(&self) {
        let all = self.writes.acquire_many(MAX_WRITES);
        if tokio::time::timeout(WRITE_FLUSH, all).await.is_err() {
            tracing::warn!("twin-first memory: writes to the state store were still running");
        }
    }
}

/// Seconds within which a later meeting with the emulator is not written to the store again.
const MET_EMULATOR_STEP: u64 = 300;

/// What is remembered of an actor on a decoy: why it qualifies for a twin on its next
/// connection, and which machine it has met.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct QualifiedActor {
    /// The actor logged in with a honey credential.
    pub honey_credential_used: bool,
    /// What the engine could not answer, or what was seen (for the decision record and
    /// events).
    pub reason: String,
    /// Furthest exploit stage its sessions reached (a command in a shell, CLI or webshell is
    /// post-exploitation activity).
    pub exploit_stage: ExploitStage,
    /// The decoy gave the actor's SSH session a twin (`twin_shell`): it has seen that
    /// machine, and must not meet another one unnoticed.
    pub had_twin: bool,
    /// When the emulator last answered the actor's SSH session on a decoy with a twin
    /// (`twin_shell`), in seconds since the Unix epoch; zero: never.
    pub met_emulator_at: u64,
}

impl QualifiedActor {
    fn merge(&mut self, other: QualifiedActor) {
        self.honey_credential_used |= other.honey_credential_used;
        self.had_twin |= other.had_twin;
        self.met_emulator_at = self.met_emulator_at.max(other.met_emulator_at);
        self.exploit_stage = self.exploit_stage.max(other.exploit_stage);
        if !other.reason.is_empty() {
            self.reason = other.reason;
        }
    }

    fn worth_keeping(&self) -> bool {
        self.honey_credential_used
            || self.had_twin
            || self.met_emulator_at != 0
            || self.exploit_stage > ExploitStage::None
    }

    /// What qualifies (the reason only says why).
    fn facts(&self) -> (bool, bool, u64, ExploitStage) {
        (
            self.honey_credential_used,
            self.had_twin,
            // Written again no more often than this for an actor who keeps coming.
            self.met_emulator_at / MET_EMULATOR_STEP,
            self.exploit_stage,
        )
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
        let Some(actor) = event_actor(event) else {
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
        // Nothing here waits: an event must reach the bus whatever the state store does.
        // What the store holds of this actor is read by a task of its own, started now so
        // that it is in when a twin decision waits for it (`TwinManager::recall_actor`).
        let decoy = event.rshoney.decoy.as_ref().and_then(|d| d.id.as_deref());
        if let (Some(decoy), Some(actor)) = (decoy, event_actor(event)) {
            drop(self.twins.start_recall(decoy, actor));
        }
        self.observe(event);
        self.inner.publish(event)
    }
}

/// The actor key an event names.
fn event_actor(event: &rsh_core::event::Event) -> Option<&str> {
    event
        .rshoney
        .actor
        .as_ref()
        .and_then(|a| a.extra.get("key"))
        .and_then(serde_json::Value::as_str)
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
        let driver = match driver {
            Some(d) => d,
            None => configured_driver(&cfg.driver).map_err(FarmError::Twin)?,
        };
        let mut probes: Vec<Arc<dyn ContainmentProbe>> = vec![
            Arc::new(GateProbe(gate.clone())),
            Arc::new(RecorderProbe::new(recorder_sink, gate.clone())),
        ];
        probes.extend(extra_probes);
        let mut fakenet_handle = None;
        let directory = Arc::new(TwinDirectory::default());
        let mut fetch = None;
        let outbound = Outbound::new(env.clone());
        if let Some(f) = fakenet {
            outbound.set_sinks(f.config.dns.sink.clone());
            let handle = rsh_fakenet::FakeNet::start(
                f.config.clone(),
                rsh_fakenet::FakeNetDeps {
                    sessions: directory.clone(),
                    observer: outbound.clone(),
                    artifacts: outbound.clone(),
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
                    outbound: outbound.clone(),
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
        let causes = Arc::new(Causes::default());
        let observer = Arc::new(Noting {
            causes: causes.clone(),
            then: outbound.clone(),
        });
        let pool = TwinPool::new(cfg.pool.clone(), driver, env.clone(), observer, probes)
            .map_err(|e| FarmError::Twin(e.to_string()))?;
        let pool = Arc::new(pool);
        let cancel = CancellationToken::new();
        let watchlist = cfg.watchlist.iter().cloned().collect();
        let agent_answers = match &cfg.driver {
            TwinDriverConfig::Agent { config } => {
                Some(ask_agent(config, cfg.maintain_interval_ms, cancel.clone()).await?)
            }
            _ => None,
        };
        let me = Arc::new(Self {
            pool: pool.clone(),
            gate: gate.clone(),
            cfg,
            watchlist,
            active: Mutex::new(HashMap::new()),
            fakenet: tokio::sync::Mutex::new(fakenet_handle),
            cancel: cancel.clone(),
            memory: Arc::new(ActorMemory::new(env.clone())),
            env,
            sizing: Mutex::new(BTreeMap::new()),
            refused: Mutex::new(BTreeMap::new()),
            agent_answers,
            twin_decoys: parking_lot::RwLock::new(HashSet::new()),
            in_use: Mutex::new(HashMap::new()),
            directory,
            outbound,
            fetch,
            fetch_state: Mutex::new(FetchState::default()),
            killed: Mutex::new(KilledSessions::default()),
            keeper: Keeper::default(),
            causes,
            draining: AtomicBool::new(false),
        });
        // The first maintenance round is waited for, so that a node usually starts with twins
        // ready, but not for long: a machine takes its time to boot, and no decoy is served
        // meanwhile.
        let interval = Duration::from_millis(me.cfg.maintain_interval_ms);
        let p = pool.clone();
        let c = cancel.clone();
        let (first, done) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            p.maintain().await;
            let _ = first.send(());
            p.run(interval, c).await;
        });
        if tokio::time::timeout(FIRST_ROUND, done).await.is_err() {
            tracing::info!("no twin is ready yet: the decoys start without");
        }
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

    /// Whether the twin agent answered when last asked, at most
    /// `maintain_interval_ms` and one timeout ago. `None` without `driver: agent`.
    pub fn agent_answers(&self) -> Option<bool> {
        self.agent_answers
            .as_ref()
            .map(|a| a.load(Ordering::Relaxed))
    }

    /// The gate.
    pub fn gate(&self) -> &Arc<TwinGate> {
        &self.gate
    }

    /// The pool.
    pub fn pool(&self) -> &Arc<TwinPool> {
        &self.pool
    }

    /// The record of what the twins do on the network.
    pub fn outbound(&self) -> &Arc<Outbound> {
        &self.outbound
    }

    /// The addresses the fake internet listens on, while it runs.
    pub async fn fakenet_addrs(&self) -> Option<rsh_fakenet::BoundAddrs> {
        self.fakenet
            .lock()
            .await
            .as_ref()
            .map(|f| f.bound().clone())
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
        self.kill_kept(session);
        let pool = self.pool.clone();
        let session = session.to_owned();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                pool.revoke_session(&session).await;
            });
        }
    }

    /// Whether a kill switch stopped `session`.
    fn session_killed(&self, session: &str) -> bool {
        self.killed.lock().set.contains(session)
    }

    /// The node cancels the sessions that did not end by themselves before it stops.
    pub(crate) fn node_stopping(&self) {
        self.draining.store(true, Ordering::Release);
    }

    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    fn stopping(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    /// Why session `session` was cancelled, when a kill switch or the node's stop did it.
    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    pub(crate) async fn why_stopped(&self, session: &str) -> Option<&'static str> {
        for _ in 0..CAUSE_ROUNDS {
            if self.stopping() {
                return Some("node shutdown");
            }
            // A switch cancels a session just before it says so here.
            if self.session_killed(session) {
                return Some("kill switch");
            }
            tokio::time::sleep(CAUSE_WAIT).await;
        }
        None
    }

    /// Why twin `twin`, whose lease is revoked, was taken back from `session`: the farm's
    /// own words, nothing of the guest's.
    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    pub(crate) async fn why_taken(&self, twin: &str, session: &str) -> &'static str {
        for _ in 0..CAUSE_ROUNDS {
            if let Some(cause) = self.cause_of(twin, session) {
                return cause;
            }
            tokio::time::sleep(CAUSE_WAIT).await;
        }
        "no cause reported"
    }

    #[cfg_attr(not(feature = "svc-shell"), allow(dead_code))]
    fn cause_of(&self, twin: &str, session: &str) -> Option<&'static str> {
        if self.stopping() {
            return Some("node shutdown");
        }
        if self.session_killed(session) {
            return Some("kill switch");
        }
        match self.causes.of(twin) {
            // What froze the pool says more than that it froze.
            said @ (None | Some("freeze")) => self
                .gate
                .cause()
                .or(said)
                .or_else(|| self.causes.frozen().then_some("freeze")),
            said => said,
        }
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
    ///   network): refused (and the decoy is refused at build).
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
            return (
                Err(format!(
                    "controlled_callback to {} is not provided: the farm opens no path out of a \
                     twin network",
                    cb.destination
                )),
                notes,
            );
        }
        (Ok(()), notes)
    }

    /// The desired pools refused at present, and why.
    pub fn refused_pools(&self) -> BTreeMap<String, String> {
        self.refused.lock().clone()
    }

    fn note_refused(&self, refused: BTreeMap<String, String>) {
        let mut current = self.refused.lock();
        for (pool, why) in &refused {
            if current.get(pool) != Some(why) {
                tracing::error!(
                    %pool,
                    reason = %why,
                    "desired twin pool refused: it gives no twin on this node"
                );
            }
        }
        for pool in current.keys().filter(|p| !refused.contains_key(*p)) {
            tracing::info!(%pool, "desired twin pool no longer refused");
        }
        *current = refused;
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
        let mut refused: BTreeMap<String, String> = BTreeMap::new();
        let mut refused_kinds: BTreeSet<TwinKind> = BTreeSet::new();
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
            let conflicts = pool_conflicts(&self.cfg, spec, k);
            if !conflicts.is_empty() {
                notes.extend(
                    conflicts
                        .iter()
                        .map(|c| format!("twin pool {} refused: {c}", spec.name)),
                );
                refused.insert(spec.name.clone(), conflicts.join("; "));
                refused_kinds.insert(kind);
                continue;
            }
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
        // No warm twin of a kind every pool of which is refused.
        for kind in refused_kinds {
            warm.entry(kind).or_insert(0);
        }
        *self.sizing.lock() = sizing;
        self.note_refused(refused);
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
            let mut q = self.memory.qualified.lock();
            q.map.retain(|(d, _), _| with_twin.contains(d));
            drop(q);
            let refused = self.refused.lock().clone();
            self.end_kept("withdrawn by the desired state", |decoy, pool| {
                !with_twin.contains(decoy) || refused.contains_key(pool)
            });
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

    /// Keeps the memory of qualified actors in `store` as well, for
    /// `twins.actor_memory_secs` after its last change: it then survives a restart (with a
    /// state store that does, `state.kind: bus_kv`) and is shared by the nodes of the store.
    pub fn remember_actors_in(&self, store: Arc<dyn StateStore>) {
        let ttl = Duration::from_secs(self.cfg.actor_memory_secs);
        let _ = self.memory.kept.set(ActorStore { store, ttl });
    }

    /// Whether the memory of qualified actors is kept in a state store.
    pub fn keeps_actors(&self) -> bool {
        self.memory.kept.get().is_some()
    }

    /// Starts reading what the state store holds of `actor` on `decoy` into memory, without
    /// waiting for it; returns what tells when it is in.
    fn start_recall(&self, decoy: &str, actor: &str) -> Option<watch::Receiver<bool>> {
        if !self.twin_decoys.read().contains(decoy) {
            return None;
        }
        self.memory.start_read(decoy, actor)
    }

    /// Waits until what the state store holds of `actor` on `decoy` is in memory, before a
    /// decision that depends on it. Bounded in time: a store that fails or does not answer
    /// leaves the memory as it is, and is left alone for a while.
    pub async fn recall_actor(&self, decoy: &str, actor: &str) {
        if let Some(mut done) = self.start_recall(decoy, actor) {
            let _ = tokio::time::timeout(STORE_TIMEOUT, done.wait_for(|done| *done)).await;
        }
    }

    /// Remembers that `actor` qualifies for a twin of `decoy` on its next connection
    /// (bounded in memory: the oldest actor is forgotten beyond [`MAX_QUALIFIED_ACTORS`]; the
    /// state store keeps it for its time). The stream hand-over (`twins.stream`) adds these
    /// facts to the session's qualification.
    pub fn qualify_actor(&self, decoy: &str, actor: &str, why: QualifiedActor) {
        let id = (decoy.to_owned(), actor.to_owned());
        if self.memory.remember(&id, why) {
            self.memory.write(id);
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

    /// What [`Self::qualify_actor`] remembered of `actor` on `decoy`, in this process (see
    /// [`Self::recall_actor`]).
    pub fn qualified_actor(&self, decoy: &str, actor: &str) -> Option<QualifiedActor> {
        self.memory
            .qualified
            .lock()
            .map
            .get(&(decoy.to_owned(), actor.to_owned()))
            .map(|r| r.actor.clone())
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
        tokio::spawn(async move {
            manager
                .acquire_inner(&dt, &facts, requester.as_ref(), None)
                .await
        })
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

    /// What stops every hand-over of `dt` now.
    fn may_serve(&self, dt: &DecoyTwin) -> Result<(), Refusal> {
        if !self.gate.is_open() {
            return Err(Refusal::GateClosed(
                self.gate.reason().unwrap_or_else(|| "closed".into()),
            ));
        }
        if let Err(e) = &dt.egress {
            return Err(Refusal::Egress(e.clone()));
        }
        if let Some(why) = self.refused.lock().get(&dt.pool) {
            return Err(Refusal::PoolRefused(why.clone()));
        }
        Ok(())
    }

    /// Acquires a twin for the connection of `facts`, whose lease is pinned to `pinned` when
    /// the twin is kept for its actor. Where there is no place, a kept twin without a
    /// connection is given up for it.
    async fn acquire_inner(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: Option<&Requester>,
        pinned: Option<&str>,
    ) -> Result<TwinSlot, Refusal> {
        let actor = requester.and_then(|r| r.actor.as_deref());
        // A place freed may be taken by another meanwhile: one more try, then no.
        for _ in 0..2 {
            match self.acquire_once(dt, facts, requester, pinned).await {
                Err((refusal, Some(short))) => {
                    if !self.give_up_idle(&short, actor).await {
                        return Err(refusal);
                    }
                }
                other => return other.map_err(|(refusal, _)| refusal),
            }
        }
        self.acquire_once(dt, facts, requester, pinned)
            .await
            .map_err(|(refusal, _)| refusal)
    }

    async fn acquire_once(
        self: &Arc<Self>,
        dt: &DecoyTwin,
        facts: &SessionFacts,
        requester: Option<&Requester>,
        pinned: Option<&str>,
    ) -> Result<TwinSlot, (Refusal, Option<Shortage>)> {
        self.may_serve(dt).map_err(|r| (r, None))?;
        // A kept twin is not one connection's: who holds it answers for kills.
        let killed = |me: &Self| pinned.is_none() && me.session_killed(&facts.session_id);
        if killed(self) {
            return Err((Refusal::Killed, None));
        }
        let mut pooled = facts.clone();
        if let Some(pinned) = pinned {
            pooled.session_id = pinned.to_owned();
        }
        let sizing = self.pool_sizing(&dt.pool);
        {
            let mut u = self.in_use.lock();
            let n = u.entry(dt.pool.clone()).or_insert(0);
            if sizing.as_ref().is_some_and(|s| *n >= s.max_size) {
                return Err((
                    Refusal::PoolSize(dt.pool.clone()),
                    Some(Shortage::Pool(dt.pool.clone())),
                ));
            }
            *n += 1;
        }
        {
            let mut a = self.active.lock();
            let n = a.entry(dt.decoy_id.clone()).or_insert(0);
            if *n >= dt.max_concurrent {
                drop(a);
                self.release_pool(&dt.pool);
                return Err((
                    Refusal::DecoyCap,
                    Some(Shortage::Decoy(dt.decoy_id.clone())),
                ));
            }
            *n += 1;
        }
        let leased = match requester {
            Some(r) => {
                self.pool
                    .qualify_and_acquire_for(&dt.policy, &pooled, &dt.kind, r)
                    .await
            }
            None => {
                self.pool
                    .qualify_and_acquire(&dt.policy, &pooled, &dt.kind)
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
                        let session = pooled.session_id.clone();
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
        let stopped = !self.gate.is_open() || killed(self);
        if stopped && let Ok((lease, _)) = &leased {
            tracing::warn!(twin = %lease.twin_id(), "twin discarded: stopped during acquisition");
            self.pool
                .end_session(&pooled.session_id, DestroyReason::Revoked)
                .await;
            {
                let mut a = self.active.lock();
                if let Some(n) = a.get_mut(&dt.decoy_id) {
                    *n = n.saturating_sub(1);
                }
            }
            self.release_pool(&dt.pool);
            let refusal = if killed(self) {
                Refusal::Killed
            } else {
                Refusal::GateClosed(self.gate.reason().unwrap_or_else(|| "closed".into()))
            };
            return Err((refusal, None));
        }
        match leased {
            Ok((lease, identity)) => {
                // The desired pool's session limit, when it is shorter than the kind's.
                if let Some(limit) = sizing.and_then(|s| s.max_session) {
                    let pool = self.pool.clone();
                    let revoked = lease.revoked();
                    let session = pooled.session_id.clone();
                    let (causes, twin) = (self.causes.clone(), lease.twin_id().to_string());
                    tokio::spawn(async move {
                        tokio::select! {
                            () = tokio::time::sleep(limit) => {
                                causes.note(&twin, "time limit");
                                pool.end_session(&session, DestroyReason::SessionTimeLimit).await;
                            }
                            () = revoked.cancelled() => {}
                        }
                    });
                }
                let mut addresses: Vec<IpAddr> = Vec::new();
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
                // A driver that names the sources of one twin names all of them: the kind's
                // address is the one every twin of the kind has inside (Firecracker's
                // slots), and would tie the traffic of one to the session of another.
                // Docker's gateway sources come on top of the twin's own address.
                let kind_address = self
                    .kind_network(&dt.kind)
                    .and_then(|n| n.twin_address)
                    .map(IpAddr::V4);
                let docker = matches!(self.cfg.driver, TwinDriverConfig::Docker { .. });
                if let Some(ip) = kind_address
                    && (docker || addresses.is_empty())
                    && !addresses.contains(&ip)
                {
                    addresses.insert(0, ip);
                }
                let twin = lease.twin_id().to_string();
                let tag = SessionTag {
                    decoy_id: dt.decoy_id.clone(),
                    session_id: facts.session_id.clone(),
                    twin_id: Some(twin.clone()),
                };
                for ip in &addresses {
                    self.directory.add(*ip, tag.clone());
                }
                self.directory.add_twin(&gateway_tag, tag);
                // The entries go with the lease, not with the slot, which may be dropped
                // later: another twin may have the address by then.
                {
                    let revoked = lease.revoked();
                    let directory = self.directory.clone();
                    let (addresses, gateway) = (addresses.clone(), gateway_tag.clone());
                    tokio::spawn(async move {
                        revoked.cancelled().await;
                        directory.forget(&addresses, &gateway, &twin);
                    });
                }
                let fetch = self.fetch_session_started(&dt.decoy_id, &facts.session_id);
                let slot = TwinSlot {
                    manager: self.clone(),
                    decoy: dt.decoy_id.clone(),
                    pool: dt.pool.clone(),
                    session: pooled.session_id,
                    addresses,
                    gateway_tag,
                    holding: Mutex::new(Holding {
                        tagged: facts.session_id.clone(),
                        fetching: fetch
                            .then(|| facts.session_id.clone())
                            .into_iter()
                            .collect(),
                        attached: Vec::new(),
                    }),
                    lease,
                };
                // Named from the start; who keeps a shared twin then says who else holds it.
                slot.held_by(&[&facts.session_id], Some(&facts.session_id));
                Ok(slot)
            }
            Err(e) => {
                {
                    let mut a = self.active.lock();
                    if let Some(n) = a.get_mut(&dt.decoy_id) {
                        *n = n.saturating_sub(1);
                    }
                }
                self.release_pool(&dt.pool);
                let short = matches!(e, TwinError::NoCapacity { .. })
                    .then(|| Shortage::Kind(dt.kind.clone()));
                Err((Refusal::Pool(e.to_string()), short))
            }
        }
    }

    /// With a Docker gateway, a twin's traffic is attributed only by its gateway's name, and
    /// with Firecracker only by its slot's address (inside, every twin of a kind has the same
    /// one): a twin whose network identity does not give it is refused (fail closed).
    fn identity_check(
        &self,
        identity: Option<TwinNetworkIdentity>,
    ) -> Result<Option<TwinNetworkIdentity>, String> {
        match (&self.cfg.driver, identity) {
            (TwinDriverConfig::Docker { config }, identity) if config.gateway.is_some() => {
                match identity {
                    Some(id) if id.gateway_tag.as_deref().is_some_and(|t| !t.is_empty()) => {
                        Ok(Some(id))
                    }
                    _ => Err(
                        "the twin's gateway is unknown to the driver; its traffic could not be \
                         attributed"
                            .into(),
                    ),
                }
            }
            (driver, identity) if in_slots(driver) => match identity {
                Some(id) if !id.source_addresses.is_empty() => Ok(Some(id)),
                _ => Err(
                    "the twin's slot is unknown to the driver; its traffic could not be \
                     attributed"
                        .into(),
                ),
            },
            (_, identity) => Ok(identity),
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

    /// Stops maintenance, destroys every twin, also those a freeze had paused, stops the fake
    /// internet and lets the twin-first memory reach the state store.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        self.forget_kept();
        if tokio::time::timeout(DESTROY_GRACE, self.pool.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("twins are left to the sweep of the next start");
        }
        if let Some(f) = self.fakenet.lock().await.take() {
            f.shutdown().await;
        }
        // Once the fake internet has said all it will: what it saw is written.
        self.outbound.shutdown().await;
        self.memory.flush().await;
    }
}

#[cfg(test)]
mod tests {
    use rsh_base::TestEnv;
    use rsh_core::Timestamp;
    use rsh_core::event::{ActorBlock, AnomalyDetail, Event, Payload};
    use rsh_core::ports::EventSink;
    use rsh_core::ports::memory::MemoryEventSink;
    use rsh_profile::StateError;
    use rsh_recorder::MemorySink;

    use super::*;
    use crate::config::SafetySection;
    use crate::safety::Safety;

    /// An address that another twin has by now is not taken from it.
    #[test]
    fn a_twin_takes_out_its_own_entries_only() {
        let directory = TwinDirectory::default();
        let ip = IpAddr::from([10, 0, 0, 9]);
        let tag = |twin: &str, session: &str| SessionTag {
            decoy_id: "d1".into(),
            session_id: session.into(),
            twin_id: Some(twin.into()),
        };
        directory.add(ip, tag("twn-old", "s1"));
        directory.add(ip, tag("twn-new", "s2"));
        directory.add_twin("gw", tag("twn-new", "s2"));
        directory.forget(&[ip], "gw", "twn-old");
        let session = |ip, gateway| {
            directory
                .lookup_via(ip, gateway)
                .map(|t: SessionTag| t.session_id)
        };
        assert_eq!(session(ip, None).as_deref(), Some("s2"));
        assert_eq!(session(ip, Some("gw")).as_deref(), Some("s2"));
        directory.forget(&[ip], "gw", "twn-new");
        assert_eq!(session(ip, None), None);
        assert_eq!(session(ip, Some("gw")), None);
    }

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

    /// A twin taken back with nothing said of it, and one the pool found unhealthy.
    #[tokio::test]
    async fn why_a_twin_was_taken_back_is_said_only_when_known() {
        let env = Arc::new(TestEnv::default());
        let store = Arc::new(rsh_profile::MemoryStateStore::new(env.clone(), 100));
        let twins = memory_manager(env.clone(), store).await;
        let id = rsh_twin::TwinId::generate(env.as_ref());
        let name = id.to_string();
        let said = twins.why_taken(&name, "s1").await;
        assert_eq!(said, "no cause reported");
        twins
            .causes
            .pool_event(&rsh_twin::TwinEvent::HealthFailure {
                subject: rsh_twin::events::HealthSubject::Twin {
                    twin_id: id,
                    kind: rsh_twin::TwinKind::new("debian").unwrap_or_else(|e| panic!("{e}")),
                },
                detail: "no answer".into(),
            });
        assert_eq!(twins.why_taken(&name, "s1").await, "VM gone");
        twins.shutdown().await;
    }

    /// A node's manager over `store`, with the decoy `d1` taking twins.
    async fn memory_manager(env: Arc<TestEnv>, store: Arc<dyn StateStore>) -> Arc<TwinManager> {
        let cfg: TwinsSection = serde_json::from_value(serde_json::json!({
            "driver": { "kind": "memory", "targets": {} },
            "actor_memory_secs": 1000,
            "pool": {
                "kinds": [], "max_total_twins": 1, "probe_max_age_ms": 30_000,
                "probe_timeout_ms": 1_000, "allow_without_probes": false,
                "destroy_attempts": 1,
            },
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let twins = TwinManager::start(
            cfg,
            None,
            env,
            TwinGate::new(),
            Arc::new(MemorySink::new()),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        twins.remember_actors_in(store);
        twins.twin_decoys.write().insert("d1".into());
        twins
    }

    /// The memory store, which answers only while it is open and refuses writes when told.
    struct Gated {
        inner: rsh_profile::MemoryStateStore,
        open: watch::Sender<bool>,
        refuses_writes: AtomicBool,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl Gated {
        fn new(env: Arc<TestEnv>, open: bool) -> Arc<Self> {
            Arc::new(Self {
                inner: rsh_profile::MemoryStateStore::new(env, 100),
                open: watch::channel(open).0,
                refuses_writes: AtomicBool::new(false),
                reads: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        async fn answering(&self) {
            let mut open = self.open.subscribe();
            let _ = open.wait_for(|o| *o).await;
        }

        fn set_open(&self, open: bool) {
            self.open.send_replace(open);
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        async fn stored(&self, actor: &str) -> Option<QualifiedActor> {
            self.inner
                .get(&actor_key_of("d1", actor))
                .await
                .unwrap_or_else(|e| panic!("{e}"))
                .and_then(|v| serde_json::from_value(v).ok())
        }
    }

    impl StateStore for Gated {
        fn get<'a>(
            &'a self,
            key: &'a StateKey,
        ) -> BoxFuture<'a, Result<Option<serde_json::Value>, StateError>> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.answering().await;
                self.inner.get(key).await
            })
        }

        fn put<'a>(
            &'a self,
            key: &'a StateKey,
            value: serde_json::Value,
            ttl: Option<Duration>,
        ) -> BoxFuture<'a, Result<(), StateError>> {
            self.inner.put(key, value, ttl)
        }

        fn put_if_absent<'a>(
            &'a self,
            key: &'a StateKey,
            value: serde_json::Value,
            ttl: Option<Duration>,
        ) -> BoxFuture<'a, Result<serde_json::Value, StateError>> {
            self.inner.put_if_absent(key, value, ttl)
        }

        fn increment<'a>(
            &'a self,
            key: &'a StateKey,
            delta: i64,
            ttl: Option<Duration>,
        ) -> BoxFuture<'a, Result<i64, StateError>> {
            self.inner.increment(key, delta, ttl)
        }

        fn compare_and_swap<'a>(
            &'a self,
            key: &'a StateKey,
            expected: Option<&'a serde_json::Value>,
            value: serde_json::Value,
            ttl: Option<Duration>,
        ) -> BoxFuture<'a, Result<bool, StateError>> {
            Box::pin(async move {
                self.answering().await;
                if self.refuses_writes.load(Ordering::SeqCst) {
                    return Err(StateError::Unavailable("refused".into()));
                }
                self.inner.compare_and_swap(key, expected, value, ttl).await
            })
        }
    }

    fn login() -> QualifiedActor {
        QualifiedActor {
            honey_credential_used: true,
            reason: "honey credential accepted".into(),
            ..QualifiedActor::default()
        }
    }

    fn command() -> QualifiedActor {
        QualifiedActor {
            exploit_stage: ExploitStage::PostExploitation,
            reason: "command executed".into(),
            ..QualifiedActor::default()
        }
    }

    /// Lets every task that can run do so; no time passes.
    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    fn event_of(env: &TestEnv, decoy: &str, actor: &str) -> Event {
        let mut e = Event::from_payload(
            Timestamp::now(env),
            Payload::Anomaly(AnomalyDetail::default()),
        );
        e.decoy_mut().id = Some(decoy.into());
        let mut block = ActorBlock::default();
        block.extra.insert("key".into(), actor.into());
        e.rshoney.actor = Some(block);
        e
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_that_does_not_answer_holds_up_no_event_and_a_decision_once() {
        const A: &str = "198.51.100.7";
        const B: &str = "203.0.113.9";
        let slack = Duration::from_millis(10);
        let env = Arc::new(TestEnv::default());
        let store = Gated::new(env.clone(), false);
        let twins = memory_manager(env.clone(), store.clone()).await;
        let events = Arc::new(MemoryEventSink::new(100));
        let sink = ActorFactsSink::new(events.clone(), twins.clone());

        let began = tokio::time::Instant::now();
        for _ in 0..50 {
            sink.publish(&event_of(&env, "d1", A))
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        }
        assert!(began.elapsed() < slack, "{:?}", began.elapsed());
        assert_eq!(events.events().len(), 50);

        // A decision waits for the read, for its time and no longer.
        twins.recall_actor("d1", A).await;
        let waited = began.elapsed();
        assert!(
            waited >= STORE_TIMEOUT && waited < STORE_TIMEOUT + slack,
            "{waited:?}"
        );
        settle().await;
        assert_eq!(store.reads(), 1);
        // The store is left alone: nothing waits, for this actor or another.
        let began = tokio::time::Instant::now();
        twins.recall_actor("d1", A).await;
        twins.recall_actor("d1", B).await;
        assert!(began.elapsed() < slack, "{:?}", began.elapsed());
        assert_eq!(store.reads(), 1);
        // It is asked again later.
        env.advance(STORE_RETRY_AFTER);
        store.set_open(true);
        twins.recall_actor("d1", B).await;
        assert_eq!(store.reads(), 2);
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn whoever_asks_while_a_read_runs_waits_for_it() {
        const A: &str = "198.51.100.7";
        let env = Arc::new(TestEnv::default());
        let store = Gated::new(env.clone(), false);
        let value = serde_json::to_value(login()).unwrap_or_else(|e| panic!("{e}"));
        store
            .put(&actor_key_of("d1", A), value, None)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let twins = memory_manager(env, store.clone()).await;
        let ask = || {
            let twins = twins.clone();
            tokio::spawn(async move {
                twins.recall_actor("d1", A).await;
                twins.qualified_actor("d1", A)
            })
        };
        let (first, second) = (ask(), ask());
        settle().await;
        assert!(!first.is_finished() && !second.is_finished());
        store.set_open(true);
        for asked in [first, second] {
            let known = asked.await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(known, Some(login()));
        }
        assert_eq!(store.reads(), 1);
        twins.shutdown().await;
    }

    #[tokio::test]
    async fn what_the_store_did_not_take_is_written_again() {
        const A: &str = "198.51.100.7";
        const B: &str = "203.0.113.9";
        let env = Arc::new(TestEnv::default());
        let store = Gated::new(env.clone(), true);
        let twins = memory_manager(env, store.clone()).await;
        store.refuses_writes.store(true, Ordering::SeqCst);
        twins.note_actor("d1", A, login());
        settle().await;
        assert_eq!(store.stored(A).await, None);
        // The same fact again: the store does not have it, so it is written.
        store.refuses_writes.store(false, Ordering::SeqCst);
        twins.note_actor("d1", A, login());
        settle().await;
        assert_eq!(store.stored(A).await, Some(login()));
        // What changes while a write runs goes with it, and the stop waits for it.
        store.set_open(false);
        twins.note_actor("d1", B, login());
        settle().await;
        twins.note_actor("d1", B, command());
        let stop = tokio::spawn({
            let twins = twins.clone();
            async move { twins.shutdown().await }
        });
        settle().await;
        assert!(!stop.is_finished(), "a write is still running");
        store.set_open(true);
        stop.await.unwrap_or_else(|e| panic!("{e}"));
        let kept = store
            .stored(B)
            .await
            .unwrap_or_else(|| panic!("not stored"));
        assert!(kept.honey_credential_used);
        assert_eq!(kept.exploit_stage, ExploitStage::PostExploitation);
    }

    #[tokio::test]
    async fn what_an_actor_showed_is_kept_in_the_state_store() {
        let env = Arc::new(TestEnv::default());
        let store: Arc<dyn StateStore> =
            Arc::new(rsh_profile::MemoryStateStore::new(env.clone(), 100));
        // A manager as a node starts it: a later one is the same node restarted.
        let start = async || memory_manager(env.clone(), store.clone()).await;
        let (login, command) = (login(), command());
        let stored = || async {
            store
                .get(&actor_key_of("d1", "198.51.100.7"))
                .await
                .unwrap_or_else(|e| panic!("{e}"))
                .and_then(|v| serde_json::from_value::<QualifiedActor>(v).ok())
        };
        let first = start().await;
        assert!(first.keeps_actors());
        first.note_actor("d1", "198.51.100.7", login.clone());
        for _ in 0..100 {
            if stored().await.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(stored().await, Some(login.clone()));
        first.note_actor("d1", "198.51.100.7", command);
        for _ in 0..100 {
            if stored()
                .await
                .is_some_and(|q| q.exploit_stage > ExploitStage::None)
            {
                break;
            }
            tokio::task::yield_now().await;
        }

        // A decoy that gave an actor a twin keeps that too, with nothing else known.
        let gave = QualifiedActor {
            had_twin: true,
            ..QualifiedActor::default()
        };
        first.qualify_actor("d1", "198.51.100.8", gave);
        for _ in 0..100 {
            let kept = store.get(&actor_key_of("d1", "198.51.100.8")).await;
            if kept.is_ok_and(|v| v.is_some()) {
                break;
            }
            tokio::task::yield_now().await;
        }

        // After the restart nothing is in memory until the store is asked.
        let second = start().await;
        second.recall_actor("d1", "198.51.100.8").await;
        assert!(
            second
                .qualified_actor("d1", "198.51.100.8")
                .is_some_and(|q| q.had_twin && !q.honey_credential_used)
        );
        assert_eq!(second.qualified_actor("d1", "198.51.100.7"), None);
        // A decoy without twin settings is not asked about.
        second.recall_actor("d2", "198.51.100.7").await;
        assert_eq!(second.qualified_actor("d2", "198.51.100.7"), None);
        second.recall_actor("d1", "198.51.100.7").await;
        let known = second
            .qualified_actor("d1", "198.51.100.7")
            .unwrap_or_else(|| panic!("not recalled"));
        assert!(known.honey_credential_used);
        assert_eq!(known.exploit_stage, ExploitStage::PostExploitation);
        let facts = second.first_byte_facts(
            "d1",
            Some("198.51.100.7"),
            "198.51.100.7".parse().unwrap_or_else(|e| panic!("{e}")),
            "s",
            None,
        );
        assert!(facts.honey_credential_used);
        // Forgotten after its time.
        env.advance(Duration::from_secs(1001));
        let third = start().await;
        third.recall_actor("d1", "198.51.100.7").await;
        assert_eq!(third.qualified_actor("d1", "198.51.100.7"), None);
    }

    /// The memory driver, naming source addresses for its twins as a driver of numbered
    /// network slots does.
    #[derive(Default)]
    struct Slotted {
        inner: rsh_twin::driver::memory::MemoryDriver,
        sources: Vec<IpAddr>,
    }

    impl rsh_twin::TwinDriver for Slotted {
        fn name(&self) -> &'static str {
            "memory"
        }
        fn capabilities(&self, spec: &rsh_twin::TwinSpec) -> rsh_twin::DriverCapabilities {
            self.inner.capabilities(spec)
        }
        fn prepare<'a>(
            &'a self,
            id: &'a rsh_twin::TwinId,
            spec: &'a rsh_twin::TwinSpec,
        ) -> BoxFuture<'a, Result<(), TwinError>> {
            self.inner.prepare(id, spec)
        }
        fn start<'a>(&'a self, id: &'a rsh_twin::TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            self.inner.start(id)
        }
        fn health<'a>(
            &'a self,
            id: &'a rsh_twin::TwinId,
        ) -> BoxFuture<'a, Result<rsh_twin::TwinHealth, TwinError>> {
            self.inner.health(id)
        }
        fn endpoints<'a>(
            &'a self,
            id: &'a rsh_twin::TwinId,
        ) -> BoxFuture<'a, Result<Vec<rsh_twin::ServiceEndpoint>, TwinError>> {
            self.inner.endpoints(id)
        }
        fn pause<'a>(&'a self, id: &'a rsh_twin::TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            self.inner.pause(id)
        }
        fn resume<'a>(&'a self, id: &'a rsh_twin::TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            self.inner.resume(id)
        }
        fn destroy<'a>(&'a self, id: &'a rsh_twin::TwinId) -> BoxFuture<'a, Result<(), TwinError>> {
            self.inner.destroy(id)
        }
        fn sweep(&self) -> BoxFuture<'_, Result<usize, TwinError>> {
            self.inner.sweep()
        }
        fn network_identity<'a>(
            &'a self,
            _id: &'a rsh_twin::TwinId,
        ) -> BoxFuture<'a, Option<TwinNetworkIdentity>> {
            Box::pin(async move {
                Some(TwinNetworkIdentity {
                    source_addresses: self.sources.clone(),
                    ..TwinNetworkIdentity::default()
                })
            })
        }
    }

    #[tokio::test]
    async fn a_twin_with_sources_of_its_own_is_not_known_by_the_address_every_twin_has() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap_or_else(|e| panic!("{e}"));
        let (own, shared) = (ip("10.99.3.2"), ip("10.99.0.2"));
        // A driver that names none leaves the kind's address the only one there is.
        for (sources, known) in [(vec![own], own), (Vec::new(), shared)] {
            let network = serde_json::json!({
                "subnet": "10.99.0.0/30", "gateway": "10.99.0.1", "twin_address": "10.99.0.2",
            });
            let cfg: TwinsSection = serde_json::from_value(serde_json::json!({
                "driver": { "kind": "memory", "targets": {} },
                "pool": {
                    "kinds": [{
                        "spec": {
                            "kind": "gw",
                            "services": [{ "name": "http", "port": 80 }],
                            "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                                .unwrap_or_else(|e| panic!("{e}")),
                            "network": network,
                            "backend": { "driver": "docker", "image": "gw" },
                        },
                        "warm": 1, "max_twins": 1,
                        "session_time_limit_ms": 300_000, "session_idle_limit_ms": 60_000,
                    }],
                    "max_total_twins": 1, "probe_max_age_ms": 30_000, "probe_timeout_ms": 1_000,
                    "allow_without_probes": true, "destroy_attempts": 1,
                    "timeouts": { "ready_poll_ms": 10 },
                },
            }))
            .unwrap_or_else(|e| panic!("{e}"));
            let driver = Arc::new(Slotted {
                sources,
                ..Slotted::default()
            });
            let target = "127.0.0.1:9".parse().unwrap_or_else(|e| panic!("{e}"));
            driver.inner.set_service_target("http", target);
            let twins = TwinManager::start(
                cfg,
                None,
                Arc::new(TestEnv::default()),
                TwinGate::new(),
                Arc::new(MemorySink::new()),
                Vec::new(),
                Some(driver),
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"));
            let decoy = DecoyTwin {
                decoy_id: "d1".into(),
                pool: "gw".into(),
                kind: TwinKind::new("gw").unwrap_or_else(|e| panic!("{e}")),
                policy: QualificationPolicy {
                    rules: vec![Rule {
                        name: "honey".into(),
                        effect: Decision::Grant,
                        when: Condition {
                            honey_credential_used: Some(true),
                            ..Condition::default()
                        },
                    }],
                },
                max_concurrent: 1,
                max_session: Duration::from_secs(60),
                exposure: "lab".into(),
                egress: Ok(()),
                egress_notes: Vec::new(),
            };
            let facts = SessionFacts {
                session_id: "s1".into(),
                honey_credential_used: true,
                ..SessionFacts::default()
            };
            // The warm twin is made by the pool's maintenance, in its own time.
            let mut waited = 0;
            let slot = loop {
                match twins.acquire(&decoy, &facts).await {
                    Ok(slot) => break slot,
                    Err(e) if waited > 200 => panic!("{e}"),
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
                waited += 1;
            };
            for address in [own, shared] {
                let tag = twins.directory.lookup(address);
                assert_eq!(tag.is_some(), address == known, "{address}: {tag:?}");
            }
            drop(slot);
            twins.shutdown().await;
        }
    }

    /// The agent's twins are in network slots like the driver's own: one whose slot is not
    /// known is refused.
    #[tokio::test]
    async fn an_agent_of_slots_needs_each_twins_slot() {
        let mut cfg = section("gw", serde_json::json!({}));
        cfg.driver = serde_json::from_value(serde_json::json!({
            "kind": "agent", "config": { "socket": "/run/rsh-twin-agent/agent.sock" },
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let twins = TwinManager::start(
            cfg,
            None,
            Arc::new(TestEnv::default()),
            TwinGate::new(),
            Arc::new(MemorySink::new()),
            Vec::new(),
            // The pool takes a container kind from a stand-in; the check reads `cfg`.
            Some(Arc::new(Slotted::default())),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(twins.identity_check(None).is_err());
        let nameless = rsh_twin::TwinNetworkIdentity::default();
        assert!(twins.identity_check(Some(nameless.clone())).is_err());
        let slot = rsh_twin::TwinNetworkIdentity {
            source_addresses: vec![IpAddr::from([10, 99, 3, 2])],
            ..nameless
        };
        assert_eq!(twins.identity_check(Some(slot.clone())), Ok(Some(slot)));
        twins.shutdown().await;
    }

    fn firecracker_config() -> TwinDriverConfig {
        serde_json::from_value(serde_json::json!({
            "kind": "firecracker",
            "config": {
                "firecracker_binary": "/usr/local/bin/firecracker",
                "runtime_dir": "/run/rsh-twin",
                "enable_pci": true,
                "slots": [{"netns": "/run/netns/rshtw0", "tap": "tap0", "address": "10.99.0.2"}],
                "jailer": {"chroot_base_dir": "/srv/rsh-jail", "uid": 65010, "gid": 65010},
            },
        }))
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn firecracker_slots_need_the_listeners_their_traffic_is_sent_to() {
        let mut cfg = section("unused", serde_json::json!({}));
        cfg.driver = firecracker_config();
        let fakenet = |listen: serde_json::Value| FakeNetSection {
            config: serde_json::from_value(serde_json::json!({"listen": listen}))
                .unwrap_or_else(|e| panic!("{e}")),
            probe_timeout_ms: 1,
        };
        let tcp = |mode: &str| serde_json::json!([{"address": "0.0.0.0", "ports": [19000], "original_destination": mode}]);
        let good = serde_json::json!({"dns_udp": ["0.0.0.0:19053"], "tcp": tcp("netfilter")});
        assert_eq!(gateway_wiring(&cfg, Some(&fakenet(good))), Ok(Vec::new()));
        // A listener that takes every connection for one to itself, and no resolver.
        for (listen, why) in [
            (
                serde_json::json!({"dns_udp": ["0.0.0.0:19053"], "tcp": tcp("local")}),
                "original_destination",
            ),
            (
                serde_json::json!({"dns_udp": ["0.0.0.0:19053"]}),
                "original_destination",
            ),
            (serde_json::json!({"tcp": tcp("netfilter")}), "dns_udp"),
        ] {
            let found = gateway_wiring(&cfg, Some(&fakenet(listen))).expect_err(why);
            assert!(found.contains(why), "{found}");
        }
        // None at all is allowed, and said.
        assert_eq!(gateway_wiring(&cfg, None).map(|w| w.len()), Ok(1));
    }

    #[test]
    fn a_firecracker_driver_with_a_bad_configuration_is_refused() {
        let TwinDriverConfig::Firecracker { mut config } = firecracker_config() else {
            panic!("driver");
        };
        #[cfg(target_os = "linux")]
        assert!(
            driver_to_check(&TwinDriverConfig::Firecracker {
                config: config.clone()
            })
            .is_ok()
        );
        config.slots.clear();
        let refused = TwinDriverConfig::Firecracker { config };
        for driver in [configured_driver(&refused), driver_to_check(&refused)] {
            let e = driver.err().unwrap_or_default();
            assert!(e.contains("slots"), "{e}");
        }
    }

    /// `check` is run beside a farm, and by users who may not write where it does.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_check_of_a_firecracker_driver_takes_no_directory() {
        let TwinDriverConfig::Firecracker { mut config } = firecracker_config() else {
            panic!("driver");
        };
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        config.runtime_dir = dir.path().join("run");
        if let Some(j) = &mut config.jailer {
            j.chroot_base_dir = dir.path().join("jail");
        }
        let mut cfg = section("unused", serde_json::json!({}));
        cfg.pool.kinds.clear();
        cfg.driver = TwinDriverConfig::Firecracker { config };
        let check = || check_start(&cfg, None, Arc::new(TestEnv::default()));
        assert_eq!(check(), Ok(()));
        let made = std::fs::read_dir(dir.path()).map(Iterator::count);
        assert!(matches!(made, Ok(0)), "{made:?}");
        // The farm's own driver, running: a second one is refused, a check is not.
        let _running = configured_driver(&cfg.driver).unwrap_or_else(|e| panic!("{e}"));
        let second = configured_driver(&cfg.driver).err().unwrap_or_default();
        assert!(second.contains("is held by another"), "{second}");
        assert_eq!(check(), Ok(()));
    }

    fn docker_config() -> TwinDriverConfig {
        TwinDriverConfig::Docker {
            config: rsh_twin::driver::docker::DockerDriverConfig::new("node"),
        }
    }

    fn section(image: &str, identity: serde_json::Value) -> TwinsSection {
        let mut cfg: TwinsSection = serde_json::from_value(serde_json::json!({
            "driver": { "kind": "memory", "targets": {} },
            "pool": {
                "kinds": [{
                    "spec": {
                        "kind": "gw",
                        "services": [{ "name": "http", "port": 80 }],
                        "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative())
                            .unwrap_or_else(|e| panic!("{e}")),
                        "backend": { "driver": "docker", "image": image },
                    },
                    "warm": 1, "max_twins": 2,
                    "session_time_limit_ms": 300_000, "session_idle_limit_ms": 60_000,
                }],
                "max_total_twins": 2, "probe_max_age_ms": 30_000, "probe_timeout_ms": 1_000,
                "allow_without_probes": false, "destroy_attempts": 1,
            },
            "identities": { "gw": identity },
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        cfg.driver = docker_config();
        cfg
    }

    fn desired_pool(patch: serde_json::Value) -> TwinPoolSpec {
        let mut v = serde_json::json!({
            "name": "gw", "hypervisor": "firecracker", "image": "registry:5000/gw-twin",
            "image_sha256": "a".repeat(64), "min_warm": 1, "max_size": 2,
            "idle_timeout_seconds": 60, "max_session_seconds": 600,
            "limits": { "vcpus": 1, "memory_mib": 256, "disk_mib": 512, "bandwidth_kbps": 1000 },
        });
        if let (Some(v), Some(patch)) = (v.as_object_mut(), patch.as_object()) {
            v.extend(patch.clone());
        }
        serde_json::from_value(v).unwrap_or_else(|e| panic!("{e}"))
    }

    fn conflicts(cfg: &TwinsSection, spec: &TwinPoolSpec) -> Vec<String> {
        pool_conflicts(cfg, spec, &cfg.pool.kinds[0])
    }

    /// The fields each conflict names, in order.
    fn fields(c: &[String]) -> Vec<&str> {
        c.iter()
            .filter_map(|l| l.split_once(':').map(|p| p.0))
            .collect()
    }

    #[test]
    fn image_references_split_into_name_tag_and_digest() {
        assert_eq!(image_ref("nginx"), (Some("nginx"), None, None));
        assert_eq!(image_ref("a/b:v1"), (Some("a/b"), Some("v1"), None));
        assert_eq!(image_ref("r:5000/b"), (Some("r:5000/b"), None, None));
        assert_eq!(
            image_ref("r:5000/b:v1@sha256:ab"),
            (Some("r:5000/b"), Some("v1"), Some("ab"))
        );
        assert_eq!(image_ref("sha256:ab"), (None, None, Some("ab")));
        assert!(same_name("a/b:v1", "a/b"));
        assert!(!same_name("a/b:v1", "a/b:v2"));
        assert!(!same_name("a/b", "a/c"));
    }

    #[test]
    fn a_pool_is_served_only_when_the_kind_honours_every_field() {
        let pinned = format!("registry:5000/gw-twin:v3@sha256:{}", "a".repeat(64));
        let stand_in = serde_json::json!({ "stands_in_for": "firecracker" });
        let cfg = section(&pinned, stand_in.clone());
        assert_eq!(
            conflicts(&cfg, &desired_pool(serde_json::json!({}))),
            Vec::<String>::new()
        );

        // A container is no virtual machine unless the operator says it stands in for one.
        let cfg = section(&pinned, serde_json::json!({}));
        assert_eq!(
            fields(&conflicts(&cfg, &desired_pool(serde_json::json!({})))),
            ["hypervisor"]
        );
        let cfg = section(&pinned, stand_in.clone());
        assert_eq!(
            fields(&conflicts(
                &cfg,
                &desired_pool(serde_json::json!({ "hypervisor": "qemu" }))
            )),
            ["hypervisor"]
        );
        for (patch, field) in [
            (
                serde_json::json!({ "image": "registry:5000/other" }),
                "image",
            ),
            (
                serde_json::json!({ "image_sha256": "b".repeat(64) }),
                "image_sha256",
            ),
            (
                serde_json::json!({ "image": format!("registry:5000/gw-twin@sha256:{}", "b".repeat(64)) }),
                "image",
            ),
            (
                serde_json::json!({ "profile": "gw-profile@1.0.0" }),
                "profile",
            ),
            (serde_json::json!({ "dressed": true }), "dressed"),
        ] {
            let found = conflicts(&cfg, &desired_pool(patch.clone()));
            assert_eq!(fields(&found), [field], "{patch}: {found:?}");
        }
        // Declared, the profile and the dressing are honoured.
        let cfg = section(
            &pinned,
            serde_json::json!({ "stands_in_for": "firecracker", "dressed": true,
                "profile": "gw-profile@1.0.0" }),
        );
        let spec =
            desired_pool(serde_json::json!({ "profile": "gw-profile@1.0.0", "dressed": true }));
        assert_eq!(conflicts(&cfg, &spec), Vec::<String>::new());

        // Unpinned: not checkable until the start pins it.
        let cfg = section("registry:5000/gw-twin:v3", stand_in.clone());
        assert_eq!(
            fields(&conflicts(&cfg, &desired_pool(serde_json::json!({})))),
            ["image_sha256"]
        );

        // The in-memory driver runs no image: without a declared identity nothing is compared.
        let mut memory = section("other", serde_json::json!({}));
        memory.driver = TwinDriverConfig::Memory {
            targets: BTreeMap::new(),
        };
        memory.identities.clear();
        assert_eq!(
            conflicts(&memory, &desired_pool(serde_json::json!({}))),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_start_pins_the_image_and_keeps_no_warm_twin_of_a_refused_kind() {
        let stand_in = serde_json::json!({ "stands_in_for": "firecracker" });
        let mut cfg = section("registry:5000/gw-twin:v3", stand_in.clone());
        let notes = apply_pool_sizing(&mut cfg, &[desired_pool(serde_json::json!({}))]);
        assert_eq!(notes, Vec::<String>::new());
        let rsh_twin::BackendSpec::Docker(d) = &cfg.pool.kinds[0].spec.backend else {
            panic!("docker");
        };
        assert_eq!(
            d.image,
            format!("registry:5000/gw-twin:v3@sha256:{}", "a".repeat(64))
        );
        assert_eq!(cfg.pool.kinds[0].warm, 1);
        cfg.pool.validate().unwrap_or_else(|e| panic!("{e}"));

        let mut cfg = section("registry:5000/gw-twin", stand_in);
        let notes = apply_pool_sizing(
            &mut cfg,
            &[desired_pool(
                serde_json::json!({ "dressed": true, "max_size": 1 }),
            )],
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("twin pool gw refused: dressed:"),
            "{notes:?}"
        );
        // A refused pool sizes nothing, and its kind keeps no warm twin.
        assert_eq!(cfg.pool.kinds[0].warm, 0);
        assert_eq!(cfg.pool.kinds[0].max_twins, 2);
        assert_eq!(
            desired_conflicts(
                &cfg,
                &[desired_pool(serde_json::json!({ "dressed": true }))]
            ),
            ["twin pool gw: dressed: the pool wants true, kind gw declares false"]
        );
    }

    #[test]
    fn a_disk_its_image_sizes_is_not_lowered_to_the_pools() {
        // The pool asks for 512 MiB; the kind has `own` and the backend given.
        let sized = |own: u32, backend: serde_json::Value| {
            let identity = serde_json::json!({ "image": "registry:5000/gw-twin",
                "image_sha256": "a".repeat(64), "stands_in_for": "firecracker" });
            let mut cfg = section("registry:5000/gw-twin", identity);
            let spec = &mut cfg.pool.kinds[0].spec;
            spec.limits.disk_mib = own;
            (spec.limits.cpu_millis, spec.limits.memory_mib) = (4000, 4096);
            spec.backend = serde_json::from_value(backend).unwrap_or_else(|e| panic!("{e}"));
            let notes = apply_pool_sizing(&mut cfg, &[desired_pool(serde_json::json!({}))]);
            (cfg.pool.kinds[0].spec.limits, notes)
        };
        let boot = |rootfs: &str| {
            serde_json::json!({ "driver": "firecracker", "source": { "from": "boot",
                "kernel_path": "/k", "rootfs_path": "/r", "rootfs": rootfs,
                "network_setup": "guest", "base_boot_args": "root=/dev/vda1" } })
        };
        let (limits, notes) = sized(8192, boot("private_copy"));
        assert_eq!(limits.disk_mib, 8192);
        // The other limits are the pool's.
        assert_eq!((limits.cpu_millis, limits.memory_mib), (1000, 256));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("twin pool gw: disk_mib stays 8192, not the pool's 512: "),
            "{notes:?}"
        );
        // Nothing to lower, nothing to say.
        assert_eq!(sized(256, boot("private_copy")).1, Vec::<String>::new());
        // A disk the image does not size is lowered.
        let (limits, notes) = sized(8192, boot("read_only"));
        assert_eq!((limits.disk_mib, notes), (512, Vec::new()));
        let tmpfs = |mib: u32| {
            serde_json::json!({ "driver": "docker", "image": "registry:5000/gw-twin",
                "tmpfs": [{ "path": "/tmp", "size_mib": mib }] })
        };
        let (limits, notes) = sized(2048, tmpfs(1024));
        assert_eq!((limits.disk_mib, notes.len()), (2048, 1), "{notes:?}");
        let (limits, notes) = sized(2048, tmpfs(64));
        assert_eq!((limits.disk_mib, notes), (512, Vec::new()));
    }

    #[test]
    fn gateway_mistakes_are_refused() {
        let cfg = |udp: bool| {
            let mut cfg = section("gw", serde_json::json!({}));
            let mut docker = rsh_twin::driver::docker::DockerDriverConfig::new("node");
            let mut gateway = serde_json::json!({
                "upstream": "172.30.0.1:8443", "dns_upstream": "172.30.0.1:53",
            });
            if udp {
                gateway["udp_upstream"] = "172.30.0.1:8444".into();
            }
            docker.gateway =
                Some(serde_json::from_value(gateway).unwrap_or_else(|e| panic!("{e}")));
            cfg.driver = TwinDriverConfig::Docker { config: docker };
            cfg
        };
        let fakenet = |peers: &[&str], edit: fn(&mut rsh_fakenet::ListenConfig)| {
            let mut config = rsh_fakenet::FakeNetConfig::default();
            config.listen.gateway = vec![
                serde_json::from_value(serde_json::json!({
                    "address": "0.0.0.0:8443", "trusted_peers": peers,
                }))
                .unwrap_or_else(|e| panic!("{e}")),
            ];
            config.listen.dns_udp = vec!["0.0.0.0:53".parse().unwrap_or_else(|e| panic!("{e}"))];
            config.listen.dns_tcp = config.listen.dns_udp.clone();
            edit(&mut config.listen);
            FakeNetSection {
                config,
                probe_timeout_ms: 100,
            }
        };
        let wiring = |udp, f: &FakeNetSection| gateway_wiring(&cfg(udp), Some(f));
        let good = &["172.16.0.0/12"][..];
        assert_eq!(wiring(false, &fakenet(good, |_| {})), Ok(Vec::new()));
        assert_eq!(
            wiring(false, &fakenet(&["10.0.0.0/8", "127.0.0.1/32"], |_| {})),
            Ok(Vec::new())
        );
        for (peers, why) in [
            (&[][..], "is empty"),
            (&["0.0.0.0/0"][..], "trusts a large part"),
            (&["172.16.0.0/12", "0.0.0.0/1"][..], "trusts a large part"),
            (&["::/0", "172.16.0.0/12"][..], "trusts every peer"),
            (&["127.0.0.0/8"][..], "no IPv4 address a gateway can have"),
            (
                &["169.254.0.0/16", "224.0.0.0/8"][..],
                "no IPv4 address a gateway can have",
            ),
            (&["fd00::/8"][..], "no IPv4 address a gateway can have"),
        ] {
            let found = wiring(false, &fakenet(peers, |_| {})).expect_err(why);
            assert!(
                found.contains("trusted_peers") && found.contains(why),
                "{peers:?}: {found}"
            );
        }
        for (edit, field) in [
            (
                (|l: &mut rsh_fakenet::ListenConfig| l.dns_udp.clear()) as fn(&mut _),
                "fakenet.config.listen.dns_udp",
            ),
            (|l| l.dns_tcp.clear(), "fakenet.config.listen.dns_tcp"),
            (|l| l.gateway.clear(), "gateway.upstream"),
            (|l| l.gateway[0].datagrams = true, "gateway.upstream"),
        ] {
            let found = wiring(false, &fakenet(good, edit)).expect_err(field);
            assert!(found.contains(field), "{field}: {found}");
        }
        // The UDP relay needs a datagram listener of its own.
        let found = wiring(true, &fakenet(good, |_| {})).expect_err("udp");
        assert!(found.contains("gateway.udp_upstream"), "{found}");
        let with_udp = fakenet(good, |l| {
            let mut udp = l.gateway[0].clone();
            udp.address.set_port(8444);
            udp.datagrams = true;
            l.gateway.push(udp);
        });
        assert_eq!(wiring(true, &with_udp), Ok(Vec::new()));
    }
}
