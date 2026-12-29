//! The node: wiring and lifecycle.
//!
//! [`Node::start`] builds the bus publisher (with the store-and-forward spool), the recorder,
//! the state store, the handler host, the twin pool, the catalogue, the frontend and the
//! reconciler; applies the kill switches (those stored, then those the control plane has), the
//! last good desired state, then the freshest one it can fetch; and starts the dispatcher, the
//! desired-state poller, the kill-list poller, the kill-file watcher and the ops endpoint.
//! [`NodeHandle::shutdown`] drains: it stops accepting, lets sessions finish until
//! `limits.drain_deadline_ms`, cancels what is left, then flushes the bus.
//!
//! What a desired state or a kill list stops is applied at once, before and independently of
//! what it starts: pool resizing, the tunnel and decoy builds come after, on another task.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use rsh_base::Env;
use rsh_bus::jetstream::{JetStreamPublisher, NatsConfig, PublishSettings};
use rsh_bus::memory::MemoryBus;
use rsh_bus::spool::SpoolingPublisher;
use rsh_bus::telemetry::NoopObserver;
use rsh_bus::{
    BusError, KvBucketSpec, KvSource, KvStore, OutboundMessage, Provisioner, PublishAck, Publisher,
    StreamSpec, Telemetry, Topology,
};
use rsh_core::Timestamp;
use rsh_core::fleet::catalogue::{DocumentFailure, NodeReport};
use rsh_core::fleet::{DesiredState, FleetIssue};
use rsh_core::ports::EventSink;
use rsh_profile::{MemoryStateStore, StateStore};
use rsh_recorder::{
    DirSink, FailurePolicy, FileCheckpointStore, ManifestSigner, MemorySink, ObjectSink,
    ObjectSource, Recorder, TrustedKey, recover_chain,
};
use rsh_twin::{ContainmentProbe, PoolMode, TwinDriver};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::budget::{Budgets, Refusal as BudgetRefusal};
use crate::catalog::Catalog;
use crate::catalog::delivery::{CatalogueSource, Delivery, HttpsCatalogueSource, Reporter, Wanted};
use crate::config::{
    Assignment, BusKind, FrontendKind, NodeConfig, OverBudget, RecorderSink, StateKind,
};
use crate::datagram::{InFlight, InFlightRefusal};
use crate::decoy::BuiltDecoy;
use crate::desired::{
    DesiredStanding, DesiredStateManager, PollOutcome, StateSource, Verified, trusted_keys,
};
use crate::error::FarmError;
use crate::events::BusEventSink;
use crate::frontend::socket::SocketFrontend;
use crate::frontend::tunnel::TunnelFrontend;
use crate::frontend::tunnel::config::SensorSource;
use crate::frontend::{Accepted, Datagram, Endpoint, Frontend, Inbound};
use crate::kill_list::{self, KillListManager, KillListSource, KillReport, KillStatus};
use crate::metrics::{DecoyCounter, Metrics};
use crate::objects::{ObjectUploader, SpoolingObjectSink, StoreUploader, s3_store};
use crate::ops::{self, OpsSource};
use crate::outbound::Binding;
use crate::reconcile::{ReconcileReport, Reconciler, node_entry, node_stopped, select};
use crate::refusals::{RefusalNotice, RefusalReporter, RefusedBy};
use crate::safety::Safety;
use crate::sequence::EventSequencer;
use crate::services::registry::Registry;
use crate::services::{Service, ServiceInstance, SharedDeps, TickCtx};
use crate::session::Pipeline;
use crate::shared::handlers::ScriptHandlers;
use crate::shared::honeytokens::NodeHoneytokens;
use crate::shared::state::{HandlerStore, KvStateStore};
use crate::twin::{FarmRecorderObserver, TwinGate, TwinManager};

/// Whether applying a state asks the control plane for its content.
#[derive(Clone, Copy)]
enum Content {
    /// What is stored or local (the last good state at start).
    Stored,
    /// Fetch what is missing, and report.
    Fetch,
}

/// What fetches the node catalogue, when the node has a control plane and a state directory.
pub(crate) fn node_catalogue(
    config: &NodeConfig,
    source: Option<Arc<dyn CatalogueSource>>,
    catalog: &Arc<Catalog>,
    env: &Arc<dyn Env>,
) -> Result<Option<Delivery>, FarmError> {
    if !config.catalog.delivery.enabled || (source.is_none() && config.desired_state.url.is_none())
    {
        return Ok(None);
    }
    let Some(state_dir) = &config.node.state_dir else {
        tracing::warn!(
            "no node.state_dir: the node catalogue is not pulled; personas and bundles come from local files"
        );
        return Ok(None);
    };
    let source = match source {
        Some(source) => source,
        None => Arc::new(HttpsCatalogueSource::new(&config.desired_state)?),
    };
    Ok(Some(
        Delivery::new(
            source,
            catalog.clone(),
            trusted_keys(&config.desired_state)?,
            state_dir,
            env.clone(),
        )
        .for_node(&config.node.name),
    ))
}

/// A document was received and not taken: something to tell the control plane.
fn refused(e: &FarmError) -> bool {
    matches!(e, FarmError::Signature(_) | FarmError::DesiredState(_))
}

/// Name of the in-memory event stream.
pub const EVENT_STREAM: &str = "RSH_FARM_EVENTS";
/// Default kill-switch scan interval.
const SAFETY_INTERVAL: Duration = Duration::from_secs(1);
/// Time given to cancelled sessions to end after the drain deadline.
const CANCEL_GRACE: Duration = Duration::from_secs(5);
/// Time given to the bus publisher to flush at shutdown.
const FLUSH_GRACE: Duration = Duration::from_secs(5);
/// Time given to the shutdown hooks and the last aggregate sessions, beyond the tick timeout.
const FINISH_GRACE: Duration = Duration::from_secs(30);

/// Overrides for embedding and tests. Everything left `None` comes from the configuration.
pub struct NodeOptions {
    /// Time and randomness.
    pub env: Arc<dyn Env>,
    /// Bus publisher (instead of `bus.kind`).
    pub publisher: Option<Arc<dyn Publisher>>,
    /// Key-value store for state (instead of `state.kind`).
    pub kv: Option<Arc<dyn KvStore>>,
    /// Recorder object sink (instead of `recorder.sink`).
    pub object_sink: Option<Arc<dyn ObjectSink>>,
    /// Read access to `object_sink`'s objects, for the recorder's chain recovery at start-up
    /// (`recorder.checkpoint_file`). Without it, an injected sink is recorded without a
    /// chain checkpoint (each start begins the chains again).
    pub object_source: Option<Arc<dyn ObjectSource>>,
    /// Uploader behind the spool of `recorder.sink.kind: s3` (instead of the S3 client built
    /// from the configuration; tests use rsh-store's in-memory double).
    pub object_uploader: Option<Arc<dyn ObjectUploader>>,
    /// Frontend (instead of plain sockets).
    pub frontend: Option<Arc<dyn Frontend>>,
    /// Desired-state sources (instead of `desired_state.file` / `url`).
    pub sources: Option<Vec<Arc<dyn StateSource>>>,
    /// Kill-list source (instead of `safety.kill_list` / the URL beside `desired_state.url`).
    pub kill_source: Option<Arc<dyn KillListSource>>,
    /// Node catalogue source (instead of the routes beside `desired_state.url`). Used when
    /// `catalog.delivery` is enabled and the node has a state directory.
    pub catalogue_source: Option<Arc<dyn CatalogueSource>>,
    /// Extra or replacement services.
    pub services: Vec<Arc<dyn Service>>,
    /// Extra containment probes for the twin pool.
    pub twin_probes: Vec<Arc<dyn ContainmentProbe>>,
    /// Twin driver (instead of `twins.driver`; tests wrap the in-memory driver).
    pub twin_driver: Option<Arc<dyn TwinDriver>>,
    /// Manifest signing key (instead of `recorder.signing_key_file` or a fresh key).
    pub manifest_signer: Option<ManifestSigner>,
    /// Whether to start the ops endpoint (`ops.listen`).
    pub ops: bool,
    /// Whether to react to `SIGUSR1` (node kill switch).
    pub signals: bool,
}

impl NodeOptions {
    /// Defaults: everything from the configuration, ops endpoint on, signals off.
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self {
            env,
            publisher: None,
            kv: None,
            object_sink: None,
            object_source: None,
            object_uploader: None,
            frontend: None,
            sources: None,
            kill_source: None,
            catalogue_source: None,
            services: Vec::new(),
            twin_probes: Vec::new(),
            twin_driver: None,
            manifest_signer: None,
            ops: true,
            signals: false,
        }
    }
}

impl std::fmt::Debug for NodeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeOptions")
            .field("ops", &self.ops)
            .field("signals", &self.signals)
            .finish_non_exhaustive()
    }
}

/// A NATS publisher that connects on first use and again after a failed connection, so
/// that a node started while the bus is down spools and catches up later.
struct LazyNats {
    cfg: NatsConfig,
    settings: PublishSettings,
    current: Mutex<Option<Arc<JetStreamPublisher>>>,
    connecting: tokio::sync::Mutex<()>,
}

#[async_trait::async_trait]
impl Publisher for LazyNats {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        let existing = self.current.lock().clone();
        let p = match existing {
            Some(p) => p,
            None => {
                let _g = self.connecting.lock().await;
                let again = self.current.lock().clone();
                match again {
                    Some(p) => p,
                    None => {
                        let p = Arc::new(
                            JetStreamPublisher::connect(&self.cfg, self.settings.clone()).await?,
                        );
                        *self.current.lock() = Some(p.clone());
                        p
                    }
                }
            }
        };
        p.publish(msg).await
    }

    fn is_connected(&self) -> bool {
        self.current
            .lock()
            .as_ref()
            .is_some_and(|p| p.is_connected())
    }
}

/// How a shutdown went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Whether every session ended before the drain deadline.
    pub drained: bool,
    /// Sessions still running when the deadline passed (then cancelled).
    pub cancelled: usize,
}

struct Inner {
    config: Arc<NodeConfig>,
    env: Arc<dyn Env>,
    metrics: Arc<Metrics>,
    publisher: Arc<SpoolingPublisher>,
    sequencer: Arc<EventSequencer>,
    memory_bus: Option<MemoryBus>,
    recorder: Arc<Recorder>,
    object_sink: Arc<dyn ObjectSink>,
    spooling_objects: Option<Arc<SpoolingObjectSink>>,
    pipeline: Arc<Pipeline>,
    reconciler: Arc<Reconciler>,
    frontend: Arc<dyn Frontend>,
    tunnel: Option<Arc<TunnelFrontend>>,
    budgets: RwLock<Arc<Budgets>>,
    node_cap: Mutex<Option<usize>>,
    desired_last_pull: Arc<AtomicU64>,
    desired: tokio::sync::Mutex<DesiredStateManager>,
    /// What of the desired state a restart would know.
    standing: Arc<DesiredStanding>,
    /// Where the node's report goes, when there is a control plane.
    reporter: Option<Arc<Reporter>>,
    safety: Arc<Safety>,
    kill_list: Option<KillListManager>,
    /// One application of the kill list at a time, so that an older one never lands last.
    enforcing: tokio::sync::Mutex<()>,
    /// The same for the killed sensors the tunnel is told of.
    sensor_order: tokio::sync::Mutex<()>,
    /// One application of a desired state at a time.
    applying: tokio::sync::Mutex<()>,
    /// Generation of the newest desired state whose stops were applied.
    stops: Mutex<u64>,
    twins: Option<Arc<TwinManager>>,
    delivery: Option<Arc<Delivery>>,
    stop_accepting: CancellationToken,
    stop_loops: CancellationToken,
    sessions: CancellationToken,
    tracker: TaskTracker,
    datagram_slots: Arc<Semaphore>,
    inflight: Arc<InFlight>,
    refusals: RefusalReporter,
    stop_ticks: CancellationToken,
    applied: AtomicBool,
    state: Mutex<Option<Arc<DesiredState>>>,
}

/// An instance the tick loop knows: its decoy (latest version holding it), its routes and
/// its timer context.
struct Ticked {
    instance: Arc<dyn ServiceInstance>,
    decoy: Arc<BuiltDecoy>,
    routes: Vec<usize>,
    ctx: Option<TickCtx>,
}

/// The farm node.
#[derive(Debug)]
pub struct Node;

/// A running node.
pub struct NodeHandle {
    inner: Arc<Inner>,
    tasks: Vec<JoinHandle<()>>,
    ticks: Option<JoinHandle<()>>,
    ops_addr: Option<SocketAddr>,
}

impl std::fmt::Debug for NodeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHandle")
            .field("node", &self.inner.config.node.name)
            .field("ops", &self.ops_addr)
            .finish_non_exhaustive()
    }
}

/// Reads a 32-byte key: 32 raw bytes or 64 hexadecimal digits.
pub(crate) fn read_key(path: &std::path::Path, what: &str) -> Result<[u8; 32], FarmError> {
    let bytes = std::fs::read(path).map_err(|e| FarmError::io(path, e))?;
    if let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(seed);
    }
    let text = String::from_utf8_lossy(&bytes);
    let bad = || FarmError::Config(format!("{what}: 32 raw bytes or 64 hex digits"));
    let decoded = hex::decode(text.trim()).map_err(|_| bad())?;
    <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| bad())
}

pub(crate) async fn build_publisher(
    config: &NodeConfig,
    env: &Arc<dyn Env>,
) -> Result<(Arc<dyn Publisher>, Option<MemoryBus>), FarmError> {
    match config.bus.kind {
        BusKind::Memory => {
            let bus = MemoryBus::new(env.clone(), Telemetry::new(Arc::new(NoopObserver)));
            let mut topology = Topology::default();
            let mut stream: StreamSpec = serde_json::from_value(serde_json::json!({
                "name": EVENT_STREAM,
                "subjects": [format!("{}.>", config.bus.subject_prefix)],
            }))
            .map_err(|e| FarmError::Bus(e.to_string()))?;
            stream.max_messages = 0;
            topology.streams.push(stream);
            if let Some(bucket) = &config.state.bucket {
                let spec: KvBucketSpec =
                    serde_json::from_value(serde_json::json!({ "bucket": bucket }))
                        .map_err(|e| FarmError::Bus(e.to_string()))?;
                topology.kv_buckets.push(spec);
            }
            bus.provision(&topology)
                .await
                .map_err(|e| FarmError::Bus(e.to_string()))?;
            Ok((Arc::new(bus.publisher()), Some(bus)))
        }
        BusKind::Nats => {
            let nats = config
                .bus
                .nats
                .clone()
                .ok_or_else(|| FarmError::Config("bus.kind nats needs bus.nats".into()))?;
            Ok((
                Arc::new(LazyNats {
                    cfg: nats,
                    settings: PublishSettings::default(),
                    current: Mutex::new(None),
                    connecting: tokio::sync::Mutex::new(()),
                }),
                None,
            ))
        }
    }
}

pub(crate) async fn build_state(
    config: &NodeConfig,
    env: &Arc<dyn Env>,
    kv: Option<Arc<dyn KvStore>>,
    memory_bus: Option<&MemoryBus>,
) -> Result<Arc<dyn StateStore>, FarmError> {
    if let Some(kv) = kv {
        return Ok(Arc::new(KvStateStore::new(kv)));
    }
    match config.state.kind {
        StateKind::Memory => Ok(Arc::new(MemoryStateStore::new(
            env.clone(),
            config.state.max_entries,
        ))),
        StateKind::BusKv => {
            let bucket =
                config.state.bucket.clone().ok_or_else(|| {
                    FarmError::Config("state.kind bus_kv needs state.bucket".into())
                })?;
            let kv = match (memory_bus, &config.bus.nats) {
                (Some(bus), _) => bus
                    .open_kv(&bucket)
                    .await
                    .map_err(|e| FarmError::Bus(e.to_string()))?,
                (None, Some(nats)) => {
                    let bus = rsh_bus::jetstream::JetStreamBus::connect(
                        nats,
                        Telemetry::new(Arc::new(NoopObserver)),
                    )
                    .await
                    .map_err(|e| FarmError::Bus(e.to_string()))?;
                    bus.open_kv(&bucket)
                        .await
                        .map_err(|e| FarmError::Bus(e.to_string()))?
                }
                (None, None) => {
                    return Err(FarmError::Config("state.kind bus_kv needs a bus".into()));
                }
            };
            Ok(Arc::new(KvStateStore::new(kv)))
        }
    }
}

impl Node {
    /// Starts a node.
    pub async fn start(config: NodeConfig, options: NodeOptions) -> Result<NodeHandle, FarmError> {
        config.validate()?;
        let config = Arc::new(config);
        let env = options.env.clone();
        if let Some(dir) = &config.node.state_dir {
            std::fs::create_dir_all(dir).map_err(|e| FarmError::io(dir, e))?;
        }
        let metrics = Arc::new(Metrics::default());

        // Events: bus publisher behind the store-and-forward spool.
        let (raw_publisher, memory_bus) = match options.publisher.clone() {
            Some(p) => (p, None),
            None => build_publisher(&config, &env).await?,
        };
        let spooling = config.spooling().ok_or_else(|| {
            FarmError::Config("events need a spool: set node.state_dir or bus.spooling".into())
        })?;
        let publisher = Arc::new(
            SpoolingPublisher::start(
                raw_publisher,
                spooling,
                env.clone(),
                Telemetry::new(Arc::new(NoopObserver)),
            )
            .await
            .map_err(|e| FarmError::Bus(e.to_string()))?,
        );
        let sequencer = Arc::new(EventSequencer::open(
            config.node.state_dir.as_deref(),
            env.as_ref(),
            metrics.clone(),
        ));
        let sink: Arc<dyn EventSink> = Arc::new(BusEventSink::new(
            publisher.clone(),
            config.bus.subject_prefix.clone(),
            config.bus.redact_secrets,
            metrics.clone(),
            config.producer_id(),
            sequencer.clone(),
        ));

        // Recording.
        let mut spooling_objects = None;
        // Read access to the sink's objects, for the chain recovery below; `None` for a
        // sink that keeps nothing across restarts.
        let object_source: Option<Arc<dyn ObjectSource>>;
        let object_sink: Arc<dyn ObjectSink> = match options.object_sink.clone() {
            Some(s) => {
                object_source = options.object_source.clone();
                s
            }
            None => match &config.recorder.sink {
                RecorderSink::Memory => {
                    object_source = None;
                    Arc::new(MemorySink::new())
                }
                RecorderSink::Dir { path, fsync } => {
                    let dir = Arc::new(
                        DirSink::open(path.clone(), *fsync)
                            .await
                            .map_err(|e| FarmError::Recorder(e.to_string()))?,
                    );
                    object_source = Some(dir.clone());
                    dir
                }
                RecorderSink::S3(s3) => {
                    let (uploader, store): (Arc<dyn ObjectUploader>, _) =
                        match options.object_uploader.clone() {
                            Some(u) => (u, None),
                            None => {
                                let lookup = |k: &str| std::env::var(k).ok();
                                let store = s3_store(s3, env.clone(), &lookup)?;
                                (
                                    Arc::new(StoreUploader::new(store.clone(), s3.expirable)),
                                    Some(store),
                                )
                            }
                        };
                    let sink = SpoolingObjectSink::open(
                        s3.spool.clone(),
                        uploader,
                        metrics.clone(),
                        env.clone(),
                    )?;
                    // Objects still waiting in the spool, then the store (an injected
                    // uploader has no store to read: the spool only).
                    object_source = Some(sink.object_source(store));
                    spooling_objects = Some(sink.clone());
                    sink
                }
            },
        };
        let gate = TwinGate::new();
        let signer = match options.manifest_signer {
            Some(s) => s,
            None => match &config.recorder.signing_key_file {
                Some(path) => ManifestSigner::from_seed(
                    read_key(path, "recorder signing key")?,
                    config.recorder.key_id.clone(),
                ),
                None => ManifestSigner::generate(env.as_ref(), config.recorder.key_id.clone()),
            },
        };
        let mut recorder_cfg = config.recorder.config.clone();
        // Replica traffic continues when recording fails; twins are stopped by the gate.
        recorder_cfg.failure_policy = FailurePolicy::ContinueUnrecorded;
        let observer = Arc::new(FarmRecorderObserver::new(gate.clone(), metrics.clone()));
        let checkpoint_file = config.recorder.checkpoint_file.clone().or_else(|| {
            config
                .node
                .state_dir
                .as_ref()
                .map(|d| d.join("recorder-chain.json"))
        });
        let recorder = match (checkpoint_file, &object_source) {
            (Some(file), Some(source)) => {
                if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent).map_err(|e| FarmError::io(parent, e))?;
                }
                let store = Arc::new(FileCheckpointStore::new(file.clone(), true));
                // A chain that cannot be recovered is not continued blindly: the node does
                // not start (a fresh chain would reuse sequence numbers, a fork).
                let (chain, report) = recover_chain(store.as_ref(), source.as_ref())
                    .await
                    .map_err(|e| {
                        FarmError::Recorder(format!(
                            "manifest chain checkpoint {}: {e}",
                            file.display()
                        ))
                    })?;
                for h in &report.advanced {
                    tracing::warn!(decoy = %h.decoy_id, sequence = h.sequence, "manifest chain repaired: a manifest stored before a crash was found");
                }
                for h in &report.discarded {
                    tracing::warn!(decoy = %h.decoy_id, sequence = h.sequence, "manifest chain: a manifest whose storage had begun before a crash is absent");
                }
                Arc::new(Recorder::with_checkpoint(
                    recorder_cfg,
                    object_sink.clone(),
                    observer,
                    env.clone(),
                    signer,
                    chain,
                    store,
                ))
            }
            _ => Arc::new(Recorder::new(
                recorder_cfg,
                object_sink.clone(),
                observer,
                env.clone(),
                signer,
            )),
        };
        let key = recorder.trusted_key();
        tracing::info!(key_id = %key.key_id, public_key = %key.public_key, "recording manifests are signed with this key");

        // State, handlers, twins.
        let state = build_state(&config, &env, options.kv.clone(), memory_bus.as_ref()).await?;
        let state: Arc<dyn StateStore> = Arc::new(HandlerStore::new(
            state,
            Duration::from_secs(config.http.handler_state.session_ttl_secs),
            Duration::from_secs(config.http.handler_state.actor_ttl_secs),
        ));
        let handlers: Option<Arc<dyn rsh_profile::HandlerHost>> = if config.http.handlers {
            match ScriptHandlers::new(
                rsh_script::HostConfig::default(),
                env.clone(),
                config.http.handler_state.clone(),
            ) {
                Ok(h) => Some(Arc::new(h.with_store(state.clone()))),
                Err(e) => {
                    tracing::warn!(error = %e, "WASM handler host unavailable; handler routes miss");
                    None
                }
            }
        } else {
            None
        };
        let desired = match options.sources {
            Some(sources) => DesiredStateManager::with_sources(
                sources,
                trusted_keys(&config.desired_state)?,
                config.desired_state.max_document_bytes,
                config.node.state_dir.as_deref(),
                env.clone(),
            ),
            None => DesiredStateManager::new(
                &config.desired_state,
                config.node.state_dir.as_deref(),
                env.clone(),
            )?,
        }
        .for_node(&config.node.name);
        // The last good desired state, read once: it sizes the twin pool (`twin_pools`)
        // before the pool starts, and is applied first below.
        let last_good = match desired.load_last_good() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "last good desired state unusable");
                None
            }
        };
        let twins = match &config.twins {
            Some(t) => {
                let mut t = t.clone();
                // The pool is built once: with no document kept from an earlier run, the one
                // the source serves now sizes it and pins its images.
                let first = match &last_good {
                    Some(_) => None,
                    None => desired.fetch_verified().await.ok(),
                };
                if let Some(v) = last_good.as_ref().or(first.as_ref()) {
                    for note in crate::twin::apply_pool_sizing(&mut t, &v.state.twin_pools) {
                        tracing::warn!(%note, "twin pool sizing");
                    }
                }
                let manager = TwinManager::start(
                    t,
                    config.fakenet.clone(),
                    env.clone(),
                    gate.clone(),
                    object_sink.clone(),
                    options.twin_probes.clone(),
                    options.twin_driver.clone(),
                )
                .await?;
                manager.remember_actors_in(state.clone());
                if config.state.actor_key == crate::config::ActorKey::None {
                    tracing::warn!(
                        "state.actor_key is none: no actor is remembered, so no connection \
                         qualifies for a twin by what earlier ones showed"
                    );
                }
                Some(manager)
            }
            None => None,
        };
        let shared = SharedDeps {
            env: env.clone(),
            state,
            handlers,
            http: config.http.clone(),
            config: config.clone(),
            metrics: metrics.clone(),
            twins: twins.clone(),
            honeytokens: Arc::new(
                NodeHoneytokens::load(
                    &config.honeytokens,
                    config.node.state_dir.as_deref(),
                    env.as_ref(),
                )?
                .with_platform_minter(
                    &config.honeytokens,
                    config.node.state_dir.as_deref(),
                    env.clone(),
                )?,
            ),
            scope: Arc::new(crate::shared::scope::DecoyScope::new()),
        };

        // Catalogue, services, frontend, reconciler.
        let catalog = Arc::new(Catalog::new(
            config.catalog.clone(),
            config.node.state_dir.clone(),
            env.clone(),
        )?);
        let delivery = node_catalogue(&config, options.catalogue_source.clone(), &catalog, &env)?
            .map(Arc::new);
        // A node that takes no content still says what it applies and what it refuses.
        let reporter = match &delivery {
            Some(d) => Some(d.reporter()),
            None => {
                let source: Option<Arc<dyn CatalogueSource>> =
                    match options.catalogue_source.clone() {
                        Some(source) => Some(source),
                        None if config.desired_state.url.is_some() => {
                            Some(Arc::new(HttpsCatalogueSource::new(&config.desired_state)?))
                        }
                        None => None,
                    };
                source.map(|source| Arc::new(Reporter::new(source, env.clone())))
            }
        };
        let mut registry = Registry::builtin();
        for s in options.services {
            registry = registry.with(s);
        }
        let mut tunnel: Option<Arc<TunnelFrontend>> = None;
        let frontend: Arc<dyn Frontend> = match options.frontend.clone() {
            Some(f) => f,
            None => match config.frontend.kind {
                FrontendKind::Socket => Arc::new(SocketFrontend::new(config.frontend.clone())),
                FrontendKind::Tunnel => {
                    let t = TunnelFrontend::start(&config.frontend, catalog.clone(), env.clone())
                        .await?;
                    t.publish_events(sink.clone(), config.node.name.clone(), env.clone());
                    tunnel = Some(t.clone());
                    t
                }
            },
        };
        let sessions = CancellationToken::new();
        let reconciler = Arc::new(Reconciler::new(
            config.node.name.clone(),
            config.node.assignment,
            catalog,
            registry,
            shared,
            frontend.clone(),
            sessions.clone(),
            metrics.clone(),
        ));
        // Twin-first qualification learns from every session's credentials and commands.
        let sink: Arc<dyn EventSink> = match &twins {
            Some(t) => Arc::new(crate::twin::ActorFactsSink::new(sink, t.clone())),
            None => sink,
        };
        let pipeline_metrics = metrics.clone();
        let pipeline = Arc::new(Pipeline::new(
            config.node.name.clone(),
            sink,
            recorder.clone(),
            env.clone(),
            metrics.clone(),
            config.limits.clone(),
            config.state.actor_key,
        ));
        if let Some(hub) = crate::frontend::data::DataListenerHub::for_frontend(
            frontend.as_ref(),
            &config.frontend.data_listeners,
            env.clone(),
            metrics.clone(),
        ) {
            pipeline.set_data_listeners(hub);
        }
        let safety = Safety::new(&config.safety, gate);
        if let Some(t) = &twins {
            safety.set_twins(t.clone());
        }
        if tunnel.is_some()
            && let Some(cfg) = &config.frontend.tunnel
            && matches!(cfg.sensors_from, SensorSource::Config | SensorSource::Both)
        {
            safety.set_static_sensors(
                cfg.sensors
                    .iter()
                    .map(|s| (s.id.clone(), s.addresses.clone())),
            );
        }
        pipeline.set_safety(safety.clone());
        if let Some(t) = &twins {
            t.outbound().bind(
                config.outbound.clone(),
                Binding {
                    sink: pipeline.sink().clone(),
                    recorder: recorder.clone(),
                    node: config.node.name.clone(),
                    metrics: pipeline_metrics,
                },
            );
            pipeline.set_outbound(t.outbound().clone());
        }
        let plan = config.kill_list_plan().or_else(|| {
            options.kill_source.as_ref().map(|_| {
                config
                    .safety
                    .kill_list
                    .clone()
                    .unwrap_or_default()
                    .plan(None)
            })
        });
        let kill_list = match plan {
            Some(plan) => {
                let source = match options.kill_source.clone() {
                    Some(s) => s,
                    None => kill_list::source(&plan, &config.desired_state)?,
                };
                Some(KillListManager::new(
                    source,
                    &plan,
                    &config.desired_state,
                    config.node.state_dir.as_deref(),
                    env.clone(),
                )?)
            }
            None => {
                tracing::warn!(
                    "no kill list: switches of the control plane do not reach this node"
                );
                None
            }
        };
        let inner = Arc::new(Inner {
            budgets: RwLock::new(Budgets::new(&config.limits, None)),
            datagram_slots: Arc::new(Semaphore::new(config.limits.max_datagrams_in_flight.max(1))),
            inflight: InFlight::new(&config.limits.datagram),
            refusals: RefusalReporter::new(config.limits.refusal_events.clone(), env.monotonic()),
            stop_ticks: CancellationToken::new(),
            config: config.clone(),
            env: env.clone(),
            metrics,
            publisher,
            sequencer,
            memory_bus,
            recorder,
            object_sink,
            spooling_objects,
            pipeline,
            reconciler,
            frontend: frontend.clone(),
            tunnel,
            node_cap: Mutex::new(None),
            desired_last_pull: desired.last_pull(),
            standing: desired.standing(),
            reporter,
            desired: tokio::sync::Mutex::new(desired),
            safety,
            kill_list,
            enforcing: tokio::sync::Mutex::new(()),
            sensor_order: tokio::sync::Mutex::new(()),
            applying: tokio::sync::Mutex::new(()),
            stops: Mutex::new(0),
            twins,
            delivery,
            stop_accepting: CancellationToken::new(),
            stop_loops: CancellationToken::new(),
            sessions,
            tracker: TaskTracker::new(),
            applied: AtomicBool::new(false),
            state: Mutex::new(None),
        });

        // The kill switches before anything is served: the files, the list stored by an earlier
        // run, the list the control plane has now.
        inner.safety.scan();
        if let Some(k) = &inner.kill_list {
            if k.load_stored() {
                inner.apply_kills().await;
            }
            inner.poll_kills().await;
        }
        // Desired state: the last good one first (with the content stored for it, without
        // asking the control plane), then the freshest available.
        if let Some(delivery) = &inner.delivery {
            Box::pin(delivery.load_stored()).await;
        }
        if let Some(v) = last_good {
            inner.apply(&v, Content::Stored).await;
        }
        if let Err(e) = inner.poll().await {
            tracing::warn!(error = %e, "no fresh desired state at start; serving the last good one");
        }

        let mut tasks = Vec::new();
        if let Some(rx) = frontend.take_inbound() {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.dispatch(rx).await }));
        }
        if let Some(rx) = frontend.take_datagrams() {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.dispatch(rx).await }));
        }
        let ticks = {
            let i = inner.clone();
            Some(tokio::spawn(async move { i.tick_loop().await }))
        };
        {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.poll_loop().await }));
        }
        {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.safety_loop().await }));
        }
        {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.kill_loop().await }));
        }
        if options.signals {
            let i = inner.clone();
            tasks.push(tokio::spawn(async move { i.signal_loop().await }));
        }
        let mut ops_addr = None;
        if options.ops
            && let Some(addr) = config.ops.listen
        {
            let (bound, task) = ops::serve(
                addr,
                inner.clone() as Arc<dyn OpsSource>,
                inner.stop_loops.clone(),
            )
            .await?;
            tracing::info!(%bound, "ops endpoint listening");
            ops_addr = Some(bound);
            tasks.push(task);
        }
        Ok(NodeHandle {
            inner,
            tasks,
            ticks,
            ops_addr,
        })
    }
}

impl Inner {
    /// Applies what `state` stops, without waiting for an application still building: the
    /// node switch, the twin switch, killed sensors and withdrawn decoys.
    async fn apply_stops(&self, state: &DesiredState, issues: &[FleetIssue]) {
        {
            let mut newest = self.stops.lock();
            if state.generation < *newest {
                return;
            }
            *newest = state.generation;
            let name = &self.config.node.name;
            let stopped = node_stopped(state, name);
            let served: BTreeSet<String> = match &stopped {
                Some(_) => BTreeSet::new(),
                None => select(state, issues, name, self.config.node.assignment)
                    .0
                    .iter()
                    .map(|d| d.id.to_string())
                    .collect(),
            };
            self.safety.apply_desired(state, stopped, served);
        }
        self.safety.sync(&self.reconciler.table());
        self.revoke_sensors().await;
    }

    async fn revoke_sensors(&self) {
        if let Some(t) = &self.tunnel {
            let _order = self.sensor_order.lock().await;
            t.set_killed(self.safety.killed_sensors()).await;
        }
    }

    async fn apply_kills(&self) {
        let Some(k) = &self.kill_list else {
            return;
        };
        let _enforcing = self.enforcing.lock().await;
        self.safety.apply_kill_list(&k.entries());
        self.safety.sync(&self.reconciler.table());
        self.revoke_sensors().await;
    }

    /// Fetches the kill list and applies it when the switches changed; returns whether they
    /// did.
    async fn poll_kills(&self) -> bool {
        let Some(k) = &self.kill_list else {
            return false;
        };
        let before = k.report().generation;
        let mut changed = self.pull_kills(k).await;
        if changed {
            self.apply_kills().await;
        }
        // Tell the control plane what is applied now, not an interval later.
        if k.report().generation != before && self.pull_kills(k).await {
            self.apply_kills().await;
            changed = true;
        }
        changed
    }

    /// One fetch of the kill list, counted by how it ended.
    async fn pull_kills(&self, k: &KillListManager) -> bool {
        let changed = k.poll().await;
        match k.report().status {
            KillStatus::Refused => Metrics::inc(&self.metrics.kill_list_refused),
            KillStatus::Unreachable => Metrics::inc(&self.metrics.kill_list_unreachable),
            KillStatus::Missing | KillStatus::Applied | KillStatus::Stale | KillStatus::Unsaved => {
            }
        }
        changed
    }

    async fn kill_loop(self: Arc<Self>) {
        let Some(every) = self.kill_list.as_ref().map(KillListManager::interval) else {
            return;
        };
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                () = self.stop_loops.cancelled() => return,
            }
            self.poll_kills().await;
        }
    }

    fn issues(&self, state: &DesiredState) -> Vec<FleetIssue> {
        state.validate(Timestamp::now(self.env.as_ref()))
    }

    /// Fetches what the decoys of `state` on this node refer to; whether that changed what
    /// their builds would take.
    async fn deliver(&self, state: &DesiredState) -> bool {
        let Some(delivery) = &self.delivery else {
            return false;
        };
        let issues = self.issues(state);
        let name = &self.config.node.name;
        let (served, _) = select(state, &issues, name, self.config.node.assignment);
        let wanted = Wanted::of(served);
        // A slow control plane does not hold up the shutdown.
        tokio::select! {
            changed = delivery.sync(&wanted) => changed,
            () = self.stop_accepting.cancelled() => false,
        }
    }

    /// Tells the control plane what this node runs, what it could not get, and why it does
    /// not apply what it was given.
    async fn report_content(&self) {
        let Some(reporter) = &self.reporter else {
            return;
        };
        let status = match &self.delivery {
            Some(delivery) => Some(delivery.status().await),
            None => None,
        };
        let local_content = status.is_none();
        let status = status.unwrap_or_default();
        let report = NodeReport {
            desired_generation: self.standing.confirmed(),
            catalogue_generation: status.generation,
            releases: self.reconciler.releases_in_use(),
            problems: status.problems,
            failed: self.reconciler.build_failures(),
            labelled_only: self.config.node.assignment == Assignment::Labelled,
            local_content,
            desired_state_problems: self.standing.problems(),
        };
        tokio::select! {
            () = reporter.send(report) => {}
            () = self.stop_accepting.cancelled() => {}
        }
    }

    async fn apply(&self, v: &Verified, content: Content) -> ReconcileReport {
        let state = &v.state;
        let issues = self.issues(state);
        // Stops first: they wait for no pool resizing, tunnel change or build.
        self.apply_stops(state, &issues).await;
        let applying = self.applying.lock().await;
        if matches!(content, Content::Fetch) {
            Box::pin(self.deliver(state)).await;
        }
        let newer = self
            .state
            .lock()
            .as_ref()
            .is_some_and(|c| c.generation > state.generation);
        if newer || self.stop_accepting.is_cancelled() {
            return self.reconciler.last_report().unwrap_or_default();
        }
        let name = &self.config.node.name;
        let cap =
            node_entry(state, name).map(|n| usize::try_from(n.max_sessions).unwrap_or(usize::MAX));
        {
            let mut current = self.node_cap.lock();
            if *current != cap {
                *self.budgets.write() = Budgets::new(&self.config.limits, cap);
                *current = cap;
            }
        }
        if let Some(t) = &self.twins {
            // Pool sizes and egress grants before the decoys' twin settings are built.
            t.set_desired(state).await;
        }
        if let Some(t) = &self.tunnel {
            // Sensors and stack personas first: the reconciler's endpoints are served on
            // the addresses the sensors carry.
            t.set_desired(state).await;
        }
        let report = self.reconciler.apply(state, &issues).await;
        self.safety.sync(&self.reconciler.table());
        self.desired.lock().await.mark_applied(v);
        *self.state.lock() = Some(Arc::new(state.clone()));
        self.applied.store(true, Ordering::Release);
        drop(applying);
        if matches!(content, Content::Fetch) {
            Box::pin(self.report_content()).await;
        }
        report
    }

    /// Reconciles the current desired state again when a running decoy's inputs changed on
    /// disk (persona, bundle, or a catalogue document its services read) or the control plane
    /// delivered other content. Returns the report when something was reconciled.
    async fn reload(&self) -> Option<ReconcileReport> {
        let applying = self.applying.lock().await;
        if self.stop_accepting.is_cancelled() {
            return None;
        }
        let Some(state) = self.state.lock().clone() else {
            // Nothing applied: what was refused is still said.
            drop(applying);
            Box::pin(self.report_content()).await;
            return None;
        };
        let delivered = Box::pin(self.deliver(&state)).await;
        let stale = self.reconciler.stale().await;
        if (!delivered && stale.is_empty()) || self.stop_accepting.is_cancelled() {
            drop(applying);
            Box::pin(self.report_content()).await;
            return None;
        }
        tracing::info!(decoys = ?stale, delivered, "catalogue content changed; rebuilding");
        let issues = self.issues(&state);
        self.apply_stops(&state, &issues).await;
        let report = self.reconciler.apply(&state, &issues).await;
        self.safety.sync(&self.reconciler.table());
        drop(applying);
        Box::pin(self.report_content()).await;
        Some(report)
    }

    /// Fetches the desired state; `Some` when there is a new one to apply.
    async fn fetch(&self) -> Result<Option<Box<Verified>>, FarmError> {
        // What could not be written before is written now, whatever the source answers.
        self.standing.store();
        let outcome = { self.desired.lock().await.poll().await };
        match outcome {
            Ok(PollOutcome::New(v)) => Ok(Some(v)),
            Ok(PollOutcome::Unchanged) => Ok(None),
            Err(e) => {
                match &e {
                    FarmError::Signature(_)
                    | FarmError::DesiredState(_)
                    | FarmError::NodeToken(_) => {
                        Metrics::inc(&self.metrics.desired_state_refused);
                    }
                    _ => Metrics::inc(&self.metrics.desired_state_unreachable),
                }
                Err(e)
            }
        }
    }

    async fn poll(&self) -> Result<Option<ReconcileReport>, FarmError> {
        match self.fetch().await {
            Ok(Some(v)) => Ok(Some(self.apply(&v, Content::Fetch).await)),
            Ok(None) => Ok(self.reload().await),
            Err(e) => {
                if refused(&e) {
                    Box::pin(self.report_content()).await;
                }
                Err(e)
            }
        }
    }

    async fn poll_loop(self: Arc<Self>) {
        let every = Duration::from_millis(self.config.desired_state.poll_interval_ms.max(100));
        // States are applied by their own task, so that the stops of the next one do not wait
        // for the builds of this one.
        let (tx, rx) = watch::channel(None::<Arc<Verified>>);
        let applier = tokio::spawn(self.clone().apply_loop(rx));
        let mut newest = None;
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = self.stop_loops.cancelled() => break,
            }
            match self.fetch().await {
                Ok(Some(v)) if newest.is_none_or(|g| v.state.generation > g) => {
                    newest = Some(v.state.generation);
                    let issues = self.issues(&v.state);
                    self.apply_stops(&v.state, &issues).await;
                    tx.send_replace(Some(Arc::new(*v)));
                }
                // Nothing new: the applier looks for changed catalogue documents.
                Ok(_) => tx.send_modify(|_| {}),
                Err(e) => {
                    tracing::warn!(error = %e, "desired state poll failed; keeping the current state");
                    // The applier reports it: nothing here waits for a build.
                    if refused(&e) {
                        tx.send_modify(|_| {});
                    }
                }
            }
        }
        drop(tx);
        let _ = applier.await;
    }

    async fn apply_loop(self: Arc<Self>, mut rx: watch::Receiver<Option<Arc<Verified>>>) {
        loop {
            tokio::select! {
                r = rx.changed() => if r.is_err() { return },
                () = self.stop_loops.cancelled() => return,
            }
            let next = rx.borrow_and_update().clone();
            let applied = self.state.lock().as_ref().map(|s| s.generation);
            match next {
                Some(v) if applied.is_none_or(|g| v.state.generation > g) => {
                    self.apply(&v, Content::Fetch).await;
                }
                _ => {
                    self.reload().await;
                }
            }
        }
    }

    async fn safety_loop(self: Arc<Self>) {
        let every = self
            .config
            .safety
            .check_interval_ms
            .map_or(SAFETY_INTERVAL, |ms| Duration::from_millis(ms.max(50)));
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = self.stop_loops.cancelled() => return,
            }
            self.safety.scan();
            self.safety.sync(&self.reconciler.table());
        }
    }

    #[cfg(unix)]
    async fn signal_loop(self: Arc<Self>) {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut usr1) = signal(SignalKind::user_defined1()) else {
            return;
        };
        let Ok(mut hup) = signal(SignalKind::hangup()) else {
            return;
        };
        loop {
            tokio::select! {
                s = usr1.recv() => {
                    if s.is_none() { return; }
                    tracing::warn!("SIGUSR1: node kill switch engaged");
                    self.safety.kill_from_signal("SIGUSR1");
                    self.safety.sync(&self.reconciler.table());
                }
                s = hup.recv() => {
                    if s.is_none() { return; }
                    tracing::info!("SIGHUP: reloading changed catalogue documents");
                    self.reconciler.retry_refused();
                    let _ = self.reload().await;
                }
                () = self.stop_loops.cancelled() => return,
            }
        }
    }

    #[cfg(not(unix))]
    async fn signal_loop(self: Arc<Self>) {}

    fn refuse(&self, accepted: Accepted) {
        if self.config.limits.over_budget == OverBudget::Reset
            && let Some(a) = &accepted.abort
        {
            a.reset();
        }
        drop(accepted);
    }

    async fn dispatch(self: Arc<Self>, mut rx: mpsc::Receiver<Inbound>) {
        loop {
            let item = tokio::select! {
                i = rx.recv() => i,
                () = self.stop_accepting.cancelled() => None,
            };
            match item {
                None => return,
                Some(Inbound::Stream(a)) => self.on_stream(a).await,
                Some(Inbound::Datagram(d)) => self.on_datagram(d),
            }
        }
    }

    async fn on_stream(self: &Arc<Self>, accepted: Accepted) {
        let table = self.reconciler.table();
        let Some((decoy, index)) = table.route_of(&accepted.endpoint) else {
            Metrics::inc(&self.metrics.refused_unrouted);
            self.refuse(accepted);
            return;
        };
        let local = accepted.endpoint.addr.ip();
        if self.safety.blocked(&decoy.id, local).is_some() || decoy.killed().is_some() {
            Metrics::inc(&self.metrics.refused_killed);
            self.metrics.decoy(&decoy.id, DecoyCounter::Refused);
            if let Some(a) = &accepted.abort {
                a.reset();
            }
            drop(accepted);
            return;
        }
        let budgets = self.budgets.read().clone();
        let slot = tokio::select! {
            s = budgets.global_slot() => s,
            () = self.stop_accepting.cancelled() => None,
        };
        let Some(slot) = slot else {
            self.refuse(accepted);
            return;
        };
        match budgets.admit(
            slot,
            accepted.peer.ip(),
            &decoy.id,
            accepted.endpoint.addr,
            decoy.session_cap,
        ) {
            Ok(permit) => {
                let pipeline = self.pipeline.clone();
                self.tracker.spawn(async move {
                    pipeline.run_stream(accepted, decoy, index, permit).await;
                });
            }
            Err(r) => {
                let by = match r {
                    BudgetRefusal::PerSource => {
                        Metrics::inc(&self.metrics.refused_per_source);
                        RefusedBy::StreamPerSource
                    }
                    BudgetRefusal::PerDecoy => {
                        Metrics::inc(&self.metrics.refused_per_decoy);
                        RefusedBy::StreamPerDecoy
                    }
                    BudgetRefusal::PerSurface => {
                        Metrics::inc(&self.metrics.refused_per_surface);
                        RefusedBy::StreamPerSurface
                    }
                };
                self.metrics.decoy(&decoy.id, DecoyCounter::Refused);
                let peer = accepted.peer;
                self.refuse(accepted);
                self.note_refusal(&decoy, index, peer, rsh_base::Transport::Tcp, by);
            }
        }
    }

    fn on_datagram(self: &Arc<Self>, datagram: Datagram) {
        let table = self.reconciler.table();
        let Some((decoy, index)) = table.route_of(&datagram.endpoint) else {
            Metrics::inc(&self.metrics.refused_unrouted);
            return;
        };
        let local = datagram.endpoint.addr.ip();
        if self.safety.blocked(&decoy.id, local).is_some() || decoy.killed().is_some() {
            Metrics::inc(&self.metrics.refused_killed);
            return;
        }
        let udp = rsh_base::Transport::Udp;
        let Ok(slot) = self.datagram_slots.clone().try_acquire_owned() else {
            Metrics::inc(&self.metrics.refused_datagram_budget);
            self.note_refusal(&decoy, index, datagram.peer, udp, RefusedBy::DatagramNode);
            return;
        };
        let permit =
            match self
                .inflight
                .admit(&decoy.id, datagram.endpoint.addr, datagram.peer.ip())
            {
                Ok(p) => p,
                Err(InFlightRefusal::Surface) => {
                    Metrics::inc(&self.metrics.refused_datagram_surface);
                    self.note_refusal(
                        &decoy,
                        index,
                        datagram.peer,
                        udp,
                        RefusedBy::DatagramSurface,
                    );
                    return;
                }
                Err(InFlightRefusal::Source) => {
                    Metrics::inc(&self.metrics.refused_datagram_source);
                    self.note_refusal(&decoy, index, datagram.peer, udp, RefusedBy::DatagramSource);
                    return;
                }
            };
        let pipeline = self.pipeline.clone();
        self.tracker.spawn(async move {
            pipeline.run_datagram(datagram, decoy, index).await;
            drop(permit);
            drop(slot);
        });
    }

    /// Notes a refusal by a budget; emits the events the reporter lets through (in the
    /// background: the caller is on the accept or datagram path).
    fn note_refusal(
        self: &Arc<Self>,
        decoy: &Arc<BuiltDecoy>,
        route: usize,
        peer: SocketAddr,
        transport: rsh_base::Transport,
        by: RefusedBy,
    ) {
        let notices =
            self.refusals
                .refused(self.env.monotonic(), decoy, route, peer, transport, by);
        if notices.is_empty() {
            return;
        }
        let this = self.clone();
        self.tracker.spawn(async move {
            for n in notices {
                this.emit_refusal(&n).await;
            }
        });
    }

    async fn emit_refusal(&self, n: &RefusalNotice) {
        if let Some((emitter, event)) = self.pipeline.refusal_event(n) {
            emitter.emit(event).await;
            Metrics::inc(&self.metrics.budget_refusal_events);
        }
    }

    /// Emits the summaries of refusal windows that are over (all of them when `all`).
    async fn report_refusals(&self, all: bool) {
        for n in self.refusals.due(self.env.monotonic(), all) {
            self.emit_refusal(&n).await;
        }
    }

    /// The instances of the routing table, deduplicated, with their decoy and routes.
    fn instances(&self) -> HashMap<usize, Ticked> {
        let table = self.reconciler.table();
        let mut out: HashMap<usize, Ticked> = HashMap::new();
        for decoy in table.decoys().values() {
            for (i, route) in decoy.routes.iter().enumerate() {
                let key = Arc::as_ptr(&route.instance).cast::<()>() as usize;
                out.entry(key)
                    .or_insert_with(|| Ticked {
                        instance: route.instance.clone(),
                        decoy: decoy.clone(),
                        routes: Vec::new(),
                        ctx: None,
                    })
                    .routes
                    .push(i);
            }
        }
        out
    }

    fn tick_ctx(&self, t: &Ticked) -> Option<TickCtx> {
        let first = *t.routes.first()?;
        Some(TickCtx {
            decoy_id: t.decoy.id.clone(),
            locals: t
                .routes
                .iter()
                .filter_map(|r| t.decoy.routes.get(*r).map(|r| r.endpoint.addr))
                .collect(),
            emitter: self.pipeline.timer_emitter(&t.decoy, first)?,
            cancel: t.decoy.session_token(),
            env: self.pipeline_env(),
            metrics: self.metrics.clone(),
        })
    }

    fn pipeline_env(&self) -> Arc<dyn Env> {
        self.env.clone()
    }

    /// Calls the shutdown hook of `t`, bounded by the tick timeout, isolated from panics.
    async fn shutdown_instance(&self, t: Ticked) {
        let ctx = match t.ctx.clone() {
            Some(c) => Some(c),
            None => self.tick_ctx(&t),
        };
        let Some(ctx) = ctx else {
            return;
        };
        let limit = Duration::from_millis(self.config.limits.datagram.tick_timeout_ms.max(1));
        let emitter = ctx.emitter.clone();
        let task = tokio::spawn(t.instance.shutdown(ctx));
        match tokio::time::timeout(limit, task).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if e.is_panic() {
                    Metrics::inc(&self.metrics.tick_panics);
                }
            }
            Err(_) => Metrics::inc(&self.metrics.tick_timeouts),
        }
        emitter.flush_dropped().await;
    }

    /// Drives the timer hooks: every `limits.datagram.tick_interval_ms`, ticks the instances
    /// that ask for it (never two ticks of one instance at once), sends what they return
    /// through the guard, calls the shutdown hook of instances that left the routing table,
    /// and closes due aggregate sessions. On stop, calls every remaining shutdown hook and
    /// closes every aggregate session.
    async fn tick_loop(self: Arc<Self>) {
        let limits = self.config.limits.datagram.clone();
        let every = Duration::from_millis(limits.tick_interval_ms.max(1));
        let limit = Duration::from_millis(limits.tick_timeout_ms.max(1));
        let mut known: HashMap<usize, Ticked> = HashMap::new();
        loop {
            let stopped = tokio::select! {
                () = tokio::time::sleep(every) => false,
                () = self.stop_ticks.cancelled() => true,
            };
            let current = self.instances();
            let gone: Vec<usize> = known
                .keys()
                .filter(|k| !current.contains_key(k))
                .copied()
                .collect();
            for k in gone {
                if let Some(t) = known.remove(&k) {
                    self.shutdown_instance(t).await;
                }
            }
            for (k, mut t) in current {
                match known.get_mut(&k) {
                    Some(old) => {
                        old.decoy = t.decoy;
                        old.routes = std::mem::take(&mut t.routes);
                        // After a released switch the timer gets a live token again.
                        if let Some(ctx) = &mut old.ctx
                            && ctx.cancel.is_cancelled()
                            && old.decoy.killed().is_none()
                        {
                            ctx.cancel = old.decoy.session_token();
                        }
                    }
                    None => {
                        t.ctx = self.tick_ctx(&t);
                        known.insert(k, t);
                    }
                }
            }
            if stopped {
                for (_, t) in known.drain() {
                    self.shutdown_instance(t).await;
                }
                self.pipeline.datagram_housekeeping(true).await;
                self.report_refusals(true).await;
                return;
            }
            let now = self.env.monotonic();
            let mut set = tokio::task::JoinSet::new();
            for (k, t) in &known {
                if !t.instance.wants_tick()
                    || t.decoy.killed().is_some()
                    || self.safety.decoy_killed(&t.decoy.id).is_some()
                {
                    continue;
                }
                let Some(ctx) = t.ctx.clone() else { continue };
                let instance = t.instance.clone();
                let key = *k;
                set.spawn(async move { (key, instance.tick(now, ctx).await) });
                Metrics::inc(&self.metrics.ticks);
            }
            let deadline = tokio::time::Instant::now() + limit;
            loop {
                let next = tokio::select! {
                    r = set.join_next() => r,
                    () = tokio::time::sleep_until(deadline) => {
                        let left = u64::try_from(set.len()).unwrap_or(u64::MAX);
                        self.metrics.tick_timeouts.fetch_add(left, Ordering::Relaxed);
                        set.abort_all();
                        break;
                    }
                };
                match next {
                    None => break,
                    Some(Ok((key, outs))) => {
                        if outs.is_empty() {
                            continue;
                        }
                        if let Some(t) = known.get(&key) {
                            self.pipeline
                                .send_unsolicited(&t.decoy, &t.routes, outs)
                                .await;
                        }
                    }
                    Some(Err(e)) => {
                        if e.is_panic() {
                            Metrics::inc(&self.metrics.tick_panics);
                        }
                    }
                }
            }
            for t in known.values() {
                if let Some(ctx) = &t.ctx {
                    ctx.emitter.report_dropped().await;
                }
            }
            self.pipeline.datagram_housekeeping(false).await;
            self.report_refusals(false).await;
        }
    }

    fn gauges(&self) -> Vec<(String, String, f64)> {
        #[allow(clippy::cast_precision_loss)]
        fn f(v: u64) -> f64 {
            v as f64
        }
        let h = self.publisher.health();
        let budgets = self.budgets.read().clone();
        let table = self.reconciler.table();
        let mut g = vec![
            (
                "bus_connected",
                "Bus connection up",
                f(u64::from(h.connected)),
            ),
            (
                "spool_queue_depth",
                "Events waiting in memory",
                f(h.queue_depth),
            ),
            (
                "spool_records",
                "Events spooled to disk",
                f(h.spool_records),
            ),
            ("spool_bytes", "Bytes spooled to disk", f(h.spool_bytes)),
            (
                "bus_published",
                "Events acknowledged by the bus",
                f(h.published),
            ),
            (
                "recorder_bytes_in_use",
                "Recorder memory in use",
                f(self.recorder.bytes_in_use()),
            ),
            (
                "sessions_active",
                "Sessions running",
                f(u64::try_from(budgets.in_use()).unwrap_or(u64::MAX)),
            ),
            (
                "sessions_capacity",
                "Session capacity",
                f(u64::try_from(budgets.capacity()).unwrap_or(u64::MAX)),
            ),
            (
                "decoys_running",
                "Decoys served",
                f(u64::try_from(table.decoys().len()).unwrap_or(u64::MAX)),
            ),
            (
                "endpoints",
                "Endpoints routed",
                f(u64::try_from(table.endpoints().len()).unwrap_or(u64::MAX)),
            ),
            (
                "node_killed",
                "Node kill switch engaged",
                f(u64::from(self.safety.node_killed().is_some())),
            ),
            (
                "twin_gate_open",
                "Twin gate open",
                f(u64::from(self.safety.gate().is_open())),
            ),
            (
                "kill_scan_failing",
                "Kill files that could not be read at the last scan",
                f(u64::from(self.safety.problem().is_some())),
            ),
            (
                "kill_switch_unknown_targets",
                "Sensor and group switches naming what this node has never heard of",
                f(u64::try_from(self.safety.unknown_targets().len()).unwrap_or(u64::MAX)),
            ),
            (
                "kill_scan_errors",
                "Scans that could not read every kill file",
                f(self.safety.scan_errors()),
            ),
            (
                "desired_generation",
                "Applied desired-state generation",
                f(self.state.lock().as_ref().map_or(0, |s| s.generation)),
            ),
        ];
        g.push((
            "desired_state_last_pull_timestamp_seconds",
            "When the first desired-state source last delivered a verified document; 0: never",
            f(self.desired_last_pull.load(Ordering::Relaxed)),
        ));
        if let Some(t) = &self.twins {
            let m = t.metrics();
            g.push((
                "twins_total",
                "Twins in the pool",
                f(u64::try_from(m.total_twins).unwrap_or(u64::MAX)),
            ));
            g.push((
                "twin_pools_refused",
                "Desired twin pools this node's kinds cannot honour",
                f(u64::try_from(t.refused_pools().len()).unwrap_or(u64::MAX)),
            ));
            g.push((
                "twin_pool_frozen",
                "The twin pool is frozen: it gives no twin",
                f(u64::from(matches!(m.mode, PoolMode::Frozen { .. }))),
            ));
            if let Some(answers) = t.agent_answers() {
                g.push((
                    "twin_agent_answers",
                    "The twin agent answered when last asked",
                    f(u64::from(answers)),
                ));
            }
        }
        if let Some(k) = &self.kill_list {
            let counts = k.counts();
            let size = |n: usize| f(u64::try_from(n).unwrap_or(u64::MAX));
            if let Some(n) = counts.unacknowledged {
                g.push((
                    "kill_switches_unacknowledged",
                    "Kill switches in force here that the control plane has not been told of",
                    size(n),
                ));
            }
            g.extend([
                (
                    "kill_switches_engaged",
                    "Kill switches of the signed lists in force on this node",
                    size(counts.engaged),
                ),
                (
                    "kill_list_stops_everything",
                    "The node stops everything because of the state of its kill list",
                    f(u64::from(counts.stops_everything)),
                ),
                (
                    "kill_list_last_pull_timestamp_seconds",
                    "When a kill list with a good signature was last received; 0: never",
                    f(k.last_pull()),
                ),
                (
                    "kill_list_ok",
                    "The newest kill list is applied and fresh",
                    f(u64::from(k.problem().is_none())),
                ),
                (
                    "kill_list_generation",
                    "Applied kill-list generation",
                    f(k.applied_generation()),
                ),
                (
                    "kill_list_age_seconds",
                    "Time since the applied kill list was signed; infinite with none",
                    k.age().map_or(f64::INFINITY, |a| f(a.as_secs())),
                ),
                (
                    "kill_list_errors",
                    "Kill-list fetches that failed and lists refused",
                    f(k.errors()),
                ),
            ]);
        }
        g.into_iter()
            .map(|(n, h, v)| (n.to_owned(), h.to_owned(), v))
            .collect()
    }
}

impl OpsSource for Inner {
    fn metrics_text(&self) -> String {
        let mut text = self.metrics.render(&self.gauges());
        if let Some(t) = &self.tunnel {
            t.render_metrics(&mut text);
        }
        text
    }

    fn readiness(&self) -> Result<(), String> {
        if !self.applied.load(Ordering::Acquire) {
            return Err("no desired state applied yet".into());
        }
        let list = self.kill_list.as_ref().and_then(KillListManager::problem);
        if let Some(r) = self.safety.node_killed() {
            // With the list's trouble: a switch in force does not hide that a restart might
            // not know it.
            return Err(match list {
                Some(p) => format!("kill switch: {r}; kill list: {p}"),
                None => format!("kill switch: {r}"),
            });
        }
        if let Some(p) = self.safety.problem() {
            return Err(format!("kill switches not fully read: {p}"));
        }
        if self
            .standing
            .problems()
            .contains(&DocumentFailure::NotStored)
        {
            return Err("the desired state is applied but not stored".into());
        }
        if let Some(p) = list {
            return Err(format!("kill list: {p}"));
        }
        if self.stop_accepting.is_cancelled() {
            return Err("draining".into());
        }
        Ok(())
    }
}

impl NodeHandle {
    /// Node counters.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.inner.metrics
    }

    /// The metrics page, as the ops endpoint serves it.
    pub fn metrics_text(&self) -> String {
        self.inner.metrics_text()
    }

    /// Readiness, as the ops endpoint reports it.
    pub fn readiness(&self) -> Result<(), String> {
        self.inner.readiness()
    }

    /// The ops endpoint's address, when started.
    pub fn ops_addr(&self) -> Option<SocketAddr> {
        self.ops_addr
    }

    /// The address a logical endpoint is bound to.
    pub fn bound(&self, endpoint: &Endpoint) -> Option<SocketAddr> {
        self.inner
            .frontend
            .bound()
            .into_iter()
            .find(|(e, _)| e == endpoint)
            .map(|(_, a)| a)
    }

    /// The last reconcile report.
    pub fn report(&self) -> Option<ReconcileReport> {
        self.inner.reconciler.last_report()
    }

    /// The applied desired-state generation.
    pub fn generation(&self) -> Option<u64> {
        self.inner.state.lock().as_ref().map(|s| s.generation)
    }

    /// Fetches the desired state now and applies it when it is new.
    pub async fn poll_now(&self) -> Result<Option<ReconcileReport>, FarmError> {
        self.inner.poll().await
    }

    /// Rebuilds the running decoys whose inputs changed on disk (persona, bundle, or a
    /// catalogue document their services read), keeping the current desired state. Also done
    /// at every desired-state poll that finds no new generation, and on `SIGHUP`. Returns the
    /// report when something was rebuilt.
    pub async fn reload(&self) -> Option<ReconcileReport> {
        self.inner.reload().await
    }

    /// Kill switches.
    pub fn safety(&self) -> &Arc<Safety> {
        &self.inner.safety
    }

    /// Fetches the kill list now and applies it; returns whether the switches changed.
    pub async fn poll_kills_now(&self) -> bool {
        self.inner.poll_kills().await
    }

    /// What the node tells the control plane about its kill list, when it polls one.
    pub fn kill_report(&self) -> Option<KillReport> {
        self.inner.kill_list.as_ref().map(KillListManager::report)
    }

    /// Applies the kill switches to the running decoys now.
    pub fn sync_safety(&self) {
        self.inner.safety.scan();
        self.inner.safety.sync(&self.inner.reconciler.table());
    }

    /// The manifest verification key.
    pub fn manifest_key(&self) -> TrustedKey {
        self.inner.recorder.trusted_key()
    }

    /// The recorder's object sink.
    pub fn object_sink(&self) -> &Arc<dyn ObjectSink> {
        &self.inner.object_sink
    }

    /// The object spool, when `recorder.sink.kind` is `s3`.
    pub fn object_spool(&self) -> Option<&Arc<SpoolingObjectSink>> {
        self.inner.spooling_objects.as_ref()
    }

    /// The event publisher (health).
    pub fn publisher(&self) -> &Arc<SpoolingPublisher> {
        &self.inner.publisher
    }

    /// The in-memory bus, when `bus.kind` is `memory` and no publisher was injected.
    pub fn memory_bus(&self) -> Option<&MemoryBus> {
        self.inner.memory_bus.as_ref()
    }

    /// The twin manager, when twins are configured.
    pub fn twins(&self) -> Option<&Arc<TwinManager>> {
        self.inner.twins.as_ref()
    }

    /// The datagram guard's and aggregation's sizes (memory bounds).
    pub fn datagram_state(&self) -> (crate::datagram::GuardStats, crate::datagram::TelemetryStats) {
        (
            self.inner.pipeline.guard().stats(),
            self.inner.pipeline.datagram_telemetry(),
        )
    }

    /// The tunnel frontend, with `frontend.kind: tunnel`.
    pub fn tunnel(&self) -> Option<&Arc<TunnelFrontend>> {
        self.inner.tunnel.as_ref()
    }

    /// Sessions currently running.
    pub fn active_sessions(&self) -> usize {
        self.inner.tracker.len()
    }

    /// Drains and stops the node.
    pub async fn shutdown(self) -> ShutdownReport {
        let inner = self.inner;
        tracing::info!(node = %inner.config.node.name, "draining");
        inner.stop_accepting.cancel();
        inner.frontend.shutdown().await;
        inner.tracker.close();
        let deadline = Duration::from_millis(inner.config.limits.drain_deadline_ms);
        let drained = tokio::time::timeout(deadline, inner.tracker.wait())
            .await
            .is_ok();
        let cancelled = if drained {
            0
        } else {
            let left = inner.tracker.len();
            tracing::warn!(
                sessions = left,
                "drain deadline passed; cancelling sessions"
            );
            if let Some(t) = &inner.twins {
                t.node_stopping();
            }
            inner.sessions.cancel();
            let _ = tokio::time::timeout(CANCEL_GRACE, inner.tracker.wait()).await;
            left
        };
        // Service shutdown hooks and the last aggregate sessions, before the decoys stop
        // and the bus flushes.
        inner.stop_ticks.cancel();
        if let Some(t) = self.ticks {
            let grace = Duration::from_millis(inner.config.limits.datagram.tick_timeout_ms)
                .saturating_mul(2)
                .saturating_add(FINISH_GRACE);
            let _ = tokio::time::timeout(grace, t).await;
        }
        {
            // No application of a desired state runs, or starts, past this point.
            let _applying = inner.applying.lock().await;
            inner.reconciler.stop_all().await;
        }
        inner.stop_loops.cancel();
        for t in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        if let Some(t) = &inner.twins {
            t.shutdown().await;
        }
        if let Some(o) = &inner.spooling_objects {
            o.shutdown(FLUSH_GRACE).await;
        }
        // Every event is numbered by now: a clean restart continues from here.
        inner.sequencer.close();
        if let Err(e) = inner.publisher.shutdown(FLUSH_GRACE).await {
            tracing::warn!(error = %e, "event publisher did not flush");
        }
        ShutdownReport { drained, cancelled }
    }
}
