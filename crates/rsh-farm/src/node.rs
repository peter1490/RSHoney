//! The node: wiring and lifecycle.
//!
//! [`Node::start`] builds the bus publisher (with the store-and-forward spool), the recorder,
//! the state store, the handler host, the twin pool, the catalogue, the frontend and the
//! reconciler; applies the last good desired state, then the freshest one it can fetch; and
//! starts the dispatcher, the desired-state poller, the kill-switch watcher and the ops
//! endpoint. [`NodeHandle::shutdown`] drains: it stops accepting, lets sessions finish until
//! `limits.drain_deadline_ms`, cancels what is left, then flushes the bus.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use rsh_core::fleet::DesiredState;
use rsh_core::ports::EventSink;
use rsh_profile::{MemoryStateStore, StateStore};
use rsh_recorder::{
    DirSink, FailurePolicy, FileCheckpointStore, ManifestSigner, MemorySink, ObjectSink,
    ObjectSource, Recorder, TrustedKey, recover_chain,
};
use rsh_twin::ContainmentProbe;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::budget::{Budgets, Refusal as BudgetRefusal};
use crate::catalog::Catalog;
use crate::config::{BusKind, FrontendKind, NodeConfig, OverBudget, RecorderSink, StateKind};
use crate::datagram::{InFlight, InFlightRefusal};
use crate::decoy::BuiltDecoy;
use crate::desired::{DesiredStateManager, PollOutcome, StateSource, Verified, trusted_keys};
use crate::error::FarmError;
use crate::events::BusEventSink;
use crate::frontend::socket::SocketFrontend;
use crate::frontend::tunnel::TunnelFrontend;
use crate::frontend::{Accepted, Datagram, Endpoint, Frontend, Inbound};
use crate::metrics::{DecoyCounter, Metrics};
use crate::objects::{ObjectUploader, SpoolingObjectSink, StoreUploader, s3_store};
use crate::ops::{self, OpsSource};
use crate::reconcile::{ReconcileReport, Reconciler, node_entry, node_stopped};
use crate::refusals::{RefusalNotice, RefusalReporter, RefusedBy};
use crate::safety::Safety;
use crate::sequence::EventSequencer;
use crate::services::registry::Registry;
use crate::services::{Service, ServiceInstance, SharedDeps, TickCtx};
use crate::session::Pipeline;
use crate::shared::handlers::ScriptHandlers;
use crate::shared::honeytokens::NodeHoneytokens;
use crate::shared::state::KvStateStore;
use crate::twin::{FarmRecorderObserver, TwinGate, TwinManager};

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
    /// Extra or replacement services.
    pub services: Vec<Arc<dyn Service>>,
    /// Extra containment probes for the twin pool.
    pub twin_probes: Vec<Arc<dyn ContainmentProbe>>,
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
            services: Vec::new(),
            twin_probes: Vec::new(),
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
    desired: tokio::sync::Mutex<DesiredStateManager>,
    safety: Arc<Safety>,
    twins: Option<Arc<TwinManager>>,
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

async fn build_publisher(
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

async fn build_state(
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
        let handlers: Option<Arc<dyn rsh_profile::HandlerHost>> = if config.http.handlers {
            match ScriptHandlers::new(
                rsh_script::HostConfig::default(),
                env.clone(),
                config.http.handler_state.clone(),
            ) {
                Ok(h) => Some(Arc::new(h)),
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
        };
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
                if let Some(v) = &last_good {
                    for note in crate::twin::apply_pool_sizing(&mut t, &v.state.twin_pools) {
                        tracing::warn!(%note, "twin pool sizing");
                    }
                }
                Some(
                    TwinManager::start(
                        t,
                        config.fakenet.clone(),
                        env.clone(),
                        gate.clone(),
                        object_sink.clone(),
                        options.twin_probes.clone(),
                    )
                    .await?,
                )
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
            desired: tokio::sync::Mutex::new(desired),
            safety,
            twins,
            stop_accepting: CancellationToken::new(),
            stop_loops: CancellationToken::new(),
            sessions,
            tracker: TaskTracker::new(),
            applied: AtomicBool::new(false),
            state: Mutex::new(None),
        });

        // Desired state: the last good one first, then the freshest available.
        inner.safety.scan();
        if let Some(v) = last_good {
            inner.apply(&v).await;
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
    async fn apply(&self, v: &Verified) -> ReconcileReport {
        let state = &v.state;
        let issues = self.desired.lock().await.issues(state);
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
        self.safety.set_desired(node_stopped(state, name));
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
        report
    }

    /// Reconciles the current desired state again when a running decoy's inputs changed on
    /// disk (persona, bundle, or a catalogue document its services read). Returns the report
    /// when something was rebuilt.
    async fn reload(&self) -> Option<ReconcileReport> {
        let stale = self.reconciler.stale().await;
        if stale.is_empty() {
            return None;
        }
        let state = self.state.lock().clone()?;
        tracing::info!(decoys = ?stale, "catalogue documents changed; rebuilding");
        let issues = self.desired.lock().await.issues(&state);
        let report = self.reconciler.apply(&state, &issues).await;
        self.safety.sync(&self.reconciler.table());
        Some(report)
    }

    async fn poll(&self) -> Result<Option<ReconcileReport>, FarmError> {
        let outcome = { self.desired.lock().await.poll().await };
        match outcome {
            Ok(PollOutcome::New(v)) => Ok(Some(self.apply(&v).await)),
            Ok(PollOutcome::Unchanged) => Ok(self.reload().await),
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

    async fn poll_loop(self: Arc<Self>) {
        let every = Duration::from_millis(self.config.desired_state.poll_interval_ms.max(100));
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = self.stop_loops.cancelled() => return,
            }
            if let Err(e) = self.poll().await {
                tracing::warn!(error = %e, "desired state poll failed; keeping the current state");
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
        if self.safety.decoy_killed(&decoy.id).is_some() || decoy.killed().is_some() {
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
        if self.safety.decoy_killed(&decoy.id).is_some() || decoy.killed().is_some() {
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
                "rsh_farm_bus_connected",
                "Bus connection up",
                f(u64::from(h.connected)),
            ),
            (
                "rsh_farm_spool_queue_depth",
                "Events waiting in memory",
                f(h.queue_depth),
            ),
            (
                "rsh_farm_spool_records",
                "Events spooled to disk",
                f(h.spool_records),
            ),
            (
                "rsh_farm_spool_bytes",
                "Bytes spooled to disk",
                f(h.spool_bytes),
            ),
            (
                "rsh_farm_bus_published",
                "Events acknowledged by the bus",
                f(h.published),
            ),
            (
                "rsh_farm_recorder_bytes_in_use",
                "Recorder memory in use",
                f(self.recorder.bytes_in_use()),
            ),
            (
                "rsh_farm_sessions_active",
                "Sessions running",
                f(u64::try_from(budgets.in_use()).unwrap_or(u64::MAX)),
            ),
            (
                "rsh_farm_sessions_capacity",
                "Session capacity",
                f(u64::try_from(budgets.capacity()).unwrap_or(u64::MAX)),
            ),
            (
                "rsh_farm_decoys_running",
                "Decoys served",
                f(u64::try_from(table.decoys().len()).unwrap_or(u64::MAX)),
            ),
            (
                "rsh_farm_endpoints",
                "Endpoints routed",
                f(u64::try_from(table.endpoints().len()).unwrap_or(u64::MAX)),
            ),
            (
                "rsh_farm_node_killed",
                "Node kill switch engaged",
                f(u64::from(self.safety.node_killed().is_some())),
            ),
            (
                "rsh_farm_twin_gate_open",
                "Twin gate open",
                f(u64::from(self.safety.gate().is_open())),
            ),
            (
                "rsh_farm_desired_generation",
                "Applied desired-state generation",
                f(self.state.lock().as_ref().map_or(0, |s| s.generation)),
            ),
        ];
        if let Some(t) = &self.twins {
            let m = t.metrics();
            g.push((
                "rsh_farm_twins_total",
                "Twins in the pool",
                f(u64::try_from(m.total_twins).unwrap_or(u64::MAX)),
            ));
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
        if let Some(r) = self.safety.node_killed() {
            return Err(format!("kill switch: {r}"));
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
        inner.reconciler.stop_all().await;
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
