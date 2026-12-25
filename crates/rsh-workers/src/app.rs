//! Wiring a configuration into a running pipeline: bus, sinks, state, operations endpoint;
//! the `--check` mode; and the replay command.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rsh_base::Env;
use rsh_bus::memory::MemoryBus;
use rsh_bus::{Consumer, ConsumerSource, KvSource, Provisioner, Publisher, Telemetry};
use tokio_util::sync::CancellationToken;

use crate::config::{
    BusConfig, BusKind, Override, PublishSinkConfig, StateConfig, StoreKind, StoreSinkConfig,
    WorkersConfig,
};
use crate::error::WorkerError;
use crate::metrics::Metrics;
use crate::pipeline::PipelineBuilder;
use crate::registry::{Registry, StageSelection};
use crate::sinks::store::{StoreBackends, StoreSinks};
use crate::sinks::{
    BusDerivedPublisher, DerivedPublisher, DerivedStore, EventStore, JsonlDerivedStore,
    JsonlEventStore, MemoryDerivedStore, MemoryEventStore, MemoryPublisher, SinkPolicy, Sinks,
};
use crate::source::{BusSource, JsonlSource, MessageSource};
use crate::stage::Services;
use crate::stages::publish::{DeliveryLedger, LedgerStats, StoreDeliveryLedger};
use crate::state::{
    FileStateBackend, KvStateBackend, MemoryStateBackend, StateBackend, StoreStateBackend,
    SweepStats,
};

/// The bus, as the traits the pipeline uses.
#[derive(Clone)]
pub struct BusHandles {
    /// Publisher (derived records).
    pub publisher: Arc<dyn Publisher>,
    /// Consumers (input).
    pub consumers: Arc<dyn ConsumerSource>,
    /// Key-value buckets (checkpoints).
    pub kv: Arc<dyn KvSource>,
    /// Provisioning.
    pub provisioner: Arc<dyn Provisioner>,
    /// Bus telemetry.
    pub telemetry: Telemetry,
}

impl std::fmt::Debug for BusHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusHandles").finish_non_exhaustive()
    }
}

impl BusHandles {
    /// From an in-process bus.
    pub fn memory(bus: Arc<MemoryBus>, telemetry: Telemetry) -> Self {
        Self {
            publisher: bus.clone(),
            consumers: bus.clone(),
            kv: bus.clone(),
            provisioner: bus,
            telemetry,
        }
    }

    /// Connects per `cfg`.
    pub async fn connect(cfg: &BusConfig, env: Arc<dyn Env>) -> Result<Self, WorkerError> {
        let telemetry = Telemetry::default();
        match cfg.kind {
            BusKind::Memory => Ok(Self::memory(
                Arc::new(MemoryBus::new(env, telemetry.clone())),
                telemetry,
            )),
            BusKind::Nats => {
                let n = cfg
                    .nats
                    .as_ref()
                    .ok_or_else(|| WorkerError::config("bus.nats is missing"))?;
                let bus = Arc::new(
                    rsh_bus::jetstream::JetStreamBus::connect(n, telemetry.clone()).await?,
                );
                Ok(Self {
                    publisher: bus.clone(),
                    consumers: bus.clone(),
                    kv: bus.clone(),
                    provisioner: bus,
                    telemetry,
                })
            }
        }
    }

    /// Prometheus text of the bus telemetry (rsh-bus's `prometheus_text`, every metric
    /// named `rsh_workers_bus_*`).
    pub fn render_metrics(&self) -> String {
        rsh_bus::prometheus_text(&self.telemetry.metrics.snapshot(), "rsh_workers_bus", &[])
    }
}

fn policy_or(p: &Option<SinkPolicy>) -> SinkPolicy {
    p.unwrap_or_default()
}

/// rsh-store, opened for the sinks, the checkpoints and the stages.
#[derive(Clone, Debug)]
pub struct StoreHandles {
    /// The backends.
    pub backends: StoreBackends,
    /// The sinks over them.
    pub sinks: StoreSinks,
}

/// Opens rsh-store when the configuration uses it (connections are lazy: nothing is contacted
/// here). Must run on the tokio runtime (it starts the ingester).
pub fn build_store(
    cfg: &WorkersConfig,
    env: Arc<dyn Env>,
) -> Result<Option<StoreHandles>, WorkerError> {
    if !cfg.uses_store() {
        return Ok(None);
    }
    let backends = match cfg.store.kind {
        StoreKind::Memory => StoreBackends::memory(env.clone()),
        StoreKind::Remote => StoreBackends::connect(&cfg.store.connection, env.clone())
            .map_err(|e| WorkerError::config(format!("store: {e}")))?,
    };
    let sinks = StoreSinks::build(&backends, env, &cfg.store.sinks)
        .map_err(|e| WorkerError::config(format!("store.sinks: {e}")))?;
    Ok(Some(StoreHandles { backends, sinks }))
}

/// Adds what the stages take from rsh-store to `services` (the object store for the malware
/// stage, the delivery ledger for the publish stage, the keyed documents holding the cluster
/// stage's analyst operation queue, the alert stage's first-seen memory and exposure
/// documents, and the analysts' verdicts the novelty stage applies), unless `services`
/// already has them.
pub fn store_services(
    mut services: Services,
    cfg: &WorkersConfig,
    store: &StoreHandles,
) -> Services {
    if cfg.store.objects && services.object_store().is_none() {
        services.insert(store.backends.objects.clone());
    }
    if cfg.store.delivery_ledger && services.get::<Arc<dyn DeliveryLedger>>().is_none() {
        let ledger = StoreDeliveryLedger::spawn(store.sinks.docs.clone(), 4096);
        services.insert(ledger.stats());
        let ledger: Arc<dyn DeliveryLedger> = ledger;
        services.insert(ledger);
    }
    if services
        .get::<crate::stages::cluster::ClusterOpsStore>()
        .is_none()
    {
        services.insert(crate::stages::cluster::ClusterOpsStore(
            store.backends.docs.clone(),
        ));
    }
    if services
        .get::<crate::stages::alert::AlertStateStore>()
        .is_none()
    {
        let docs: Arc<dyn rsh_core::ports::ActorStateStore> = store.backends.docs.clone();
        services.insert(crate::stages::alert::AlertStateStore(docs));
    }
    if services
        .get::<crate::stages::alert::EstateExposureStore>()
        .is_none()
    {
        let docs: Arc<dyn rsh_core::ports::ActorStateStore> = store.backends.docs.clone();
        services.insert(crate::stages::alert::EstateExposureStore(docs));
    }
    if services.get::<crate::console::ConsoleFeed>().is_none() {
        services.insert(crate::console::ConsoleFeed::new(
            store.backends.state.clone(),
            store.backends.docs.clone(),
            store.backends.env.clone(),
            cfg.store.console.clone(),
        ));
    }
    if services
        .get::<crate::stages::novelty::NoveltyVerdictStore>()
        .is_none()
    {
        services.insert(crate::stages::novelty::NoveltyVerdictStore(
            store.backends.docs.clone(),
        ));
    }
    services
}

/// Prometheus text of the store sinks' counters.
pub fn render_store_metrics(sinks: &StoreSinks) -> String {
    use std::sync::atomic::Ordering::Relaxed;
    let d = sinks.derived.stats();
    let e = sinks.events.stats();
    let i = sinks.events.ingest_stats();
    let mut o = String::new();
    let mut c = |name: &str, help: &str, v: u64| {
        o.push_str(&format!(
            "# HELP rsh_workers_store_{name} {help}\n# TYPE rsh_workers_store_{name} counter\nrsh_workers_store_{name} {v}\n"
        ));
    };
    c(
        "events_written_total",
        "Events confirmed written to the event store.",
        e.written.load(Relaxed),
    );
    c(
        "events_resubmitted_total",
        "Events queued again after the event store stayed unavailable.",
        e.resubmitted.load(Relaxed),
    );
    c(
        "events_rejected_total",
        "Events the event store refused (kept as documents).",
        e.rejected.load(Relaxed),
    );
    c(
        "events_replays_skipped_total",
        "Replayed events found stored and not written again.",
        e.replays_skipped.load(Relaxed),
    );
    c(
        "events_replay_lookups_failed_total",
        "Lookups for replayed events that failed (the events were written).",
        e.replay_lookups_failed.load(Relaxed),
    );
    c(
        "ingest_inserts_total",
        "Inserts sent to the event store (retries included).",
        i.inserts,
    );
    c("ingest_retries_total", "Insert retries.", i.retries);
    c(
        "docs_written_total",
        "Documents written (new or newer).",
        d.docs_written.load(Relaxed),
    );
    c(
        "docs_unchanged_total",
        "Documents already stored.",
        d.docs_unchanged.load(Relaxed),
    );
    c(
        "misses_counted_total",
        "Missed requests counted on a miss record.",
        d.misses_counted.load(Relaxed),
    );
    c(
        "misses_created_total",
        "Miss records created (new request shapes).",
        d.misses_created.load(Relaxed),
    );
    c(
        "misses_duplicate_total",
        "Missed requests counted before (redelivered).",
        d.misses_duplicate.load(Relaxed),
    );
    c(
        "misses_left_out_profile_total",
        "New shapes counted only on the overflow record: too many open misses of the profile.",
        d.misses_left_out_profile.load(Relaxed),
    );
    c(
        "misses_left_out_source_total",
        "New shapes counted only on the overflow record: too many of one source within an hour.",
        d.misses_left_out_source.load(Relaxed),
    );
    c(
        "misses_left_out_records_total",
        "New shapes counted only on the overflow record: too many miss records.",
        d.misses_left_out_records.load(Relaxed),
    );
    c(
        "misses_purged_total",
        "Miss records removed after the retention.",
        d.misses_purged.load(Relaxed),
    );
    c(
        "misses_failed_total",
        "Missed requests the state store refused to count.",
        d.misses_failed.load(Relaxed),
    );
    c(
        "rows_written_total",
        "State-store rows created or changed.",
        d.rows_written.load(Relaxed),
    );
    c(
        "rows_unchanged_total",
        "State-store rows already up to date.",
        d.rows_unchanged.load(Relaxed),
    );
    c(
        "rows_skipped_total",
        "State-store rows skipped (reference unknown or deleted).",
        d.rows_skipped.load(Relaxed),
    );
    c(
        "rows_refused_total",
        "State-store rows refused (kept as documents).",
        d.rows_refused.load(Relaxed),
    );
    let by_product = d.left_out_by_product();
    if !by_product.is_empty() {
        o.push_str(
            "# HELP rsh_workers_store_misses_left_out_total New shapes left out (counted only on the overflow record), by product and limit.\n# TYPE rsh_workers_store_misses_left_out_total counter\n",
        );
        for (product, counts) in by_product {
            // Profile names are letters, digits, `.`, `_` and `-` (rsh-core).
            for (limit, n) in crate::sinks::store::LEFT_OUT_LIMITS.iter().zip(counts) {
                o.push_str(&format!(
                    "rsh_workers_store_misses_left_out_total{{product=\"{product}\",limit=\"{limit}\"}} {n}\n"
                ));
            }
        }
    }

    o
}

fn need_store<'a>(
    store: Option<&'a StoreSinks>,
    what: &str,
) -> Result<&'a StoreSinks, WorkerError> {
    store.ok_or_else(|| WorkerError::config(format!("{what}: kind store needs the store section")))
}

fn store_event_sink(
    c: &StoreSinkConfig,
    store: Option<&StoreSinks>,
) -> Result<Option<Arc<dyn EventStore>>, WorkerError> {
    Ok(match c {
        StoreSinkConfig::Store => Some(need_store(store, "sinks.events")?.events.clone()),
        StoreSinkConfig::None => None,
        StoreSinkConfig::Memory { capacity, policy } => {
            let mut s = MemoryEventStore::new(*capacity);
            if let Some(p) = policy {
                s = s.with_policy(*p);
            }
            Some(Arc::new(s))
        }
        StoreSinkConfig::Jsonl { path, policy } => Some(Arc::new(
            JsonlEventStore::open(path, policy_or(policy)).map_err(WorkerError::Io)?,
        )),
    })
}

fn store_derived_sink(
    c: &StoreSinkConfig,
    store: Option<&StoreSinks>,
) -> Result<Option<Arc<dyn DerivedStore>>, WorkerError> {
    Ok(match c {
        StoreSinkConfig::Store => Some(need_store(store, "sinks.derived")?.derived.clone()),
        StoreSinkConfig::None => None,
        StoreSinkConfig::Memory { capacity, policy } => {
            let mut s = MemoryDerivedStore::new(*capacity);
            if let Some(p) = policy {
                s = s.with_policy(*p);
            }
            Some(Arc::new(s))
        }
        StoreSinkConfig::Jsonl { path, policy } => Some(Arc::new(
            JsonlDerivedStore::open(path, policy_or(policy)).map_err(WorkerError::Io)?,
        )),
    })
}

/// Builds the sinks of `cfg`.
pub fn build_sinks(
    cfg: &crate::config::SinksConfig,
    bus: Option<&BusHandles>,
    store: Option<&StoreSinks>,
) -> Result<Sinks, WorkerError> {
    let publisher: Option<Arc<dyn DerivedPublisher>> = match &cfg.publish {
        PublishSinkConfig::None => None,
        PublishSinkConfig::Memory { capacity } => Some(Arc::new(MemoryPublisher::new(*capacity))),
        PublishSinkConfig::Bus {
            prefix,
            producer_id,
            policy,
        } => {
            let b =
                bus.ok_or_else(|| WorkerError::config("sinks.publish: kind bus needs a bus"))?;
            Some(Arc::new(BusDerivedPublisher::new(
                b.publisher.clone(),
                prefix.clone(),
                producer_id.clone(),
                policy.unwrap_or(SinkPolicy {
                    max_batch: 64,
                    max_delay_ms: 50,
                    ..SinkPolicy::default()
                }),
            )))
        }
    };
    Ok(Sinks {
        events: store_event_sink(&cfg.events, store)?,
        derived: store_derived_sink(&cfg.derived, store)?,
        publisher,
    })
}

/// Builds the checkpoint backend of `cfg`, with the statistics of its orphan sweep when it
/// has one (the chunked backends).
pub async fn build_state_with_stats(
    cfg: &StateConfig,
    bus: Option<&BusHandles>,
    store: Option<&StoreBackends>,
) -> Result<(Arc<dyn StateBackend>, Option<Arc<SweepStats>>), WorkerError> {
    Ok(match cfg {
        StateConfig::Store {
            name,
            chunk_bytes,
            orphan_sweep,
        } => {
            let s =
                store.ok_or_else(|| WorkerError::config("state.store needs the store section"))?;
            let b = StoreStateBackend::new(s.docs.clone(), name, *chunk_bytes)
                .map_err(|e| WorkerError::config(format!("state.store: {e}")))?
                .with_orphan_sweep(*orphan_sweep);
            let stats = b.sweep_stats();
            (Arc::new(b), Some(stats))
        }
        StateConfig::Memory => (Arc::new(MemoryStateBackend::new()), None),
        StateConfig::File { path } => (Arc::new(FileStateBackend::new(path.clone())), None),
        StateConfig::Kv {
            bucket,
            namespace,
            chunk_bytes,
            orphan_sweep,
        } => {
            let b = bus.ok_or_else(|| WorkerError::config("state.kv needs a bus"))?;
            let kv = b.kv.open_kv(bucket).await?;
            let b =
                KvStateBackend::new(kv, namespace, *chunk_bytes)?.with_orphan_sweep(*orphan_sweep);
            let stats = b.sweep_stats();
            (Arc::new(b), Some(stats))
        }
    })
}

/// Builds the checkpoint backend of `cfg`.
pub async fn build_state(
    cfg: &StateConfig,
    bus: Option<&BusHandles>,
    store: Option<&StoreBackends>,
) -> Result<Arc<dyn StateBackend>, WorkerError> {
    Ok(build_state_with_stats(cfg, bus, store).await?.0)
}

/// Prometheus text of the checkpoint orphan sweep.
pub fn render_sweep_metrics(s: &SweepStats) -> String {
    use std::sync::atomic::Ordering::Relaxed;
    let mut o = String::new();
    for (name, help, v) in [
        ("sweeps_total", "Orphan sweeps run.", s.sweeps.load(Relaxed)),
        (
            "deleted_total",
            "Orphan checkpoint keys deleted.",
            s.deleted.load(Relaxed),
        ),
        (
            "truncated_total",
            "Sweeps that hit their listing or delete bound.",
            s.truncated.load(Relaxed),
        ),
        (
            "failed_total",
            "Sweeps that failed.",
            s.failed.load(Relaxed),
        ),
    ] {
        o.push_str(&format!(
            "# HELP rsh_workers_checkpoint_orphan_{name} {help}\n# TYPE rsh_workers_checkpoint_orphan_{name} counter\nrsh_workers_checkpoint_orphan_{name} {v}\n"
        ));
    }
    o
}

/// Prometheus text of the publish stage's delivery ledger writer.
pub fn render_ledger_metrics(s: &LedgerStats) -> String {
    use std::sync::atomic::Ordering::Relaxed;
    let mut o = String::new();
    for (name, help, v) in [
        (
            "written_total",
            "Delivered ids written to the ledger.",
            s.written.load(Relaxed),
        ),
        (
            "dropped_total",
            "Delivered ids not queued (queue full).",
            s.dropped.load(Relaxed),
        ),
        (
            "failed_total",
            "Ledger writes that failed.",
            s.failed.load(Relaxed),
        ),
    ] {
        o.push_str(&format!(
            "# HELP rsh_workers_delivery_ledger_{name} {help}\n# TYPE rsh_workers_delivery_ledger_{name} counter\nrsh_workers_delivery_ledger_{name} {v}\n"
        ));
    }
    o
}

/// A pipeline builder from the configuration (without sinks, state or source).
pub fn pipeline_builder(
    cfg: &WorkersConfig,
    env: Arc<dyn Env>,
    registry: Registry,
    services: Services,
) -> PipelineBuilder {
    PipelineBuilder::new(env)
        .registry(registry)
        .selection(cfg.selection.clone())
        .stage_configs(cfg.stages.clone())
        .services(services)
        .config(cfg.pipeline.clone())
}

/// What `--check` established.
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// Stages that would run, in order.
    pub plan: Vec<String>,
    /// Environment overrides applied.
    pub overrides: Vec<Override>,
}

/// `--check`: validates the configuration, the stage plan and every stage section (loading
/// the files they name), without connecting anywhere or starting anything.
pub fn check(
    cfg: &WorkersConfig,
    env: Arc<dyn Env>,
    registry: Registry,
    services: Services,
    overrides: Vec<Override>,
) -> Result<CheckReport, WorkerError> {
    cfg.validate()?;
    let plan = pipeline_builder(cfg, env, registry, services).check()?;
    Ok(CheckReport {
        plan: plan.stage_names().into_iter().map(str::to_owned).collect(),
        overrides,
    })
}

/// One line of the reachability check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// What was checked (`bus`, `clickhouse`, `postgres`, `s3`).
    pub what: String,
    /// Usable.
    pub ok: bool,
    /// Detail (latency, schema, error).
    pub detail: String,
}

/// `--check`, second part: connects to the bus and to rsh-store and asks each for its health
/// (reachability and schema version). Read-only: nothing is provisioned, migrated or written.
pub async fn check_reachability(cfg: &WorkersConfig, env: Arc<dyn Env>) -> Vec<Reach> {
    let mut out = Vec::new();
    if cfg.bus.kind == BusKind::Nats {
        match BusHandles::connect(&cfg.bus, env.clone()).await {
            Ok(_) => out.push(Reach {
                what: "bus".into(),
                ok: true,
                detail: "connected".into(),
            }),
            Err(e) => out.push(Reach {
                what: "bus".into(),
                ok: false,
                detail: e.to_string(),
            }),
        }
    }
    if cfg.uses_store() && cfg.store.kind == StoreKind::Remote {
        match StoreBackends::connect(&cfg.store.connection, env) {
            Err(e) => out.push(Reach {
                what: "store".into(),
                ok: false,
                detail: e.to_string(),
            }),
            Ok(b) => {
                for r in b.health().await {
                    let ok = r.reachable && r.schema_current;
                    out.push(Reach {
                        what: r.backend.to_owned(),
                        ok,
                        detail: format!(
                            "{} ms{}",
                            r.latency_ms,
                            r.detail.map(|d| format!("; {d}")).unwrap_or_default()
                        ),
                    });
                }
            }
        }
    }
    out
}

/// The configured consumers the workers read.
fn consumers_read(cfg: &WorkersConfig) -> impl Iterator<Item = &rsh_bus::ConsumerSpec> {
    let read = &cfg.source.consumers;
    let consumers = cfg.bus.topology.iter().flat_map(|t| &t.consumers);
    consumers.filter(|c| {
        read.iter()
            .any(|r| r.stream == c.stream && r.name == c.name)
    })
}

/// The configured wait, raised to the longest acknowledgement wait of the consumers read.
fn redelivery_wait_ms(cfg: &WorkersConfig) -> u64 {
    let longest = consumers_read(cfg).map(|c| c.ack_wait_ms).max();
    cfg.pipeline.redelivery_wait_ms.max(longest.unwrap_or(0))
}

/// The configured limit, lowered below `max_ack_pending` of every consumer read. A bus hands
/// out nothing while that many messages are unacknowledged, which must not look as if it had
/// no more: with a lower limit here, some of them then wait at admission.
fn in_flight_max(cfg: &WorkersConfig) -> usize {
    let window = consumers_read(cfg).map(|c| c.max_ack_pending).min();
    let below = window.map_or(usize::MAX, |w| {
        usize::try_from(w.saturating_sub(1)).unwrap_or(usize::MAX)
    });
    cfg.pipeline.in_flight_max.min(below.max(1))
}

async fn bind_consumers(
    cfg: &WorkersConfig,
    bus: &BusHandles,
) -> Result<Vec<Arc<dyn Consumer>>, WorkerError> {
    let mut out = Vec::new();
    for c in &cfg.source.consumers {
        out.push(bus.consumers.bind_consumer(&c.stream, &c.name).await?);
    }
    Ok(out)
}

/// Runs the workers until `shutdown`, then drains (at most `drain_timeout`).
pub async fn run(
    cfg: WorkersConfig,
    env: Arc<dyn Env>,
    registry: Registry,
    services: Services,
    shutdown: CancellationToken,
    drain_timeout: Duration,
) -> Result<(), WorkerError> {
    cfg.validate()?;
    cfg.production_guard()?;
    let mut cfg = cfg;
    cfg.pipeline.redelivery_wait_ms = redelivery_wait_ms(&cfg);
    cfg.pipeline.in_flight_max = in_flight_max(&cfg);
    let bus = BusHandles::connect(&cfg.bus, env.clone()).await?;
    if cfg.bus.provision
        && let Some(t) = &cfg.bus.topology
    {
        let report = bus.provisioner.provision(t).await?;
        tracing::info!(?report, "topology provisioned");
    }
    let store = build_store(&cfg, env.clone())?;
    let mut services = match &store {
        Some(s) => store_services(services, &cfg, s),
        None => services,
    };
    let baseline_job = start_baseline_job(&cfg, store.as_ref(), env.clone(), &mut services).await?;
    // What the console holds is read before the first item, then polled; the engine
    // instances report what they run.
    let console = services.get::<crate::console::ConsoleFeed>();
    let console_cancel = shutdown.child_token();
    let console_task = match &console {
        Some(feed) => {
            load_console(feed).await;
            feed.start_reporting();
            Some(feed.spawn_poller(console_cancel.clone()))
        }
        None => None,
    };
    let (state, sweep_stats) =
        build_state_with_stats(&cfg.state, Some(&bus), store.as_ref().map(|s| &s.backends)).await?;
    let sinks = build_sinks(&cfg.sinks, Some(&bus), store.as_ref().map(|s| &s.sinks))?;
    let metrics = Arc::new(Metrics::default());
    let ops_cancel = shutdown.child_token();
    let ops_state = crate::ops::OpsState::new(metrics.clone());
    let ops_task = if cfg.ops.disabled {
        None
    } else {
        let listener = crate::ops::bind(&cfg.ops).await?;
        let b = bus.clone();
        ops_state.add_metrics(Arc::new(move || b.render_metrics()));
        if let Some(s) = &store {
            let sinks = s.sinks.clone();
            ops_state.add_metrics(Arc::new(move || render_store_metrics(&sinks)));
        }
        if let Some((job, _)) = &baseline_job {
            let job = job.clone();
            ops_state.add_metrics(Arc::new(move || job.render_metrics()));
        }
        if let Some(st) = sweep_stats.clone() {
            ops_state.add_metrics(Arc::new(move || render_sweep_metrics(&st)));
        }
        if let Some(st) = services.get::<Arc<LedgerStats>>() {
            ops_state.add_metrics(Arc::new(move || render_ledger_metrics(&st)));
        }
        let (addr, h) = crate::ops::spawn(listener, ops_state.clone(), ops_cancel.clone())?;
        tracing::info!(%addr, "ops endpoint listening");
        Some(h)
    };
    let consumers = bind_consumers(&cfg, &bus).await?;
    let pipeline = pipeline_builder(&cfg, env, registry, services)
        .metrics(metrics)
        .state(state)
        .sinks(sinks)
        .start(Box::new(BusSource::new(consumers)))
        .await?;
    ops_state.set_probe(pipeline.health());
    tracing::info!(stages = ?pipeline.plan(), "pipeline running");
    let probe = pipeline.health();
    let result = loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("draining");
                break pipeline.drain(drain_timeout).await;
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                if !probe.live() {
                    break pipeline.wait().await;
                }
            }
        }
    };
    ops_cancel.cancel();
    console_cancel.cancel();
    if let Some(h) = console_task {
        let _ = h.await;
    }
    if let Some(h) = ops_task {
        let _ = h.await;
    }
    if let Some((job, (cancel, task))) = baseline_job {
        cancel.cancel();
        let _ = task.await;
        // The final checkpoint handed the last deltas over: store them.
        if let Err(e) = job.flush().await {
            tracing::warn!(error = %e, "novelty baseline: final merge failed (the lanes keep the deltas)");
        }
    }
    result
}

/// The first read of the console's records. A store that does not answer yet leaves the
/// files' configuration until the poller succeeds.
async fn load_console(feed: &crate::console::ConsoleFeed) {
    if let Err(e) = feed.refresh().await {
        tracing::warn!(error = %e, "the console's records are not read yet: the files alone apply");
    }
}

/// A running baseline job: the job, and how to stop its timer.
type BaselineJobHandle = (
    Arc<crate::stages::novelty::BaselineJob>,
    (CancellationToken, tokio::task::JoinHandle<()>),
);

/// Opens the novelty baseline job when `store.novelty_baseline.enabled` and the store is in
/// use, inserts its sink in `services` (unless one is there) and starts its timer.
async fn start_baseline_job(
    cfg: &WorkersConfig,
    store: Option<&StoreHandles>,
    env: Arc<dyn Env>,
    services: &mut Services,
) -> Result<Option<BaselineJobHandle>, WorkerError> {
    use crate::stages::novelty::{BaselineJob, DeltaSink, NoveltyConfig};
    let settings = &cfg.store.novelty_baseline;
    if !settings.enabled || services.get::<Arc<dyn DeltaSink>>().is_some() {
        return Ok(None);
    }
    let Some(store) = store else {
        return Err(WorkerError::config(
            "store.novelty_baseline.enabled needs the store (a store sink or state backend)",
        ));
    };
    let novelty: NoveltyConfig = match cfg.stages.get("novelty") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone())
            .map_err(|e| WorkerError::config(format!("stages.novelty: {e}")))?,
        _ => NoveltyConfig::default(),
    };
    let job = BaselineJob::open(
        store.backends.docs.clone(),
        settings,
        novelty.engine.state.clone(),
        env,
    )
    .await?;
    services.insert(job.sink());
    let cancel = CancellationToken::new();
    let task = job.clone().spawn(cancel.clone());
    tracing::info!(name = %settings.name, "novelty baseline job running");
    Ok(Some((job, (cancel, task))))
}

/// Where a replay reads from.
#[derive(Debug, Clone)]
pub enum ReplayInput {
    /// A JSON-lines file: raw events, or the event store's own `{key, event}` lines.
    Jsonl(PathBuf),
    /// A bus consumer created for the replay (it is read to the end).
    Bus {
        /// Stream.
        stream: String,
        /// Consumer.
        consumer: String,
    },
    /// An ephemeral consumer the replay creates on `stream`, starting at the first message
    /// stored at or after `from` (no scan of older messages) and ending at `to`. Needs a
    /// credential allowed to create consumers; the server removes the consumer after its
    /// inactivity threshold.
    BusFrom {
        /// Stream.
        stream: String,
        /// Only subjects matching one of these patterns (empty: all).
        filter_subjects: Vec<String>,
    },
}

/// A replay request.
#[derive(Debug, Clone)]
pub struct ReplayArgs {
    /// Input.
    pub input: ReplayInput,
    /// Events at or after this time (`@timestamp` for files, publish time for the bus).
    pub from: Option<SystemTime>,
    /// Events before this time.
    pub to: Option<SystemTime>,
    /// Stages to run (all enabled ones when `None`).
    pub stages: Option<Vec<String>>,
    /// Write events to this JSON-lines file instead of the configured event sink.
    pub events_out: Option<PathBuf>,
    /// Write derived records to this JSON-lines file instead of the configured sink.
    pub derived_out: Option<PathBuf>,
    /// Publish derived records with the configured publisher (off by default).
    pub publish: bool,
    /// Do not reuse the idempotency keys found in stored events.
    pub fresh_keys: bool,
    /// Longest line read from a file.
    pub max_line: usize,
}

/// What a replay did.
#[derive(Debug, Clone, Default)]
pub struct ReplayReport {
    /// Messages read.
    pub received: u64,
    /// Events committed.
    pub committed: u64,
    /// Quarantined.
    pub quarantined: u64,
}

/// Re-runs a time range through chosen stages into chosen sinks. Outputs are keyed as in the
/// live run, so a replay into the same sinks writes nothing twice; misses are not counted. Checkpoints are kept in
/// memory (the live state is not touched) and ticks are off, so that the lane clocks follow
/// the replayed events only.
pub async fn replay(
    mut cfg: WorkersConfig,
    env: Arc<dyn Env>,
    registry: Registry,
    services: Services,
    args: ReplayArgs,
) -> Result<ReplayReport, WorkerError> {
    cfg.pipeline.tick_interval_ms = 0;
    // Miss records count events by marks that are kept a few days: a replay of older events
    // would count them a second time.
    cfg.store.sinks.mapping.misses.enabled = false;
    if let Some(stages) = &args.stages {
        cfg.selection = StageSelection {
            only: Some(stages.clone()),
            disabled: cfg.selection.disabled.clone(),
        };
    }
    if !args.fresh_keys && matches!(args.input, ReplayInput::Jsonl(_)) {
        let section = cfg
            .stages
            .entry("ingest".to_owned())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(o) = section.as_object_mut() {
            o.insert("trust_pipeline_key".into(), serde_json::Value::Bool(true));
        }
    }
    if let Some(p) = &args.events_out {
        cfg.sinks.events = StoreSinkConfig::Jsonl {
            path: p.clone(),
            policy: None,
        };
    }
    if let Some(p) = &args.derived_out {
        cfg.sinks.derived = StoreSinkConfig::Jsonl {
            path: p.clone(),
            policy: None,
        };
    }
    if !args.publish {
        cfg.sinks.publish = PublishSinkConfig::None;
    }
    cfg.validate()?;
    let needs_bus = matches!(
        args.input,
        ReplayInput::Bus { .. } | ReplayInput::BusFrom { .. }
    ) || matches!(cfg.sinks.publish, PublishSinkConfig::Bus { .. });
    let bus = if needs_bus {
        Some(BusHandles::connect(&cfg.bus, env.clone()).await?)
    } else {
        None
    };
    let store = build_store(&cfg, env.clone())?;
    let services = match &store {
        Some(s) => store_services(services, &cfg, s),
        None => services,
    };
    // A replay runs what the console holds now, and reports nothing: it raises no alert of
    // its own to enforce.
    if let Some(feed) = services.get::<crate::console::ConsoleFeed>() {
        load_console(&feed).await;
    }
    let sinks = build_sinks(&cfg.sinks, bus.as_ref(), store.as_ref().map(|s| &s.sinks))?;
    let from = args.from.unwrap_or(SystemTime::UNIX_EPOCH);
    let to = args
        .to
        .unwrap_or_else(|| SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) * 4));
    let source: Box<dyn MessageSource> = match &args.input {
        ReplayInput::Jsonl(p) => Box::new(
            JsonlSource::open(p, args.max_line)
                .map_err(WorkerError::Io)?
                .with_range(from, to),
        ),
        ReplayInput::Bus { stream, consumer } => {
            let b = bus
                .as_ref()
                .ok_or_else(|| WorkerError::config("replay from the bus needs a bus"))?;
            let c = b.consumers.bind_consumer(stream, consumer).await?;
            Box::new(BusSource::new(vec![c]).replay(from, to))
        }
        ReplayInput::BusFrom {
            stream,
            filter_subjects,
        } => {
            let b = bus
                .as_ref()
                .ok_or_else(|| WorkerError::config("replay from the bus needs a bus"))?;
            let mut spec = rsh_bus::StartTimeSpec::new(stream.clone(), from);
            spec.filter_subjects = filter_subjects.clone();
            let c = b.consumers.bind_from_time(&spec).await?;
            Box::new(BusSource::new(vec![c]).replay_until(from, to))
        }
    };
    let metrics = Arc::new(Metrics::default());
    let pipeline = pipeline_builder(&cfg, env, registry, services)
        .metrics(metrics.clone())
        .state(Arc::new(MemoryStateBackend::new()))
        .sinks(sinks)
        .start(source)
        .await?;
    pipeline.wait().await?;
    let st = metrics.status();
    Ok(ReplayReport {
        received: st.received,
        committed: st.committed,
        quarantined: st.quarantined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConsumerRef;
    use rsh_bus::{ConsumerSpec, Topology};

    /// The pipeline takes less than any consumer it reads lets stay unacknowledged.
    #[test]
    fn the_in_flight_limit_stays_below_every_acknowledgement_window_read() {
        let consumer = |name: &str, max_ack_pending| ConsumerSpec {
            stream: "EVENTS".into(),
            name: name.into(),
            filter_subjects: Vec::new(),
            ack_wait_ms: 30_000,
            max_deliveries: 5,
            dead_letter_subject: None,
            max_ack_pending,
        };
        let mut cfg = WorkersConfig::default();
        cfg.pipeline.in_flight_max = 1024;
        // No topology: nothing known, the configured limit.
        cfg.bus.topology = None;
        assert_eq!(in_flight_max(&cfg), 1024);
        cfg.bus.topology = Some(Topology {
            consumers: vec![
                consumer("ingest", 100),
                consumer("other", 3),
                consumer("replay", 50),
            ],
            ..Default::default()
        });
        // Only the consumers read count, the smallest window of them.
        assert_eq!(in_flight_max(&cfg), 99);
        cfg.source.consumers = vec![
            ConsumerRef {
                stream: "EVENTS".into(),
                name: "ingest".into(),
            },
            ConsumerRef {
                stream: "EVENTS".into(),
                name: "replay".into(),
            },
        ];
        assert_eq!(in_flight_max(&cfg), 49);
        // A lower configured limit stands, and a window of one still lets one through.
        cfg.pipeline.in_flight_max = 10;
        assert_eq!(in_flight_max(&cfg), 10);
        if let Some(t) = cfg.bus.topology.as_mut() {
            t.consumers = vec![consumer("ingest", 1)];
        }
        assert_eq!(in_flight_max(&cfg), 1);
    }
}
