//! The pipeline runtime.
//!
//! ```text
//! source ─▶ fetcher ─▶ front (admission, in-flight limits, ticks, barriers)
//!                        │ route log
//!                        ▼
//!   segment 0: lane 0 … lane n  (stages with one partition; lanes run in parallel)
//!                        │ merger restores the global order, routes onto segment 1
//!                        ▼
//!   segment 1 …          ▼
//!                      commit (sinks in order; at a barrier: flush, checkpoint, settle)
//! ```
//!
//! Every queue is bounded; the in-flight limits (messages and bytes between admission and
//! settlement) bound memory. A stalled sink stops the commit task, which fills the queues back
//! to the front, which stops dispatching and then stops fetching.

pub(crate) mod admission;
pub(crate) mod commit;
pub(crate) mod front;
pub(crate) mod lane;
pub(crate) mod merge;
pub(crate) mod tracker;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use admission::AdmissionConfig;
pub use tracker::{DoneAction, DoneEntry, PipelineState};

use crate::error::WorkerError;
use crate::metrics::Metrics;
use crate::registry::{Plan, Registry, StageSelection};
use crate::sinks::Sinks;
use crate::source::MessageSource;
use crate::stage::{LaneFactory, LaneInfo, Services, StageSetup};
use crate::state::{MemoryStateBackend, RestoredState, StateBackend, StateError};

use front::{Control, Front};
use lane::{Lane, LaneStage};
use merge::{Downstream, Router};

/// Runtime settings (`pipeline:` in the configuration file).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PipelineConfig {
    /// Lanes per partitioned segment.
    pub lanes: usize,
    /// Seed of the lane hash (changing it moves keys between lanes: only with fresh state).
    pub lane_seed: u64,
    /// Capacity of each lane's input and output queue.
    pub queue_capacity: usize,
    /// Messages between admission and settlement, at most.
    pub in_flight_max: usize,
    /// Bytes between admission and settlement, at most.
    pub in_flight_bytes_max: usize,
    /// Checkpoint at least this often while there is work, milliseconds.
    pub checkpoint_interval_ms: u64,
    /// Wait after a failed checkpoint, milliseconds.
    pub checkpoint_retry_ms: u64,
    /// Attempts at the final checkpoint when draining.
    pub final_checkpoint_attempts: u32,
    /// Stage ticks (inactivity closing, late enrichment), milliseconds; 0 disables them.
    pub tick_interval_ms: u64,
    /// Progress signal for messages being worked on, milliseconds (below the consumer's
    /// acknowledgement wait).
    pub heartbeat_ms: u64,
    /// Messages per fetch.
    pub fetch_batch: usize,
    /// Longest wait of one fetch, milliseconds.
    pub fetch_wait_ms: u64,
    /// Committed message identities remembered to recognise redeliveries.
    pub done_capacity: usize,
    /// How long after a restart the bus may still hold messages the previous run did not
    /// acknowledge, milliseconds: until then ticks do not treat an idle source as caught up.
    /// At least the consumers' acknowledgement wait (the workers raise it to the longest one
    /// of the configured topology).
    pub redelivery_wait_ms: u64,
    /// Admission.
    pub admission: AdmissionConfig,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            lanes: 4,
            lane_seed: 0,
            queue_capacity: 64,
            in_flight_max: 1024,
            in_flight_bytes_max: 64 * 1024 * 1024,
            checkpoint_interval_ms: 1000,
            checkpoint_retry_ms: 500,
            final_checkpoint_attempts: 5,
            tick_interval_ms: 1000,
            heartbeat_ms: 10_000,
            fetch_batch: 256,
            fetch_wait_ms: 200,
            done_capacity: 100_000,
            redelivery_wait_ms: 30_000,
            admission: AdmissionConfig::default(),
        }
    }
}

impl PipelineConfig {
    /// Checks bounds.
    pub fn validate(&self) -> Result<(), WorkerError> {
        let bad = |m: &str| Err(WorkerError::config(format!("pipeline.{m}")));
        if self.lanes == 0 || self.lanes > 1024 {
            return bad("lanes must be within 1..=1024");
        }
        if self.queue_capacity == 0 || self.queue_capacity > 1_000_000 {
            return bad("queue_capacity must be within 1..=1000000");
        }
        if self.in_flight_max == 0 {
            return bad("in_flight_max must be positive");
        }
        if self.in_flight_bytes_max < 1024 || self.in_flight_bytes_max > (u32::MAX as usize) {
            return bad("in_flight_bytes_max must be within 1 KiB..4 GiB");
        }
        if self.fetch_batch == 0 {
            return bad("fetch_batch must be positive");
        }
        Ok(())
    }
}

/// Builds a pipeline.
pub struct PipelineBuilder {
    env: Arc<dyn Env>,
    registry: Registry,
    selection: StageSelection,
    stage_config: BTreeMap<String, serde_json::Value>,
    services: Services,
    metrics: Arc<Metrics>,
    config: PipelineConfig,
    sinks: Sinks,
    state: Arc<dyn StateBackend>,
}

impl std::fmt::Debug for PipelineBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineBuilder")
            .field("config", &self.config)
            .field("sinks", &self.sinks)
            .finish_non_exhaustive()
    }
}

/// A prepared stage.
struct Prepared {
    spec: crate::stage::StageSpec,
    factory: Arc<dyn LaneFactory>,
}

impl PipelineBuilder {
    /// A builder with the built-in stages, default settings, no sink and in-memory state.
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self {
            env,
            registry: Registry::builtin(),
            selection: StageSelection::default(),
            stage_config: BTreeMap::new(),
            services: Services::new(),
            metrics: Arc::new(Metrics::new()),
            config: PipelineConfig::default(),
            sinks: Sinks::default(),
            state: Arc::new(MemoryStateBackend::new()),
        }
    }

    /// Replaces the registry.
    pub fn registry(mut self, r: Registry) -> Self {
        self.registry = r;
        self
    }

    /// Chooses stages.
    pub fn selection(mut self, s: StageSelection) -> Self {
        self.selection = s;
        self
    }

    /// Sets a stage's configuration section.
    pub fn stage_config(mut self, stage: &str, value: serde_json::Value) -> Self {
        self.stage_config.insert(stage.to_owned(), value);
        self
    }

    /// Sets every stage configuration section.
    pub fn stage_configs(mut self, m: BTreeMap<String, serde_json::Value>) -> Self {
        self.stage_config = m;
        self
    }

    /// Shared resources for stages.
    pub fn services(mut self, s: Services) -> Self {
        self.services = s;
        self
    }

    /// Uses this metrics registry.
    pub fn metrics(mut self, m: Arc<Metrics>) -> Self {
        self.metrics = m;
        self
    }

    /// Runtime settings.
    pub fn config(mut self, c: PipelineConfig) -> Self {
        self.config = c;
        self
    }

    /// Outputs.
    pub fn sinks(mut self, s: Sinks) -> Self {
        self.sinks = s;
        self
    }

    /// Checkpoint backend.
    pub fn state(mut self, s: Arc<dyn StateBackend>) -> Self {
        self.state = s;
        self
    }

    /// The plan.
    pub fn plan(&self) -> Result<Plan, WorkerError> {
        self.registry.plan(&self.selection)
    }

    fn prepare(&self, plan: &Plan, check_only: bool) -> Result<Vec<Vec<Prepared>>, WorkerError> {
        let null = serde_json::Value::Null;
        let mut out = Vec::new();
        for seg in &plan.segments {
            let mut stages = Vec::new();
            for reg in &seg.stages {
                let setup = StageSetup {
                    name: reg.spec.name,
                    config: self.stage_config.get(reg.spec.name).unwrap_or(&null),
                    env: self.env.clone(),
                    services: &self.services,
                    metrics: self.metrics.clone(),
                    check_only,
                };
                let factory = (reg.prepare)(&setup)?;
                stages.push(Prepared {
                    spec: reg.spec.clone(),
                    factory,
                });
            }
            out.push(stages);
        }
        Ok(out)
    }

    /// Validates the configuration and prepares every stage without starting anything
    /// (`--check`).
    pub fn check(&self) -> Result<Plan, WorkerError> {
        self.config.validate()?;
        let plan = self.plan()?;
        for name in self.stage_config.keys() {
            if self.registry.get(name).is_none() {
                return Err(WorkerError::config(format!("stages.{name}: no such stage")));
            }
        }
        self.prepare(&plan, true)?;
        Ok(plan)
    }

    /// Restores the latest checkpoint and starts the pipeline on `source`.
    pub async fn start(self, source: Box<dyn MessageSource>) -> Result<Pipeline, WorkerError> {
        self.config.validate()?;
        let cfg = self.config.clone();
        let plan = self.plan()?;
        for name in self.stage_config.keys() {
            if self.registry.get(name).is_none() {
                return Err(WorkerError::config(format!("stages.{name}: no such stage")));
            }
        }
        let prepared = self.prepare(&plan, false)?;
        let plan_names: Vec<String> = plan.stage_names().iter().map(|s| (*s).to_owned()).collect();

        // Restore.
        let checkpoint = self.state.load_latest().await?;
        let redelivery_until = if checkpoint.is_some() {
            self.env
                .monotonic()
                .saturating_add(Duration::from_millis(cfg.redelivery_wait_ms))
        } else {
            Duration::ZERO
        };
        let (mut restored, mut pstate, next_checkpoint) = match &checkpoint {
            Some(c) => {
                let ps: PipelineState = if c.pipeline.is_empty() {
                    PipelineState::default()
                } else {
                    serde_json::from_slice(&c.pipeline).map_err(|e| {
                        WorkerError::State(StateError::Corrupt(format!("pipeline state: {e}")))
                    })?
                };
                tracing::info!(
                    checkpoint = c.id,
                    stages = c.stages.len(),
                    "restoring checkpoint"
                );
                (RestoredState::new(c), ps, c.id.wrapping_add(1))
            }
            None => (RestoredState::default(), PipelineState::default(), 1),
        };
        if let Some(old) = pstate.lane_seed
            && old != cfg.lane_seed
            && checkpoint.as_ref().is_some_and(|c| !c.stages.is_empty())
        {
            return Err(WorkerError::State(StateError::Incompatible(format!(
                "checkpoint was taken with lane_seed {old}, now {}",
                cfg.lane_seed
            ))));
        }
        pstate.lane_seed = Some(cfg.lane_seed);

        let cancel = CancellationToken::new();
        let fatal: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mut tasks: Vec<(String, JoinHandle<Result<(), String>>)> = Vec::new();
        let spawn = |name: String,
                     fut: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), String>> + Send>,
        >,
                     tasks: &mut Vec<(String, JoinHandle<Result<(), String>>)>,
                     cancel: &CancellationToken,
                     fatal: &Arc<Mutex<Option<String>>>| {
            let cancel = cancel.clone();
            let fatal = fatal.clone();
            let n = name.clone();
            let h = tokio::spawn(async move {
                let r = fut.await;
                if let Err(e) = &r {
                    if e != "cancelled" {
                        tracing::error!(task = %n, error = %e, "pipeline task failed");
                        fatal.lock().get_or_insert_with(|| format!("{n}: {e}"));
                    }
                    cancel.cancel();
                }
                r
            });
            tasks.push((name, h));
        };

        // Lanes and segments.
        let lanes_of = |p: crate::partition::Partition| {
            if p == crate::partition::Partition::Single {
                1
            } else {
                cfg.lanes
            }
        };
        let total_lanes: usize = plan.segments.iter().map(|s| lanes_of(s.partition)).sum();
        let (snap_tx, snap_rx) = mpsc::channel(total_lanes.saturating_mul(2).max(4));
        let tracker = Arc::new(Mutex::new(tracker::AckTracker::new(
            cfg.done_capacity,
            pstate,
        )));

        // Build segments back to front: each segment's lanes feed a merger whose downstream is
        // the next segment's router (or the commit task).
        let (final_tx, final_rx) = mpsc::channel(cfg.queue_capacity.max(1));
        let (committed_tx, committed_rx) = tokio::sync::watch::channel(0u64);
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        let mut downstream = Downstream::Commit(final_tx);
        let mut first_router: Option<Router> = None;
        for (si, (seg, stages)) in plan.segments.iter().zip(prepared).enumerate().rev() {
            let n = lanes_of(seg.partition);
            let mut lane_txs = Vec::with_capacity(n);
            let mut out_rxs = Vec::with_capacity(n);
            for lane_no in 0..n {
                let info = LaneInfo {
                    lane: lane_no,
                    lanes: n,
                };
                let mut lane_stages = Vec::with_capacity(stages.len());
                for p in &stages {
                    if let Some(old) = restored.lanes_of(p.spec.name)
                        && old != n
                    {
                        return Err(WorkerError::State(StateError::Incompatible(format!(
                            "stage `{}` was checkpointed with {old} lanes, now {n}",
                            p.spec.name
                        ))));
                    }
                    let mut inst = p.factory.create(info)?;
                    if let Some(blob) = restored.take(p.spec.name, lane_no) {
                        inst.restore(&blob).map_err(|e| {
                            WorkerError::setup(p.spec.name, format!("restore lane {lane_no}: {e}"))
                        })?;
                    }
                    lane_stages.push(LaneStage {
                        spec: p.spec.clone(),
                        stats: self.metrics.stage(p.spec.name),
                        inst,
                    });
                }
                let (in_tx, in_rx) = mpsc::channel(cfg.queue_capacity);
                let (out_tx, out_rx) = mpsc::channel(cfg.queue_capacity);
                lane_txs.push(in_tx);
                out_rxs.push(out_rx);
                let lane = Lane {
                    info,
                    stages: lane_stages,
                    env: self.env.clone(),
                    metrics: self.metrics.clone(),
                    committed: committed_rx.clone(),
                    announced: 0,
                    last_barrier: 0,
                    commit_open: true,
                };
                let snaps = snap_tx.clone();
                spawn(
                    format!("segment{si}-lane{lane_no}"),
                    Box::pin(lane.run(in_rx, out_tx, snaps)),
                    &mut tasks,
                    &cancel,
                    &fatal,
                );
            }
            let (log_tx, log_rx) = mpsc::channel(
                n.saturating_mul(cfg.queue_capacity)
                    .saturating_mul(2)
                    .max(16),
            );
            spawn(
                format!("merger{si}"),
                Box::pin(merge::run_merger(log_rx, out_rxs, downstream)),
                &mut tasks,
                &cancel,
                &fatal,
            );
            let router = Router {
                segment: si,
                partition: seg.partition,
                seed: cfg.lane_seed,
                lanes: lane_txs,
                log: log_tx,
                metrics: self.metrics.clone(),
                sent: 0,
            };
            if si == 0 {
                first_router = Some(router);
                downstream = Downstream::Commit(mpsc::channel(1).0);
            } else {
                downstream = Downstream::Segment(router);
            }
        }
        drop(snap_tx);
        let leftover = restored.leftover();
        if !leftover.is_empty() {
            tracing::warn!(stages = ?leftover, "checkpoint holds state of stages not in the plan; ignored");
        }
        let Some(router) = first_router else {
            return Err(WorkerError::Graph("no stage selected".into()));
        };

        // Commit task.
        let committer = commit::Committer::new(
            self.sinks.clone(),
            tracker.clone(),
            self.state.clone(),
            snap_rx,
            total_lanes,
            done_tx,
            committed_tx,
            self.metrics.clone(),
            self.env.clone(),
            plan_names.clone(),
            cancel.clone(),
        );
        spawn(
            "commit".into(),
            Box::pin(committer.run(final_rx)),
            &mut tasks,
            &cancel,
            &fatal,
        );

        // Source and front.
        let (req_tx, req_rx) = mpsc::channel(1);
        let (resp_tx, resp_rx) = mpsc::channel(1);
        spawn(
            "fetcher".into(),
            Box::pin(front::run_fetcher(
                source,
                req_rx,
                resp_tx,
                Duration::from_millis(cfg.fetch_wait_ms),
            )),
            &mut tasks,
            &cancel,
            &fatal,
        );
        let heartbeat_stop = CancellationToken::new();
        let hb = tokio::spawn(front::run_heartbeat(
            tracker.clone(),
            Duration::from_millis(cfg.heartbeat_ms),
            heartbeat_stop.clone(),
        ));
        let (control_tx, control_rx) = mpsc::channel(64);
        let draining = Arc::new(AtomicBool::new(false));
        let source_idle = Arc::new(front::SourceIdle::new(
            self.env.clone(),
            Duration::from_millis(cfg.fetch_wait_ms),
        ));
        let bytes_total = cfg.in_flight_bytes_max;
        let now = Instant::now();
        let front = Front {
            cfg: cfg.clone(),
            admission: admission::Admission::new(cfg.admission.clone()),
            tracker: tracker.clone(),
            count_sem: Arc::new(Semaphore::new(cfg.in_flight_max)),
            bytes_sem: Arc::new(Semaphore::new(bytes_total)),
            bytes_total,
            router: Some(router),
            metrics: self.metrics.clone(),
            env: self.env.clone(),
            control: control_rx,
            commits: done_rx,
            fetch_req: Some(req_tx),
            fetch_resp: resp_rx,
            cancel: cancel.clone(),
            next_checkpoint,
            draining: draining.clone(),
            source_idle: source_idle.clone(),
            fetch_asked: self.env.now(),
            bus_time: front::BusTime::default(),
            restored_until: redelivery_until,
            redelivery_until,
            outstanding: None,
            requested: Vec::new(),
            waiting: Vec::new(),
            last_commit: now,
            retry_after: None,
            dirty: false,
            fetching: false,
            source_ended: false,
            final_sent: false,
            final_failures: 0,
            fetch_backoff_until: None,
            next_tick: (cfg.tick_interval_ms > 0)
                .then(|| now + Duration::from_millis(cfg.tick_interval_ms)),
            next_rates: now + Duration::from_secs(1),
            reserved: None,
        };
        spawn(
            "front".into(),
            Box::pin(front.run()),
            &mut tasks,
            &cancel,
            &fatal,
        );
        tracing::info!(stages = ?plan_names, lanes = cfg.lanes, state = %self.state.describe(), "pipeline started");
        Ok(Pipeline {
            control: control_tx,
            tasks,
            heartbeat: Some((hb, heartbeat_stop)),
            cancel,
            fatal,
            metrics: self.metrics,
            tracker,
            plan: plan_names,
            draining,
            source_idle,
            ready: Arc::new(AtomicBool::new(true)),
        })
    }
}

/// Counters of a running pipeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PipelineStatus {
    /// Messages received.
    pub received: u64,
    /// Events committed.
    pub committed: u64,
    /// Messages admitted and not yet settled.
    pub in_flight: usize,
    /// Checkpoints committed.
    pub checkpoints: u64,
    /// Draining.
    pub draining: bool,
    /// The last fetch found nothing, and was asked for recently enough to be believed.
    pub source_idle: bool,
}

/// A running pipeline.
pub struct Pipeline {
    control: mpsc::Sender<Control>,
    tasks: Vec<(String, JoinHandle<Result<(), String>>)>,
    heartbeat: Option<(JoinHandle<Result<(), String>>, CancellationToken)>,
    cancel: CancellationToken,
    fatal: Arc<Mutex<Option<String>>>,
    metrics: Arc<Metrics>,
    tracker: Arc<Mutex<tracker::AckTracker>>,
    plan: Vec<String>,
    draining: Arc<AtomicBool>,
    source_idle: Arc<front::SourceIdle>,
    ready: Arc<AtomicBool>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

/// Health of a running pipeline (readiness probe).
#[derive(Clone, Debug)]
pub struct HealthProbe {
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
    metrics: Arc<Metrics>,
}

impl HealthProbe {
    /// Alive: no task failed.
    pub fn live(&self) -> bool {
        !self.cancel.is_cancelled()
    }

    /// Ready: running, not draining, and no sink failing.
    pub fn ready(&self) -> bool {
        self.live()
            && self.ready.load(Ordering::SeqCst)
            && !self.draining.load(Ordering::SeqCst)
            && !self.metrics.any_sink_failing()
    }
}

impl Pipeline {
    /// The stages, in order.
    pub fn plan(&self) -> &[String] {
        &self.plan
    }

    /// The metrics registry.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// A probe for health endpoints.
    pub fn health(&self) -> HealthProbe {
        HealthProbe {
            ready: self.ready.clone(),
            draining: self.draining.clone(),
            cancel: self.cancel.clone(),
            metrics: self.metrics.clone(),
        }
    }

    /// Counters.
    pub fn status(&self) -> PipelineStatus {
        PipelineStatus {
            received: self.metrics.received.load(Ordering::Acquire),
            committed: self.metrics.committed.load(Ordering::Relaxed),
            in_flight: self.tracker.lock().in_flight(),
            checkpoints: self.metrics.checkpoints.load(Ordering::Relaxed),
            draining: self.draining.load(Ordering::SeqCst),
            source_idle: self.source_idle.holds(),
        }
    }

    /// Runs a tick through every stage now (in tests, instead of the timer). Returns once the
    /// tick is queued; a following [`Pipeline::checkpoint`] covers its effects.
    pub async fn tick(&self) -> Result<(), WorkerError> {
        let (tx, rx) = oneshot::channel();
        self.control
            .send(Control::Tick(tx))
            .await
            .map_err(|_| self.stopped())?;
        rx.await.map_err(|_| self.stopped())
    }

    /// Requests a checkpoint and waits until one covering everything dispatched so far is
    /// committed. Returns its identifier.
    pub async fn checkpoint(&self) -> Result<u64, WorkerError> {
        let (tx, rx) = oneshot::channel();
        self.control
            .send(Control::Checkpoint(tx))
            .await
            .map_err(|_| self.stopped())?;
        rx.await
            .map_err(|_| self.stopped())?
            .map_err(WorkerError::Stopped)
    }

    /// Checkpoints until every message received so far is settled and at least `received`
    /// messages were received, or `timeout` elapses.
    pub async fn settle_all(&self, received: u64, timeout: Duration) -> Result<(), WorkerError> {
        let deadline = Instant::now() + timeout;
        loop {
            let s = self.status();
            if s.received >= received && s.in_flight == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(WorkerError::Stopped(format!("not settled in time: {s:?}")));
            }
            if s.received < received {
                tokio::time::sleep(Duration::from_millis(5)).await;
            } else {
                let left = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(left, self.checkpoint()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        if self.cancel.is_cancelled() {
                            return Err(e);
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(_) => {}
                }
            }
        }
    }

    fn stopped(&self) -> WorkerError {
        WorkerError::Stopped(
            self.fatal
                .lock()
                .clone()
                .unwrap_or_else(|| "pipeline finished".into()),
        )
    }

    /// Waits until the pipeline finishes (source exhausted, drained) or fails.
    pub async fn wait(mut self) -> Result<(), WorkerError> {
        let mut first_err: Option<String> = None;
        for (name, h) in self.tasks.drain(..) {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if e != "cancelled" && first_err.is_none() {
                        first_err = Some(format!("{name}: {e}"));
                    }
                }
                Err(e) => {
                    self.cancel.cancel();
                    if first_err.is_none() {
                        first_err = Some(format!("{name}: {e}"));
                    }
                }
            }
        }
        if let Some((h, stop)) = self.heartbeat.take() {
            stop.cancel();
            let _ = h.await;
        }
        self.ready.store(false, Ordering::SeqCst);
        let fatal = self.fatal.lock().clone();
        match fatal.or(first_err) {
            Some(e) => Err(WorkerError::Stopped(e)),
            None => Ok(()),
        }
    }

    /// Stops reading, processes and commits what was read, then stops. Gives up (like
    /// [`Pipeline::kill`]) after `timeout`; unsettled messages are then redelivered by the bus.
    pub async fn drain(self, timeout: Duration) -> Result<(), WorkerError> {
        self.draining.store(true, Ordering::SeqCst);
        let _ = self.control.send(Control::Drain).await;
        let cancel = self.cancel.clone();
        let aborts: Vec<tokio::task::AbortHandle> =
            self.tasks.iter().map(|(_, h)| h.abort_handle()).collect();
        match tokio::time::timeout(timeout, self.wait()).await {
            Ok(r) => r,
            Err(_) => {
                cancel.cancel();
                for a in aborts {
                    a.abort();
                }
                Err(WorkerError::Stopped("drain timed out".into()))
            }
        }
    }

    /// Stops everything at once, as a crash would: nothing more is written or acknowledged.
    /// Returns once every task has stopped, so the stage instances (and whatever they hold:
    /// delivery engines, side lanes, shared engines) are dropped before a new pipeline starts
    /// on the same state. A stage call that never yields delays the return until it does.
    pub async fn kill(mut self) {
        self.cancel.cancel();
        self.ready.store(false, Ordering::SeqCst);
        let tasks: Vec<_> = self.tasks.drain(..).collect();
        for (_, h) in &tasks {
            h.abort();
        }
        if let Some((h, stop)) = self.heartbeat.take() {
            stop.cancel();
            h.abort();
            let _ = h.await;
        }
        for (_, h) in tasks {
            let _ = h.await;
        }
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        if let Some((h, stop)) = self.heartbeat.take() {
            stop.cancel();
            h.abort();
        }
    }
}
