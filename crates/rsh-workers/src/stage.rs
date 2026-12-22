//! The stage contract: what a stage declares, the trait it implements, and the context it gets.
//!
//! See `STAGES.md` for the guide to writing one.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_base::Env;
use rsh_core::Timestamp;
use serde::de::DeserializeOwned;

use crate::error::WorkerError;
use crate::idempotency::ItemEnv;
use crate::item::WorkItem;
use crate::metrics::Metrics;
use crate::partition::{Partition, PartitionHints};
use crate::records::Derived;

/// What to do with an item once a stage has failed on it (after retries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnFailure {
    /// Continue without this stage's contribution; the item is annotated
    /// (`annotations.skipped`) and flagged `stage_skipped`.
    Skip,
    /// Quarantine the item: later stages skip it and it is dead-lettered on the bus with the
    /// stage name and reason.
    Quarantine,
}

/// Failure handling of a stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailurePolicy {
    /// Extra attempts after a [`StageError::Retryable`] error or a time-budget overrun.
    pub retries: u32,
    /// Pause before each retry.
    pub backoff: Duration,
    /// After the last attempt, or at once for [`StageError::Failed`].
    pub then: OnFailure,
}

impl FailurePolicy {
    /// No retry, skip with an annotation.
    pub const SKIP: FailurePolicy = FailurePolicy {
        retries: 0,
        backoff: Duration::ZERO,
        then: OnFailure::Skip,
    };
    /// Two retries, then quarantine.
    pub const QUARANTINE: FailurePolicy = FailurePolicy {
        retries: 2,
        backoff: Duration::from_millis(20),
        then: OnFailure::Quarantine,
    };
}

/// A stage's declaration.
#[derive(Clone, Debug)]
pub struct StageSpec {
    /// Unique name: lower case, digits, `_` and `-` (also the configuration section and the
    /// metrics label).
    pub name: &'static str,
    /// One line for reports.
    pub description: &'static str,
    /// Capabilities that must be produced by an earlier stage (see [`crate::item::caps`]).
    pub needs: &'static [&'static str],
    /// Capabilities this stage produces.
    pub produces: &'static [&'static str],
    /// Stages this one must run after (when they are enabled).
    pub after: &'static [&'static str],
    /// Stages this one must run before (when they are enabled).
    pub before: &'static [&'static str],
    /// How items are routed onto this stage's lanes.
    pub partition: Partition,
    /// Longest time one call may take; an overrun counts as a retryable failure.
    pub budget: Duration,
    /// What happens on failure.
    pub on_failure: FailurePolicy,
    /// Whether [`Stage::process`] is also called for carriers (items with no event).
    pub sees_carriers: bool,
    /// Marks a registration that passes items through without an implementation (see
    /// [`placeholder`]). No built-in stage sets it; kept for third-party registrations.
    pub placeholder: bool,
}

/// Why a stage could not process an item.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StageError {
    /// A transient failure (a backend that may come back). Retried per the policy.
    #[error("retryable: {0}")]
    Retryable(String),
    /// A failure that retrying will not fix. The policy's `then` applies at once.
    #[error("failed: {0}")]
    Failed(String),
    /// The item must be quarantined with this reason, whatever the policy.
    #[error("quarantine {code}: {detail}")]
    Quarantine {
        /// Reason code.
        code: String,
        /// Detail.
        detail: String,
    },
    /// Snapshot or restore failed.
    #[error("state: {0}")]
    State(String),
}

/// Lane coordinates of a stage instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneInfo {
    /// Lane index, from 0.
    pub lane: usize,
    /// Lanes in the segment.
    pub lanes: usize,
}

/// One stage instance, owned by one lane. Calls are sequential: no locking is needed for
/// per-lane state.
#[async_trait]
pub trait Stage: Send {
    /// Processes one item. Called for every active event item and, when the spec says
    /// `sees_carriers`, for every carrier. Mutate the event, annotations and derived records
    /// in place.
    ///
    /// If the call can fail transiently, fail before mutating state: a retry runs it again.
    /// The call may be cancelled at an `.await` when it exceeds its budget.
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError>;

    /// Periodic call (every `pipeline.tick_interval_ms`, and in tests on demand). Emit records
    /// with [`StageContext::emit`].
    async fn on_tick(&mut self, _cx: &mut StageContext<'_>) -> Result<(), StageError> {
        Ok(())
    }

    /// The lane's state at a checkpoint barrier, or `None` for a stateless stage. Every item
    /// before the barrier has been processed, none after it.
    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        Ok(None)
    }

    /// Restores the lane's state from the last committed snapshot, before any item.
    fn restore(&mut self, _snapshot: &[u8]) -> Result<(), StageError> {
        Ok(())
    }

    /// Called at checkpoint barrier `checkpoint`, just before [`Stage::snapshot`], with mutable
    /// access: note what the coming snapshot covers (an outbox position, a journal offset) so
    /// that [`Stage::on_checkpoint_committed`] can act on it.
    fn before_snapshot(&mut self, _checkpoint: u64) {}

    /// Called on the lane, between items, once checkpoint `checkpoint` is durably committed:
    /// every snapshot this instance took at a barrier up to `checkpoint` is stored, and every
    /// output of the items before that barrier is written. Checkpoints that fail are never
    /// announced; a later announcement covers them. Several commits may be announced as one
    /// (the latest). Use it to release what must wait for durability: send a publication,
    /// compact a journal. Emitting records is not possible here.
    async fn on_checkpoint_committed(&mut self, _checkpoint: u64) {}

    /// Called once when the pipeline drains (after the final checkpoint).
    async fn shutdown(&mut self) {}
}

/// Everything a stage call can use besides the item.
pub struct StageContext<'a> {
    pub(crate) stage: &'static str,
    pub(crate) lane: LaneInfo,
    pub(crate) env: &'a Arc<dyn Env>,
    pub(crate) metrics: &'a Metrics,
    pub(crate) seq: u64,
    pub(crate) emitted: Vec<WorkItem>,
    pub(crate) tick_floor_ms: i64,
}

impl<'a> StageContext<'a> {
    pub(crate) fn new(
        stage: &'static str,
        lane: LaneInfo,
        env: &'a Arc<dyn Env>,
        metrics: &'a Metrics,
        seq: u64,
    ) -> Self {
        Self {
            stage,
            lane,
            env,
            metrics,
            seq,
            emitted: Vec::new(),
            tick_floor_ms: i64::MIN,
        }
    }

    /// On a tick: the bus time (Unix milliseconds) that everything still to come has
    /// reached. It is the present when the source had nothing left to deliver, and else the
    /// latest bus stamp dispatched, so that a lane that is behind closes nothing by the wall
    /// clock. `i64::MIN` when unknown (and outside ticks).
    pub fn tick_floor_ms(&self) -> i64 {
        self.tick_floor_ms
    }

    /// This stage's name.
    pub fn stage(&self) -> &'static str {
        self.stage
    }

    /// Lane coordinates.
    pub fn lane(&self) -> LaneInfo {
        self.lane
    }

    /// The pipeline's clock and randomness. Prefer [`StageContext::item_env`] for anything that
    /// ends up in an output.
    pub fn env(&self) -> &Arc<dyn Env> {
        self.env
    }

    /// Current pipeline time.
    pub fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// A deterministic environment for this item and stage: identifiers and nonces generated
    /// from it are the same every time the same bytes are processed.
    pub fn item_env(&self, item: &WorkItem) -> ItemEnv {
        ItemEnv::new(self.env.clone(), item.raw.sha256(), &item.key, self.stage)
    }

    /// Emits records in a carrier routed by `hints`. The carrier follows the current item
    /// through the remaining stages of this lane, then is routed like any item. `key` must be
    /// unique and deterministic (for example `session:<id>:v<version>`).
    pub fn emit(&mut self, key: String, hints: PartitionHints, derived: Vec<Derived>) {
        self.emitted
            .push(WorkItem::carrier(self.seq, key, hints, derived));
    }

    /// Adds `n` to the stage's custom counter `name` (`rsh_workers_stage_counter_total`).
    pub fn count(&self, name: &str, n: u64) {
        self.metrics.stage_counter(self.stage, name, n);
    }

    /// Sets the stage's custom gauge `name` (`rsh_workers_stage_gauge`).
    pub fn gauge(&self, name: &str, value: f64) {
        self.metrics.stage_gauge(self.stage, name, value);
    }

    /// The metrics registry.
    pub fn metrics(&self) -> &Metrics {
        self.metrics
    }
}

/// Shared resources handed to stages at preparation, by type: an object store, a prepared
/// enricher, credential sources… Tests and the binary insert what they have; a stage takes the
/// type it understands, or builds its own from configuration.
#[derive(Clone, Default)]
pub struct Services {
    map: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Services")
            .field("len", &self.map.len())
            .finish()
    }
}

impl Services {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a resource (replacing one of the same type).
    pub fn insert<T: Send + Sync + 'static>(&mut self, value: T) {
        self.map.insert(TypeId::of::<T>(), Arc::new(value));
    }

    /// Adds a resource, builder style.
    pub fn with<T: Send + Sync + 'static>(mut self, value: T) -> Self {
        self.insert(value);
        self
    }

    /// A resource of type `T`.
    pub fn get<T: Clone + Send + Sync + 'static>(&self) -> Option<T> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|a| a.downcast_ref::<T>())
            .cloned()
    }

    /// The object store, if one was provided.
    pub fn object_store(&self) -> Option<Arc<dyn rsh_core::ports::ObjectStore>> {
        self.get::<Arc<dyn rsh_core::ports::ObjectStore>>()
    }
}

/// What a stage's preparation gets.
pub struct StageSetup<'a> {
    /// Stage name.
    pub name: &'static str,
    /// The stage's configuration section (`stages.<name>`), `Null` when absent.
    pub config: &'a serde_json::Value,
    /// Pipeline environment.
    pub env: Arc<dyn Env>,
    /// Shared resources.
    pub services: &'a Services,
    /// Metrics registry.
    pub metrics: Arc<Metrics>,
    /// `--check`: validate configuration and load files, but start no task and open no
    /// connection.
    pub check_only: bool,
}

impl StageSetup<'_> {
    /// Deserialises the configuration section, or the default when absent.
    pub fn parse_config<T: DeserializeOwned + Default>(&self) -> Result<T, WorkerError> {
        if self.config.is_null() {
            return Ok(T::default());
        }
        serde_json::from_value(self.config.clone())
            .map_err(|e| WorkerError::setup(self.name, format!("configuration: {e}")))
    }
}

/// Creates one stage instance per lane.
pub trait LaneFactory: Send + Sync {
    /// The instance for `lane`.
    fn create(&self, lane: LaneInfo) -> Result<Box<dyn Stage>, WorkerError>;
}

impl<F> LaneFactory for F
where
    F: Fn(LaneInfo) -> Result<Box<dyn Stage>, WorkerError> + Send + Sync,
{
    fn create(&self, lane: LaneInfo) -> Result<Box<dyn Stage>, WorkerError> {
        self(lane)
    }
}

/// Prepares a stage: parses its configuration, builds shared resources, returns its lane
/// factory.
pub type PrepareFn =
    Arc<dyn Fn(&StageSetup<'_>) -> Result<Arc<dyn LaneFactory>, WorkerError> + Send + Sync>;

/// A stage known to the registry.
#[derive(Clone)]
pub struct StageRegistration {
    /// Declaration.
    pub spec: StageSpec,
    /// Preparation.
    pub prepare: PrepareFn,
}

impl std::fmt::Debug for StageRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StageRegistration")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

impl StageRegistration {
    /// A registration from a spec and a preparation function.
    pub fn new<P>(spec: StageSpec, prepare: P) -> Self
    where
        P: Fn(&StageSetup<'_>) -> Result<Arc<dyn LaneFactory>, WorkerError> + Send + Sync + 'static,
    {
        Self {
            spec,
            prepare: Arc::new(prepare),
        }
    }

    /// A registration for a stateless stage built by `make` for every lane.
    pub fn simple<S, M>(spec: StageSpec, make: M) -> Self
    where
        S: Stage + 'static,
        M: Fn() -> S + Send + Sync + Clone + 'static,
    {
        Self::new(spec, move |_setup| {
            let make = make.clone();
            let factory = move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(make()))
            };
            Ok(Arc::new(factory) as Arc<dyn LaneFactory>)
        })
    }
}

/// Checks a stage name: `[a-z0-9_-]{1,48}`.
pub fn valid_stage_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A stage that does nothing: what an analysis stage runs on a lane when its configuration
/// section is absent, and what [`placeholder`] registers.
#[derive(Clone, Copy, Debug, Default)]
pub struct PassThrough;

#[async_trait]
impl Stage for PassThrough {
    async fn process(
        &mut self,
        _item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        Ok(())
    }
}

/// The registration of a placeholder: `spec` with [`PassThrough`] on every lane.
pub fn placeholder(spec: StageSpec) -> StageRegistration {
    StageRegistration::simple(spec, || PassThrough)
}
