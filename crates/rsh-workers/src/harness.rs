//! In-memory pipeline harness, for stage authors and tests.
//!
//! Runs the real pipeline (ingest, lanes, merge, commit, checkpoints) over a channel source,
//! in-memory sinks and an in-memory state backend, under a deterministic [`TestEnv`] unless
//! another environment is given. Ticks are off unless asked for ([`Harness::tick`]).
//!
//! ```no_run
//! # async fn demo(event: rsh_core::Event) -> Result<(), rsh_workers::WorkerError> {
//! use rsh_workers::harness::Harness;
//! let mut h = Harness::builder().start().await?;
//! h.send_event(&event, "farm-1").await?;
//! h.settle().await?;
//! assert_eq!(h.stored_events().len(), 1);
//! let out = h.finish().await?;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_core::Event;

use crate::error::WorkerError;
use crate::metrics::Metrics;
use crate::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use crate::records::DerivedRecord;
use crate::registry::{Registry, StageSelection};
use crate::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use crate::source::{ChannelSender, ChannelSource, SettlementLog};
use crate::stage::Services;
use crate::state::MemoryStateBackend;

/// Start of the default test clock: 2026-12-14T03:15:00Z.
pub const TEST_START_UNIX_SECS: u64 = 1_797_218_100;

/// A clock that reads `start` when it is created and then runs in real time.
///
/// For the in-process bus (and the store doubles) of a test whose events carry fixed dates. A
/// bus stamps every message with its own clock and ingest compares the event's time against
/// that stamp, so a bus on the machine's clock makes the test depend on the day it runs. A
/// frozen [`TestEnv`] would not do either: acknowledgement waits and redelivery delays run on
/// [`Env::monotonic`], which this keeps real.
#[derive(Debug)]
pub struct ScenarioClock {
    start: SystemTime,
    real: SystemEnv,
}

impl ScenarioClock {
    /// A clock reading `start_unix_secs` now.
    pub fn new(start_unix_secs: u64) -> Self {
        Self {
            start: UNIX_EPOCH
                .checked_add(Duration::from_secs(start_unix_secs))
                .unwrap_or(UNIX_EPOCH),
            real: SystemEnv::new(),
        }
    }
}

impl Env for ScenarioClock {
    fn now(&self) -> SystemTime {
        self.start
            .checked_add(self.real.monotonic())
            .unwrap_or(self.start)
    }

    fn monotonic(&self) -> Duration {
        self.real.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        self.real.fill_random(buf);
    }
}

/// Builds a [`Harness`].
pub struct HarnessBuilder {
    env: Arc<dyn Env>,
    registry: Registry,
    selection: StageSelection,
    stage_configs: BTreeMap<String, serde_json::Value>,
    services: Services,
    config: PipelineConfig,
    state: MemoryStateBackend,
    events: MemoryEventStore,
    derived: MemoryDerivedStore,
    published: MemoryPublisher,
    custom: Option<Sinks>,
    channel_capacity: usize,
}

impl Default for HarnessBuilder {
    fn default() -> Self {
        let config = PipelineConfig {
            lanes: 4,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 50,
            fetch_wait_ms: 20,
            ..PipelineConfig::default()
        };
        Self {
            env: Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 7)),
            registry: Registry::builtin(),
            selection: StageSelection::default(),
            stage_configs: BTreeMap::new(),
            services: Services::new(),
            config,
            state: MemoryStateBackend::new(),
            events: MemoryEventStore::new(1_000_000),
            derived: MemoryDerivedStore::new(1_000_000),
            published: MemoryPublisher::new(1_000_000),
            custom: None,
            channel_capacity: 1024,
        }
    }
}

impl HarnessBuilder {
    /// Environment (default: `TestEnv` at [`TEST_START_UNIX_SECS`], seed 7).
    pub fn env(mut self, env: Arc<dyn Env>) -> Self {
        self.env = env;
        self
    }

    /// Stage registry (default: the built-in one).
    pub fn registry(mut self, r: Registry) -> Self {
        self.registry = r;
        self
    }

    /// Stage selection.
    pub fn selection(mut self, s: StageSelection) -> Self {
        self.selection = s;
        self
    }

    /// A stage's configuration section.
    pub fn stage_config(mut self, stage: &str, v: serde_json::Value) -> Self {
        self.stage_configs.insert(stage.to_owned(), v);
        self
    }

    /// Shared resources.
    pub fn services(mut self, s: Services) -> Self {
        self.services = s;
        self
    }

    /// Pipeline configuration (default: 4 lanes, ticks off, 50 ms checkpoints).
    pub fn config(mut self, c: PipelineConfig) -> Self {
        self.config = c;
        self
    }

    /// Changes the pipeline configuration in place.
    pub fn configure(mut self, f: impl FnOnce(&mut PipelineConfig)) -> Self {
        f(&mut self.config);
        self
    }

    /// State backend (to share one between successive harnesses).
    pub fn state(mut self, s: MemoryStateBackend) -> Self {
        self.state = s;
        self
    }

    /// Sinks (to share them between successive harnesses).
    pub fn sinks(
        mut self,
        events: MemoryEventStore,
        derived: MemoryDerivedStore,
        published: MemoryPublisher,
    ) -> Self {
        self.events = events;
        self.derived = derived;
        self.published = published;
        self
    }

    /// Other sinks (rsh-store's, for instance) in place of the in-memory ones; the harness's
    /// own sinks then stay empty. A sink left `None` in `sinks` keeps the in-memory one.
    pub fn custom_sinks(mut self, sinks: Sinks) -> Self {
        self.custom = Some(sinks);
        self
    }

    /// Room in the channel feeding the pipeline.
    pub fn channel_capacity(mut self, n: usize) -> Self {
        self.channel_capacity = n;
        self
    }

    /// The pipeline builder this harness would start (for `check()` or `plan()`).
    pub fn pipeline_builder(&self) -> PipelineBuilder {
        PipelineBuilder::new(self.env.clone())
            .registry(self.registry.clone())
            .selection(self.selection.clone())
            .stage_configs(self.stage_configs.clone())
            .services(self.services.clone())
            .config(self.config.clone())
            .state(Arc::new(self.state.clone()))
            .sinks({
                let custom = self.custom.clone().unwrap_or_default();
                Sinks {
                    events: custom
                        .events
                        .or_else(|| Some(Arc::new(self.events.clone()))),
                    derived: custom
                        .derived
                        .or_else(|| Some(Arc::new(self.derived.clone()))),
                    publisher: custom
                        .publisher
                        .or_else(|| Some(Arc::new(self.published.clone()))),
                }
            })
    }

    /// Starts the pipeline.
    pub async fn start(self) -> Result<Harness, WorkerError> {
        let builder = self.pipeline_builder();
        let (sender, source) = ChannelSource::new(self.channel_capacity);
        let pipeline = builder.start(Box::new(source)).await?;
        Ok(Harness {
            env: self.env,
            sender: Some(sender),
            pipeline: Some(pipeline),
            sent: 0,
            state: self.state,
            events: self.events,
            derived: self.derived,
            published: self.published,
        })
    }
}

/// A running in-memory pipeline.
pub struct Harness {
    env: Arc<dyn Env>,
    sender: Option<ChannelSender>,
    pipeline: Option<Pipeline>,
    sent: u64,
    state: MemoryStateBackend,
    events: MemoryEventStore,
    derived: MemoryDerivedStore,
    published: MemoryPublisher,
}

impl Harness {
    /// A builder with the defaults.
    pub fn builder() -> HarnessBuilder {
        HarnessBuilder::default()
    }

    /// The environment.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.env
    }

    fn pipeline(&self) -> Result<&Pipeline, WorkerError> {
        self.pipeline
            .as_ref()
            .ok_or_else(|| WorkerError::Stopped("harness finished".into()))
    }

    /// Sends raw bytes as a message from `producer`; returns its message number.
    pub async fn send_raw(
        &mut self,
        payload: impl Into<Bytes>,
        producer: &str,
    ) -> Result<u64, WorkerError> {
        let s = self
            .sender
            .as_ref()
            .ok_or_else(|| WorkerError::Stopped("harness finished".into()))?;
        let n = s.send(payload, producer).await?;
        self.sent = self.sent.saturating_add(1);
        Ok(n)
    }

    /// Sends raw bytes with extra bus headers.
    pub async fn send_raw_with(
        &mut self,
        payload: impl Into<Bytes>,
        producer: &str,
        headers: &[(&str, &str)],
    ) -> Result<u64, WorkerError> {
        let s = self
            .sender
            .as_ref()
            .ok_or_else(|| WorkerError::Stopped("harness finished".into()))?;
        let n = s.send_with(payload, producer, headers).await?;
        self.sent = self.sent.saturating_add(1);
        Ok(n)
    }

    /// Sends an event (serialised as the farm would) from `producer`.
    pub async fn send_event(&mut self, ev: &Event, producer: &str) -> Result<u64, WorkerError> {
        let bytes = serde_json::to_vec(ev).map_err(|e| WorkerError::config(e.to_string()))?;
        self.send_raw(bytes, producer).await
    }

    /// Sends an event as a message the bus stored at `published`: its arrival time.
    pub async fn send_event_at(
        &mut self,
        ev: &Event,
        producer: &str,
        published: SystemTime,
    ) -> Result<u64, WorkerError> {
        let bytes = serde_json::to_vec(ev).map_err(|e| WorkerError::config(e.to_string()))?;
        let s = self
            .sender
            .as_ref()
            .ok_or_else(|| WorkerError::Stopped("harness finished".into()))?;
        let n = s.send_at(bytes, producer, &[], Some(published)).await?;
        self.sent = self.sent.saturating_add(1);
        Ok(n)
    }

    /// Waits until everything sent is processed, committed and settled.
    pub async fn settle(&self) -> Result<(), WorkerError> {
        self.pipeline()?
            .settle_all(self.sent, Duration::from_secs(30))
            .await
    }

    /// Runs one tick on every lane, once the pipeline has found the channel empty (so that
    /// the tick's floor is the present; [`Pipeline::tick`] ticks at once).
    pub async fn tick(&self) -> Result<(), WorkerError> {
        let p = self.pipeline()?;
        for _ in 0..400 {
            let s = p.status();
            if s.draining || (s.source_idle && s.received >= self.sent) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        p.tick().await
    }

    /// Takes a checkpoint now.
    pub async fn checkpoint(&self) -> Result<u64, WorkerError> {
        self.pipeline()?.checkpoint().await
    }

    /// Pipeline metrics.
    pub fn metrics(&self) -> Option<Arc<Metrics>> {
        self.pipeline.as_ref().map(|p| p.metrics().clone())
    }

    /// The running pipeline.
    pub fn running(&self) -> Option<&Pipeline> {
        self.pipeline.as_ref()
    }

    /// A sender into the pipeline's input, for feeding from another task (messages sent
    /// through it are not counted by [`Harness::settle`]).
    pub fn sender(&self) -> Option<ChannelSender> {
        self.sender.clone()
    }

    /// Settlements of the messages sent.
    pub fn settlements(&self) -> Option<SettlementLog> {
        self.sender.as_ref().map(|s| s.log().clone())
    }

    /// Events written to the event store, in first-write order.
    pub fn stored_events(&self) -> Vec<(String, Event)> {
        self.events.records()
    }

    /// Derived records written, in first-write order.
    pub fn derived(&self) -> Vec<(String, DerivedRecord)> {
        self.derived.records()
    }

    /// Derived records published, in order.
    pub fn published(&self) -> Vec<(String, DerivedRecord)> {
        self.published.records()
    }

    /// The event store.
    pub fn event_store(&self) -> &MemoryEventStore {
        &self.events
    }

    /// The derived-records store.
    pub fn derived_store(&self) -> &MemoryDerivedStore {
        &self.derived
    }

    /// The publisher.
    pub fn publisher(&self) -> &MemoryPublisher {
        &self.published
    }

    /// The state backend.
    pub fn state_backend(&self) -> &MemoryStateBackend {
        &self.state
    }

    /// Closes the input, drains and stops; returns the settlements.
    pub async fn finish(mut self) -> Result<SettlementLog, WorkerError> {
        let log = self
            .sender
            .as_ref()
            .map(|s| s.log().clone())
            .unwrap_or_default();
        self.sender = None;
        if let Some(p) = self.pipeline.take() {
            p.drain(Duration::from_secs(30)).await?;
        }
        Ok(log)
    }

    /// Stops at once, as a crash would; returns once the pipeline's tasks (and its stage
    /// instances) are gone.
    pub async fn kill(mut self) {
        // The channel stays open until the tasks are gone: a closed one reads as an exhausted
        // source, and the pipeline would drain and checkpoint in the middle of its crash.
        if let Some(p) = self.pipeline.take() {
            p.kill().await;
        }
        self.sender = None;
    }
}
