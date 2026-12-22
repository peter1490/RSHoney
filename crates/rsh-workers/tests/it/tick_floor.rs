//! What a tick may take for the present. The workers' clock runs an hour ahead of the stamps
//! on the bus here, as it does while they work off a backlog: a tick that took the present for
//! its floor would close sessions, and alerts, whose next events are still waiting.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use rsh_base::{Env, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    Consumer, ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind,
    StreamSpec, Telemetry, Topology,
};
use rsh_core::Dataset;
use rsh_workers::WorkerError;
use rsh_workers::harness::TEST_START_UNIX_SECS as T0;
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::records::{AlertState, Derived, DerivedRecord, SessionSummary};
use rsh_workers::sinks::{
    DerivedStore, MemoryDerivedStore, MemoryEventStore, MemoryPublisher, SinkError, Sinks,
};
use rsh_workers::source::{BusSource, Fetched, MessageSource};
use rsh_workers::state::MemoryStateBackend;

use crate::support;

/// A source whose next fetch can be made to wait, at once or after the next messages.
struct Source {
    inner: BusSource,
    hold: Arc<Holds>,
}

#[derive(Default)]
struct Holds {
    after_messages: AtomicBool,
    now: AtomicBool,
}

#[async_trait]
impl MessageSource for Source {
    fn describe(&self) -> String {
        "holding".into()
    }

    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError> {
        while self.hold.now.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let r = self.inner.fetch(max, wait).await?;
        if matches!(r, Fetched::Messages(_)) && self.hold.after_messages.load(Ordering::SeqCst) {
            self.hold.now.store(true, Ordering::SeqCst);
        }
        Ok(r)
    }
}

/// A derived store that does not finish a write while stalled.
#[derive(Clone)]
struct Stalling {
    inner: MemoryDerivedStore,
    stalled: Arc<AtomicBool>,
}

#[async_trait]
impl DerivedStore for Stalling {
    fn name(&self) -> &str {
        "stalling"
    }

    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError> {
        while self.stalled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        self.inner.write(batch).await
    }
}

struct Bed {
    bus_env: Arc<TestEnv>,
    env: Arc<TestEnv>,
    bus: Arc<MemoryBus>,
    hold: Arc<Holds>,
    sink: Stalling,
    decoy: String,
    sid: String,
}

impl Bed {
    async fn new(seed: u64) -> Self {
        let bus_env = Arc::new(TestEnv::new(T0, seed));
        let env = Arc::new(TestEnv::new(T0 + 3600, seed + 1));
        let bus = Arc::new(MemoryBus::new(bus_env.clone(), Telemetry::default()));
        let stream = |name: &str, subject: &str| StreamSpec {
            name: name.into(),
            subjects: vec![subject.into()],
            max_age_secs: 0,
            max_bytes: 0,
            max_messages: 0,
            max_message_bytes: 0,
            replicas: 1,
            duplicate_window_secs: 120,
            storage: StorageKind::Memory,
        };
        bus.provision(&Topology {
            streams: vec![
                stream("QUARANTINE", "rsh.dlq.>"),
                stream("EVENTS", "rsh.farm.>"),
            ],
            consumers: vec![ConsumerSpec {
                stream: "EVENTS".into(),
                name: "ingest".into(),
                filter_subjects: vec![],
                ack_wait_ms: 100_000_000,
                max_deliveries: 10,
                dead_letter_subject: Some("rsh.dlq.ingest".into()),
                max_ack_pending: 1000,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
        let ids = TestEnv::new(T0, seed + 2);
        Self {
            sink: Stalling {
                inner: MemoryDerivedStore::new(100_000),
                stalled: Arc::default(),
            },
            decoy: support::decoy_id(&ids),
            sid: support::session_id(&ids),
            hold: Arc::default(),
            bus_env,
            env,
            bus,
        }
    }

    /// The `n`th event of the session, on the bus ten seconds after the one before.
    async fn publish(&self, n: u64) {
        let secs = i64::try_from(n).unwrap() * 10;
        let ev = support::readdress(
            support::sample(Dataset::Http),
            &self.sid,
            "192.0.2.1",
            &self.decoy,
            secs,
            n,
        );
        let m = OutboundMessage::new("rsh.farm.1", serde_json::to_vec(&ev).unwrap())
            .producer_id("farm-1")
            .schema_version("1")
            .idempotency_key(format!("m{n}"));
        self.bus.publish(m).await.unwrap();
        self.bus_env.advance(Duration::from_secs(10));
    }

    async fn start(
        &self,
        edit: impl FnOnce(&mut PipelineBuilder, &mut PipelineConfig),
    ) -> Pipeline {
        let consumer: Arc<dyn Consumer> = self.bus.bind_consumer("EVENTS", "ingest").await.unwrap();
        let env: Arc<dyn Env> = self.env.clone();
        let mut builder = PipelineBuilder::new(env);
        let mut config = PipelineConfig {
            lanes: 1,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 1_000_000,
            fetch_wait_ms: 5,
            ..PipelineConfig::default()
        };
        edit(&mut builder, &mut config);
        builder
            .config(config)
            .state(Arc::new(MemoryStateBackend::new()))
            .sinks(Sinks {
                events: Some(Arc::new(MemoryEventStore::new(100_000))),
                derived: Some(Arc::new(self.sink.clone())),
                publisher: Some(Arc::new(MemoryPublisher::new(100_000))),
            })
            .start(Box::new(Source {
                inner: BusSource::new(vec![consumer]),
                hold: self.hold.clone(),
            }))
            .await
            .unwrap()
    }

    /// The closed summaries written so far.
    fn closed(&self) -> Vec<SessionSummary> {
        self.sink
            .inner
            .records()
            .into_iter()
            .filter_map(|(_, d)| match d {
                DerivedRecord::Session(s) if s.summary.closed => Some(s.summary),
                _ => None,
            })
            .collect()
    }

    fn closed_once_with(&self, events: u64) {
        let all = self.closed();
        assert_eq!(all.len(), 1, "{all:#?}");
        assert_eq!(
            (all[0].counts.events, all[0].counts.late_events),
            (events, 0),
            "{all:#?}"
        );
    }
}

async fn until(p: &Pipeline, what: impl Fn(&rsh_workers::pipeline::PipelineStatus) -> bool) {
    for _ in 0..1000 {
        if what(&p.status()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{:?}", p.status());
}

async fn tick(p: &Pipeline) {
    p.tick().await.unwrap();
    p.checkpoint().await.unwrap();
}

/// Messages arrive after a "nothing more": the answer no longer holds, although it is recent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_end_an_idle_answer() {
    let bed = Bed::new(1001).await;
    let p = bed.start(|_, _| {}).await;
    until(&p, |s| s.source_idle).await;
    bed.hold.after_messages.store(true, Ordering::SeqCst);
    bed.publish(1).await;
    until(&p, |s| s.received == 1).await;
    assert!(!p.status().source_idle);
    tick(&p).await;
    assert_eq!(bed.closed(), Vec::new());
    bed.hold.after_messages.store(false, Ordering::SeqCst);
    bed.hold.now.store(false, Ordering::SeqCst);
    until(&p, |s| s.source_idle).await;
    tick(&p).await;
    bed.closed_once_with(1);
    p.drain(Duration::from_secs(20)).await.unwrap();
}

/// The source has nothing more while messages wait at admission for room in the pipeline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_source_is_not_the_end_of_what_waits_at_admission() {
    let bed = Bed::new(1011).await;
    bed.publish(1).await;
    bed.publish(2).await;
    // The first message's checkpoint stalls, so the second finds no room.
    bed.sink.stalled.store(true, Ordering::SeqCst);
    let p = bed.start(|_, c| c.in_flight_max = 1).await;
    until(&p, |s| s.received == 2 && s.source_idle).await;
    p.tick().await.unwrap();
    bed.sink.stalled.store(false, Ordering::SeqCst);
    until(&p, |s| s.in_flight == 0 || s.committed >= 2).await;
    p.checkpoint().await.unwrap();
    assert_eq!(bed.closed(), Vec::new());
    until(&p, |s| s.source_idle).await;
    tick(&p).await;
    bed.closed_once_with(2);
    p.drain(Duration::from_secs(20)).await.unwrap();
}

/// A deferred message is coming back: until it has, an idle source says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_source_is_not_the_end_of_what_was_deferred() {
    let bed = Bed::new(1021).await;
    for n in 1..=3 {
        bed.publish(n).await;
    }
    let p = bed.start(|_, c| c.admission.per_producer_queue = 1).await;
    until(&p, |s| s.received == 3 && s.source_idle).await;
    tick(&p).await;
    assert_eq!(bed.closed(), Vec::new());
    // The redelivery delay passes on the bus, once for each message still to come.
    for received in [5, 6] {
        bed.bus_env.advance(Duration::from_secs(2));
        until(&p, |s| s.received == received && s.source_idle).await;
    }
    bed.env.advance(Duration::from_secs(30));
    until(&p, |s| s.source_idle).await;
    tick(&p).await;
    bed.closed_once_with(3);
    p.drain(Duration::from_secs(20)).await.unwrap();
}

const QUIET_RULE: &str = r#"
format: 1
pack: tick-floor
version: 1
description: "tick floor"
rules:
  - id: f.http
    version: 1
    severity: low
    title: "request"
    when: { field: event.dataset, eq: rshoney.http }
    dedup: { by: [rshoney.session.id] }
    auto_close: 10m
"#;

/// Alerts close after quiet time on the bus, not on the workers' clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_alert_is_not_quiet_because_the_backlog_is_old() {
    let bed = Bed::new(1031).await;
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, QUIET_RULE).unwrap();
    // Not idle at the tick: the fetch behind the message waits.
    bed.hold.after_messages.store(true, Ordering::SeqCst);
    bed.publish(1).await;
    let p = bed
        .start(|b, _| {
            let configs = [(
                "alert".to_owned(),
                serde_json::json!({ "rules_file": rules }),
            )];
            *b = std::mem::replace(b, PipelineBuilder::new(bed.env.clone()))
                .stage_configs(configs.into());
        })
        .await;
    until(&p, |s| s.received == 1).await;
    tick(&p).await;
    let states: Vec<AlertState> = bed
        .sink
        .inner
        .records()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Alert(a) => Some(a.status),
            _ => None,
        })
        .collect();
    assert_eq!(states, [AlertState::Open]);
    bed.hold.after_messages.store(false, Ordering::SeqCst);
    bed.hold.now.store(false, Ordering::SeqCst);
    p.drain(Duration::from_secs(20)).await.unwrap();
}
