//! Against a real JetStream server in Docker (skipped without Docker or the local image):
//! input from a durable consumer, dead-letters to the quarantine stream, checkpoints in a
//! key-value bucket, derived records published on the bus, nothing redelivered after a drain.

use crate::support;
use crate::support::docker;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::Env;
use rsh_bus::jetstream::{JetStreamBus, NatsAuth, NatsConfig, Secret};
use rsh_bus::{
    ConsumerSource, ConsumerSpec, KvBucketSpec, KvSource, OutboundMessage, Provisioner, Publisher,
    StorageKind, StreamSpec, Telemetry, Topology,
};
use rsh_workers::pipeline::{PipelineBuilder, PipelineConfig};
use rsh_workers::sinks::{
    BusDerivedPublisher, MemoryDerivedStore, MemoryEventStore, SinkPolicy, Sinks,
};
use rsh_workers::source::BusSource;
use rsh_workers::state::{KvStateBackend, StateBackend};

fn stream(name: &str, subjects: &[&str]) -> StreamSpec {
    StreamSpec {
        name: name.into(),
        subjects: subjects.iter().map(|s| (*s).to_owned()).collect(),
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    }
}

fn consumer(stream: &str, name: &str, dlq: Option<&str>) -> ConsumerSpec {
    ConsumerSpec {
        stream: stream.into(),
        name: name.into(),
        filter_subjects: vec![],
        ack_wait_ms: 30_000,
        max_deliveries: 5,
        dead_letter_subject: dlq.map(str::to_owned),
        max_ack_pending: 1000,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipeline_over_jetstream() {
    let _one = docker::stack_lock().lock().await;
    let Some(container) = docker::NatsContainer::start().await else {
        eprintln!("rsh-workers: Docker or the NATS image is unavailable; skipping");
        return;
    };
    let mut cfg = NatsConfig::new(container.url());
    cfg.auth = NatsAuth::UserPassword {
        user: "admin".into(),
        password: Secret::Inline("adminpw".into()),
    };
    let bus = Arc::new(
        JetStreamBus::connect(&cfg, Telemetry::default())
            .await
            .unwrap(),
    );
    bus.provision(&Topology {
        streams: vec![
            stream("EVENTS", &["rsh.farm.>"]),
            stream("QUARANTINE", &["rsh.dlq.>"]),
            stream("DERIVED", &["rsh.derived.>"]),
        ],
        consumers: vec![
            consumer("EVENTS", "ingest", Some("rsh.dlq.ingest")),
            consumer("QUARANTINE", "dlq-reader", None),
            consumer("DERIVED", "feed-reader", None),
        ],
        kv_buckets: vec![KvBucketSpec {
            bucket: "rsh-workers-state".into(),
            max_age_secs: 0,
            per_key_ttl: false,
            max_bytes: 64 * 1024 * 1024,
            max_value_bytes: 1024 * 1024,
            replicas: 1,
            storage: StorageKind::Memory,
        }],
    })
    .await
    .unwrap();

    let samples = support::samples();
    for (i, ev) in samples.iter().enumerate() {
        bus.publish(
            OutboundMessage::new(
                format!(
                    "rsh.farm.{}",
                    ev.dataset().as_str().trim_start_matches("rshoney.")
                ),
                serde_json::to_vec(ev).unwrap(),
            )
            .producer_id("farm-1")
            .schema_version("1")
            .idempotency_key(format!("sample-{i}")),
        )
        .await
        .unwrap();
    }
    let malformed = b"{\"@timestamp\": not json".to_vec();
    bus.publish(
        OutboundMessage::new("rsh.farm.http", malformed.clone())
            .producer_id("farm-1")
            .schema_version("1")
            .idempotency_key("bad-1"),
    )
    .await
    .unwrap();

    let kv = bus.open_kv("rsh-workers-state").await.unwrap();
    let state = Arc::new(KvStateBackend::new(kv, "workers", 256 * 1024).unwrap());
    let events = MemoryEventStore::new(10_000);
    let derived = MemoryDerivedStore::new(10_000);
    let publisher = Arc::new(BusDerivedPublisher::new(
        bus.clone(),
        "rsh.derived",
        "rsh-workers-test",
        SinkPolicy::default(),
    ));
    let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::default());
    let start = |state: Arc<KvStateBackend>| {
        let bus = bus.clone();
        let events = events.clone();
        let derived = derived.clone();
        let publisher = publisher.clone();
        let env = env.clone();
        async move {
            let c = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
            PipelineBuilder::new(env)
                .config(PipelineConfig {
                    lanes: 2,
                    tick_interval_ms: 0,
                    checkpoint_interval_ms: 100,
                    ..PipelineConfig::default()
                })
                .state(state)
                .sinks(Sinks {
                    events: Some(Arc::new(events)),
                    derived: Some(Arc::new(derived)),
                    publisher: Some(publisher),
                })
                .start(Box::new(BusSource::new(vec![c])))
                .await
                .unwrap()
        }
    };

    let p = start(state.clone()).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let s = p.status();
        if events.len() >= samples.len() && s.received > samples.len() as u64 && s.in_flight == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "stalled: {s:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    p.checkpoint().await.unwrap();
    p.drain(Duration::from_secs(20)).await.unwrap();
    assert_eq!(events.len(), samples.len());
    assert!(
        state.load_latest().await.unwrap().is_some(),
        "checkpoint in the bucket"
    );

    // The malformed message is in the quarantine stream, with the stage and reason.
    let dlq = bus.bind_consumer("QUARANTINE", "dlq-reader").await.unwrap();
    let got = dlq.fetch(10, Duration::from_secs(2)).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload.as_ref(), malformed.as_slice());
    let detail = got[0]
        .headers
        .get(rsh_bus::header::DLQ_DETAIL)
        .unwrap_or_default()
        .to_owned();
    assert!(
        detail.contains("stage=ingest") && detail.contains("reason=malformed_json"),
        "{detail}"
    );
    for d in got {
        d.ack().await.unwrap();
    }

    // Derived records reached the live feed.
    let feed = bus.bind_consumer("DERIVED", "feed-reader").await.unwrap();
    let got = feed.fetch(500, Duration::from_secs(2)).await.unwrap();
    assert!(
        got.iter()
            .any(|d| d.subject == "rsh.derived.session.opened")
    );
    for d in got {
        d.ack().await.unwrap();
    }

    // A restart finds nothing to redo.
    let before = events.len();
    let p = start(state.clone()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(p.status().received, 0, "nothing redelivered");
    p.drain(Duration::from_secs(10)).await.unwrap();
    assert_eq!(events.len(), before);
    drop(container);
}
