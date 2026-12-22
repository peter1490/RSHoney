//! the workers were stopped; the stream holds a session of one farm (an event
//! every five minutes) and, at its end, a single event of another farm.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::support;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::TestEnv;
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    Consumer, ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind,
    StreamSpec, Telemetry, Topology,
};
use rsh_core::Dataset;
use rsh_workers::harness::TEST_START_UNIX_SECS as T0;
use rsh_workers::pipeline::{PipelineBuilder, PipelineConfig};
use rsh_workers::records::{DerivedRecord, SessionSummary};
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::BusSource;
use rsh_workers::state::MemoryStateBackend;

fn spec(name: &str, subject: &str) -> StreamSpec {
    StreamSpec {
        name: name.into(),
        subjects: vec![subject.into()],
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backlog_of_two_farms_closes_each_session_once() {
    let env = Arc::new(TestEnv::new(T0, 7));
    let bus = Arc::new(MemoryBus::new(env.clone(), Telemetry::default()));
    let t = Topology {
        streams: vec![
            spec("QUARANTINE", "rsh.dlq.>"),
            spec("EVENTS", "rsh.farm.>"),
        ],
        consumers: vec![ConsumerSpec {
            stream: "EVENTS".into(),
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 30_000,
            max_deliveries: 1000,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 1000,
        }],
        ..Default::default()
    };
    bus.provision(&t).await.unwrap();
    let decoy = support::decoy_id(&env);
    let [a, b] = [(); 2].map(|()| support::session_id(&env));
    let mut n = 0;
    let mut batch = Vec::new();
    for i in 0..11i64 {
        batch.push((i * 300, &a, "farm-1", "192.0.2.1"));
    }
    batch.push((3000, &b, "farm-2", "198.51.100.9"));
    let mut now = 0;
    for (secs, sid, farm, ip) in batch {
        env.advance(Duration::from_secs((secs - now) as u64));
        now = secs;
        n += 1;
        let ev = support::readdress(support::sample(Dataset::Http), sid, ip, &decoy, secs, n);
        bus.publish(
            OutboundMessage::new(format!("rsh.farm.{farm}"), serde_json::to_vec(&ev).unwrap())
                .producer_id(farm.to_owned())
                .schema_version("1")
                .idempotency_key(format!("m{n}")),
        )
        .await
        .unwrap();
    }
    env.advance(Duration::from_secs(60));
    let consumer: Arc<dyn Consumer> = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
    let derived = MemoryDerivedStore::new(100_000);
    let p = PipelineBuilder::new(env.clone())
        .config(PipelineConfig {
            lanes: 1,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 1_000_000,
            fetch_wait_ms: 5,
            ..PipelineConfig::default()
        })
        .state(Arc::new(MemoryStateBackend::new()))
        .sinks(Sinks {
            events: Some(Arc::new(MemoryEventStore::new(100_000))),
            derived: Some(Arc::new(derived.clone())),
            publisher: Some(Arc::new(MemoryPublisher::new(100_000))),
        })
        .start(Box::new(BusSource::new(vec![consumer])))
        .await
        .unwrap();
    for _ in 0..500 {
        if p.status().received >= 12 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    p.tick().await.unwrap();
    p.checkpoint().await.unwrap();
    env.advance(Duration::from_secs(3000));
    tokio::time::sleep(Duration::from_millis(50)).await;
    p.tick().await.unwrap();
    p.checkpoint().await.unwrap();
    p.drain(Duration::from_secs(20)).await.unwrap();
    let mut v: Vec<SessionSummary> = derived
        .records()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == a => Some(s.summary),
            _ => None,
        })
        .collect();
    v.sort_by_key(|s| s.version);
    for s in &v {
        println!(
            "v{} closed {} events {} late {}",
            s.version, s.closed, s.counts.events, s.counts.late_events
        );
    }
    let first_closed = v.iter().find(|s| s.closed).unwrap();
    assert_eq!(
        (first_closed.counts.events, first_closed.counts.late_events),
        (11, 0),
        "closed before its events were read"
    );
}
