//! The shared delivery-semantics suite against the in-memory bus.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{SystemEnv, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    ConsumerSource, OutboundMessage, Provisioner, Publisher, StorageKind, StreamSpec, Telemetry,
    Topology,
};

use common::suite::{Harness, consumer, run_all, stream};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_suite() {
    let telemetry = Telemetry::default();
    let bus = MemoryBus::new(Arc::new(SystemEnv::new()), telemetry.clone());
    let h = Harness {
        name: "memory",
        provisioner: Arc::new(bus.clone()),
        publisher: Arc::new(bus.publisher()),
        consumers: Arc::new(bus.clone()),
        kv: Arc::new(bus.clone()),
        metrics: telemetry.metrics.clone(),
    };
    run_all(&h, "m").await;
}

#[tokio::test]
async fn retention_by_count_bytes_and_age() {
    let env = Arc::new(TestEnv::default());
    let bus = MemoryBus::new(env.clone(), Telemetry::default());
    let mut s = stream("R", &["r.>"]);
    s.max_messages = 3;
    s.storage = StorageKind::Memory;
    let mut a = stream("A", &["a.>"]);
    a.max_age_secs = 10;
    a.duplicate_window_secs = 5;
    bus.provision(&Topology {
        streams: vec![s, a],
        consumers: vec![consumer("R", "c")],
        ..Default::default()
    })
    .await
    .expect("provision");
    for i in 0..5u8 {
        bus.publish(OutboundMessage::new("r.x", vec![i]))
            .await
            .expect("publish");
    }
    assert_eq!(bus.stream_len("R"), Some(3));
    let c = bus.bind_consumer("R", "c").await.expect("bind");
    let got = c.fetch(10, Duration::ZERO).await.expect("fetch");
    let firsts: Vec<u8> = got.iter().map(|d| d.payload[0]).collect();
    assert_eq!(firsts, vec![2, 3, 4], "oldest discarded first");

    bus.publish(OutboundMessage::new("a.x", "old").idempotency_key("k"))
        .await
        .expect("publish");
    env.advance(Duration::from_secs(6));
    // Past the deduplication window: the same key is stored again.
    let ack = bus
        .publish(OutboundMessage::new("a.x", "again").idempotency_key("k"))
        .await
        .expect("publish");
    assert!(!ack.duplicate);
    env.advance(Duration::from_secs(5));
    bus.publish(OutboundMessage::new("a.y", Bytes::from_static(b"new")))
        .await
        .expect("publish");
    assert_eq!(bus.stream_len("A"), Some(2), "first message aged out");
}

#[tokio::test]
async fn provisioning_rejects_overlap_across_calls() {
    let bus = MemoryBus::new(Arc::new(TestEnv::default()), Telemetry::default());
    bus.provision(&Topology {
        streams: vec![stream("A", &["ev.>"])],
        ..Default::default()
    })
    .await
    .expect("first");
    let r = bus
        .provision(&Topology {
            streams: vec![StreamSpec {
                name: "B".into(),
                ..stream("B", &["ev.http"])
            }],
            ..Default::default()
        })
        .await;
    assert!(r.is_err());
}
