//! The contract with the pipeline: through the in-memory bus, every message carries the
//! producer identity, content type, schema version and idempotency key, lands on the
//! dataset's subject, and every event carries `event.sequence`, strictly increasing per
//! producer, continuous across a clean restart and never reused after a crash.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::message::header;
use rsh_bus::telemetry::NoopObserver;
use rsh_bus::{ConsumerSource, Provisioner, Telemetry, Topology};
use rsh_farm::node::{EVENT_STREAM, Node, NodeHandle, NodeOptions};
use rsh_farm::sequence::{BLOCK, SEQUENCE_FILE};
use rsh_recorder::MemorySink;

async fn bus(prefix: &str) -> MemoryBus {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = MemoryBus::new(env, Telemetry::new(Arc::new(NoopObserver)));
    let topology: Topology = serde_json::from_value(serde_json::json!({
        "streams": [{ "name": EVENT_STREAM, "subjects": [format!("{prefix}.>")] }],
        "consumers": [{ "stream": EVENT_STREAM, "name": "contract" }],
    }))
    .unwrap_or_else(|e| panic!("topology: {e}"));
    bus.provision(&topology)
        .await
        .unwrap_or_else(|e| panic!("provision: {e}"));
    bus
}

async fn start(dir: &std::path::Path, fleet: &Fleet, bus: &MemoryBus) -> NodeHandle {
    let config = base_config(dir, fleet);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut options = NodeOptions::new(env);
    options.publisher = Some(Arc::new(bus.publisher()));
    options.object_sink = Some(Arc::new(MemorySink::new()));
    Node::start(config, options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"))
}

async fn traffic(node: &NodeHandle, n: usize) {
    let addr = node
        .bound(&rsh_farm::frontend::Endpoint::tcp(decoy_addr(DECOY_IP, 80)))
        .unwrap_or_else(|| panic!("http not bound"));
    for _ in 0..n {
        assert_eq!(
            http_once(addr, &get_request("/favicon.ico")).await,
            golden("favicon.http")
        );
    }
}

struct Seen {
    subject: String,
    producer: String,
    sequence: u64,
}

async fn drain(bus: &MemoryBus, prefix: &str) -> Vec<Seen> {
    let consumer = bus
        .bind_consumer(EVENT_STREAM, "contract")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let mut out = Vec::new();
    loop {
        let batch = consumer
            .fetch(256, Duration::from_millis(200))
            .await
            .unwrap_or_else(|e| panic!("fetch: {e}"));
        if batch.is_empty() {
            break;
        }
        for d in batch {
            let v: serde_json::Value =
                serde_json::from_slice(&d.payload).unwrap_or_else(|e| panic!("payload: {e}"));
            let h = |k: &str| d.headers.get(k).map(str::to_owned).unwrap_or_default();
            assert_eq!(h("Content-Type"), "application/json");
            assert_eq!(h(header::SCHEMA_VERSION), "1");
            let id = v
                .pointer("/event/id")
                .and_then(|i| i.as_str())
                .unwrap_or_else(|| panic!("event id"));
            assert_eq!(
                h(header::IDEMPOTENCY_KEY),
                id,
                "idempotency key is the event id"
            );
            let ds = v
                .pointer("/event/dataset")
                .and_then(|i| i.as_str())
                .unwrap_or_default();
            assert_eq!(
                d.subject,
                format!("{prefix}.{}", ds.strip_prefix("rshoney.").unwrap_or(ds))
            );
            out.push(Seen {
                subject: d.subject.clone(),
                producer: h(header::PRODUCER_ID),
                sequence: v
                    .pointer("/event/sequence")
                    .and_then(|s| s.as_u64())
                    .unwrap_or_else(|| panic!("no event.sequence")),
            });
            let _ = d.ack().await;
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_subjects_and_sequences_across_restarts() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    fleet.write(
        &dir.path().join("desired.json"),
        &fleet.state(1, vec![fleet.decoy()]),
    );
    let prefix = base_config(dir.path(), &fleet).bus.subject_prefix.clone();
    let producer = base_config(dir.path(), &fleet).producer_id();
    let bus = bus(&prefix).await;

    // First run, clean stop.
    let node = start(dir.path(), &fleet, &bus).await;
    traffic(&node, 2).await;
    node.shutdown().await;
    let first = drain(&bus, &prefix).await;
    assert!(first.len() >= 4, "{} events", first.len());

    // Second run: continues exactly where the first stopped.
    let node = start(dir.path(), &fleet, &bus).await;
    traffic(&node, 2).await;
    node.shutdown().await;
    let second = drain(&bus, &prefix).await;
    assert!(!second.is_empty());

    let all: Vec<&Seen> = first.iter().chain(second.iter()).collect();
    assert!(
        all.iter().all(|s| s.producer == producer),
        "producer header"
    );
    assert!(all.iter().all(|s| s.subject.starts_with(&prefix)));
    for w in all.windows(2) {
        assert_eq!(
            w[1].sequence,
            w[0].sequence + 1,
            "contiguous, increasing (clean restart included)"
        );
    }

    // A crash (no clean stop) loses at most the rest of a block: simulated by putting back
    // the reservation the second run made before its clean stop rewrote the exact value.
    let last = all.last().map_or(0, |s| s.sequence);
    let file = dir.path().join("state").join(SEQUENCE_FILE);
    let reserved = serde_json::json!({ "version": 1, "next": last + 1 + BLOCK });
    std::fs::write(&file, serde_json::to_vec(&reserved).unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}"));
    let node = start(dir.path(), &fleet, &bus).await;
    traffic(&node, 1).await;
    node.shutdown().await;
    let third = drain(&bus, &prefix).await;
    let first_after = third.first().map_or(0, |s| s.sequence);
    assert!(first_after > last, "never reused");
    assert_eq!(first_after, last + 1 + BLOCK, "gap of the lost block only");
    for w in third.windows(2) {
        assert_eq!(w[1].sequence, w[0].sequence + 1);
    }
}
