//! At-least-once in, effectively-once out; checkpoints; back-pressure.

use crate::support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::{CapturedCredential, CapturedSecret, Env, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind, StreamSpec,
    Telemetry, Topology,
};
use rsh_core::Dataset;
use rsh_core::event::CredentialAttempt;
use rsh_credintel::{InMemoryKeyProvider, KeyId, KeyProvider};
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::records::{DerivedRecord, SessionPhase};
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::BusSource;
use rsh_workers::stage::Services;
use rsh_workers::stages::credentials::CredentialSources;
use rsh_workers::state::MemoryStateBackend;

fn fixed_keys() -> Arc<dyn KeyProvider> {
    let k = InMemoryKeyProvider::new();
    k.add_encryption_key(KeyId::new("enc-test"), [7u8; 32], true);
    k.add_pepper(KeyId::new("pep-test"), [9u8; 32], true);
    Arc::new(k)
}

fn services() -> Services {
    Services::new().with(CredentialSources {
        keys: Some(fixed_keys()),
        ..CredentialSources::default()
    })
}

fn credential(
    user: &str,
    pw: &str,
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
) -> rsh_core::Event {
    let mut ev = support::sample(Dataset::Credential);
    let cap = CapturedCredential {
        mechanism: "password".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: pw.into(),
        },
    };
    let a = CredentialAttempt::from_captured("ssh", &cap, None);
    ev.user = a.user;
    ev.rshoney.credential = Some(a.credential);
    support::readdress(ev, sid, ip, decoy, secs, n)
}

/// A mixed workload: sessions of several datasets, credential attempts, from a few sources.
fn workload(n_sessions: usize) -> Vec<Vec<u8>> {
    let env = TestEnv::new(TEST_START_UNIX_SECS, 21);
    let decoys = [support::decoy_id(&env), support::decoy_id(&env)];
    let datasets = [
        Dataset::Connection,
        Dataset::Http,
        Dataset::Command,
        Dataset::File,
        Dataset::Ssh,
    ];
    let mut out = Vec::new();
    let mut n = 0u64;
    for s in 0..n_sessions {
        let sid = support::session_id(&env);
        let ip = format!("203.0.113.{}", s % 7);
        let decoy = &decoys[s % 2];
        for (j, ds) in datasets.iter().enumerate() {
            n += 1;
            let secs = (s * 13 + j * 2) as i64;
            let ev = support::readdress(support::sample(*ds), &sid, &ip, decoy, secs, n);
            out.push(serde_json::to_vec(&ev).unwrap());
        }
        n += 1;
        let pw = format!("Pw-{s}-{}", s * 7919 % 1000);
        let ev = credential("admin", &pw, &sid, &ip, decoy, (s * 13 + 11) as i64, n);
        out.push(serde_json::to_vec(&ev).unwrap());
    }
    out
}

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

async fn loaded_bus(msgs: &[Vec<u8>]) -> (Arc<MemoryBus>, Arc<TestEnv>) {
    let benv = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 99));
    let bus = Arc::new(MemoryBus::new(benv.clone(), Telemetry::default()));
    bus.provision(&Topology {
        streams: vec![
            stream("EVENTS", &["rsh.farm.>"]),
            stream("QUARANTINE", &["rsh.dlq.>"]),
        ],
        consumers: vec![ConsumerSpec {
            stream: "EVENTS".into(),
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 30_000,
            max_deliveries: 50,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 100_000,
        }],
        ..Default::default()
    })
    .await
    .unwrap();
    for (i, p) in msgs.iter().enumerate() {
        bus.publish(
            OutboundMessage::new("rsh.farm.events", p.clone())
                .producer_id("farm-1")
                .schema_version("1")
                .idempotency_key(format!("m{i}")),
        )
        .await
        .unwrap();
    }
    (bus, benv)
}

#[derive(Clone)]
struct Stores {
    events: MemoryEventStore,
    derived: MemoryDerivedStore,
    published: MemoryPublisher,
    state: MemoryStateBackend,
}

impl Stores {
    fn new() -> Self {
        Self {
            events: MemoryEventStore::new(1_000_000),
            derived: MemoryDerivedStore::new(1_000_000),
            published: MemoryPublisher::new(1_000_000),
            state: MemoryStateBackend::new(),
        }
    }
}

async fn start(bus: &Arc<MemoryBus>, stores: &Stores, batch: usize) -> Pipeline {
    let consumer = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + 60, 5));
    PipelineBuilder::new(env)
        .services(services())
        .config(PipelineConfig {
            lanes: 4,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 15,
            fetch_wait_ms: 5,
            fetch_batch: batch,
            ..PipelineConfig::default()
        })
        .state(Arc::new(stores.state.clone()))
        .sinks(Sinks {
            events: Some(Arc::new(stores.events.clone())),
            derived: Some(Arc::new(stores.derived.clone())),
            publisher: Some(Arc::new(stores.published.clone())),
        })
        .start(Box::new(BusSource::new(vec![consumer])))
        .await
        .unwrap()
}

/// Runs until every message is stored and settled, then drains.
async fn complete(p: Pipeline, stores: &Stores, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let s = p.status();
        if stores.events.len() >= n && s.in_flight == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not complete: {s:?}, stored {}",
            stores.events.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    p.checkpoint().await.unwrap();
    p.drain(Duration::from_secs(30)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_and_restart_matches_an_uninterrupted_run() {
    let msgs = workload(40);
    let n = msgs.len();

    let (bus, _) = loaded_bus(&msgs).await;
    let reference = Stores::new();
    let p = start(&bus, &reference, 64).await;
    complete(p, &reference, n).await;
    assert_eq!(reference.events.conflicts(), 0);

    // Deterministic "random" kill points per round.
    let mut seed: u64 = 0x5eed;
    let mut next = |m: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % m
    };
    for round in 0..4 {
        let (bus, benv) = loaded_bus(&msgs).await;
        let run = Stores::new();
        let kills = 1 + next(3);
        for _ in 0..kills {
            let batch = 1 + next(64) as usize;
            let p = start(&bus, &run, batch).await;
            let target = run.events.len() + 1 + next((n / 3) as u64) as usize;
            let deadline = Instant::now() + Duration::from_secs(30);
            while run.events.len() < target.min(n) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // Sometimes mid-batch, sometimes right after a checkpoint.
            if next(2) == 0 {
                tokio::time::sleep(Duration::from_millis(next(20))).await;
            }
            p.kill().await;
            // The bus redelivers what was not acknowledged once the ack wait passes.
            benv.advance(Duration::from_secs(31));
        }
        let p = start(&bus, &run, 1 + next(64) as usize).await;
        complete(p, &run, n).await;

        assert_eq!(
            run.events.conflicts(),
            0,
            "round {round}: same key, different event"
        );
        assert_eq!(
            run.derived.conflicts(),
            0,
            "round {round}: same key, different record"
        );
        assert_eq!(
            run.events.by_key(),
            reference.events.by_key(),
            "round {round}: events"
        );
        assert_eq!(
            run.derived.by_key(),
            reference.derived.by_key(),
            "round {round}: derived"
        );
        assert_eq!(
            run.published.by_key(),
            reference.published.by_key(),
            "round {round}: published"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_and_detector_windows_survive_a_restart() {
    let env = support::test_env(31);
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let state = MemoryStateBackend::new();
    let (events, derived, published) = (
        MemoryEventStore::new(100_000),
        MemoryDerivedStore::new(100_000),
        MemoryPublisher::new(100_000),
    );
    let harness = || {
        Harness::builder()
            .env(env.clone())
            .services(services())
            .state(state.clone())
            .sinks(events.clone(), derived.clone(), published.clone())
    };
    // 15 attempts: under the brute-force threshold (20 per window).
    let mut h = harness().start().await.unwrap();
    for i in 0..15u64 {
        let ev = credential(
            "admin",
            &format!("guess-{i:03}"),
            &sid,
            "192.0.2.77",
            &decoy,
            i as i64,
            i,
        );
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    let findings_before = derived
        .records()
        .iter()
        .filter(|(_, d)| matches!(d, DerivedRecord::Finding(f) if f.kind == "brute_force"))
        .count();
    assert_eq!(findings_before, 0);
    let max_version_before = session_versions(&derived, &sid).into_iter().max().unwrap();

    // 10 more after the restart: the window carried over, so the threshold is crossed.
    let mut h = harness().start().await.unwrap();
    for i in 15..25u64 {
        let ev = credential(
            "admin",
            &format!("guess-{i:03}"),
            &sid,
            "192.0.2.77",
            &decoy,
            i as i64,
            i,
        );
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    let findings = derived
        .records()
        .iter()
        .filter(|(_, d)| matches!(d, DerivedRecord::Finding(f) if f.kind == "brute_force"))
        .count();
    assert!(findings >= 1, "detector window restored");

    // One session: opened once, versions continue across the restart.
    let opened = derived
        .records()
        .iter()
        .filter(|(_, d)| matches!(d, DerivedRecord::Session(s) if s.summary.session_id == sid && s.phase == SessionPhase::Opened))
        .count();
    assert_eq!(opened, 1);
    let versions = session_versions(&derived, &sid);
    assert!(versions.iter().max().unwrap() > &max_version_before);
    let mut sorted = versions.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), versions.len(), "no version reused");
    let last = derived
        .records()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == sid => Some(s.summary),
            _ => None,
        })
        .max_by_key(|s| s.version)
        .unwrap();
    assert!(last.counts.credentials >= 1);
}

fn session_versions(derived: &MemoryDerivedStore, sid: &str) -> Vec<u64> {
    derived
        .records()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == sid => Some(s.summary.version),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_sink_stops_consumption_with_bounded_memory() {
    const N: usize = 2000;
    let env = support::test_env(32);
    let events = MemoryEventStore::new(100_000);
    events.control().stall();
    let mut cfg = PipelineConfig {
        lanes: 4,
        tick_interval_ms: 0,
        checkpoint_interval_ms: 20,
        fetch_wait_ms: 5,
        fetch_batch: 16,
        in_flight_max: 64,
        in_flight_bytes_max: 4 * 1024 * 1024,
        ..PipelineConfig::default()
    };
    cfg.admission.max_queued = 32;
    let h = Harness::builder()
        .env(env.clone())
        .config(cfg)
        .channel_capacity(8)
        .sinks(
            events.clone(),
            MemoryDerivedStore::new(100_000),
            MemoryPublisher::new(100_000),
        )
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let base = support::sample(Dataset::Http);
    let payloads: Vec<Vec<u8>> = (0..N as u64)
        .map(|i| {
            serde_json::to_vec(&support::readdress(
                base.clone(),
                &sid,
                "192.0.2.5",
                &decoy,
                i as i64,
                i,
            ))
            .unwrap()
        })
        .collect();
    let tx = h.sender().unwrap();
    let metrics = h.metrics().unwrap();
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sender = {
        let sent = sent.clone();
        tokio::spawn(async move {
            for p in payloads {
                tx.send(p, "farm-1").await.unwrap();
                sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r1 = metrics.status();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r2 = metrics.status();
    let sent_while_stalled = sent.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(events.len(), 0, "nothing written while stalled");
    assert_eq!(r1.received, r2.received, "consumption stopped");
    // In flight (64) + admission queue (32) + one fetch batch: the bound on what is held.
    assert!(r2.received <= 64 + 32 + 16, "received {}", r2.received);
    assert!(r2.in_flight_bytes <= 4 * 1024 * 1024);
    assert!(sent_while_stalled < N, "the producer is blocked");

    events.control().resume();
    sender.await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while events.len() < N {
        assert!(Instant::now() < deadline, "stored {}", events.len());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.finish().await.unwrap();
    assert_eq!(events.len(), N, "nothing dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_refuses_a_different_lane_layout() {
    let env = support::test_env(37);
    let state = MemoryStateBackend::new();
    let harness = || {
        Harness::builder()
            .env(env.clone())
            .services(services())
            .state(state.clone())
    };
    let mut h = harness().start().await.unwrap();
    let ev = support::readdress(
        support::sample(Dataset::Http),
        &support::session_id(&env),
        "192.0.2.80",
        &support::decoy_id(&env),
        0,
        1,
    );
    h.send_event(&ev, "farm-1").await.unwrap();
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    assert!(state.commits() > 0);

    // Another hash seed would route restored per-lane state to the wrong keys.
    let err = harness()
        .configure(|c| c.lane_seed = 9)
        .start()
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("lane_seed"), "{err}");
    // So would another lane count.
    let err = harness()
        .configure(|c| c.lanes = 3)
        .start()
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("lanes"), "{err}");
    // The original layout restores.
    let h = harness().start().await.unwrap();
    h.finish().await.unwrap();
}
