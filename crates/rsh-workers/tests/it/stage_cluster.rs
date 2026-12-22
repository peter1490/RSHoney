//! The `cluster` stage attached to rsh-cluster: links between sessions sharing a honeytoken,
//! a credential or client fingerprints; findings; windows and engine state across restarts
//! and kills; bounded state; hostile input; configuration errors.

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use rsh_base::{Env, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind, StreamSpec,
    Telemetry, Topology,
};
use rsh_cluster::SourceId;
use rsh_core::{Dataset, Event, Severity};
use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::registry::StageSelection;
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::BusSource;
use rsh_workers::stages::cluster::{ClusterOpsStore, OPS_NAMESPACE};
use rsh_workers::state::MemoryStateBackend;
use serde_json::{Value, json};

use crate::stage_cluster_support as sc;

const FARM: &str = "farm-1";

/// Sessions close for inactivity: two hours later, one tick.
async fn close_everything(h: &Harness, env: &TestEnv) {
    env.advance(Duration::from_secs(7200));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
}

struct Pair {
    a: String,
    b: String,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_sharing_a_token_a_credential_or_fingerprints_are_linked() {
    let env = support::test_env(201);
    let handle = sc::Handle::default();
    let mut h = sc::builder(env.clone(), sc::config(json!({})), &handle)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let mut n = 0u64;
    let mut next = || {
        n += 1;
        n
    };
    let sid = || support::session_id(&env);
    // A honeytoken handed to one session and used by another, from another address.
    // Command events: no client fingerprint of their own (HTTP samples all share the
    // header fingerprints enrich computes).
    let token = Pair { a: sid(), b: sid() };
    let tok = sc::token(&env);
    h.send_event(
        &sc::emitted(&tok, &token.a, "192.0.2.1", &decoy, 0, next()),
        FARM,
    )
    .await
    .unwrap();
    let ev = sc::inject(
        sc::event(
            Dataset::Command,
            &token.b,
            "198.51.100.2",
            &decoy,
            5,
            next(),
        ),
        json!({ "trip": { "token": tok } }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    // A rare password tried by two sessions from two addresses.
    let cred = Pair { a: sid(), b: sid() };
    for (s, ip) in [(&cred.a, "192.0.2.3"), (&cred.b, "198.51.100.4")] {
        let ev = sc::credential("svc-backup", "Kx7#rare-Plover-91", s, ip, &decoy, 6, next());
        h.send_event(&ev, FARM).await.unwrap();
    }
    // Two client fingerprint kinds in common.
    let fp = Pair { a: sid(), b: sid() };
    for (s, ip) in [(&fp.a, "192.0.2.5"), (&fp.b, "198.51.100.6")] {
        let ev = sc::inject(
            sc::event(Dataset::Command, s, ip, &decoy, 7, next()),
            json!({ "fingerprints": [["ja3", "e7d705a3286e19ea42f587b344ee6865"], ["http_client_headers", "h:ua,acc,host,conn"]] }),
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    // Only the address in common: never enough.
    let addr = Pair { a: sid(), b: sid() };
    for s in [&addr.a, &addr.b] {
        let ev = sc::event(Dataset::Command, s, "203.0.113.7", &decoy, 8, next());
        h.send_event(&ev, FARM).await.unwrap();
    }
    // One fingerprint kind in common: capped below the join threshold.
    let one = Pair { a: sid(), b: sid() };
    for (s, ip) in [(&one.a, "192.0.2.9"), (&one.b, "198.51.100.10")] {
        let ev = sc::inject(
            sc::event(Dataset::Command, s, ip, &decoy, 9, next()),
            json!({ "fingerprints": [["ja3", "0123456789abcdef0123456789abcdef"]] }),
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    // Nothing is ingested while the sessions are open.
    assert!(sc::links(&h.derived()).is_empty());
    assert_eq!(sc::counter(&h, "observations"), 0);

    close_everything(&h, &env).await;
    assert!(
        sc::wait_until(|| sc::links(&h.derived()).len() >= 3).await,
        "{:#?}",
        sc::links(&h.derived())
    );
    let d = h.derived();
    for (pair, kind) in [
        (&token, "honeytoken_reuse"),
        (&cred, "shared_artifact"),
        (&fp, "shared_fingerprint"),
    ] {
        let (key, l) = sc::link_between(&d, &pair.a, &pair.b)
            .unwrap_or_else(|| panic!("{kind}: {:#?}", sc::links(&d)));
        assert!(key.starts_with("cluster:") && key.ends_with(":link_established"));
        assert_eq!(l.link_type, kind);
        assert!(l.strength >= 0.5 && l.strength <= 1.0, "{l:?}");
        assert!(!l.evidence.is_empty(), "{l:?}");
        assert!(l.evidence.iter().all(|e| e.starts_with("evt:")), "{l:?}");
    }
    assert!(sc::link_between(&d, &addr.a, &addr.b).is_none());
    assert!(sc::link_between(&d, &one.a, &one.b).is_none());
    assert_eq!(sc::links(&d).len(), 3, "{:#?}", sc::links(&d));
    // Links are published; the shared engine agrees.
    assert_eq!(sc::links(&h.published()).len(), 3);
    {
        let g = handle.lock();
        let e = g.as_ref().unwrap();
        let s = |x: &str| SourceId::new(format!("session:{x}")).unwrap();
        assert!(e.actor_of(&s(&token.a)).is_some());
        assert_eq!(e.actor_of(&s(&token.a)), e.actor_of(&s(&token.b)));
        assert_eq!(e.actor_of(&s(&cred.a)), e.actor_of(&s(&cred.b)));
        assert_ne!(e.actor_of(&s(&addr.a)), e.actor_of(&s(&addr.b)));
    }
    // Findings carry configured severities only.
    for (_, f) in sc::findings(&d) {
        assert!(
            matches!(
                (f.kind.as_str(), f.severity),
                ("source_joined", Severity::Low)
                    | ("actors_merged", Severity::Medium)
                    | ("campaign_started", Severity::Low)
                    | ("actor_split", Severity::Low)
            ),
            "{f:#?}"
        );
    }
    // One observation per session (ten sessions).
    assert_eq!(sc::counter(&h, "observations"), 10);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trip_links_back_to_the_planting_session_and_late_events_still_count() {
    let env = support::test_env(202);
    let handle = sc::Handle::default();
    let mut h = sc::builder(env.clone(), sc::config(json!({})), &handle)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let (planter, user) = (support::session_id(&env), support::session_id(&env));
    // The token's placement names the planting session; no emission event is needed.
    let ev = sc::event(Dataset::Command, &planter, "192.0.2.20", &decoy, 0, 1);
    h.send_event(&ev, FARM).await.unwrap();
    let ev = sc::inject(
        sc::event(Dataset::Command, &user, "198.51.100.20", &decoy, 5, 2),
        json!({ "trip": { "token": sc::token(&env), "planted_session": planter } }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(sc::counter(&h, "placements"), 1);
    close_everything(&h, &env).await;
    assert!(
        sc::wait_until(|| sc::link_between(&h.derived(), &planter, &user).is_some()).await,
        "{:#?}",
        sc::links(&h.derived())
    );

    // A late event of a session already ingested is ingested at once.
    let (a, b) = (support::session_id(&env), support::session_id(&env));
    let late_tok = sc::token(&env);
    let ev = sc::emitted(&late_tok, &a, "192.0.2.21", &decoy, 7200, 3);
    h.send_event(&ev, FARM).await.unwrap();
    let ev = sc::event(Dataset::Command, &b, "198.51.100.21", &decoy, 7201, 4);
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    assert!(sc::wait_until(|| sc::counter(&h, "observations") >= 4).await);
    let late = sc::inject(
        sc::event(Dataset::Command, &b, "198.51.100.21", &decoy, 7202, 5),
        json!({ "trip": { "token": late_tok } }),
    );
    h.send_event(&late, FARM).await.unwrap();
    h.settle().await.unwrap();
    assert!(sc::counter(&h, "late_supplements") >= 1);
    assert!(
        sc::link_between(&h.derived(), &a, &b).is_some(),
        "{:#?}",
        sc::links(&h.derived())
    );
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_and_engine_state_survive_a_restart() {
    let env = support::test_env(203);
    let state = MemoryStateBackend::new();
    let (events, derived, published) = (
        MemoryEventStore::new(100_000),
        MemoryDerivedStore::new(100_000),
        MemoryPublisher::new(100_000),
    );
    let handle = sc::Handle::default();
    let harness = || {
        sc::builder(env.clone(), sc::config(json!({})), &handle)
            .state(state.clone())
            .sinks(events.clone(), derived.clone(), published.clone())
    };
    let decoy = support::decoy_id(&env);
    let (a, b, c) = (
        support::session_id(&env),
        support::session_id(&env),
        support::session_id(&env),
    );
    let mut h = harness().start().await.unwrap();
    // Session a is ingested before the restart (engine state).
    let tok = sc::token(&env);
    h.send_event(&sc::emitted(&tok, &a, "192.0.2.30", &decoy, 0, 1), FARM)
        .await
        .unwrap();
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    assert!(sc::wait_until(|| sc::counter(&h, "observations") >= 1).await);
    // Sessions b and c are open at the restart (windows).
    let secs = 7200;
    let ev = sc::inject(
        sc::event(Dataset::Command, &b, "198.51.100.31", &decoy, secs, 2),
        json!({ "trip": { "token": tok } }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    let ev = sc::inject(
        sc::event(Dataset::Command, &c, "198.51.100.32", &decoy, secs + 1, 3),
        json!({ "fingerprints": [["ja3", "aaaa1111bbbb2222cccc3333dddd4444"], ["hassh", "hassh-rare-1"]] }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    assert!(sc::links(&derived.records()).is_empty());
    let windows_before: Value = {
        use rsh_workers::state::StateBackend;
        let cp = state.load_latest().await.unwrap().unwrap();
        serde_json::from_slice(&cp.stage_state("cluster", 0).unwrap().data).unwrap()
    };
    assert_eq!(
        windows_before["windows"].as_object().map(|m| m.len()),
        Some(2)
    );

    // After the restart, d shares c's fingerprints; then everything closes.
    let mut h = harness().start().await.unwrap();
    let d = support::session_id(&env);
    let ev = sc::inject(
        sc::event(Dataset::Command, &d, "203.0.113.33", &decoy, secs + 2, 4),
        json!({ "fingerprints": [["ja3", "aaaa1111bbbb2222cccc3333dddd4444"], ["hassh", "hassh-rare-1"]] }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    assert!(
        sc::wait_until(|| sc::links(&derived.records()).len() >= 2).await,
        "{:#?}",
        sc::links(&derived.records())
    );
    let recs = derived.records();
    assert!(sc::link_between(&recs, &a, &b).is_some(), "engine state");
    assert!(sc::link_between(&recs, &c, &d).is_some(), "window state");
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_analyst_operation_is_applied_and_written_back_once() {
    let env = support::test_env(208);
    let handle = sc::Handle::default();
    let docs: Arc<dyn CasActorStateStore> = Arc::new(MemoryCasActorStateStore::new(env.clone()));
    let state = MemoryStateBackend::new();
    let harness = || {
        sc::builder(env.clone(), sc::config(json!({})), &handle)
            .services(sc::services(&handle).with(ClusterOpsStore(docs.clone())))
            .state(state.clone())
    };
    let mut h = harness().start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let (a, b) = (support::session_id(&env), support::session_id(&env));
    for (n, (s, ip)) in [(&a, "192.0.2.41"), (&b, "198.51.100.42")]
        .into_iter()
        .enumerate()
    {
        let ev = sc::event(Dataset::Command, s, ip, &decoy, 0, n as u64 + 1);
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    assert!(sc::wait_until(|| sc::counter(&h, "observations") >= 2).await);
    let actor_of = |s: &str| {
        let g = handle.lock();
        let source = SourceId::new(format!("session:{s}")).unwrap();
        g.as_ref().unwrap().actor_of(&source).unwrap().clone()
    };
    let (first, second) = (actor_of(&a), actor_of(&b));
    assert_ne!(first, second);

    // The document rsh-api writes.
    let request = json!({
        "id": "op-merge", "actor": first.as_str(), "expected_revision": null,
        "action": { "action": "merge", "actors": [first.as_str(), second.as_str()] },
        "requested_by": "analyst-1", "requested_at": "2026-12-14T05:00:00Z",
        "status": "pending", "detail": null, "new_actors": [],
    });
    let bytes = serde_json::to_vec(&request).unwrap().into();
    docs.put(OPS_NAMESPACE, "op-merge", bytes, None)
        .await
        .unwrap();
    let status = async || {
        let d = docs.get(OPS_NAMESPACE, "op-merge").await.unwrap().unwrap();
        serde_json::from_slice::<Value>(&d).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // One poll interval later, a tick applies it; the write-back follows the checkpoint.
    env.advance(Duration::from_secs(6));
    h.tick().await.unwrap();
    for _ in 0..200 {
        h.checkpoint().await.unwrap();
        if status().await == "applied" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status().await, "applied");
    assert_eq!(actor_of(&a), actor_of(&b));
    // What happened after the checkpoint is counted at the next tick. The checkpoint behind
    // the tick returns once the lane has run it.
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    assert_eq!(sc::counter(&h, "ops_applied"), 1);
    assert_eq!(sc::counter(&h, "ops_written_back"), 1);
    // The merge is published like any other change.
    assert!(
        sc::wait_until(|| sc::findings(&h.derived())
            .iter()
            .any(|(_, f)| f.kind == "actors_merged"))
        .await,
        "{:#?}",
        sc::findings(&h.derived())
    );
    h.finish().await.unwrap();

    // After a restart the engine comes from the checkpoint and the request stays applied.
    let h = harness().start().await.unwrap();
    env.advance(Duration::from_secs(6));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    {
        let g = handle.lock();
        let engine = g.as_ref().unwrap();
        assert_eq!(engine.op_log().len(), 1);
    }
    assert_eq!(actor_of(&a), actor_of(&b));
    assert_eq!(sc::counter(&h, "ops_applied"), 0);
    h.finish().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Kill and restart
// ---------------------------------------------------------------------------------------------

fn workload() -> Vec<Vec<u8>> {
    let env = TestEnv::new(TEST_START_UNIX_SECS, 29);
    let decoys = [support::decoy_id(&env), support::decoy_id(&env)];
    let mut out = Vec::new();
    let mut n = 0u64;
    let tokens: Vec<String> = (0..24).map(|_| sc::token(&env)).collect();
    for s in 0..24usize {
        let sid = support::session_id(&env);
        let ip = format!("203.0.113.{}", s % 11);
        let decoy = &decoys[s % 2];
        let base = (s * 11) as i64;
        n += 1;
        let ev = if s % 4 == 0 {
            sc::emitted(&tokens[s], &sid, &ip, decoy, base, n)
        } else if s % 4 == 1 {
            sc::inject(
                sc::event(Dataset::Command, &sid, &ip, decoy, base, n),
                json!({ "trip": { "token": tokens[s - 1] } }),
            )
        } else {
            sc::inject(
                sc::event(Dataset::Command, &sid, &ip, decoy, base, n),
                json!({ "fingerprints": [["ja3", format!("ja3-{}", s % 3)], ["hassh", format!("hassh-{}", s % 3)]] }),
            )
        };
        out.push(serde_json::to_vec(&ev).unwrap());
        n += 1;
        let pw = format!("Pw-{}", s % 5);
        let ev = sc::credential("admin", &pw, &sid, &ip, decoy, base + 1, n);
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
    let benv = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 97));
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
                .producer_id(FARM)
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
        .registry(sc::registry())
        .services(sc::services(&sc::Handle::default()))
        .stage_configs(BTreeMap::from([(
            "cluster".to_owned(),
            sc::config(json!({ "ingest": "per_event" })),
        )]))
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
async fn kill_and_restart_give_the_same_links_and_findings() {
    let msgs = workload();
    let n = msgs.len();
    let (bus, _) = loaded_bus(&msgs).await;
    let reference = Stores::new();
    let p = start(&bus, &reference, 64).await;
    complete(p, &reference, n).await;
    let ref_links = sc::links(&reference.derived.records());
    assert!(ref_links.len() >= 8, "{}", ref_links.len());
    for t in ["honeytoken_reuse", "shared_fingerprint", "shared_artifact"] {
        assert!(
            ref_links.iter().any(|(_, l)| l.link_type == t),
            "{t}: {ref_links:#?}"
        );
    }

    let mut seed: u64 = 0xc1a5;
    let mut next = |m: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % m
    };
    for round in 0..3 {
        let (bus, benv) = loaded_bus(&msgs).await;
        let run = Stores::new();
        let kills = 1 + next(3);
        for _ in 0..kills {
            let p = start(&bus, &run, 1 + next(16) as usize).await;
            let target = run.events.len() + 1 + next((n / 3) as u64) as usize;
            let deadline = Instant::now() + Duration::from_secs(30);
            while run.events.len() < target.min(n) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if next(2) == 0 {
                tokio::time::sleep(Duration::from_millis(next(20))).await;
            }
            p.kill().await;
            benv.advance(Duration::from_secs(31));
        }
        let p = start(&bus, &run, 1 + next(16) as usize).await;
        complete(p, &run, n).await;
        assert_eq!(run.derived.conflicts(), 0, "round {round}");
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

// ---------------------------------------------------------------------------------------------
// Bounded state, hostile input, secrets
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_stays_bounded_under_a_flood_of_sessions() {
    // The illustrative descriptor with room for 100 sources only.
    let dir = tempfile::tempdir().unwrap();
    let mut desc: serde_yaml_ng::Value = serde_yaml_ng::from_str(
        &std::fs::read_to_string(sc::fixture("illustrative-descriptor.yaml")).unwrap(),
    )
    .unwrap();
    desc["engine"]["limits"] = serde_yaml_ng::from_str("{ max_sources: 100 }").unwrap();
    let path = dir.path().join("small.yaml");
    std::fs::write(&path, serde_yaml_ng::to_string(&desc).unwrap()).unwrap();

    let env = support::test_env(204);
    let handle = sc::Handle::default();
    let cfg = json!({ "descriptor_file": path, "max_pending": 50 });
    let mut h = sc::builder(env.clone(), cfg, &handle)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let mut sizes = Vec::new();
    let mut n = 0u64;
    for round in 0..3u64 {
        for _ in 0..200 {
            n += 1;
            let sid = support::session_id(&env);
            let ip = format!("10.{}.{}.{}", n / 62_500, (n / 250) % 250, n % 250);
            let ev = sc::inject(
                sc::event(Dataset::Command, &sid, &ip, &decoy, n as i64, n),
                json!({ "fingerprints": [["ja3", format!("ja3-flood-{n}")], ["hassh", format!("hassh-flood-{n}")]] }),
            );
            h.send_event(&ev, FARM).await.unwrap();
        }
        h.settle().await.unwrap();
        h.checkpoint().await.unwrap();
        sizes.push(sc::snapshot(&h).await.len());
        let pending = h
            .metrics()
            .unwrap()
            .stage_custom_gauge
            .get(&["cluster", "pending_windows"])
            .unwrap_or(0.0);
        assert!(pending <= 50.0, "round {round}: {pending} windows");
    }
    assert!(sc::counter(&h, "windows_evicted") >= 500);
    assert!(sc::counter(&h, "sources_refused") > 0);
    assert!(
        handle
            .lock()
            .as_ref()
            .map(|e| e.sources().count())
            .unwrap_or(0)
            <= 100
    );
    assert!(
        sizes[2] <= sizes[1] + sizes[1] / 10,
        "snapshot sizes {sizes:?}"
    );
    h.finish().await.unwrap();
}

fn hostile_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "(?s).{0,200}",
        "[\\x00-\\x1f,:{}()\u{202e}]{0,40}",
        Just(String::new()),
        Just("A".repeat(5000)),
    ]
}

#[derive(Debug, Clone)]
struct Hostile {
    name: String,
    file: String,
    token: String,
    planted: String,
    fp: (String, String),
    per_event: bool,
}

fn hostile() -> impl Strategy<Value = Hostile> {
    (
        hostile_text(),
        hostile_text(),
        hostile_text(),
        hostile_text(),
        (hostile_text(), hostile_text()),
        any::<bool>(),
    )
        .prop_map(|(name, file, token, planted, fp, per_event)| Hostile {
            name,
            file,
            token,
            planted,
            fp,
            per_event,
        })
}

async fn run_hostile(cases: Vec<Hostile>, raw: Vec<Vec<u8>>) {
    let env = support::test_env(205);
    let handle = sc::Handle::default();
    let per_event = cases.first().is_some_and(|c| c.per_event);
    let cfg = sc::config(json!({ "ingest": if per_event { "per_event" } else { "on_close" } }));
    let mut h = sc::builder(env.clone(), cfg, &handle)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    for (i, c) in cases.iter().enumerate() {
        let sid = support::session_id(&env);
        let ip = format!("192.0.2.{}", i % 250);
        let mut ev = sc::event(Dataset::File, &sid, &ip, &decoy, i as i64, 2 * i as u64 + 1);
        if let Some(f) = ev.file.as_mut() {
            f.name = Some(c.file.clone());
        }
        ev.user.get_or_insert_with(Default::default).name = Some(c.name.clone());
        let ev = sc::inject(
            ev,
            json!({
                "fingerprints": [["ja3", c.fp.0], ["hassh", c.fp.1], [c.name, c.file]],
                "trip": { "token": c.token, "planted_session": c.planted },
            }),
        );
        h.send_event(&ev, FARM).await.unwrap();
        let tok = sc::emitted(&c.token, &sid, &ip, &decoy, i as i64, 2 * i as u64 + 2);
        h.send_event(&tok, FARM).await.unwrap();
    }
    for r in raw {
        h.send_raw(r, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    let m = h.metrics().unwrap();
    let st = m.stage("cluster");
    assert_eq!(st.panics.load(Ordering::Relaxed), 0);
    assert_eq!(st.failures.load(Ordering::Relaxed), 0);
    for (_, l) in sc::links(&h.derived()) {
        assert!(l.from.len() <= 256 && l.to.len() <= 256);
        assert!(l.strength.is_finite());
        assert!(l.evidence.len() <= 32);
    }
    h.finish().await.unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 6,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn hostile_values_never_panic(
        cases in prop::collection::vec(hostile(), 1..5),
        raw in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..3),
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(run_hostile(cases, raw));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_reaches_links_logs_metrics_or_state() {
    let logs = support::logs();
    let env = support::test_env(206);
    let handle = sc::Handle::default();
    let mut h = sc::builder(env.clone(), sc::config(json!({})), &handle)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let (a, b) = (support::session_id(&env), support::session_id(&env));
    for (i, (s, ip)) in [(&a, "192.0.2.40"), (&b, "198.51.100.40")]
        .iter()
        .enumerate()
    {
        let ev = sc::credential(
            "admin",
            support::SAMPLE_PASSWORD,
            s,
            ip,
            &decoy,
            i as i64,
            i as u64 + 1,
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    close_everything(&h, &env).await;
    assert!(sc::wait_until(|| sc::link_between(&h.derived(), &a, &b).is_some()).await);
    let secret = support::SAMPLE_PASSWORD.as_bytes();
    for (k, d) in h.derived() {
        if matches!(d, rsh_workers::records::DerivedRecord::Link(_))
            || matches!(&d, rsh_workers::records::DerivedRecord::Finding(f) if f.stage == "cluster")
        {
            assert!(
                !support::contains(&serde_json::to_vec(&d).unwrap(), secret),
                "{k}"
            );
        }
    }
    assert!(!support::contains(&sc::snapshot(&h).await, secret));
    assert!(!support::contains(
        h.metrics().unwrap().render().as_bytes(),
        secret
    ));
    h.finish().await.unwrap();
    assert!(!logs.bytes().is_empty());
    assert!(!support::contains(&logs.bytes(), secret));
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

async fn run_samples(builder: rsh_workers::harness::HarnessBuilder, env: &TestEnv) -> Harness {
    let mut h = builder.start().await.unwrap();
    for (i, ev) in support::samples().into_iter().enumerate() {
        let mut ev: Event = ev;
        ev.event.id = Some(format!("{:032x}", i + 1));
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    close_everything(&h, env).await;
    h
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_descriptor_the_stage_changes_nothing() {
    let e1 = support::test_env(207);
    let without = run_samples(Harness::builder().env(e1.clone()), &e1).await;
    let e2 = support::test_env(207);
    let empty = run_samples(
        Harness::builder()
            .env(e2.clone())
            .stage_config("cluster", json!({})),
        &e2,
    )
    .await;
    let e3 = support::test_env(207);
    let disabled = run_samples(
        Harness::builder()
            .env(e3.clone())
            .selection(StageSelection {
                only: None,
                disabled: vec!["cluster".into()],
            }),
        &e3,
    )
    .await;
    for h in [&without, &empty] {
        assert!(sc::links(&h.derived()).is_empty());
        assert!(sc::findings(&h.derived()).is_empty());
        assert_eq!(
            h.derived_store().by_key(),
            disabled.derived_store().by_key()
        );
        assert_eq!(h.publisher().by_key(), disabled.publisher().by_key());
        assert_eq!(h.event_store().by_key(), disabled.event_store().by_key());
    }
    for h in [without, empty, disabled] {
        h.finish().await.unwrap();
    }
}

#[tokio::test]
async fn bad_configuration_is_rejected_at_registration() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let good = std::fs::read_to_string(sc::fixture("illustrative-descriptor.yaml")).unwrap();
    let cases = [
        (
            "missing descriptor",
            json!({ "descriptor_file": dir.path().join("absent.yaml") }),
        ),
        (
            "broken yaml",
            json!({ "descriptor_file": write("broken.yaml", "format: [1\n") }),
        ),
        (
            "unknown descriptor key",
            json!({ "descriptor_file": write("k.yaml", &format!("{good}\nno_such_key: 1\n")) }),
        ),
        (
            "bad format",
            json!({ "descriptor_file": write("f.yaml", &good.replace("format: 1", "format: 2")) }),
        ),
        (
            "unknown change type",
            json!({ "descriptor_file": write("c.yaml", &good.replace("actors_merged: medium", "actors_married: medium")) }),
        ),
        (
            "bad link type name",
            json!({ "descriptor_file": write("l.yaml", &good.replace("honeytoken_reuse", "Honeytoken Reuse")) }),
        ),
        (
            "infrastructure as evidence",
            json!({ "descriptor_file": write("i.yaml", &good.replace("tool: tool_identity", "tool: address")) }),
        ),
        (
            "invalid engine calibration",
            json!({ "descriptor_file": write("e.yaml", &good.replace("revision: illustrative-stage-cluster-1", "revision: x\n  clustering: { join_threshold: 2.0 }")) }),
        ),
        (
            "unknown stage key",
            json!({ "descriptor_file": sc::fixture("illustrative-descriptor.yaml"), "no_such_key": true }),
        ),
        (
            "zero windows",
            json!({ "descriptor_file": sc::fixture("illustrative-descriptor.yaml"), "max_pending": 0 }),
        ),
        (
            "bad unit",
            json!({ "descriptor_file": sc::fixture("illustrative-descriptor.yaml"), "source_unit": "planet" }),
        ),
    ];
    for (what, cfg) in cases {
        let b = sc::builder(support::test_env(208), cfg.clone(), &sc::Handle::default());
        let msg = b
            .pipeline_builder()
            .check()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(msg.contains("cluster"), "{what}: {cfg} → {msg:?}");
        assert!(b.start().await.is_err(), "{what}: start");
    }
    sc::builder(
        support::test_env(208),
        sc::config(json!({ "source_unit": "address", "ingest": "per_event" })),
        &sc::Handle::default(),
    )
    .pipeline_builder()
    .check()
    .unwrap();
}
