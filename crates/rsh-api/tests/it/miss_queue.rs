//! The miss queue from end to end: events an `rsh-farm` test farm published go through the
//! workers pipeline into the state store, `listMisses` shows one miss per request shape, the
//! counters move while an analyst holds an entity tag, and `replayMiss` queues a job for the
//! farm's stored request. On `rsh-store`'s in-memory double, and on PostgreSQL when its image
//! is present.

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use rsh_api::backend::objects::{Bucket, Buckets};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::modules::profiles::lab::model::{LabJobSpec, LabQueueJob};
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::Event;
use rsh_store::Secret;
use rsh_store::config::{PostgresConfig, QueryLimits};
use rsh_store::objects::MemoryObjects;
use rsh_store::state::{MemoryStateStore, PgStateStore, StateStore};
use rsh_workers::harness::{Harness as Workers, TEST_START_UNIX_SECS};
use rsh_workers::sinks::store::{StoreBackends, StoreSinkSettings, StoreSinks};
use serde_json::{Value, json};

use crate::common::{self, Harness, relaxed};
use crate::store::docker as dk;

/// Real farm events (see the fixture's README): twelve are misses, of seven shapes.
const EVENTS: &str =
    include_str!("../../../rsh-workers/tests/fixtures/misses/illustrative-farm-events.jsonl");

/// The workers on a state store the API reads.
struct Stores {
    workers: StoreBackends,
    api: Arc<StoreBackend>,
}

/// The time of the workers and of the state store.
fn store_env() -> Arc<dyn Env> {
    Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 5))
}

fn stores(state: Arc<dyn StateStore>) -> Stores {
    let env = store_env();
    let mut workers = StoreBackends::memory(env.clone());
    workers.state = state.clone();
    let bucket = || -> Arc<dyn Bucket> { Arc::new(MemoryObjects::new(env.clone())) };
    let api = Arc::new(StoreBackend::new(
        state,
        workers.events.clone(),
        QueryLimits::default(),
        Buckets {
            captures: bucket(),
            artifacts: bucket(),
            samples: bucket(),
            profiles: bucket(),
        },
        Arc::new(TestEnv::new(common::START, 6)),
        BackendLimits::default(),
    ));
    Stores { workers, api }
}

/// Runs a workers process over `events`.
async fn work(backends: &StoreBackends, events: &[Event]) {
    let env = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 5));
    let mut settings = StoreSinkSettings::default();
    settings.ingest.linger_ms = 5;
    let sinks = StoreSinks::build(backends, env.clone(), &settings).unwrap();
    let mut workers = Workers::builder()
        .env(env)
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    for ev in events {
        workers.send_event(ev, "farm-1").await.unwrap();
    }
    workers.settle().await.unwrap();
    workers.finish().await.unwrap();
}

async fn listed(h: &Harness, token: &str, query: &str) -> Vec<Value> {
    let r = h.get(&format!("/api/v1/misses{query}"), token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listMisses", &r);
    for secret in ["Atk-Query-7", "correct-horse"] {
        assert!(!r.text().contains(secret), "{}", r.text());
    }
    r.json["items"].as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_farm_missed_is_listed_and_can_be_replayed() {
    queue(Arc::new(MemoryStateStore::new(store_env()))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_farm_missed_is_listed_and_can_be_replayed_on_postgresql() {
    const PASSWORD: &str = "rsh-miss-test";
    let _one = dk::stack_lock().lock().await;
    let Some(pg) = dk::start(
        "miss-pg",
        dk::POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", PASSWORD),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "384m"],
        5432,
    ) else {
        return;
    };
    let cfg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:{PASSWORD}@127.0.0.1:{}/rsh?sslmode=disable",
            pg.port
        )),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let migrated = dk::wait_until(Duration::from_secs(60), || async {
        rsh_store::state::migrate(&cfg).await.is_ok()
    })
    .await;
    assert!(migrated, "postgres did not start:\n{}", dk::logs(&pg));
    queue(Arc::new(
        PgStateStore::connect(&cfg, store_env()).expect("pg pool"),
    ))
    .await;
    drop(pg);
}

/// Events in, misses listed, replayed and closed, over `state`.
async fn queue(state: Arc<dyn StateStore>) {
    let events: Vec<Event> = EVENTS
        .lines()
        .map(|l| serde_json::from_str(l).expect("a farm event"))
        .collect();
    let stores = stores(state);
    let h = Harness::build_on(stores.api.clone(), relaxed(), |b| b).await;
    let vic = h.token("vic", &["viewer"]);
    let dee = h.token("dee", &["deception"]);
    assert!(listed(&h, &vic, "").await.is_empty());

    // Delivered twice: counted once.
    work(&stores.workers, &events).await;
    work(&stores.workers, &events).await;

    let all = listed(&h, &vic, "").await;
    assert_eq!(all.len(), 7, "{all:?}");
    let count: u64 = all.iter().map(|m| m["count"].as_u64().unwrap()).sum();
    assert_eq!(count, 12);
    assert!(
        all.iter()
            .all(|m| m["status"] == "open" && m["profile"] == "illustrative-gateway@4.2.1")
    );
    let propfind = listed(&h, &vic, "?q=method:PROPFIND").await;
    assert_eq!(propfind.len(), 1);

    // The most seen: `GET /api/nope`, its example the first one, without the access mark.
    let top = listed(&h, &vic, "?sort=-count&limit=1").await.remove(0);
    assert_eq!(top["count"], 3, "{top}");
    assert_eq!(top["request"]["excerpt"], "GET /api/nope HTTP/1.1");
    assert!(top["request"].get("access").is_none(), "{top}");
    let digest = events[0].rshoney.capture.as_ref().unwrap().extra["request_sha256"].clone();
    assert_eq!(top["request"]["request_sha256"], digest);
    let id = top["id"].as_str().unwrap().to_owned();
    let tag = top["etag"].as_str().unwrap().to_owned();
    // A request whose only stored bytes may hold a password says so.
    let marked = listed(&h, &vic, "?q=method:POST").await.remove(0);
    assert_eq!(marked["request"]["access"], "credential", "{marked}");

    // Replay.
    let admin = h.token("ada", &["admin"]);
    let r = h
        .post("/api/v1/lab/workers", &admin, json!({"name": "lab-1"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    // Seen again between reading the miss and asking: counted, and the request still holds.
    let mut again = events[0].clone();
    again.event.id = Some("evt-seen-again".into());
    work(&stores.workers, &[again.clone()]).await;
    let r = h
        .post(&format!("/api/v1/misses/{id}/replay"), &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    h.contract().check("replayMiss", &r);
    assert_eq!(r.json["miss"]["status"], "replaying");
    assert_eq!(r.json["miss"]["count"], 4);
    assert_eq!(r.json["job"]["request_sha256"], digest);
    let jobs = h
        .app
        .port::<dyn Repository<LabQueueJob>>()
        .unwrap()
        .scan(10)
        .await
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let LabJobSpec::MissReplay {
        request_sha256,
        protocol,
        ..
    } = &jobs[0].1.value.spec
    else {
        panic!("{:?}", jobs[0].1.value.spec)
    };
    assert_eq!(protocol, "http");
    assert_eq!(json!(request_sha256.to_hex()), digest);

    // An HTTP/2 request is stored rebuilt: nothing to send again.
    let h2 = listed(&h, &vic, "?q=reason:unvalidated_class")
        .await
        .into_iter()
        .find(|m| m["request"]["excerpt"] == "GET /api/nope HTTP/2")
        .expect("the HTTP/2 miss");
    let h2 = h2["id"].as_str().unwrap();
    let r = h
        .post(&format!("/api/v1/misses/{h2}/replay"), &dee, json!({}))
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());

    // Counting does not move the entity tag an analyst holds; the replay above did.
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/misses/{id}/close"),
            Some(&dee),
            Some(json!({"resolution": "wont_fix"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    let current = listed(&h, &vic, &format!("?q=id:{id}")).await.remove(0);
    let tag = current["etag"].as_str().unwrap().to_owned();
    again.event.id = Some("evt-seen-once-more".into());
    work(&stores.workers, &[again.clone()]).await;
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/misses/{id}/close"),
            Some(&dee),
            Some(json!({"resolution": "wont_fix"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("closeMiss", &r);

    // A closed miss that is seen again is counted and stays closed.
    again.event.id = Some("evt-after-closing".into());
    work(&stores.workers, &[again]).await;
    let closed = listed(&h, &vic, &format!("?q=id:{id}")).await.remove(0);
    assert_eq!(closed["status"], "closed", "{closed}");
    assert_eq!(closed["count"], 6, "{closed}");
    assert_eq!(listed(&h, &vic, "").await.len(), 7);
}
