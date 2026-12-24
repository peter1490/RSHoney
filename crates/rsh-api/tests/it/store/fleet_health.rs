//! Fleet health on the store: decoys judged on the sessions of the hourly roll-up, nodes on
//! their kill-list reports, and nothing claimed that neither says.
//!
//! Part of the store-backend tree of the `it` target only. Events are synthetic (documentation
//! addresses); no product behaviour is claimed.

use super::common;
use super::docker::{clickhouse, stack_lock};

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Harness, insert_events, relaxed};
use http::{Method, StatusCode};
use rsh_api::backend::objects::Buckets;
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::etag::RecordMeta;
use rsh_api::modules::sessions::model::record_from_events;
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_core::event::{ConnectionPhase, Dataset, Event};
use rsh_core::fleet::{Decoy, EgressPolicy, LifecycleState, TwinQualificationPolicy};
use rsh_core::vocab::{ExposureClass, ResponseSource, SourceClass};
use rsh_core::{DecoyId, PersonaId, SessionId, Timestamp, TransactionId};
use rsh_store::config::QueryLimits;
use rsh_store::objects::MemoryObjects;
use rsh_store::state::MemoryStateStore;
use serde_json::{Value, json};

fn now(h: &Harness) -> Timestamp {
    Timestamp::from_system_time(h.env.now()).unwrap()
}

async fn decoy(h: &Harness, ids: &TestEnv, name: &str) -> String {
    decoy_at(h, ids, name, Vec::new()).await
}

/// A decoy of the sensor group `eu` answering on `addresses`.
async fn decoy_at(h: &Harness, ids: &TestEnv, name: &str, addresses: Vec<IpAddr>) -> String {
    let id = DecoyId::generate(ids);
    let spec = Decoy {
        id,
        name: Some(name.to_owned()),
        persona: PersonaId::generate(ids),
        profiles: Vec::new(),
        addresses,
        sensor_group: "eu".into(),
        exposure: ExposureClass::Internal,
        twin_policy: TwinQualificationPolicy::default(),
        egress: EgressPolicy::default(),
        lifecycle: LifecycleState::Active,
        approvals: Vec::new(),
        labels: Default::default(),
    };
    h.app
        .port::<dyn Repository<Stored<Decoy>>>()
        .unwrap()
        .insert(
            &id.to_string(),
            Stored {
                spec,
                meta: RecordMeta::new(now(h), "test"),
            },
        )
        .await
        .unwrap();
    id.to_string()
}

/// One session of `answers` events on `decoy`, `ago` seconds old.
async fn session(
    h: &Harness,
    ids: &TestEnv,
    decoy: &str,
    ago: u64,
    class: Option<SourceClass>,
    answers: &[ResponseSource],
) {
    let start = now(h).checked_sub(Duration::from_secs(ago)).unwrap();
    let sid = SessionId::generate(ids);
    let events: Vec<(TransactionId, Event)> = answers
        .iter()
        .enumerate()
        .map(|(i, source)| {
            let at = start.checked_add(Duration::from_secs(i as u64)).unwrap();
            let mut e = Event::new(at, Dataset::Http);
            let mut conn = rsh_base::ConnInfo::for_test();
            conn.decoy_id = decoy.into();
            conn.session_id = sid.to_string();
            e.set_conn(&conn);
            if let Some(class) = class {
                e.attribution_mut().source_class = Some(Some(class));
            }
            e.rshoney
                .response
                .get_or_insert_with(Default::default)
                .source = Some(*source);
            (TransactionId::generate(ids), e)
        })
        .collect();
    let events_store = h.backend().unwrap().events().clone();
    let record = record_from_events(sid, events).expect("events");
    insert_events(events_store.as_ref(), &record).await;
}

fn row<'a>(health: &'a Value, list: &str, id: &str) -> &'a Value {
    health[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("{id} not in {list}"))
}

#[tokio::test]
async fn health_is_what_the_sessions_and_node_reports_say() {
    judged(Harness::build(relaxed(), |b| b).await).await;
}

/// The same on a ClickHouse server: the hourly roll-ups and the events are its own.
/// `RSH_API_DOCKER_CLICKHOUSE=1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clickhouse_health_is_what_the_sessions_and_node_reports_say() {
    if std::env::var("RSH_API_DOCKER_CLICKHOUSE").ok().as_deref() != Some("1") {
        eprintln!("SKIPPED: set RSH_API_DOCKER_CLICKHOUSE=1 (ClickHouse needs about 1 GB)");
        return;
    }
    let _one = stack_lock().lock().await;
    let at = rsh_base::unix_seconds(&SystemEnv::new());
    let env = Arc::new(TestEnv::new(at, 17));
    let Some((ch, events)) = clickhouse(env.clone()).await else {
        return;
    };
    let bucket = || Arc::new(MemoryObjects::new(env.clone()));
    let buckets = Buckets {
        captures: bucket(),
        artifacts: bucket(),
        samples: bucket(),
        profiles: bucket(),
    };
    let backend = Arc::new(StoreBackend::new(
        Arc::new(MemoryStateStore::new(env.clone())),
        events,
        QueryLimits::default(),
        buckets,
        env.clone(),
        BackendLimits::default(),
    ));
    let h = Harness::build_on(backend, relaxed(), |b| b).await;
    // The server drops what is older than its retention by its own clock: tell the real time.
    h.env
        .advance(Duration::from_secs(at.saturating_sub(common::START)));
    judged(h).await;
    drop(ch);
}

/// One connection of `decoy`, opened `ago` seconds ago, closed or still open.
async fn connection(
    h: &Harness,
    ids: &TestEnv,
    decoy: &str,
    ago: u64,
    closed: bool,
    class: Option<SourceClass>,
) {
    let start = now(h).checked_sub(Duration::from_secs(ago)).unwrap();
    let sid = SessionId::generate(ids);
    let mut phases = vec![ConnectionPhase::Open];
    if closed {
        phases.push(ConnectionPhase::Close);
    }
    let events: Vec<(TransactionId, Event)> = phases
        .into_iter()
        .enumerate()
        .map(|(i, phase)| {
            let at = start.checked_add(Duration::from_secs(i as u64)).unwrap();
            let mut e = Event::new(at, Dataset::Connection);
            let mut conn = rsh_base::ConnInfo::for_test();
            conn.decoy_id = decoy.into();
            conn.session_id = sid.to_string();
            e.set_conn(&conn);
            if let Some(class) = class {
                e.attribution_mut().source_class = Some(Some(class));
            }
            e.rshoney
                .connection
                .get_or_insert_with(Default::default)
                .phase = Some(phase);
            (TransactionId::generate(ids), e)
        })
        .collect();
    let events_store = h.backend().unwrap().events().clone();
    let record = record_from_events(sid, events).expect("events");
    insert_events(events_store.as_ref(), &record).await;
}

/// Decoys and a sensor judged by what the event store and the node reports hold.
async fn judged(h: Harness) {
    let ids = TestEnv::new(1_767_225_600, 91);
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);

    let sensor = rsh_core::SensorId::generate(&ids).to_string();
    let r = h
        .post(
            "/api/v1/sensors",
            &dee,
            json!({"id": sensor, "name": "edge-1", "group": "eu",
                   "addresses": ["198.51.100.10"], "tunnel_public_key": "dGVzdC1rZXk",
                   "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .call(
            Method::POST,
            "/api/v1/desired-state/publish",
            Some(&dee),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());

    let busy = decoy(&h, &ids, "busy").await;
    let scanned = decoy(&h, &ids, "scanned").await;
    let old = decoy(&h, &ids, "old").await;
    let unseen = decoy(&h, &ids, "unseen").await;

    use ResponseSource::{Degraded, Replica};
    session(&h, &ids, &busy, 7200, None, &[Replica, Degraded, Degraded]).await;
    session(
        &h,
        &ids,
        &busy,
        600,
        Some(SourceClass::HandsOnOperator),
        &[Replica],
    )
    .await;
    // Our own tooling does not make a decoy busy.
    session(
        &h,
        &ids,
        &busy,
        60,
        Some(SourceClass::OwnTooling),
        &[Degraded],
    )
    .await;
    for i in 0..20 {
        session(
            &h,
            &ids,
            &scanned,
            300 + i,
            Some(SourceClass::ResearchScanner),
            &[Replica],
        )
        .await;
    }
    session(&h, &ids, &old, 3 * 86_400, None, &[Replica]).await;
    // Sessions in progress: opened in the last hour and not closed, our own tooling aside.
    let live = decoy(&h, &ids, "live").await;
    connection(&h, &ids, &live, 300, false, None).await;
    connection(&h, &ids, &live, 400, false, None).await;
    connection(&h, &ids, &live, 600, true, None).await;
    connection(&h, &ids, &live, 2 * 3600, false, None).await;
    connection(&h, &ids, &live, 120, false, Some(SourceClass::OwnTooling)).await;

    let r = h.get("/api/v1/fleet/health", &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getFleetHealth", &r);
    let health = r.json.clone();

    let b = row(&health, "decoys", &busy);
    assert_eq!(b["burn"], "ok", "{b}");
    assert_eq!(b["telemetry"]["sessions_24h"], 2);
    assert_eq!(b["telemetry"]["scanner_sessions_24h"], 0);
    assert_eq!(b["telemetry"]["degraded_answers_24h"], 2);
    assert_eq!(b["telemetry"]["honeypot_tags"], json!([]));
    let last = now(&h).checked_sub(Duration::from_secs(600)).unwrap();
    assert_eq!(b["telemetry"]["last_session_at"], last.to_string());
    let s = row(&health, "decoys", &scanned);
    assert_eq!(s["burn"], "suspected", "{s}");
    assert_eq!(s["telemetry"]["scanner_sessions_24h"], 20);
    let l = row(&health, "decoys", &live);
    assert_eq!(l["telemetry"]["active_sessions"], 2, "{l}");
    assert_eq!(b["telemetry"]["active_sessions"], 0, "{b}");
    let o = row(&health, "decoys", &old);
    assert_eq!(o["burn"], "quiet", "{o}");
    assert_eq!(o["telemetry"]["sessions_24h"], 0);
    assert!(o["telemetry"]["last_session_at"].is_string());
    let u = row(&health, "decoys", &unseen);
    assert_eq!(u["burn"], "quiet");
    assert!(u.get("telemetry").is_none(), "{u}");

    // The sensor has said nothing yet.
    let n = row(&health, "nodes", &sensor);
    assert_eq!(n["status"], "unknown", "{n}");

    let r = h
        .post(
            &format!("/api/v1/sensors/{sensor}/credentials"),
            &dee,
            json!({"ttl_days": 30}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let node = r.json["token"].as_str().unwrap().to_owned();
    let pull = |status: &'static str| {
        let h = &h;
        let node = node.clone();
        async move {
            let r = h
                .call_with(
                    Method::GET,
                    "/api/v1/nodes/kill-switches",
                    Some(&node),
                    None,
                    &[("rsh-kill-generation", "1"), ("rsh-kill-status", status)],
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        }
    };
    let sensor_health = || async {
        let r = h.get("/api/v1/fleet/health", &ann).await;
        row(&r.json, "nodes", &sensor).clone()
    };

    pull("applied").await;
    let n = sensor_health().await;
    assert_eq!(n["status"], "ok", "{n}");
    // A desired state is published, but no node says which one it applied.
    let r = h.get("/api/v1/fleet/health", &ann).await;
    assert!(r.json["published_generation"].is_u64(), "{}", r.text());
    assert_eq!(
        n["reasons"],
        json!(["applied desired-state generation not reported"])
    );
    assert!(n["telemetry"]["last_report_at"].is_string());
    assert!(n["telemetry"].get("applied_generation").is_none(), "{n}");
    assert!(n["telemetry"].get("active_sessions").is_none(), "{n}");

    // The sensor carries the sessions of the decoys on its addresses.
    let carried = decoy_at(&h, &ids, "carried", vec!["198.51.100.10".parse().unwrap()]).await;
    connection(&h, &ids, &carried, 30, false, None).await;
    let n = sensor_health().await;
    assert_eq!(n["telemetry"]["active_sessions"], 1, "{n}");

    pull("refused").await;
    let n = sensor_health().await;
    assert_eq!(n["status"], "down", "{n}");
    assert_eq!(n["telemetry"]["error"], "kill list refused");

    pull("applied").await;
    h.env.advance(Duration::from_secs(3600));
    let ann = h.token("ann", &["analyst"]);
    let r = h.get("/api/v1/fleet/health", &ann).await;
    let n = row(&r.json, "nodes", &sensor);
    assert_eq!(n["status"], "stale", "{n}");

    // A node that says what it runs is judged by it.
    let r = h.get("/api/v1/fleet/health", &ann).await;
    let generation = r.json["published_generation"].as_u64().unwrap();
    let said = |g: u64| {
        let h = &h;
        let node = node.clone();
        async move {
            let g = g.to_string();
            let r = h
                .call_with(
                    Method::GET,
                    "/api/v1/nodes/desired-state",
                    Some(&node),
                    None,
                    &[("rsh-desired-generation", &g), ("rsh-active-sessions", "3")],
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        }
    };
    said(0).await;
    let r = h.get("/api/v1/fleet/health", &ann).await;
    let n = row(&r.json, "nodes", &sensor);
    assert_eq!(n["status"], "lagging", "{n}");
    assert_eq!(n["telemetry"]["active_sessions"], 3, "{n}");
    said(generation).await;
    let r = h.get("/api/v1/fleet/health", &ann).await;
    let n = row(&r.json, "nodes", &sensor);
    assert_eq!(n["status"], "ok", "{n}");
    assert_eq!(n["telemetry"]["applied_generation"], generation);
}
