//! Fleet health on the store: decoys judged on the sessions of the hourly roll-up, nodes on
//! their kill-list reports, and nothing claimed that neither says.
//!
//! Part of the store-backend tree of the `it` target only. Events are synthetic (documentation
//! addresses); no product behaviour is claimed.

use super::common;

use std::time::Duration;

use common::{Harness, insert_events, relaxed};
use http::{Method, StatusCode};
use rsh_api::etag::RecordMeta;
use rsh_api::modules::sessions::model::record_from_events;
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::fleet::{Decoy, EgressPolicy, LifecycleState, TwinQualificationPolicy};
use rsh_core::vocab::{ExposureClass, ResponseSource, SourceClass};
use rsh_core::{DecoyId, PersonaId, SessionId, Timestamp, TransactionId};
use serde_json::{Value, json};

fn now(h: &Harness) -> Timestamp {
    Timestamp::from_system_time(h.env.now()).unwrap()
}

async fn decoy(h: &Harness, ids: &TestEnv, name: &str) -> String {
    let id = DecoyId::generate(ids);
    let spec = Decoy {
        id,
        name: Some(name.to_owned()),
        persona: PersonaId::generate(ids),
        profiles: Vec::new(),
        addresses: Vec::new(),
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
    let h = Harness::build(relaxed(), |b| b).await;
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
}
