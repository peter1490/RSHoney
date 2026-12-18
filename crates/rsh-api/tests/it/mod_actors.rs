//! Actors and campaigns through the whole application: lists (filter, sort, pagination),
//! actor pages with their recent sessions, analyst operations (name, note, merge, split,
//! pins) with ETags, author, reason and audit, undo that restores the previous actors, and
//! arbitrary input that never yields a 500.
//!
//! Data: `fixtures/mod-analytics/illustrative-actors.json` (synthetic; documentation addresses,
//! invented products).

use super::common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_api::audit::AuditOutcome;
use rsh_api::modules::actors::store::{ActorSeed, CampaignSeed, ClusterPort, MemoryClusterPort};
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::{ActorId, CampaignId, SessionId, Timestamp, TransactionId};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../fixtures/mod-analytics/illustrative-actors.json");
const T0: i64 = common::START as i64;

struct T {
    h: Harness,
    ids: Vec<ActorId>,
    campaigns: Vec<CampaignId>,
    sessions: Arc<MemorySessionStore>,
    ids_env: TestEnv,
}

async fn setup() -> T {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 99));
    let port = Arc::new(MemoryClusterPort::new(env));
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let ids = doc["actors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            port.insert_actor(serde_json::from_value::<ActorSeed>(a.clone()).unwrap())
                .unwrap()
        })
        .collect();
    let campaigns = doc["campaigns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            port.insert_campaign(serde_json::from_value::<CampaignSeed>(c.clone()).unwrap())
                .unwrap()
        })
        .collect();
    let sessions = Arc::new(MemorySessionStore::default());
    let (p, s) = (port.clone(), sessions.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ClusterPort>(p)
            .with_port::<dyn SessionStore>(s)
    })
    .await;
    T {
        h,
        ids,
        campaigns,
        sessions,
        ids_env: TestEnv::new(common::START, 4242),
    }
}

/// A session of `actor` from `ip` at `at` (seconds since the epoch).
fn session(t: &T, at: i64, ip: &str, actor: Option<ActorId>, vuln: Option<&str>) -> SessionId {
    let sid = SessionId::generate(&t.ids_env);
    let mut e = Event::new(Timestamp::from_unix_seconds(at).unwrap(), Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 50_000);
    conn.decoy_id = "dcy_01kc2v4m5d8y7q3w9e6r2t1y0u".into();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let mut rec = record_from_events(sid, vec![(TransactionId::generate(&t.ids_env), e)]).unwrap();
    rec.summary.actor_id = actor;
    rec.summary.profile = Some("examplegate-vpn@1".into());
    if let Some(v) = vuln {
        rec.summary.vulns = vec![v.into()];
    }
    t.sessions.insert(rec).unwrap();
    sid
}

fn enc(q: &str) -> String {
    let mut out = String::new();
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn ids_of(r: &Resp) -> Vec<String> {
    r.json["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no items: {}", r.text()))
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect()
}

async fn get(h: &Harness, path: &str, token: &str) -> Resp {
    h.get(path, token).await
}

async fn write(
    h: &Harness,
    method: Method,
    path: &str,
    token: &str,
    body: Value,
    if_match: Option<&str>,
) -> Resp {
    let headers: Vec<(&str, &str)> = if_match.map(|m| vec![("if-match", m)]).unwrap_or_default();
    h.call_with(method, path, Some(token), Some(body), &headers)
        .await
}

fn unknown_actor() -> ActorId {
    ActorId::generate(&TestEnv::new(1, 123_456))
}

fn no_role(h: &Harness) -> String {
    let mut c = h.claims("nobody", &[]);
    c["groups"] = json!(["somebody-else"]);
    common::mint(&h.key, &c)
}

/// Audit records of `action` for this run.
fn audited(h: &Harness, action: &str) -> Vec<rsh_api::audit::AuditRecord> {
    h.audit
        .records()
        .into_iter()
        .filter(|r| r.action == action)
        .collect()
}

/// The parts of an actor page an undo must restore (everything but revision bookkeeping and
/// the timeline, which keeps the history).
fn restorable(detail: &Value) -> Value {
    let mut v = detail.clone();
    if let Value::Object(m) = &mut v {
        for k in ["revision", "etag", "updated_at", "timeline"] {
            m.remove(k);
        }
    }
    v
}

#[tokio::test]
async fn list_actors_filters_sorts_and_pages() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let vic = h.token("vic", &["viewer"]);
    let r = get(h, "/api/v1/actors", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listActors", &r);
    assert_eq!(r.json["total"], 4);
    // Default sort: most recent activity first; the research scanner is the oldest.
    assert_eq!(ids_of(&r).last().unwrap(), &t.ids[3].to_string());

    let q = |q: &str| format!("/api/v1/actors?q={}", enc(q));
    let r = get(h, &q("class:hands_on_operator"), &vic).await;
    c.check("listActors", &r);
    assert_eq!(ids_of(&r), vec![t.ids[2].to_string()]);
    let r = get(h, &q("vuln:CVE-2099-0001"), &vic).await;
    assert_eq!(ids_of(&r), vec![t.ids[0].to_string()]);
    let r = get(h, &q("source:\"ip:192.0.2.31\""), &vic).await;
    assert_eq!(ids_of(&r), vec![t.ids[2].to_string()]);
    let r = get(h, &q("address:203.0.113.0/24"), &vic).await;
    assert_eq!(ids_of(&r), vec![t.ids[0].to_string()]);
    let r = get(h, &q("review_required:true"), &vic).await;
    assert_eq!(ids_of(&r), vec![t.ids[1].to_string()]);
    let r = get(h, &q("Hands"), &vic).await;
    assert_eq!(
        ids_of(&r),
        vec![t.ids[2].to_string()],
        "free text searches names"
    );

    // Sort and pagination with a cursor.
    let r = get(h, "/api/v1/actors?sort=-sources&limit=2", &vic).await;
    c.check("listActors", &r);
    let first = ids_of(&r);
    assert_eq!(first.len(), 2);
    assert_eq!(first[0], t.ids[2].to_string(), "three sources");
    assert_eq!(first[1], t.ids[0].to_string(), "two sources");
    let next = r.json["next_cursor"]
        .as_str()
        .expect("a next cursor")
        .to_owned();
    let r = get(
        h,
        &format!("/api/v1/actors?sort=-sources&limit=2&cursor={}", enc(&next)),
        &vic,
    )
    .await;
    c.check("listActors", &r);
    let second = ids_of(&r);
    assert_eq!(second.len(), 2);
    assert!(second.iter().all(|i| !first.contains(i)));
    assert!(r.json["next_cursor"].is_null());

    // Bad parameters.
    for bad in [
        "sort=nosuch",
        "limit=0",
        "q=%28",
        "include_retired=maybe",
        "cursor=AAAA",
    ] {
        let r = get(h, &format!("/api/v1/actors?{bad}"), &vic).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text());
        c.check("listActors", &r);
    }
    // Refused: no role, no token.
    let r = get(h, "/api/v1/actors", &no_role(h)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("listActors", &r);
    let r = h.call(Method::GET, "/api/v1/actors", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn actor_page_has_recent_sessions_and_an_etag() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let s1 = session(
        &t,
        T0 - 3600,
        "203.0.113.10",
        Some(t.ids[0]),
        Some("CVE-2099-0001"),
    );
    let s2 = session(&t, T0 - 60, "203.0.113.11", Some(t.ids[0]), None);
    session(&t, T0 - 30, "198.51.100.20", Some(t.ids[1]), None);
    let vic = h.token("vic", &["viewer"]);
    let r = get(h, &format!("/api/v1/actors/{}", t.ids[0]), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getActor", &r);
    assert!(r.etag().starts_with('"'), "an ETag");
    assert_eq!(r.json["etag"], r.etag());
    assert_eq!(r.json["name"], "Edge sprayer");
    assert_eq!(r.json["source_count"], 2);
    assert_eq!(r.json["recent_sessions_total"], 2);
    let recent: Vec<&str> = r.json["recent_sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(recent, vec![s2.to_string(), s1.to_string()], "newest first");
    let timeline = r.json["timeline"].as_array().unwrap();
    assert!(timeline.iter().any(|e| e["kind"] == "session"));
    assert!(timeline.iter().any(|e| e["kind"] == "first_seen"));
    assert!(
        r.json["fingerprints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["value"] == "fp-tls-0001" && f["sources"] == 2),
        "{}",
        r.json["fingerprints"]
    );
    // Reads are not audited.
    assert!(audited(h, "getActor").is_empty());

    let r = get(h, &format!("/api/v1/actors/{}", unknown_actor()), &vic).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getActor", &r);
    let r = get(h, "/api/v1/actors/not-an-id", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    c.check("getActor", &r);
    let r = get(h, &format!("/api/v1/actors/{}", t.ids[0]), &no_role(h)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("getActor", &r);
}

#[tokio::test]
async fn update_actor_names_and_notes_under_if_match() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let ivy = h.token("ivy", &["intel"]);
    let vic = h.token("vic", &["viewer"]);
    let path = format!("/api/v1/actors/{}", t.ids[1]);
    let tag = get(h, &path, &vic).await.etag();

    // Refused role: viewer (and analysts hold no intel.write).
    for token in [&vic, &h.token("ana", &["analyst"])] {
        let r = write(
            h,
            Method::PATCH,
            &path,
            token,
            json!({"name": "x", "reason": "r"}),
            Some(&tag),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
        c.check("updateActor", &r);
    }
    assert!(
        audited(h, "updateActor")
            .iter()
            .all(|r| r.outcome == AuditOutcome::Denied)
    );
    // Preconditions.
    let body = json!({"name": "Mail bot", "reason": "seen in the report"});
    let r = write(h, Method::PATCH, &path, &ivy, body.clone(), None).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    c.check("updateActor", &r);
    let r = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        body.clone(),
        Some("\"stale\""),
    )
    .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("updateActor", &r);
    // Validation.
    for bad in [
        json!({"reason": "nothing to change"}),
        json!({"name": "x"}),
        json!({"name": "", "reason": "r"}),
        json!({"name": "a\nb", "reason": "r"}),
        json!({"name": "x".repeat(201), "reason": "r"}),
        json!({"note": "", "reason": "r"}),
        json!({"name": "x", "reason": ""}),
        json!({"name": "x", "reason": "r", "extra": true}),
        json!({"name": 5, "reason": "r"}),
        json!([]),
    ] {
        let r = write(h, Method::PATCH, &path, &ivy, bad.clone(), Some(&tag)).await;
        assert!(
            r.status == StatusCode::UNPROCESSABLE_ENTITY || r.status == StatusCode::BAD_REQUEST,
            "{bad}: {} {}",
            r.status,
            r.text()
        );
        c.check("updateActor", &r);
    }
    // Name and note in one request: two operations, one new ETag.
    let r = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        json!({"name": "Mail bot", "note": "Drops example-dropper.", "reason": "seen in the report"}),
        Some(&tag),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("updateActor", &r);
    let ops = r.json["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0]["action"]["kind"], "name");
    assert_eq!(ops[1]["action"]["kind"], "annotate");
    assert!(
        ops.iter()
            .all(|o| o["author"] == "user:ivy" && o["reason"] == "seen in the report")
    );
    let new_tag = r.etag();
    assert_ne!(new_tag, tag);
    let page = get(h, &path, &vic).await;
    assert_eq!(page.etag(), new_tag);
    assert_eq!(page.json["name"], "Mail bot");
    assert_eq!(page.json["note_count"], 1);
    assert_eq!(page.json["notes"][0]["author"], "user:ivy");
    // The old ETag is now stale.
    let r = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        json!({"name": "y", "reason": "r"}),
        Some(&tag),
    )
    .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    // `null` clears the name; `*` skips the revision check.
    let r = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        json!({"name": null, "reason": "wrong"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(
        get(h, &path, &vic)
            .await
            .json
            .get("name")
            .is_none_or(Value::is_null)
    );
    // Audit: one success record per accepted write, carrying the object and its before state.
    let ok: Vec<_> = audited(h, "updateActor")
        .into_iter()
        .filter(|r| r.outcome == AuditOutcome::Success)
        .collect();
    assert_eq!(ok.len(), 2);
    assert!(ok.iter().all(|r| {
        r.object
            .as_ref()
            .is_some_and(|o| o.kind == "actor" && o.id == t.ids[1].to_string())
            && r.before.is_some()
            && r.after.is_some()
    }));
    assert!(
        audited(h, "updateActor")
            .iter()
            .any(|r| r.outcome == AuditOutcome::Failed && r.status == Some(412))
    );
    // Unknown actor.
    let r = write(
        h,
        Method::PATCH,
        &format!("/api/v1/actors/{}", unknown_actor()),
        &ivy,
        json!({"name": "x", "reason": "r"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("updateActor", &r);
}

#[tokio::test]
async fn merge_then_undo_restores_the_previous_actors() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let ivy = h.token("ivy", &["intel"]);
    let vic = h.token("vic", &["viewer"]);
    let (a, b) = (t.ids[0], t.ids[1]);
    let page = |id: ActorId| format!("/api/v1/actors/{id}");
    let before_a = get(h, &page(a), &vic).await;
    let before_b = get(h, &page(b), &vic).await;
    let merge = format!("/api/v1/actors/{a}/merge");
    let body = json!({"actors": [b.to_string()], "reason": "same tooling and timing"});

    let r = write(
        h,
        Method::POST,
        &merge,
        &vic,
        body.clone(),
        Some(&before_a.etag()),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("mergeActors", &r);
    for bad in [
        json!({"actors": [], "reason": "r"}),
        json!({"actors": [b.to_string()]}),
        json!({"actors": ["nope"], "reason": "r"}),
        json!({"actors": [a.to_string()], "reason": "r"}),
        json!({"actors": [unknown_actor().to_string()], "reason": "r"}),
    ] {
        let r = write(h, Method::POST, &merge, &ivy, bad.clone(), Some("*")).await;
        assert!(r.status.is_client_error(), "{bad}: {}", r.text());
        c.check("mergeActors", &r);
    }
    let r = write(h, Method::POST, &merge, &ivy, body.clone(), Some("\"old\"")).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);

    let r = write(
        h,
        Method::POST,
        &merge,
        &ivy,
        body.clone(),
        Some(&before_a.etag()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("mergeActors", &r);
    let op = r.json["operations"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["operations"][0]["author"], "user:ivy");
    assert_eq!(r.json["operations"][0]["reason"], "same tooling and timing");
    let survivor = get(h, &page(a), &vic).await;
    assert_eq!(survivor.json["source_count"], 3);
    assert_eq!(survivor.json["lineage"]["absorbed"], json!([b.to_string()]));
    let absorbed = get(h, &page(b), &vic).await;
    assert_eq!(absorbed.json["status"], "merged");
    assert_eq!(absorbed.json["merged_into"], a.to_string());
    assert_eq!(absorbed.json["source_count"], 0);
    // Merged actors leave the default list.
    let r = get(h, "/api/v1/actors", &vic).await;
    assert_eq!(r.json["total"], 3);
    let r = get(
        h,
        "/api/v1/actors?include_retired=true&q=status:merged",
        &vic,
    )
    .await;
    assert_eq!(ids_of(&r), vec![b.to_string()]);
    // The operation log.
    let r = get(h, &format!("/api/v1/actors/{a}/operations"), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listActorOperations", &r);
    assert_eq!(ids_of(&r), vec![op.clone()]);
    assert_eq!(r.json["items"][0]["active"], true);

    // Undo: refused for viewers, then restores both actors exactly.
    let undo = format!("/api/v1/actor-operations/{op}/undo");
    let r = h.post(&undo, &vic, json!({"reason": "wrong merge"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("undoActorOperation", &r);
    let r = h.post(&undo, &ivy, json!({})).await;
    assert!(r.status.is_client_error());
    c.check("undoActorOperation", &r);
    let r = h.post(&undo, &ivy, json!({"reason": "wrong merge"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("undoActorOperation", &r);
    assert_eq!(r.json["operations"][0]["action"]["kind"], "undo");
    let after_a = get(h, &page(a), &vic).await;
    let after_b = get(h, &page(b), &vic).await;
    assert_eq!(restorable(&after_a.json), restorable(&before_a.json));
    assert_eq!(restorable(&after_b.json), restorable(&before_b.json));
    assert_ne!(
        after_a.etag(),
        before_a.etag(),
        "the revision moved forward"
    );
    assert_eq!(get(h, "/api/v1/actors", &vic).await.json["total"], 4);
    // The log keeps both, the merge marked undone.
    let r = get(h, &format!("/api/v1/actors/{a}/operations"), &vic).await;
    let items = r.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let merged = items.iter().find(|o| o["id"] == op.as_str()).unwrap();
    assert_eq!(merged["active"], false);
    assert!(merged["undone"].is_object(), "{merged}");
    // Undoing twice is a conflict; unknown and malformed operations.
    let r = h.post(&undo, &ivy, json!({"reason": "again"})).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    c.check("undoActorOperation", &r);
    let r = h
        .post(
            "/api/v1/actor-operations/aop_00000000000000000000000000/undo",
            &ivy,
            json!({"reason": "r"}),
        )
        .await;
    assert!(matches!(r.status.as_u16(), 400 | 404), "{}", r.text());
    c.check("undoActorOperation", &r);
    let r = h
        .post(
            "/api/v1/actor-operations/x/undo",
            &ivy,
            json!({"reason": "r"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("undoActorOperation", &r);
    // Audit: the merge and the undo, by ivy, with their objects.
    let m = audited(h, "mergeActors");
    assert!(m.iter().any(|r| r.outcome == AuditOutcome::Success
        && r.actor.id == "user:ivy"
        && r.object.as_ref().is_some_and(|o| o.id == a.to_string())));
    assert!(m.iter().any(|r| r.outcome == AuditOutcome::Denied));
    let u = audited(h, "undoActorOperation");
    assert!(u.iter().any(|r| {
        r.outcome == AuditOutcome::Success
            && r.object
                .as_ref()
                .is_some_and(|o| o.kind == "actor_operation" && o.id == op)
    }));
    assert!(
        u.iter()
            .any(|r| r.outcome == AuditOutcome::Failed && r.status == Some(409))
    );
}

#[tokio::test]
async fn split_pins_and_constraints() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let ivy = h.token("ivy", &["intel"]);
    let adm = h.token("ada", &["admin"]);
    let vic = h.token("vic", &["viewer"]);
    let parent = t.ids[2];
    let split = format!("/api/v1/actors/{parent}/split");
    let r = write(
        h,
        Method::POST,
        &split,
        &vic,
        json!({"sources": ["ip:192.0.2.32"], "reason": "r"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("splitActor", &r);
    for bad in [
        json!({"sources": [], "reason": "r"}),
        json!({"sources": ["ip:192.0.2.30", "ip:192.0.2.31", "ip:192.0.2.32"], "reason": "r"}),
        json!({"sources": ["ip:198.51.100.20"], "reason": "r"}),
        json!({"sources": ["bad source"], "reason": "r"}),
        json!({"sources": ["ip:192.0.2.32"], "name": "", "reason": "r"}),
        json!({"sources": "ip:192.0.2.32", "reason": "r"}),
    ] {
        let r = write(h, Method::POST, &split, &ivy, bad.clone(), Some("*")).await;
        assert!(r.status.is_client_error(), "{bad}: {}", r.text());
        c.check("splitActor", &r);
    }
    let tag = get(h, &format!("/api/v1/actors/{parent}"), &vic)
        .await
        .etag();
    let r = write(
        h,
        Method::POST,
        &split,
        &adm,
        json!({"sources": ["ip:192.0.2.32"], "name": "Third host", "reason": "different keyboard layout"}),
        Some(&tag),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("splitActor", &r);
    let actors = r.json["actors"].as_array().unwrap();
    let child = actors
        .iter()
        .find(|a| a["id"] != parent.to_string())
        .expect("the new actor")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let child_page = get(h, &format!("/api/v1/actors/{child}"), &vic).await;
    assert_eq!(child_page.json["name"], "Third host");
    assert_eq!(child_page.json["source_count"], 1);
    assert_eq!(child_page.json["lineage"]["split_from"], parent.to_string());
    assert_eq!(
        get(h, &format!("/api/v1/actors/{parent}"), &vic).await.json["source_count"],
        2
    );

    // Merging the parts back contradicts the split's "apart" constraint.
    let r = write(
        h,
        Method::POST,
        &format!("/api/v1/actors/{parent}/merge"),
        &ivy,
        json!({"actors": [child], "reason": "changed my mind"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    c.check("mergeActors", &r);

    // Pins: together moves a source in; apart moves it out again.
    let pins = format!("/api/v1/actors/{}/pins", t.ids[0]);
    let r = write(
        h,
        Method::POST,
        &pins,
        &vic,
        json!({"mode": "together", "a": "ip:203.0.113.10", "b": "ip:198.51.100.40", "reason": "r"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("pinActorSources", &r);
    for bad in [
        json!({"mode": "sideways", "a": "ip:203.0.113.10", "b": "ip:198.51.100.40", "reason": "r"}),
        json!({"mode": "together", "a": "", "b": "ip:198.51.100.40", "reason": "r"}),
        json!({"mode": "together", "a": "ip:203.0.113.10", "b": "ip:198.51.100.40"}),
    ] {
        let r = write(h, Method::POST, &pins, &ivy, bad.clone(), Some("*")).await;
        assert!(r.status.is_client_error(), "{bad}: {}", r.text());
        c.check("pinActorSources", &r);
    }
    let r = write(
        h,
        Method::POST,
        &pins,
        &ivy,
        json!({"mode": "together", "a": "ip:203.0.113.10", "b": "ip:198.51.100.40", "reason": "same certificate"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("pinActorSources", &r);
    let op = r.json["operations"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        get(h, &format!("/api/v1/actors/{}", t.ids[0]), &vic)
            .await
            .json["source_count"],
        3
    );
    // The scanner's actor became empty and is retired.
    let gone = get(h, &format!("/api/v1/actors/{}", t.ids[3]), &vic).await;
    assert_eq!(gone.json["status"], "retired", "{}", gone.text());
    let r = write(
        h,
        Method::POST,
        &pins,
        &ivy,
        json!({"mode": "apart", "a": "ip:203.0.113.10", "b": "ip:203.0.113.11", "reason": "different hosting"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        get(h, &format!("/api/v1/actors/{}", t.ids[0]), &vic)
            .await
            .json["source_count"],
        2
    );
    // A later operation on the same actor blocks undoing the earlier one.
    let r = h
        .post(
            &format!("/api/v1/actor-operations/{op}/undo"),
            &ivy,
            json!({"reason": "r"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert!(r.json["detail"].as_str().unwrap_or("").contains("aop_"));
    assert!(
        audited(h, "splitActor")
            .iter()
            .any(|r| r.outcome == AuditOutcome::Success)
    );
    assert!(
        audited(h, "pinActorSources")
            .iter()
            .filter(|r| r.outcome == AuditOutcome::Success)
            .count()
            >= 2
    );
    let r = get(
        h,
        &format!("/api/v1/actors/{}/operations", unknown_actor()),
        &vic,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("listActorOperations", &r);
    let r = get(
        h,
        &format!("/api/v1/actors/{}/operations", t.ids[0]),
        &no_role(h),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn later_operations_are_undone_first() {
    let t = setup().await;
    let h = &t.h;
    let ivy = h.token("ivy", &["intel"]);
    let path = format!("/api/v1/actors/{}", t.ids[3]);
    let r1 = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        json!({"name": "Census", "reason": "r1"}),
        Some("*"),
    )
    .await;
    let r2 = write(
        h,
        Method::PATCH,
        &path,
        &ivy,
        json!({"name": "Census 2", "reason": "r2"}),
        Some("*"),
    )
    .await;
    let op1 = r1.json["operations"][0]["id"].as_str().unwrap().to_owned();
    let op2 = r2.json["operations"][0]["id"].as_str().unwrap().to_owned();
    let undo = |op: &str| format!("/api/v1/actor-operations/{op}/undo");
    let r = h.post(&undo(&op1), &ivy, json!({"reason": "x"})).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.json["detail"].as_str().unwrap().contains(&op2));
    assert_eq!(
        h.post(&undo(&op2), &ivy, json!({"reason": "x"}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(h.get(&path, &ivy).await.json["name"], "Census");
    assert_eq!(
        h.post(&undo(&op1), &ivy, json!({"reason": "x"}))
            .await
            .status,
        StatusCode::OK
    );
    assert!(
        h.get(&path, &ivy)
            .await
            .json
            .get("name")
            .is_none_or(Value::is_null)
    );
}

#[tokio::test]
async fn campaigns_list_and_detail() {
    let t = setup().await;
    let (h, c) = (&t.h, t.h.contract());
    let vic = h.token("vic", &["viewer"]);
    let r = get(h, "/api/v1/campaigns", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listCampaigns", &r);
    assert_eq!(r.json["total"], 2);
    assert_eq!(
        ids_of(&r)[0],
        t.campaigns[0].to_string(),
        "most recent first"
    );
    let q = |q: &str| format!("/api/v1/campaigns?q={}", enc(q));
    assert_eq!(
        ids_of(&get(h, &q("ongoing:true"), &vic).await),
        vec![t.campaigns[0].to_string()]
    );
    assert_eq!(
        ids_of(&get(h, &q("ongoing:false"), &vic).await),
        vec![t.campaigns[1].to_string()]
    );
    assert_eq!(
        ids_of(&get(h, &q(&format!("actor:{}", t.ids[1])), &vic).await),
        vec![t.campaigns[1].to_string()]
    );
    assert_eq!(
        ids_of(&get(h, &q("theme:CVE-2099-0001"), &vic).await),
        vec![t.campaigns[0].to_string()]
    );
    let r = get(h, "/api/v1/campaigns?sort=start&limit=1", &vic).await;
    c.check("listCampaigns", &r);
    assert_eq!(ids_of(&r), vec![t.campaigns[1].to_string()]);
    assert!(r.json["next_cursor"].is_string());
    let r = get(h, "/api/v1/campaigns?sort=bogus", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("listCampaigns", &r);
    let r = get(h, "/api/v1/campaigns", &no_role(h)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("listCampaigns", &r);

    let r = get(h, &format!("/api/v1/campaigns/{}", t.campaigns[0]), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getCampaign", &r);
    let actors = r.json["actors"].as_array().unwrap();
    assert_eq!(actors.len(), 2, "{}", r.json);
    let edge = actors
        .iter()
        .find(|a| a["actor"] == t.ids[0].to_string())
        .unwrap();
    assert_eq!(edge["sources"].as_array().unwrap().len(), 2);
    assert_eq!(edge["originator"], true);
    assert_eq!(r.json["ongoing"], true);
    let r = get(
        h,
        &format!(
            "/api/v1/campaigns/{}",
            CampaignId::generate(&TestEnv::new(5, 5))
        ),
        &vic,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getCampaign", &r);
    let r = get(h, "/api/v1/campaigns/zzz", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("getCampaign", &r);
    let r = get(
        h,
        &format!("/api/v1/campaigns/{}", t.campaigns[0]),
        &no_role(h),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("getCampaign", &r);
    // A merge shows in the campaign's actors.
    let ivy = h.token("ivy", &["intel"]);
    let r = write(
        h,
        Method::POST,
        &format!("/api/v1/actors/{}/merge", t.ids[0]),
        &ivy,
        json!({"actors": [t.ids[3].to_string()], "reason": "r"}),
        Some("*"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = get(h, &format!("/api/v1/campaigns/{}", t.campaigns[0]), &vic).await;
    assert_eq!(r.json["actors"].as_array().unwrap().len(), 1, "{}", r.json);
}

// ---- Arbitrary input ----

#[derive(Clone, Debug)]
struct Case {
    op: usize,
    id: String,
    body: Value,
    if_match: Option<String>,
    query: String,
}

/// (method, path template, operation id); `{}` takes the identifier.
const OPS: &[(&str, &str, &str)] = &[
    ("GET", "/api/v1/actors?{}", "listActors"),
    ("GET", "/api/v1/actors/{}", "getActor"),
    ("PATCH", "/api/v1/actors/{}", "updateActor"),
    ("POST", "/api/v1/actors/{}/merge", "mergeActors"),
    ("POST", "/api/v1/actors/{}/split", "splitActor"),
    ("POST", "/api/v1/actors/{}/pins", "pinActorSources"),
    (
        "GET",
        "/api/v1/actors/{}/operations?{}",
        "listActorOperations",
    ),
    (
        "POST",
        "/api/v1/actor-operations/{}/undo",
        "undoActorOperation",
    ),
    ("GET", "/api/v1/campaigns?{}", "listCampaigns"),
    ("GET", "/api/v1/campaigns/{}", "getCampaign"),
];

fn json_value(ids: Vec<String>) -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<f64>().prop_map(|f| json!(f)),
        ".{0,24}".prop_map(Value::String),
        "(ip:|ssh:)[0-9.]{0,15}".prop_map(Value::String),
        prop::sample::select(ids).prop_map(Value::String),
        prop::sample::select(vec!["together", "apart", "", "x"]).prop_map(|s| json!(s)),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        let key = prop_oneof![
            prop::sample::select(vec![
                "reason", "name", "note", "actors", "sources", "mode", "a", "b"
            ])
            .prop_map(str::to_owned),
            "[a-z_]{1,8}",
        ];
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map(key, inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn case(ids: Vec<String>) -> impl Strategy<Value = Case> {
    (
        0..OPS.len(),
        prop_oneof![
            prop::sample::select(ids.clone()),
            "[A-Za-z0-9_.~-]{1,40}",
            "(act|aop|cmp)_[0-9a-z]{26}",
        ],
        json_value(ids),
        prop_oneof![
            Just(None),
            Just(Some("*".to_owned())),
            "\"[ -~]{0,30}\"".prop_map(Some),
            "[ -~]{0,30}".prop_map(Some),
        ],
        prop_oneof![
            Just(String::new()),
            "(q|sort|limit|cursor|include_retired)=[A-Za-z0-9_.:%*()-]{0,30}",
        ],
    )
        .prop_map(|(op, id, body, if_match, query)| Case {
            op,
            id,
            body,
            if_match,
            query,
        })
}

#[test]
fn arbitrary_input_never_fails_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let t = rt.block_on(setup());
    let c = t.h.contract();
    let token = t.h.token("ivy", &["intel"]);
    let mut ids: Vec<String> = t.ids.iter().map(ToString::to_string).collect();
    ids.extend(t.campaigns.iter().map(ToString::to_string));
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&case(ids), |cs| {
        let (method, template, op_id) = OPS[cs.op];
        let path = if template.starts_with("/api/v1/actors?")
            || template.starts_with("/api/v1/campaigns?")
        {
            template.replacen("{}", &cs.query, 1)
        } else {
            template
                .replacen("{}", &cs.id, 1)
                .replacen("{}", &cs.query, 1)
        };
        let headers: Vec<(&str, &str)> = cs
            .if_match
            .as_deref()
            .map(|m| vec![("if-match", m)])
            .unwrap_or_default();
        let body = (method != "GET").then(|| cs.body.clone());
        let r = rt
            .block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    t.h.call_with(method.parse().unwrap(), &path, Some(&token), body, &headers),
                )
                .await
            })
            .map_err(|_| TestCaseError::fail(format!("no answer within 10 s for {cs:?}")))?;
        prop_assert!(r.status.as_u16() != 500, "500 for {cs:?}: {}", r.text());
        c.check(op_id, &r);
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    assert_eq!(t.h.audit.verify_chain(), Ok(()));
}
