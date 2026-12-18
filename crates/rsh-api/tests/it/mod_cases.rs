//! The cases module through the application: cases, items, evidence exports with hashed
//! manifests (audited sensitive reads), and two-way synchronisation with the case tool.

use super::common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use parking_lot::RwLock;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::audit::AuditOutcome;
use rsh_api::ids::EvidenceExportId;
use rsh_api::modules::cases::CaseDirectory;
use rsh_api::modules::cases::model::CaseStatus;
use rsh_api::modules::cases::ports::{
    CaseToolSync, EvidencePackager, MemoryCaseTool, MemoryEvidencePackager,
};
use rsh_api::modules::detection::alerts::Alert;
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_api::modules::sharing::opsec::{OpsecInventory, OpsecSnapshot, StaticOpsecInventory};
use rsh_api::store::Repository;
use rsh_base::{ConnInfo, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::{AlertId, CaseId, SessionId, Timestamp, TransactionId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DECOY: &str = "91.198.174.10";
const DECOY_ID: &str = "dcy_01kc2v4m5d8y7q3w9e6r2t1y0u";
const ATTACKER: &str = "45.155.205.233";

struct World {
    h: Harness,
    tool: Arc<MemoryCaseTool>,
    packager: Arc<MemoryEvidencePackager>,
    sessions: Arc<MemorySessionStore>,
    ids: TestEnv,
}

async fn world() -> World {
    let tool = Arc::new(MemoryCaseTool::default());
    let packager = Arc::new(MemoryEvidencePackager::default());
    let sessions = Arc::new(MemorySessionStore::default());
    let inventory: Arc<dyn OpsecInventory> =
        Arc::new(StaticOpsecInventory(RwLock::new(OpsecSnapshot {
            networks: vec![DECOY.parse().unwrap()],
            strings: vec![],
            internal_suffixes: vec![],
        })));
    let (t, p, s) = (tool.clone(), packager.clone(), sessions.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn CaseToolSync>(t)
            .with_port::<dyn EvidencePackager>(p)
            .with_port::<dyn SessionStore>(s)
            .with_port::<dyn OpsecInventory>(inventory)
    })
    .await;
    World {
        h,
        tool,
        packager,
        sessions,
        ids: TestEnv::new(common::START, 4242),
    }
}

/// A recorded session from the attacker against the decoy.
fn session(w: &World) -> String {
    let sid = SessionId::generate(&w.ids);
    let mut e = Event::new(
        Timestamp::from_unix_seconds(common::START as i64 - 600).unwrap(),
        Dataset::Http,
    );
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new(ATTACKER.parse::<IpAddr>().unwrap(), 50_000);
    conn.local = SocketAddr::new(DECOY.parse::<IpAddr>().unwrap(), 443);
    conn.decoy_id = DECOY_ID.into();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let rec = record_from_events(sid, vec![(TransactionId::generate(&w.ids), e)]).unwrap();
    w.sessions.insert(rec).unwrap();
    sid.to_string()
}

/// An alert in the detection store.
async fn alert(w: &World) -> String {
    let id = AlertId::generate(&w.ids);
    let alert: Alert = serde_json::from_value(json!({
        "id": id, "title": "Exploit attempt", "severity": "high", "status": "open",
        "raised_at": "2025-12-31T23:50:00Z", "decoy_id": DECOY_ID, "source_ip": ATTACKER
    }))
    .unwrap();
    let repo = w.h.app.port::<dyn Repository<Alert>>().unwrap();
    repo.insert(&id.to_string(), alert).await.unwrap();
    id.to_string()
}

async fn open_case(h: &Harness, token: &str, body: Value) -> Resp {
    let r = h.post("/api/v1/cases", token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("createCase", &r);
    r
}

async fn patch(h: &Harness, id: &str, token: &str, etag: &str, body: Value) -> Resp {
    let headers: Vec<(&str, &str)> = if etag.is_empty() {
        vec![]
    } else {
        vec![("if-match", etag)]
    };
    let r = h
        .call_with(
            Method::PATCH,
            &format!("/api/v1/cases/{id}"),
            Some(token),
            Some(body),
            &headers,
        )
        .await;
    h.contract().check("updateCase", &r);
    r
}

async fn attach(h: &Harness, id: &str, token: &str, body: Value) -> Resp {
    let r = h
        .post(&format!("/api/v1/cases/{id}/items"), token, body)
        .await;
    h.contract().check("addCaseItem", &r);
    r
}

fn successes(h: &Harness, action: &str, actor: &str) -> Vec<rsh_api::audit::AuditRecord> {
    h.audit
        .records()
        .into_iter()
        .filter(|r| r.action == action && r.actor.id == actor && r.outcome == AuditOutcome::Success)
        .collect()
}

fn unknown_case() -> String {
    CaseId::generate(&TestEnv::new(common::START, 999)).to_string()
}

#[tokio::test]
async fn cases_roles_contract_audit_and_listing() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let dee = h.token("dee", &["deception"]);
    let body = json!({"title": "VPN exploit sprayer", "severity": "high",
                      "assignee": "team:soc", "tags": ["vpn", "cve:2026-1"]});

    for t in [&vic, &dee] {
        let r = h.post("/api/v1/cases", t, body.clone()).await;
        assert_eq!(r.code(), "forbidden");
        c.check("createCase", &r);
    }
    let r = open_case(h, &ann, body.clone()).await;
    assert_eq!(r.json["status"], "open");
    assert_eq!(r.json["created_by"], "user:ann");
    assert_eq!(r.json["timeline"][0]["action"], "opened");
    assert_eq!(r.etag(), r.json["etag"].as_str().unwrap());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let rec = successes(h, "createCase", "user:ann");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].object.as_ref().unwrap().id, id);

    let r = h.get(&format!("/api/v1/cases/{id}"), &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getCase", &r);
    let r = h
        .get(&format!("/api/v1/cases/{}", unknown_case()), &vic)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getCase", &r);

    let many: Vec<String> = (0..33).map(|i| format!("t{i}")).collect();
    for bad in [
        json!({"title": ""}),
        json!({"title": "x", "assignee": "bob"}),
        json!({"title": "x", "tags": ["has space"]}),
        json!({"title": "x", "tags": many}),
        json!({"title": "x", "severity": "apocalyptic"}),
        json!({"title": "x", "status": "closed"}),
    ] {
        let r = h.post("/api/v1/cases", &ann, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("createCase", &r);
    }

    // Each case at its own time: cases of the same instant are ordered by identifier, whose
    // low bits are random within a millisecond, not by when they were opened.
    h.env.advance(std::time::Duration::from_secs(60));
    for (title, sev) in [("B low", "low"), ("A critical", "critical")] {
        open_case(h, &ann, json!({"title": title, "severity": sev})).await;
        h.env.advance(std::time::Duration::from_secs(60));
    }
    let r = h.get("/api/v1/cases?limit=2", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listCases", &r);
    let titles: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["A critical", "B low"]);
    assert!(r.json["items"][0].get("timeline").is_none());
    assert_eq!(r.json["items"][0]["item_count"], 0);
    let cursor = r.json["next_cursor"].as_str().unwrap();
    let r = h
        .get(&format!("/api/v1/cases?limit=2&cursor={cursor}"), &vic)
        .await;
    c.check("listCases", &r);
    assert_eq!(r.json["items"][0]["title"], "VPN exploit sprayer");
    let r = h.get("/api/v1/cases?q=severity:high", &vic).await;
    c.check("listCases", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h.get("/api/v1/cases?q=tag:vpn&sort=title", &vic).await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h.get("/api/v1/cases?sort=-created_at", &vic).await;
    assert_eq!(r.json["items"][0]["title"], "A critical", "{}", r.text());
    let r = h.get("/api/v1/cases?q=nope:1", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("listCases", &r);

    // Detection links alerts to open cases through the directory.
    let dir = h.app.port::<dyn CaseDirectory>().unwrap();
    let cid: CaseId = id.parse().unwrap();
    assert!(dir.exists(cid).await.unwrap());
    assert!(!dir.exists(unknown_case().parse().unwrap()).await.unwrap());
}

#[tokio::test]
async fn update_case_etags_transitions_and_timeline() {
    let w = world().await;
    let h = &w.h;
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let r = open_case(h, &ann, json!({"title": "Case"})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let etag = r.etag();

    let r = patch(h, &id, &ann, "", json!({"status": "investigating"})).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    let r = patch(
        h,
        &id,
        &ann,
        "\"case-stale\"",
        json!({"status": "investigating"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = patch(h, &id, &vic, &etag, json!({"status": "investigating"})).await;
    assert_eq!(r.code(), "forbidden");
    let r = patch(h, &unknown_case(), &ann, &etag, json!({"title": "x"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = patch(
        h,
        &id,
        &ann,
        &etag,
        json!({"status": "investigating", "assignee": "user:ann"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["status"], "investigating");
    assert_eq!(r.json["assignee"], "user:ann");
    assert_ne!(r.etag(), etag);
    let actions: Vec<&str> = r.json["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["opened", "status", "assigned"]);
    // The old ETag no longer matches.
    let r2 = patch(h, &id, &ann, &etag, json!({"title": "y"})).await;
    assert_eq!(r2.status, StatusCode::PRECONDITION_FAILED);
    let etag = r.etag();

    for bad in [
        json!({}),
        json!({"status": "closed"}),
        json!({"resolution": "no"}),
        json!({"assignee": "nobody"}),
        json!({"title": "x", "extra": 1}),
    ] {
        let r = patch(h, &id, &ann, &etag, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
    }
    let r = patch(
        h,
        &id,
        &ann,
        &etag,
        json!({"status": "closed", "resolution": "Blocked at the edge.", "assignee": null}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["status"], "closed");
    assert_eq!(r.json["closed_at"], "2026-01-01T00:00:00Z");
    assert!(r.json.get("assignee").is_none());
    let dir = h.app.port::<dyn CaseDirectory>().unwrap();
    assert!(!dir.exists(id.parse().unwrap()).await.unwrap());
    let r = patch(h, &id, &ann, &r.etag(), json!({"status": "open"})).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json.get("resolution").is_none() && r.json.get("closed_at").is_none());
    let rec = successes(h, "updateCase", "user:ann");
    assert_eq!(rec.len(), 3);
    assert!(rec.iter().all(|a| a.before.is_some() && a.after.is_some()));
}

#[tokio::test]
async fn items_are_checked_and_attached_once() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let sid = session(&w);
    let aid = alert(&w).await;
    let r = open_case(h, &ann, json!({"title": "Case"})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();

    let r = attach(h, &id, &vic, json!({"kind": "session", "ref_id": sid})).await;
    assert_eq!(r.code(), "forbidden");
    let r = attach(
        h,
        &id,
        &ann,
        json!({"kind": "session", "ref_id": sid, "text": "first"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json["item"]["ref_id"], sid);
    assert_eq!(r.json["case_revision"], 2);
    let g = h.get(&format!("/api/v1/cases/{id}"), &ann).await;
    assert_eq!(g.etag(), r.json["case_etag"].as_str().unwrap());
    let r = attach(h, &id, &ann, json!({"kind": "alert", "ref_id": aid})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = attach(
        h,
        &id,
        &ann,
        json!({"kind": "note", "text": "Same payload as last week."}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert!(
        r.json["item"]["note_id"]
            .as_str()
            .unwrap()
            .starts_with("not_")
    );
    let sha = "AB".repeat(32);
    let r = attach(h, &id, &ann, json!({"kind": "artifact", "ref_id": sha})).await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.json["item"]["ref_id"], "ab".repeat(32));

    // Duplicates, unknown objects, malformed references.
    let r = attach(h, &id, &ann, json!({"kind": "session", "ref_id": sid})).await;
    assert_eq!(r.code(), "already_exists");
    let ghost = SessionId::generate(&TestEnv::new(common::START, 31)).to_string();
    for bad in [
        json!({"kind": "session", "ref_id": ghost}),
        json!({"kind": "session", "ref_id": "ses_nope"}),
        json!({"kind": "alert", "ref_id": sid}),
        json!({"kind": "token_trip", "ref_id": "trp_x"}),
        json!({"kind": "artifact"}),
        json!({"kind": "note", "ref_id": sid, "text": "x"}),
        json!({"kind": "note", "text": ""}),
        json!({"kind": "video", "ref_id": "x"}),
    ] {
        let r = attach(h, &id, &ann, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
    }
    let r = attach(
        h,
        &unknown_case(),
        &ann,
        json!({"kind": "note", "text": "x"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(successes(h, "cases.item.add", "user:ann").len(), 4);

    let r = h.get(&format!("/api/v1/cases?q=item:{sid}"), &vic).await;
    c.check("listCases", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.json["items"][0]["item_count"], 4);

    // A closed case takes no item.
    let g = h.get(&format!("/api/v1/cases/{id}"), &ann).await;
    let r = patch(
        h,
        &id,
        &ann,
        &g.etag(),
        json!({"status": "closed", "resolution": "done"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = attach(h, &id, &ann, json!({"kind": "note", "text": "late"})).await;
    assert_eq!(r.code(), "conflict");
}

async fn export(h: &Harness, id: &str, token: &str, body: Value) -> Resp {
    let r = h
        .post(&format!("/api/v1/cases/{id}/evidence-exports"), token, body)
        .await;
    h.contract().check("exportCaseEvidence", &r);
    r
}

#[tokio::test]
async fn evidence_export_has_a_hashed_manifest_and_is_an_audited_read() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let dee = h.token("dee", &["detection"]);
    let vic = h.token("vic", &["viewer"]);
    let sid = session(&w);
    let aid = alert(&w).await;
    let r = open_case(h, &ann, json!({"title": "Case"})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    attach(h, &id, &ann, json!({"kind": "session", "ref_id": sid})).await;
    attach(h, &id, &ann, json!({"kind": "alert", "ref_id": aid})).await;

    // Viewers cannot export; the refusal is audited.
    let r = export(h, &id, &vic, json!({"reason": "curious"})).await;
    assert_eq!(r.code(), "forbidden");
    assert!(
        h.audit
            .records()
            .iter()
            .any(|a| a.actor.id == "user:vic" && a.outcome == AuditOutcome::Denied)
    );
    let r = export(h, &id, &ann, json!({"reason": ""})).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = export(h, &unknown_case(), &ann, json!({"reason": "x"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = export(h, &id, &ann, json!({"reason": "Police complaint, INC-12"})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    assert_eq!(r.json["status"]["state"], "ready");
    let job = r.json["job"].as_str().unwrap().to_owned();
    let xid = r.json["id"].as_str().unwrap().to_owned();
    let manifest = &r.json["status"]["manifest"];
    assert_eq!(manifest["format"], "rshoney-evidence/1");
    assert_eq!(manifest["reference"], xid);
    let names: Vec<&str> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "case.json",
            "items/0001-session.json",
            "items/0002-alert.json",
            "custody.json"
        ]
    );
    for f in manifest["files"].as_array().unwrap() {
        let bytes = w.packager.file(&job, f["name"].as_str().unwrap()).unwrap();
        assert_eq!(f["sha256"], hex::encode(Sha256::digest(&bytes)));
        assert_eq!(f["size"], bytes.len());
    }
    // Evidence as recorded: the session document names the decoy.
    let doc = w.packager.file(&job, "items/0001-session.json").unwrap();
    let doc: Value = serde_json::from_slice(&doc).unwrap();
    assert_eq!(doc["object"]["decoy_id"], DECOY_ID);
    let custody: Value =
        serde_json::from_slice(&w.packager.file(&job, "custody.json").unwrap()).unwrap();
    assert_eq!(custody[1]["actor"], "user:ann");
    assert_eq!(custody[1]["note"], "Police complaint, INC-12");
    let rec = successes(h, "cases.evidence.export", "user:ann");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].detail.as_ref().unwrap()["export_id"], xid);
    let g = h.get(&format!("/api/v1/cases/{id}"), &ann).await;
    assert_eq!(
        g.json["timeline"].as_array().unwrap().last().unwrap()["action"],
        "evidence_exported"
    );

    // Reading an export: Download holders only, audited with the manifest digest.
    let path = format!("/api/v1/cases/{id}/evidence-exports/{xid}");
    let r = h.get(&path, &vic).await;
    assert_eq!(r.code(), "forbidden");
    c.check("getCaseEvidenceExport", &r);
    let r = h.get(&path, &dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getCaseEvidenceExport", &r);
    assert_eq!(r.json["status"]["manifest"], *manifest);
    let rec = successes(h, "cases.evidence.read", "user:dee");
    assert_eq!(rec.len(), 1);
    assert_eq!(
        rec[0].detail.as_ref().unwrap()["manifest_sha256"],
        manifest["manifest_sha256"]
    );
    let other = open_case(h, &ann, json!({"title": "Other"})).await;
    let oid = other.json["id"].as_str().unwrap();
    let r = h
        .get(&format!("/api/v1/cases/{oid}/evidence-exports/{xid}"), &dee)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getCaseEvidenceExport", &r);
    let ghost = EvidenceExportId::generate(&TestEnv::new(common::START, 77));
    let r = h
        .get(
            &format!("/api/v1/cases/{id}/evidence-exports/{ghost}"),
            &dee,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Redaction on request: no decoy identity or address in the documents.
    let r = export(
        h,
        &id,
        &ann,
        json!({"reason": "Share with the partner CERT", "redact_internals": true}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let job = r.json["job"].as_str().unwrap();
    let files = r.json["status"]["manifest"]["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .filter(|f| f["name"] != "custody.json")
            .all(|f| f["redacted"] == true)
    );
    for f in files {
        let text =
            String::from_utf8(w.packager.file(job, f["name"].as_str().unwrap()).unwrap()).unwrap();
        assert!(!text.contains(DECOY_ID) && !text.contains(DECOY), "{text}");
    }
}

#[tokio::test]
async fn sync_is_two_way() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let r = open_case(h, &ann, json!({"title": "Case", "assignee": "team:soc"})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/cases/{id}/sync");

    let r = h.call(Method::POST, &path, Some(&vic), None).await;
    assert_eq!(r.code(), "forbidden");
    c.check("syncCase", &r);
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/cases/{}/sync", unknown_case()),
            Some(&ann),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("syncCase", &r);

    // First push links the case.
    let r = h.call(Method::POST, &path, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("syncCase", &r);
    assert_eq!(r.json["case"]["external"]["system"], "memory");
    let key = r.json["case"]["external"]["key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(key, "CASE-000001");
    assert_eq!(r.json["applied"], json!([]));
    assert_eq!(r.etag(), r.json["case"]["etag"].as_str().unwrap());
    assert_eq!(
        w.tool.pushed(&key).unwrap().assignee.as_deref(),
        Some("team:soc")
    );

    // A change made later in the case tool comes back.
    h.env.advance(std::time::Duration::from_secs(60));
    assert!(w.tool.edit_remote(
        &key,
        Some(CaseStatus::Closed),
        Some("user:bob".into()),
        common::env_now(&h.env),
    ));
    h.env.advance(std::time::Duration::from_secs(60));
    let r = h.call(Method::POST, &path, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    assert_eq!(r.json["applied"], json!(["status", "assignee"]));
    assert_eq!(r.json["case"]["status"], "closed");
    assert_eq!(r.json["case"]["assignee"], "user:bob");
    assert_eq!(r.json["case"]["resolution"], "Closed in memory.");
    assert_eq!(r.json["case"]["external"]["key"], key);
    let by: Vec<&str> = r.json["case"]["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["by"].as_str().unwrap())
        .collect();
    assert!(by.contains(&"system:memory"));
    let rec = successes(h, "cases.sync", "user:ann");
    assert_eq!(rec.len(), 2);
    assert_eq!(
        rec[1].detail.as_ref().unwrap()["applied"],
        json!(["status", "assignee"])
    );

    // A local change made after the remote one wins: pushed, nothing taken back.
    let etag = r.etag();
    h.env.advance(std::time::Duration::from_secs(60));
    let r = patch(
        h,
        &id,
        &ann,
        &etag,
        json!({"status": "investigating", "assignee": "user:ann"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.call(Method::POST, &path, Some(&ann), None).await;
    assert_eq!(r.json["applied"], json!([]));
    assert_eq!(r.json["case"]["status"], "investigating");
    let pushed = w.tool.pushed(&key).unwrap();
    assert_eq!(pushed.status, CaseStatus::Investigating);
    assert_eq!(pushed.assignee.as_deref(), Some("user:ann"));
}

#[test]
fn arbitrary_case_inputs_never_fail_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let w = rt.block_on(world());
    let h = &w.h;
    let ann = h.token("ann", &["analyst"]);
    let id = rt.block_on(async {
        let r = open_case(h, &ann, json!({"title": "Target"})).await;
        r.json["id"].as_str().unwrap().to_owned()
    });
    let mut runner = TestRunner::new(Config {
        cases: 192,
        failure_persistence: None,
        ..Config::default()
    });
    let text = || prop::option::of("\\PC{0,300}");
    let strategy = (
        text(),
        text(),
        prop::option::of("[ -~]{0,40}"),
        prop::collection::vec("[ -~]{0,70}", 0..40),
        prop_oneof![
            Just("alert".to_owned()),
            Just("session".to_owned()),
            Just("artifact".to_owned()),
            Just("token_trip".to_owned()),
            Just("note".to_owned()),
            "\\PC{0,10}"
        ],
        text(),
        any::<bool>(),
    );
    let result = runner.run(
        &strategy,
        |(title, description, assignee, tags, kind, reference, note)| {
            let mut body = json!({"title": title, "tags": tags});
            if let Some(d) = &description {
                body["description"] = json!(d);
            }
            if let Some(a) = &assignee {
                body["assignee"] = json!(a);
            }
            let r = rt.block_on(h.post("/api/v1/cases", &ann, body));
            prop_assert!(
                r.status == StatusCode::CREATED || r.status == StatusCode::UNPROCESSABLE_ENTITY,
                "{}: {}",
                r.status,
                r.text()
            );
            let mut item = json!({"kind": kind});
            if let Some(x) = &reference {
                item[if note { "text" } else { "ref_id" }] = json!(x);
            }
            let r = rt.block_on(h.post(&format!("/api/v1/cases/{id}/items"), &ann, item));
            prop_assert!(r.status.as_u16() < 500, "{}: {}", r.status, r.text());
            Ok(())
        },
    );
    if let Err(e) = result {
        panic!("{e}");
    }
    assert_eq!(h.audit.verify_chain(), Ok(()));
}

#[tokio::test]
async fn request_examples_match_their_schemas() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let mut checked = 0;
    for id in [
        "createCase",
        "updateCase",
        "addCaseItem",
        "exportCaseEvidence",
    ] {
        let (_, _, op) = c.find(id).unwrap_or_else(|| panic!("{id} missing"));
        let Some(content) = op["requestBody"]["content"].as_object() else {
            continue;
        };
        for media in content.values() {
            if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                let errs: Vec<String> = c
                    .validator(s)
                    .iter_errors(ex)
                    .map(|e| e.to_string())
                    .collect();
                assert!(errs.is_empty(), "{id}: example invalid: {errs:?}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 4, "{checked}");
}
