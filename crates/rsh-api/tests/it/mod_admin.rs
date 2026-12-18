//! Administration: integrations with write-only sealed secrets, two-person changes (single
//! sign-on, retention below the floor, audit forwarding), retention settings, backups and the
//! licence register. Every call goes through the application and is checked against the
//! published contract.

use super::common;
#[path = "../fixtures/mod-ops/support.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use parking_lot::Mutex;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::modules::admin::backups::{BackupJob, BackupProgress, BackupRunner, BackupState};
use rsh_api::modules::admin::integrations::{IntegrationRecord, secret_context};
use rsh_api::modules::admin::settings::{MemorySsoApplier, SsoApplier};
use rsh_api::store::Repository;
use rsh_base::BoxFuture;
use rsh_core::ports::SecretBox;
use serde_json::{Value, json};
use support::{World, enc, ids};

const INT: &str = "/api/v1/admin/integrations";
const CHANGES: &str = "/api/v1/admin/changes";
const SECRET: &str = "hec-7f3a9c1e-SECRET-b44d";

struct T {
    w: World,
    sso: Arc<MemorySsoApplier>,
}

async fn setup() -> T {
    let sso = Arc::new(MemorySsoApplier::default());
    let s2 = sso.clone();
    T {
        w: World::new(move |b| b.with_port::<dyn SsoApplier>(s2)).await,
        sso,
    }
}

async fn send(
    w: &World,
    m: Method,
    path: &str,
    tok: &str,
    body: Option<Value>,
    etag: Option<&str>,
) -> common::Resp {
    match etag {
        Some(e) => {
            w.h.call_with(m, path, Some(tok), body, &[("if-match", e)])
                .await
        }
        None => w.h.call(m, path, Some(tok), body).await,
    }
}

fn siem(name: &str, forward: bool) -> Value {
    json!({"name": name, "kind": "siem", "endpoint": "https://siem.example.org:8088/services/collector",
           "forward_audit": forward, "settings": {"index": "rshoney"}, "secrets": {"hec_token": SECRET}})
}

fn no_secret(w: &World, r: &common::Resp, secret: &str) {
    assert!(
        !r.text().contains(secret),
        "secret in a response: {}",
        r.text()
    );
    let audit = serde_json::to_string(&w.audit()).unwrap();
    assert!(!audit.contains(secret), "secret in the audit log");
}

#[tokio::test]
async fn integration_secrets_are_write_only_and_sealed() {
    let t = setup().await;
    let w = &t.w;
    let c = w.h.contract();
    let adm = w.h.token("ada", &["admin"]);
    let ana = w.h.token("ana", &["analyst"]);

    let r = w.h.post(INT, &ana, siem("SOC SIEM", false)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("createIntegration", &r);
    no_secret(w, &r, SECRET);
    let r = w.h.post(INT, &adm, siem("SOC SIEM", false)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createIntegration", &r);
    no_secret(w, &r, SECRET);
    assert_eq!(r.json["secrets"]["hec_token"]["set"], true);
    assert_eq!(r.json["secrets"]["hec_token"]["updated_by"], "user:ada");
    let id = r.json["id"].as_str().unwrap().to_owned();
    let item = format!("{INT}/{id}");
    let etag = r.etag();

    // Stored sealed under a context bound to the integration and the name.
    let repo = w.h.app.port::<dyn Repository<IntegrationRecord>>().unwrap();
    let rec = repo.get(&id).await.unwrap().unwrap().value;
    let sealed = &rec.secrets["hec_token"].sealed;
    assert!(!serde_json::to_string(&rec).unwrap().contains(SECRET));
    let sbox = w.h.app.port::<dyn SecretBox>().unwrap();
    let plain = sbox
        .open(&secret_context(rec.id, "hec_token"), sealed)
        .await
        .unwrap();
    assert_eq!(plain, SECRET.as_bytes());
    assert!(
        sbox.open(&secret_context(rec.id, "other"), sealed)
            .await
            .is_err()
    );

    for r in [w.h.get(&item, &adm).await, w.h.get(INT, &adm).await] {
        assert_eq!(r.status, StatusCode::OK);
        no_secret(w, &r, SECRET);
    }
    c.check("getIntegration", &w.h.get(&item, &adm).await);
    c.check("listIntegrations", &w.h.get(INT, &adm).await);
    let r = w.h.get(INT, &ana).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("listIntegrations", &r);

    // Credentials never ride in the endpoint or in plain settings.
    for bad in [
        json!({"name": "x", "kind": "webhook", "endpoint": format!("https://bot:{SECRET}@hooks.example.org/x")}),
        json!({"name": "x", "kind": "webhook", "endpoint": format!("https://hooks.example.org/x?token={SECRET}")}),
        json!({"name": "x", "kind": "chat", "settings": {"api_key": SECRET}}),
        json!({"name": "x", "kind": "chat", "settings": {"bot_token": SECRET}}),
        json!({"name": "x", "kind": "chat", "endpoint": "http://plain.example.org"}),
        json!({"name": "x", "kind": "chat", "secrets": {"Bad Name": SECRET}}),
        json!({"name": "x", "kind": "chat", "secrets": {"t": ""}}),
    ] {
        let r = w.h.post(INT, &adm, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("createIntegration", &r);
        no_secret(w, &r, SECRET);
    }
    // A value of the wrong type is refused without being echoed.
    let r =
        w.h.post(
            INT,
            &adm,
            json!({"name": "x", "kind": "chat", "secrets": {"t": [SECRET]}}),
        )
        .await;
    assert_eq!(r.status.as_u16() / 100, 4);
    no_secret(w, &r, SECRET);

    // Replace: omitted keeps, a value replaces, null removes; If-Match enforced.
    let mut body = siem("SOC SIEM", false);
    body["secrets"] = json!({"extra": "second-SECRET-value"});
    let r = send(w, Method::PUT, &item, &adm, Some(body.clone()), None).await;
    assert_eq!(r.code(), "precondition_required");
    c.check("replaceIntegration", &r);
    let r = send(
        w,
        Method::PUT,
        &item,
        &adm,
        Some(body.clone()),
        Some("\"x\""),
    )
    .await;
    assert_eq!(r.code(), "precondition_failed");
    let r = send(w, Method::PUT, &item, &adm, Some(body), Some(&etag)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceIntegration", &r);
    let keys: Vec<&String> = r.json["secrets"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["extra", "hec_token"]);
    no_secret(w, &r, "second-SECRET-value");
    let mut body = siem("SOC SIEM", false);
    body["secrets"] = json!({"hec_token": null});
    let r = send(w, Method::PUT, &item, &adm, Some(body), Some(&r.etag())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json["secrets"].get("hec_token").is_none());
    let rec = w.audited("replaceIntegration");
    assert_eq!(
        rec.last().unwrap()["detail"]["secrets_removed"],
        json!(["hec_token"])
    );

    let r = send(w, Method::DELETE, &item, &adm, None, Some(&r.etag())).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    c.check("deleteIntegration", &r);
}

#[tokio::test]
async fn integration_lists_page_filter_and_sort() {
    let t = setup().await;
    let w = &t.w;
    let c = w.h.contract();
    let adm = w.h.token("ada", &["admin"]);
    for (n, k) in [("c-siem", "siem"), ("a-chat", "chat"), ("b-siem", "siem")] {
        let r = w.h.post(INT, &adm, json!({"name": n, "kind": k})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    let r = w.h.get(&format!("{INT}?limit=2"), &adm).await;
    c.check("listIntegrations", &r);
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a-chat", "b-siem"]);
    let cur = r.json["next_cursor"].as_str().unwrap().to_owned();
    let r =
        w.h.get(&format!("{INT}?limit=2&cursor={}", enc(&cur)), &adm)
            .await;
    assert_eq!(r.json["items"][0]["name"], "c-siem");
    let r =
        w.h.get(&format!("{INT}?q={}&sort=-name", enc("kind:siem")), &adm)
            .await;
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["c-siem", "b-siem"]);
    let r =
        w.h.get(&format!("{INT}?q={}", enc("secrets:x")), &adm)
            .await;
    assert_eq!(r.code(), "invalid_filter");
    c.check("listIntegrations", &r);
}

async fn change(w: &World, tok: &str, change: Value) -> common::Resp {
    w.h.post(
        CHANGES,
        tok,
        json!({"change": change, "reason": "CHG-118: planned change"}),
    )
    .await
}

async fn step(w: &World, id: &str, verb: &str, tok: &str) -> common::Resp {
    let body = (verb != "execute" && verb != "cancel").then(|| json!({"comment": "ok"}));
    w.h.call(
        Method::POST,
        &format!("{CHANGES}/{id}/{verb}"),
        Some(tok),
        body,
    )
    .await
}

#[tokio::test]
async fn turning_off_audit_forwarding_takes_two_people() {
    let t = setup().await;
    let w = &t.w;
    let c = w.h.contract();
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let ana = w.h.token("ana", &["analyst"]);
    let r = w.h.post(INT, &ada, siem("Audit SIEM", true)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let id = r.json["id"].as_str().unwrap().to_owned();
    let item = format!("{INT}/{id}");
    let etag = r.etag();

    // One person cannot turn it off, disable it, point it elsewhere or delete it.
    for patch in [
        json!({"forward_audit": false}),
        json!({"enabled": false}),
        json!({"endpoint": "https://elsewhere.example.org/"}),
    ] {
        let mut body = siem("Audit SIEM", true);
        for (k, v) in patch.as_object().unwrap() {
            body[k] = v.clone();
        }
        let r = send(w, Method::PUT, &item, &ada, Some(body), Some(&etag)).await;
        assert_eq!(r.code(), "approval_required", "{patch}: {}", r.text());
        c.check("replaceIntegration", &r);
    }
    let r = send(w, Method::DELETE, &item, &ada, None, Some(&etag)).await;
    assert_eq!(r.code(), "approval_required");
    c.check("deleteIntegration", &r);
    // Renaming it stays a one-person change.
    let r = send(
        w,
        Method::PUT,
        &item,
        &ada,
        Some(siem("Audit SIEM (EU)", true)),
        Some(&etag),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let fwd =
        json!({"kind": "audit_forwarding", "integration": id, "operation": "disable_forwarding"});
    let r = change(w, &ana, fwd.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("requestAdminChange", &r);
    let r = change(w, &ada, fwd.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("requestAdminChange", &r);
    assert_eq!(r.json["status"], "pending");
    let cid = r.json["id"].as_str().unwrap().to_owned();

    let r = step(w, &cid, "execute", &ada).await;
    assert_eq!(r.code(), "approval_not_approved");
    c.check("executeAdminChange", &r);
    let r = step(w, &cid, "approve", &ada).await;
    assert_eq!(r.code(), "self_approval_forbidden");
    c.check("approveAdminChange", &r);
    let r = step(w, &cid, "approve", &ana).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = step(w, &cid, "approve", &bob).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("approveAdminChange", &r);
    assert_eq!(r.json["status"], "approved");
    let r = step(w, &cid, "approve", &bob).await;
    assert_eq!(r.code(), "approval_not_pending");

    let r = step(w, &cid, "execute", &ada).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("executeAdminChange", &r);
    assert_eq!(r.json["status"], "executed");
    let r2 = step(w, &cid, "execute", &bob).await;
    assert_eq!(r2.code(), "approval_already_executed");
    c.check("executeAdminChange", &r2);
    let r = w.h.get(&item, &ada).await;
    assert_eq!(r.json["forward_audit"], false);
    let exec = w.audited("admin.change.execute");
    assert_eq!(exec.len(), 1);
    assert_eq!(exec[0]["approval"], cid.as_str());
    assert_eq!(exec[0]["object"]["id"], id.as_str());

    // A request bound to an older revision of the object goes stale.
    let r = w.h.post(INT, &ada, siem("Second SIEM", true)).await;
    let id2 = r.json["id"].as_str().unwrap().to_owned();
    let etag2 = r.etag();
    let r = change(
        w,
        &ada,
        json!({"kind": "audit_forwarding", "integration": id2, "operation": "delete"}),
    )
    .await;
    let cid2 = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(step(w, &cid2, "approve", &bob).await.status, StatusCode::OK);
    let r = send(
        w,
        Method::PUT,
        &format!("{INT}/{id2}"),
        &ada,
        Some(siem("Second SIEM v2", true)),
        Some(&etag2),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = step(w, &cid2, "execute", &ada).await;
    assert_eq!(r.code(), "approval_stale", "{}", r.text());
    c.check("executeAdminChange", &r);
    let r = w.h.get(&format!("{CHANGES}/{cid2}"), &ada).await;
    assert_eq!(r.json["status"], "failed");
    c.check("getAdminChange", &r);
    assert_eq!(
        w.h.get(&format!("{INT}/{id2}"), &ada).await.status,
        StatusCode::OK
    );

    // A change on an integration that does not forward is refused as pointless.
    let r =
        w.h.post(INT, &ada, json!({"name": "chat", "kind": "chat"}))
            .await;
    let plain = r.json["id"].as_str().unwrap().to_owned();
    let r = change(
        w,
        &ada,
        json!({"kind": "audit_forwarding", "integration": plain, "operation": "delete"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    c.check("requestAdminChange", &r);

    let r =
        w.h.get(&format!("{CHANGES}?q={}", enc("status:executed")), &bob)
            .await;
    c.check("listAdminChanges", &r);
    assert_eq!(ids(&r), [cid]);
}

fn sso(admin_group: &str) -> Value {
    json!({"issuer": "https://login.example.org/realms/soc", "audiences": ["rshoney"],
           "role_map": [{"group": admin_group, "role": "admin"}, {"group": "soc", "role": "analyst"}],
           "console_client_id": "rshoney-console"})
}

#[tokio::test]
async fn retention_below_the_floor_and_sso_take_two_people() {
    let t = setup().await;
    let w = &t.w;
    let c = w.h.contract();
    let ada = w.h.token("ada", &["admin"]);
    let bob = w.h.token("bob", &["admin"]);
    let aud = w.h.token("aud", &["auditor"]);
    const RET: &str = "/api/v1/admin/retention";

    let r = w.h.get(RET, &ada).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getRetention", &r);
    assert_eq!(r.json["revision"], 0);
    assert_eq!(r.json["settings"]["events_hot_days"], 90);
    let r = w.h.get(RET, &aud).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("getRetention", &r);
    let r = w.h.get(RET, &ada).await;
    let mut s = r.json["settings"].clone();
    let etag = r.etag();

    // Longer retention: one person.
    s["captures_days"] = json!(60);
    let r = send(w, Method::PUT, RET, &ada, Some(s.clone()), None).await;
    assert_eq!(r.code(), "precondition_required");
    let r = send(w, Method::PUT, RET, &ada, Some(s.clone()), Some(&etag)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceRetention", &r);
    let etag = r.etag();
    assert_eq!(w.audited("replaceRetention").len(), 1);
    // Below the floor: two people. The audit log: never below 13 months.
    let mut low = s.clone();
    low["events_hot_days"] = json!(30);
    let r = send(w, Method::PUT, RET, &ada, Some(low.clone()), Some(&etag)).await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    c.check("replaceRetention", &r);
    let mut audit_short = s.clone();
    audit_short["audit_min_days"] = json!(100);
    let r = send(
        w,
        Method::PUT,
        RET,
        &ada,
        Some(audit_short.clone()),
        Some(&etag),
    )
    .await;
    assert_eq!(r.code(), "validation_failed");
    c.check("replaceRetention", &r);
    let r = change(
        w,
        &ada,
        json!({"kind": "retention", "settings": audit_short}),
    )
    .await;
    assert_eq!(r.code(), "validation_failed");
    let mut bad = s.clone();
    bad["events_hot_days"] = json!(500);
    let r = send(w, Method::PUT, RET, &ada, Some(bad), Some(&etag)).await;
    assert_eq!(r.code(), "validation_failed");

    let r = change(w, &ada, json!({"kind": "retention", "settings": low})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let cid = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(step(w, &cid, "approve", &bob).await.status, StatusCode::OK);
    let r = step(w, &cid, "execute", &bob).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = w.h.get(RET, &ada).await;
    assert_eq!(r.json["settings"]["events_hot_days"], 30);
    assert_eq!(r.json["approval"], cid.as_str());

    // SSO: read-only except through the flow.
    let r = w.h.get("/api/v1/admin/sso", &ada).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getSsoSettings", &r);
    assert_eq!(r.json["configured"], false);
    let mut nobody = sso("x");
    nobody["role_map"] = json!([{"group": "soc", "role": "analyst"}]);
    let r = change(w, &ada, json!({"kind": "sso_settings", "settings": nobody})).await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    c.check("requestAdminChange", &r);
    let r = change(
        w,
        &ada,
        json!({"kind": "sso_settings", "settings": sso("soc-admins")}),
    )
    .await;
    let cid = r.json["id"].as_str().unwrap().to_owned();
    // Rejected, then cancelled by the requester only.
    let r = step(w, &cid, "reject", &ada).await;
    assert_eq!(r.code(), "self_approval_forbidden");
    let r = step(w, &cid, "cancel", &bob).await;
    assert_eq!(r.code(), "not_owner");
    c.check("cancelAdminChange", &r);
    let r = step(w, &cid, "reject", &bob).await;
    assert_eq!(r.json["status"], "rejected");
    c.check("rejectAdminChange", &r);
    let r = step(w, &cid, "execute", &ada).await;
    assert_eq!(r.code(), "approval_not_approved");
    assert!(t.sso.applied.lock().is_empty());

    let r = change(
        w,
        &ada,
        json!({"kind": "sso_settings", "settings": sso("soc-admins")}),
    )
    .await;
    let cid = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(step(w, &cid, "approve", &bob).await.status, StatusCode::OK);
    let r = step(w, &cid, "execute", &ada).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = w.h.get("/api/v1/admin/sso", &ada).await;
    assert_eq!(r.json["configured"], true);
    assert_eq!(r.json["settings"]["role_map"][0]["group"], "soc-admins");
    assert_eq!(t.sso.applied.lock().len(), 1);

    // Requests expire.
    let r = change(
        w,
        &ada,
        json!({"kind": "sso_settings", "settings": sso("other-admins")}),
    )
    .await;
    let cid = r.json["id"].as_str().unwrap().to_owned();
    w.h.env.advance(Duration::from_secs(2 * 86_400));
    let bob = w.h.token("bob", &["admin"]);
    let r = step(w, &cid, "approve", &bob).await;
    assert_eq!(r.code(), "approval_expired", "{}", r.text());
    c.check("approveAdminChange", &r);
    let r = w.h.get(&format!("{CHANGES}/{cid}"), &bob).await;
    assert_eq!(r.json["status"], "expired");
}

/// A runner whose backups never finish (to exercise "one at a time").
#[derive(Default)]
struct SlowRunner {
    jobs: Mutex<Vec<BackupJob>>,
}

impl BackupRunner for SlowRunner {
    fn start(&self, job: BackupJob) -> BoxFuture<'_, Result<BackupProgress, String>> {
        self.jobs.lock().push(job);
        Box::pin(async {
            Ok(BackupProgress {
                state: BackupState::Running,
                size_bytes: None,
                sha256: None,
                location: None,
                failure: None,
            })
        })
    }
    fn progress(
        &self,
        _: rsh_api::ids::BackupId,
    ) -> BoxFuture<'_, Result<Option<BackupProgress>, String>> {
        Box::pin(async {
            Ok(Some(BackupProgress {
                state: BackupState::Running,
                size_bytes: Some(1024),
                sha256: None,
                location: None,
                failure: None,
            }))
        })
    }
}

#[tokio::test]
async fn backups_run_one_at_a_time_and_licences_hold_no_keys() {
    let runner = Arc::new(SlowRunner::default());
    let r2 = runner.clone();
    let w = World::new(move |b| b.with_port::<dyn BackupRunner>(r2)).await;
    let c = w.h.contract();
    let ada = w.h.token("ada", &["admin"]);
    let ana = w.h.token("ana", &["analyst"]);
    const B: &str = "/api/v1/admin/backups";

    let r = w.h.post(B, &ana, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("startBackup", &r);
    let r =
        w.h.post(
            B,
            &ada,
            json!({"scope": "audit_log", "note": "before upgrade"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("startBackup", &r);
    assert_eq!(r.json["progress"]["state"], "running");
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(w.audited("startBackup").len(), 1);
    let r = w.h.post(B, &ada, json!({})).await;
    assert_eq!(r.code(), "conflict");
    c.check("startBackup", &r);
    let r = w.h.post(B, &ada, json!({"scope": "everything"})).await;
    assert_eq!(r.status.as_u16() / 100, 4);
    c.check("startBackup", &r);
    let r = w.h.get(&format!("{B}/{id}"), &ada).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getBackup", &r);
    assert_eq!(r.json["progress"]["size_bytes"], 1024);
    let r =
        w.h.get(&format!("{B}?q={}", enc("state:running")), &ada)
            .await;
    c.check("listBackups", &r);
    assert_eq!(ids(&r), [id]);
    assert_eq!(runner.jobs.lock().len(), 1);

    // Licence register.
    const L: &str = "/api/v1/admin/licences";
    let lic = json!({"vendor": "ExampleVendor", "product": "Edge VPN", "versions": "7.2.x",
                     "images": ["ab".repeat(32)], "entitlement_ref": "CONTRACT-2026-014",
                     "max_instances": 2, "lab_only": true, "expires_at": "2027-01-01T00:00:00Z"});
    let r = w.h.post(L, &ana, lic.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("addLicence", &r);
    let r = w.h.post(L, &ada, lic.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("addLicence", &r);
    let mut key = lic.clone();
    key["licence_key"] = json!("AAAA-BBBB-CCCC");
    let r = w.h.post(L, &ada, key).await;
    assert_eq!(r.status.as_u16() / 100, 4, "no field takes a key");
    c.check("addLicence", &r);
    let mut empty = lic;
    empty["entitlement_ref"] = json!("");
    let r = w.h.post(L, &ada, empty).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r =
        w.h.get(&format!("{L}?q={}", enc("vendor:ExampleVendor")), &ada)
            .await;
    c.check("listLicences", &r);
    assert_eq!(ids(&r).len(), 1);
}

#[test]
fn no_secret_ever_comes_back() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let t = rt.block_on(setup());
    let w = &t.w;
    let c = w.h.contract();
    let adm = w.h.token("ada", &["admin"]);
    let kinds = [
        "siem",
        "soar",
        "edr",
        "firewall",
        "cti",
        "chat",
        "email",
        "ticketing",
        "webhook",
        "nope",
    ];
    let endpoint = prop_oneof![
        Just(None),
        Just(Some("https://siem.example.org/x".to_owned())),
        Just(Some("tls://10.0.0.5:6514".to_owned())),
        "\\PC{0,40}".prop_map(Some),
    ];
    let strategy = (
        "[A-Za-z0-9]{12,24}",
        "\\PC{0,40}",
        0..kinds.len(),
        endpoint,
        proptest::collection::btree_map("[a-z_]{1,12}", "\\PC{0,20}", 0..4),
        "[a-z][a-z0-9_]{0,10}",
        any::<bool>(),
    );
    let mut runner = TestRunner::new(Config {
        cases: 128,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(
            &strategy,
            |(tag, name, kind, endpoint, settings, sname, forward)| {
                let secret = format!("PROPSECRET{tag}");
                let mut body = json!({"name": name, "kind": kinds[kind], "settings": settings,
                                  "forward_audit": forward, "secrets": {sname.clone(): secret}});
                if let Some(e) = endpoint {
                    body["endpoint"] = json!(e);
                }
                let r = rt.block_on(w.h.post(INT, &adm, body.clone()));
                prop_assert!(r.status.as_u16() != 500, "{body}: {}", r.text());
                c.check("createIntegration", &r);
                prop_assert!(!r.text().contains(&secret), "{}", r.text());
                if r.status == StatusCode::CREATED {
                    let id = r.json["id"].as_str().unwrap().to_owned();
                    let item = format!("{INT}/{id}");
                    body["secrets"] = json!({sname: format!("{secret}2")});
                    let r2 = rt.block_on(send(
                        w,
                        Method::PUT,
                        &item,
                        &adm,
                        Some(body.clone()),
                        Some(&r.etag()),
                    ));
                    prop_assert!(r2.status.as_u16() != 500, "{}", r2.text());
                    c.check("replaceIntegration", &r2);
                    for resp in [
                        r2,
                        rt.block_on(w.h.get(&item, &adm)),
                        rt.block_on(w.h.get(INT, &adm)),
                    ] {
                        prop_assert!(!resp.text().contains(&secret), "{}", resp.text());
                    }
                }
                let audit = serde_json::to_string(&w.audit()).unwrap();
                prop_assert!(!audit.contains(&secret));
                Ok(())
            },
        )
        .unwrap();
}
