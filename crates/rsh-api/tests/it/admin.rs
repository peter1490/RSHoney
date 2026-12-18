//! Named grants, clear-text credential reveal, the audit log (restricted, itself audited,
//! hash-chained), audit coverage of every state change, and refusal when the audit port fails.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use common::{Harness, START, relaxed};
use http::{Method, StatusCode};
use rsh_api::Ctx;
use rsh_api::audit::AuditEvent;
use rsh_api::authz::{Access, Permission};
use rsh_api::contract::{ModuleInfo, ModuleStatus, Op};
use rsh_api::error::ApiError;
use rsh_api::ids::CredentialAttemptId;
use rsh_api::modules::credentials::{
    CredentialAttempt, CredentialStore, MemoryCredentialStore, StoredAttempt,
};
use rsh_base::{Env, TestEnv};
use rsh_core::event::SecretField;
use rsh_core::event::credential::SECRET_CONTEXT;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::{SessionId, Timestamp};
use serde_json::{Value, json};

const SECRET: &str = r#"{"kind":"plaintext","password":"Example-Spray-1"}"#;

struct A {
    h: Harness,
    attempt: CredentialAttemptId,
    redacted: CredentialAttemptId,
}

fn attempt(env: &dyn Env, user: &str) -> CredentialAttempt {
    CredentialAttempt {
        id: CredentialAttemptId::generate(env),
        at: Timestamp::from_unix_seconds(START as i64).unwrap(),
        session_id: SessionId::generate(env),
        decoy_id: None,
        source_ip: Some("198.51.100.7".parse().unwrap()),
        service: "ssh".into(),
        mechanism: "password".into(),
        username: user.into(),
        domain: None,
        secret_kind: "plaintext".into(),
        secret_hash: Some("ab".repeat(32)),
        result: "rejected".into(),
        honey_account: false,
    }
}

async fn setup() -> A {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(START, 99));
    let sbox = Arc::new(MemorySecretBox::new([7; 32], "test", env.clone()));
    let store = Arc::new(MemoryCredentialStore::new(100));
    let sealed = sbox.seal(SECRET_CONTEXT, SECRET.as_bytes()).await.unwrap();
    let a = attempt(env.as_ref(), "root");
    let b = attempt(env.as_ref(), "admin");
    let (attempt, redacted) = (a.id, b.id);
    store
        .insert(StoredAttempt {
            attempt: a,
            secret: SecretField::Sealed(sealed),
        })
        .unwrap();
    store
        .insert(StoredAttempt {
            attempt: b,
            secret: SecretField::Redacted,
        })
        .unwrap();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn CredentialStore>(store)
            .with_port::<dyn SecretBox>(sbox)
    })
    .await;
    A {
        h,
        attempt,
        redacted,
    }
}

fn reveal_path(id: CredentialAttemptId) -> String {
    format!("/api/v1/credentials/attempts/{id}/reveal")
}

async fn grant(h: &Harness, by: &str, body: Value) -> common::Resp {
    h.post("/api/v1/admin/grants", by, body).await
}

#[tokio::test]
async fn named_grants_unlock_clear_text_secrets() {
    let A {
        h,
        attempt,
        redacted,
    } = setup().await;
    let c = h.contract();
    let ada = h.token("ada", &["admin"]);
    let ivy = h.token("ivy", &["intel"]);
    let ann = h.token("ann", &["analyst"]);
    let path = reveal_path(attempt);

    // Listing and detail never carry the secret.
    let r = h.get("/api/v1/credentials/attempts", &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listCredentialAttempts", &r);
    assert!(!r.text().contains("Example-Spray-1"));
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2);

    // Without a grant: the role allows it only through a named grant.
    for t in [&ivy, &ada] {
        let r = h.post(&path, t, json!({})).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
        assert_eq!(r.code(), "grant_required");
        c.check("revealCredentialSecret", &r);
        assert!(!r.text().contains("Example-Spray-1"));
    }
    let r = h.post(&path, &ann, json!({})).await;
    assert_eq!(r.code(), "forbidden", "no role gives it to analysts");

    // Grant creation rules.
    let ok = json!({"principal": "user:ivy", "permission": "credentials.cleartext",
                    "reason": "INC-1: compare with the leaked list", "expires_at": "2026-01-01T02:00:00Z"});
    let mut bad = Vec::new();
    for (field, value, code) in [
        ("principal", json!("user:ada"), "self_approval_forbidden"),
        ("principal", json!("apikey:key_x"), "validation_failed"),
        ("permission", json!("admin.manage"), "policy_violation"),
        ("permission", json!("no.such"), "validation_failed"),
        ("reason", json!("x"), "validation_failed"),
        (
            "expires_at",
            json!("2025-12-31T00:00:00Z"),
            "policy_violation",
        ),
        (
            "expires_at",
            json!("2026-06-01T00:00:00Z"),
            "policy_violation",
        ),
    ] {
        let mut b = ok.clone();
        b[field] = value;
        bad.push((b, code));
    }
    for (b, code) in bad {
        let r = grant(&h, &ada, b.clone()).await;
        assert_eq!(r.code(), code, "{b}: {}", r.text());
        c.check("createGrant", &r);
    }
    assert_eq!(
        grant(&h, &ivy, ok.clone()).await.code(),
        "forbidden",
        "only admins grant"
    );
    let r = grant(&h, &ada, ok.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createGrant", &r);
    let gid = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["state"], "active");

    // The grantee reveals; the reveal is audited with the grant and its reason.
    let r = h.post(&path, &ivy, json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("revealCredentialSecret", &r);
    assert_eq!(r.json["secret"]["type"], "password");
    assert_eq!(r.json["secret"]["text"], "Example-Spray-1");
    assert_eq!(r.json["grant"], gid.as_str());
    let rec = h
        .audit
        .records()
        .into_iter()
        .rfind(|r| r.action == "revealCredentialSecret")
        .unwrap();
    assert_eq!(rec.actor.id, "user:ivy");
    assert_eq!(
        rec.grant.map(|g| g.to_string()).as_deref(),
        Some(gid.as_str())
    );
    let rec = serde_json::to_value(&rec).unwrap();
    assert_eq!(
        rec["detail"]["reason"],
        "INC-1: compare with the leaked list"
    );
    assert_eq!(rec["object"]["id"], attempt.to_string());
    // The grant is personal.
    assert_eq!(
        h.post(&path, &ada, json!({})).await.code(),
        "grant_required"
    );
    // Nothing stored, nothing revealed.
    let r = h.post(&reveal_path(redacted), &ivy, json!({})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("revealCredentialSecret", &r);

    // The audit port fails: the reveal does not happen.
    h.audit.set_failing(true);
    let r = h.post(&path, &ivy, json!({})).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.code(), "audit_unavailable");
    assert!(!r.text().contains("Example-Spray-1"));
    c.check("revealCredentialSecret", &r);
    h.audit.set_failing(false);

    // Revocation: If-Match, effective at once, idempotent and audited.
    let gp = format!("/api/v1/admin/grants/{gid}");
    let cur = h.get(&gp, &ada).await;
    c.check("getGrant", &cur);
    let r = h
        .call_with(
            Method::DELETE,
            &gp,
            Some(&ada),
            None,
            &[("if-match", "\"stale\"")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("revokeGrant", &r);
    let r = h
        .call_with(
            Method::DELETE,
            &gp,
            Some(&ada),
            None,
            &[("if-match", &cur.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("revokeGrant", &r);
    assert_eq!(
        h.post(&path, &ivy, json!({})).await.code(),
        "grant_required"
    );
    let cur = h.get(&gp, &ada).await;
    assert_eq!(cur.json["state"], "revoked");
    let r = h
        .call_with(
            Method::DELETE,
            &gp,
            Some(&ada),
            None,
            &[("if-match", &cur.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = h.get("/api/v1/admin/grants?q=revoked_at:*", &ada).await;
    c.check("listGrants", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());

    // Expiry.
    let r = grant(&h, &ada, ok).await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(h.post(&path, &ivy, json!({})).await.status, StatusCode::OK);
    h.env.advance(Duration::from_secs(2 * 3600 + 1));
    let ivy = h.token("ivy", &["intel"]);
    let r = h.post(&path, &ivy, json!({})).await;
    assert_eq!(r.code(), "grant_required", "{}", r.text());
    let ada = h.token("ada", &["admin"]);
    let r = h.get(&format!("/api/v1/admin/grants/{}", gid), &ada).await;
    assert_eq!(r.json["state"], "revoked");
    let r = h
        .get(
            "/api/v1/admin/grants?q=-revoked_at:*%20expires_at:%3C2026-01-01T03:00:00Z",
            &ada,
        )
        .await;
    assert_eq!(r.json["items"][0]["state"], "expired");
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());
}

#[tokio::test]
async fn the_audit_log_is_restricted_chained_and_audited() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let aud = h.token("aud", &["auditor"]);
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    // Some history.
    let r = h
        .post(
            "/api/v1/saved-searches",
            &ann,
            json!({"name": "n", "operation_id": "searchSessions", "q": "vuln:*"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h.get("/api/v1/admin/audit", &ann).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("listAuditRecords", &r);
    let r = h.get("/api/v1/admin/audit", &aud).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listAuditRecords", &r);
    let items = r.json["items"].as_array().unwrap().clone();
    // Newest first: this read, the refused read, the creation.
    assert_eq!(items[0]["action"], "listAuditRecords");
    assert_eq!(items[0]["actor"]["id"], "user:aud");
    assert_eq!(items[1]["actor"]["id"], "user:ann");
    assert_eq!(items[1]["outcome"], "denied");
    assert_eq!(items[2]["action"], "createSavedSearch");
    assert!(items[2]["after"].is_string(), "after-digest: {}", items[2]);
    assert!(
        items
            .iter()
            .all(|i| i["request_id"].as_str().is_some_and(|s| !s.is_empty()))
    );
    // Filters, detail and export are audited reads too.
    let r = h
        .get(
            "/api/v1/admin/audit?q=actor:%22user:ann%22%20outcome:denied",
            &ada,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());
    let id = items[2]["id"].as_str().unwrap();
    let r = h.get(&format!("/api/v1/admin/audit/{id}"), &aud).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getAuditRecord", &r);
    let r = h.get("/api/v1/admin/audit?format=csv", &aud).await;
    assert_eq!(r.status, StatusCode::OK);
    let recs = h.audit.records();
    assert!(
        recs.iter()
            .any(|r| r.action == "getAuditRecord" && r.object.as_ref().is_some_and(|o| o.id == id))
    );
    assert!(recs.iter().any(|r| r.action == "listAuditRecords.export"));
    assert_eq!(
        recs.iter()
            .filter(|r| r.action.starts_with("listAuditRecords"))
            .count(),
        4
    );
    // The chain detects tampering.
    assert_eq!(h.audit.verify_chain(), Ok(()));
    if h.audit
        .tamper(2, |r| r.actor.id = "user:someone-else".into())
    {
        assert_eq!(h.audit.verify_chain(), Err(2));
    }
    // A log that cannot record the read is not read.
    h.audit.set_failing(true);
    let r = h.get("/api/v1/admin/audit", &aud).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.code(), "audit_unavailable");
    c.check("listAuditRecords", &r);
}

/// Every implemented state-changing operation is audited; the middleware turns a success
/// without a record into an error.
#[tokio::test]
async fn every_state_change_is_audited() {
    let h = Harness::new().await;
    let doc = h.contract().doc;
    let mut writes = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            if !["post", "put", "patch", "delete"].contains(&method.as_str())
                || op["x-rsh-implemented"] != true
            {
                continue;
            }
            let id = op["operationId"].as_str().unwrap();
            // Pure computations over the request (no stored state changes).
            if ["checkPersona"].contains(&id) {
                assert_eq!(op["x-rsh-audit"], "none", "{id}");
                continue;
            }
            writes += 1;
            assert!(
                op["x-rsh-audit"] == "write" || op["x-rsh-audit"] == "sensitive_read",
                "{method} {path} ({id}) is not audited"
            );
            let codes = op["x-rsh-error-codes"].as_array().unwrap();
            for code in ["audit_unavailable", "audit_missing"] {
                assert!(
                    codes.iter().any(|c| c == code),
                    "{id} does not declare {code}"
                );
            }
        }
    }
    assert!(writes > 40, "{writes}");
}

async fn silent(_ctx: Ctx) -> Json<Value> {
    Json(json!({"done": true}))
}

async fn recorded(ctx: Ctx) -> Result<Json<Value>, ApiError> {
    ctx.audit(AuditEvent::object("probe", "p1")).await?;
    Ok(Json(json!({"done": true})))
}

#[tokio::test]
async fn success_without_an_audit_record_is_an_error() {
    let info = ModuleInfo {
        name: "probe",
        title: "Probe",
        description: "Test-only operations.",
        status: ModuleStatus::Complete,
    };
    let manage = Access::Permission(Permission::AdminManage);
    let h = Harness::build(relaxed(), move |b| {
        b.with_module(info, move |r| {
            r.add(
                Op::post("/api/v1/probe/silent", "probeSilent", manage)
                    .summary("s")
                    .ok::<Value>(200, "ok"),
                silent,
            );
            r.add(
                Op::post("/api/v1/probe/recorded", "probeRecorded", manage)
                    .summary("r")
                    .ok::<Value>(200, "ok"),
                recorded,
            );
        })
    })
    .await;
    let ada = h.token("ada", &["admin"]);
    let r = h.post("/api/v1/probe/silent", &ada, json!({})).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.text());
    assert_eq!(r.code(), "audit_missing");
    assert!(
        !r.text().contains("done"),
        "the handler's answer is withheld"
    );
    h.contract().check("probeSilent", &r);
    let r = h.post("/api/v1/probe/recorded", &ada, json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(
        h.audit
            .records()
            .iter()
            .any(|r| r.action == "probeRecorded")
    );
}

#[tokio::test]
async fn writes_fail_closed_when_the_audit_log_fails() {
    let h = Harness::with_config(relaxed()).await;
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let before = h.audit.records().len();
    h.audit.set_failing(true);
    let attempts = [
        (
            "createSavedSearch",
            "/api/v1/saved-searches",
            &ann,
            json!({"name": "n", "operation_id": "searchSessions", "q": "a"}),
        ),
        (
            "createGrant",
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": "user:ivy", "permission": "credentials.cleartext", "reason": "INC-2: check"}),
        ),
        (
            "createApiKey",
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "ci", "roles": ["viewer"]}),
        ),
        (
            "engageKillSwitch",
            "/api/v1/kill-switches",
            &ada,
            json!({"scope": "global", "reason": "drill"}),
        ),
    ];
    for (id, path, token, body) in &attempts {
        let r = h.post(path, token, body.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{id}: {}",
            r.text()
        );
        assert_eq!(r.code(), "audit_unavailable", "{id}");
        assert!(r.headers.get("etag").is_none());
    }
    // Reads that are not sensitive still work; nothing was written.
    h.audit.set_failing(false);
    assert_eq!(h.audit.records().len(), before);
    for path in [
        "/api/v1/saved-searches",
        "/api/v1/admin/grants",
        "/api/v1/admin/api-keys",
    ] {
        let r = h.get(path, &ada).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        let mine = h.get(path, &ann).await;
        assert!(
            r.json["items"].as_array().unwrap().is_empty()
                && mine.json["items"].as_array().is_none_or(|i| i.is_empty()),
            "{path}: {}",
            r.text()
        );
    }
}
