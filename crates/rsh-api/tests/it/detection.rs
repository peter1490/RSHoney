//! Alerts (triage), suppression and mute rules with mandatory expiry, and signed webhook
//! deliveries.

use super::common;

use std::sync::Arc;

use common::{Harness, now_secs, relaxed};
use hmac::{Hmac, KeyInit, Mac};
use http::{Method, StatusCode};
use rsh_api::modules::cases::{CaseDirectory, MemoryCaseDirectory};
use rsh_api::modules::detection::alerts::{Alert, AlertStatus};
use rsh_api::modules::detection::webhooks::{MemorySender, WebhookSender};
use rsh_api::store::Repository;
use rsh_core::vocab::Severity;
use rsh_core::{AlertId, CaseId, Timestamp};
use serde_json::json;
use sha2::Sha256;

struct Det {
    h: Harness,
    sender: Arc<MemorySender>,
    cases: Arc<MemoryCaseDirectory>,
}

async fn det() -> Det {
    let sender = Arc::new(MemorySender::default());
    let cases = Arc::new(MemoryCaseDirectory::default());
    let (s, c) = (sender.clone(), cases.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn WebhookSender>(s)
            .with_port::<dyn CaseDirectory>(c)
    })
    .await;
    Det { h, sender, cases }
}

async fn raise(h: &Harness, title: &str, severity: Severity, ip: &str) -> String {
    let id = AlertId::generate(h.env.as_ref());
    let alert = Alert {
        id,
        title: title.into(),
        severity,
        status: AlertStatus::Open,
        rule: Some("exploit-attempt".into()),
        raised_at: common::env_now(&h.env),
        sessions: Vec::new(),
        sessions_total: None,
        sessions_cut: None,
        decoy_id: None,
        source_ip: ip.parse().ok(),
        actor_id: None,
        assignee: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        close_reason: None,
        close_comment: None,
        case_id: None,
        suppressed_by: None,
        decoy_exposure: None,
        exposure_correlation: None,
    };
    let repo = h.app.port::<dyn Repository<Alert>>().unwrap();
    repo.insert(&id.to_string(), alert).await.unwrap();
    id.to_string()
}

async fn with_etag(h: &Harness, path: &str, token: &str, body: serde_json::Value) -> common::Resp {
    let etag = h.get(path.rsplit_once('/').unwrap().0, token).await.etag();
    h.call_with(
        Method::POST,
        path,
        Some(token),
        Some(body),
        &[("if-match", &etag)],
    )
    .await
}

#[tokio::test]
async fn alert_triage() {
    let d = det().await;
    let h = &d.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let a1 = raise(
        h,
        "FortiOS SSL-VPN exploit",
        Severity::Critical,
        "203.0.113.7",
    )
    .await;
    let _a2 = raise(h, "SMB login burst", Severity::Medium, "203.0.113.8").await;
    // List with filter and sort; viewers read.
    let r = h
        .get("/api/v1/alerts?q=severity:critical&sort=-raised_at", &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listAlerts", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h.get(&format!("/api/v1/alerts/{a1}"), &vic).await;
    c.check("getAlert", &r);
    // Viewers cannot triage.
    let r = with_etag(h, &format!("/api/v1/alerts/{a1}/ack"), &vic, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Acknowledge, assign, link a case, close with a reason.
    let r = with_etag(h, &format!("/api/v1/alerts/{a1}/ack"), &ann, json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("acknowledgeAlert", &r);
    assert_eq!(r.json["status"], "acknowledged");
    assert_eq!(r.json["acknowledged_by"], "user:ann");
    let r = with_etag(h, &format!("/api/v1/alerts/{a1}/ack"), &ann, json!({})).await;
    assert_eq!(r.code(), "conflict");
    c.check("acknowledgeAlert", &r);
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/assign"),
        &ann,
        json!({"assignee": "root"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/assign"),
        &ann,
        json!({"assignee": "user:bob"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("assignAlert", &r);
    let case = CaseId::generate(h.env.as_ref());
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/case"),
        &ann,
        json!({"case_id": case}),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unknown case: {}",
        r.text()
    );
    c.check("linkAlertToCase", &r);
    d.cases.cases.write().insert(case);
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/case"),
        &ann,
        json!({"case_id": case}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("linkAlertToCase", &r);
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/close"),
        &ann,
        json!({"comment": "no reason"}),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a reason is mandatory"
    );
    let r = with_etag(
        h,
        &format!("/api/v1/alerts/{a1}/close"),
        &ann,
        json!({"reason": "true_positive", "comment": "blocked"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("closeAlert", &r);
    assert_eq!(r.json["close_reason"], "true_positive");
    // Stale entity tags are refused.
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/alerts/{a1}/assign"),
            Some(&ann),
            Some(json!({"assignee": null})),
            &[("if-match", "\"alert-old\"")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    // Each change is audited with before and after digests.
    let recs = h.audit.records();
    for action in [
        "detection.alert.ack",
        "detection.alert.assign",
        "detection.alert.close",
    ] {
        let rec = recs
            .iter()
            .find(|r| r.action == action)
            .unwrap_or_else(|| panic!("{action}"));
        assert!(rec.before.is_some() && rec.after.is_some() && rec.before != rec.after);
        assert_eq!(rec.actor.id, "user:ann");
    }
    // Exports stream every row and are audited.
    let r = h.get("/api/v1/alerts?format=csv", &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().lines().count() >= 3, "{}", r.text());
    assert!(
        h.audit
            .records()
            .iter()
            .any(|r| r.action == "listAlerts.export")
    );
}

#[tokio::test]
async fn suppressions_need_an_expiry() {
    let d = det().await;
    let h = &d.h;
    let c = h.contract();
    let det_eng = h.token("dora", &["detection"]);
    let ann = h.token("ann", &["analyst"]);
    let in_days = |n: i64| Timestamp::from_unix_seconds(now_secs(&h.env) + n * 86_400).unwrap();
    let body = |exp: serde_json::Value| json!({"name": "pentest", "kind": "suppress", "filter": "source.ip:203.0.113.0/24", "reason": "PT-9", "expires_at": exp});
    assert_eq!(
        h.post("/api/v1/suppressions", &ann, body(json!(in_days(1))))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = h
        .post(
            "/api/v1/suppressions",
            &det_eng,
            json!({"name": "x", "kind": "mute", "filter": "a:b", "reason": "r"}),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "no expiry: {}",
        r.text()
    );
    c.check("createSuppression", &r);
    for bad in [json!(in_days(-1)), json!(in_days(365))] {
        let r = h.post("/api/v1/suppressions", &det_eng, body(bad)).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    }
    let mut bad_filter = body(json!(in_days(1)));
    bad_filter["filter"] = json!("source.ip:(");
    let r = h.post("/api/v1/suppressions", &det_eng, bad_filter).await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    assert_eq!(r.json["errors"][0]["field"], "filter");
    c.check("createSuppression", &r);
    let r = h
        .post("/api/v1/suppressions", &det_eng, body(json!(in_days(7))))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createSuppression", &r);
    let id = r.json["id"].as_str().unwrap().to_owned();
    let p = format!("/api/v1/suppressions/{id}");
    let r = h.get(&p, &ann).await;
    c.check("getSuppression", &r);
    let mut spec = r.json["spec"].clone();
    spec["enabled"] = json!(false);
    let r = h
        .call_with(
            Method::PUT,
            &p,
            Some(&det_eng),
            Some(spec),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceSuppression", &r);
    let r = h.get("/api/v1/suppressions?q=kind:suppress", &ann).await;
    c.check("listSuppressions", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .call_with(
            Method::DELETE,
            &p,
            Some(&det_eng),
            None,
            &[("if-match", &h.get(&p, &ann).await.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("deleteSuppression", &r);
}

fn verify(secret: &str, headers: &[(String, String)], body: &str) -> bool {
    let get = |k: &str| {
        headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    let ts = get("RSH-Timestamp");
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}.{body}").as_bytes());
    get("RSH-Signature") == format!("v1={}", hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn webhooks_are_signed() {
    let d = det().await;
    let h = &d.h;
    let c = h.contract();
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let hook = json!({"name": "soar", "url": "https://soar.example/hooks/rsh", "events": ["alert.updated"], "min_severity": "high"});
    assert_eq!(
        h.post("/api/v1/webhooks", &ann, hook.clone()).await.status,
        StatusCode::FORBIDDEN
    );
    let mut plain = hook.clone();
    plain["url"] = json!("http://soar.example/hooks");
    let r = h.post("/api/v1/webhooks", &ada, plain).await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "https only: {}",
        r.text()
    );
    let r = h.post("/api/v1/webhooks", &ada, hook).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createWebhook", &r);
    let id = r.json["id"].as_str().unwrap().to_owned();
    let secret = r.json["secret"].as_str().unwrap().to_owned();
    // The secret is shown once.
    let r = h.get(&format!("/api/v1/webhooks/{id}"), &ada).await;
    c.check("getWebhook", &r);
    assert!(!r.text().contains(&secret));
    let r = h.get("/api/v1/webhooks", &ada).await;
    c.check("listWebhooks", &r);
    assert!(!r.text().contains(&secret));
    // A test delivery, signed with the secret.
    let r = h
        .post(&format!("/api/v1/webhooks/{id}/test"), &ada, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("testWebhook", &r);
    let q = d.sender.queued.lock().clone();
    assert_eq!(q.len(), 1);
    assert!(verify(&secret, &q[0].headers, &q[0].body));
    assert!(!verify("wrong", &q[0].headers, &q[0].body));
    // Alert changes are delivered to subscribed hooks above their threshold.
    let low = raise(h, "noise", Severity::Low, "198.51.100.1").await;
    let high = raise(h, "exploit", Severity::High, "198.51.100.2").await;
    for a in [&low, &high] {
        let r = with_etag(h, &format!("/api/v1/alerts/{a}/ack"), &ann, json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }
    let q = d.sender.queued.lock().clone();
    assert_eq!(q.len(), 2, "only the high alert is delivered");
    assert!(q[1].body.contains(&high) && verify(&secret, &q[1].headers, &q[1].body));
    assert!(
        q[1].headers
            .iter()
            .any(|(k, v)| k == "RSH-Event" && v == "alert.updated")
    );
    // Rotation: the old secret no longer verifies new deliveries.
    let etag = h.get(&format!("/api/v1/webhooks/{id}"), &ada).await.etag();
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/webhooks/{id}/rotate-secret"),
            Some(&ada),
            Some(json!({})),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("rotateWebhookSecret", &r);
    let new_secret = r.json["secret"].as_str().unwrap().to_owned();
    h.post(&format!("/api/v1/webhooks/{id}/test"), &ada, json!({}))
        .await;
    let last = d.sender.queued.lock().last().cloned().unwrap();
    assert!(
        verify(&new_secret, &last.headers, &last.body)
            && !verify(&secret, &last.headers, &last.body)
    );
    // Replace and delete with the entity tag.
    let cur = h.get(&format!("/api/v1/webhooks/{id}"), &ada).await;
    let r = h
        .call_with(
            Method::PUT,
            &format!("/api/v1/webhooks/{id}"),
            Some(&ada),
            Some(json!({"name": "soar", "url": "https://soar.example/v2", "events": ["alert.raised"], "enabled": false})),
            &[("if-match", &cur.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceWebhook", &r);
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/webhooks/{id}"),
            Some(&ada),
            None,
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("deleteWebhook", &r);
    // The contract describes the deliveries.
    let doc = h.app.state().contract();
    for e in [
        "alert.raised",
        "alert.updated",
        "honeytoken.tripped",
        "artifact.captured",
        "fidelity.event",
    ] {
        assert!(doc["webhooks"][e].is_object(), "{e}");
    }
}
