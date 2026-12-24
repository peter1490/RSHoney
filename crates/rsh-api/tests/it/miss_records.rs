//! Miss records: what can be replayed and why not, the grant a kept credential asks for, and
//! the removal of records older than events are kept.

use super::common;

use std::sync::Arc;

use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::ids::MissId;
use rsh_api::inventory::StandInPolicy;
use rsh_api::modules::admin::settings::{MemoryRetentionApplier, RetentionApplier};
use rsh_api::modules::profiles::lab::purge_misses;
use rsh_api::modules::profiles::model::Miss;
use rsh_api::modules::profiles::ports::{FidelityLab, MemoryLab};
use rsh_api::store::Repository;
use rsh_base::TestEnv;
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn miss(last_seen: &str, status: &str, request: Value) -> Value {
    json!({
        "profile": "example-portal@1.0.0", "reason": "no_route", "basis": "degraded",
        "first_seen": "2024-01-01T00:00:00Z", "last_seen": last_seen, "count": 3,
        "request": request, "status": status,
    })
}

fn request(excerpt: &str, sha: bool, extra: Value) -> Value {
    let mut r = json!({"protocol": "http", "method": "GET", "target": "/a", "excerpt": excerpt});
    if sha {
        r["request_sha256"] = json!(SHA);
    }
    if let (Some(r), Some(extra)) = (r.as_object_mut(), extra.as_object()) {
        r.extend(extra.clone());
    }
    r
}

/// Stores `misses` and returns their identifiers.
async fn seed(h: &Harness, misses: Vec<Value>) -> Vec<String> {
    let ids = TestEnv::new(common::START, 77);
    let repo = h.app.port::<dyn Repository<Miss>>().unwrap();
    let mut out = Vec::new();
    for mut m in misses {
        let id = MissId::generate(&ids).to_string();
        m["id"] = json!(id);
        repo.insert(&id, serde_json::from_value::<Miss>(m).unwrap())
            .await
            .unwrap();
        out.push(id);
    }
    out
}

async fn harness() -> Harness {
    let lab = Arc::new(MemoryLab::default());
    Harness::build(relaxed(), move |b| b.with_port::<dyn FidelityLab>(lab)).await
}

async fn replay(h: &Harness, id: &str, token: &str) -> common::Resp {
    let r = h
        .post(&format!("/api/v1/misses/{id}/replay"), token, json!({}))
        .await;
    h.contract().check("replayMiss", &r);
    r
}

#[tokio::test]
async fn a_miss_says_why_it_cannot_be_replayed() {
    let h = harness().await;
    let now = "2025-12-31T00:00:00Z";
    let cases = [
        (
            request("GET /a HTTP/2", false, json!({})),
            "rebuilt",
            "rebuilt",
        ),
        (
            request("GET /a HTTP/1.1", false, json!({"form": "rebuilt"})),
            "rebuilt",
            "rebuilt",
        ),
        (
            request(
                "GET /a HTTP/1.1",
                false,
                json!({"truncated": true, "form": "exact"}),
            ),
            "cut",
            "is cut",
        ),
        (
            request("GET /a HTTP/1.1", false, json!({})),
            "not_kept",
            "was not kept",
        ),
    ];
    let ids = seed(
        &h,
        cases
            .iter()
            .map(|(request, _, _)| miss(now, "open", request.clone()))
            .collect(),
    )
    .await;
    let dee = h.token("dee", &["deception"]);
    for (id, (_, reason, detail)) in ids.iter().zip(&cases) {
        let r = h.get(&format!("/api/v1/misses?q=id:{id}"), &dee).await;
        h.contract().check("listMisses", &r);
        assert_eq!(
            r.json["items"][0]["not_replayable"],
            *reason,
            "{}",
            r.text()
        );
        let r = replay(&h, id, &dee).await;
        assert_eq!(r.code(), "policy_violation", "{}", r.text());
        assert!(r.text().contains(detail), "{}", r.text());
    }
    // One that can be replayed says nothing.
    let ok = seed_one(&h, request("GET /a HTTP/1.1", true, json!({}))).await;
    let r = h.get(&format!("/api/v1/misses?q=id:{ok}"), &dee).await;
    assert!(
        r.json["items"][0].get("not_replayable").is_none(),
        "{}",
        r.text()
    );
    assert_eq!(replay(&h, &ok, &dee).await.status, StatusCode::ACCEPTED);
}

async fn seed_one(h: &Harness, request: Value) -> String {
    let ids = TestEnv::new(common::START, 8_888);
    let id = MissId::generate(&ids).to_string();
    let mut m = miss("2025-12-31T00:00:00Z", "open", request);
    m["id"] = json!(id);
    h.app
        .port::<dyn Repository<Miss>>()
        .unwrap()
        .insert(&id, serde_json::from_value::<Miss>(m).unwrap())
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn a_kept_credential_needs_the_credential_grant_to_be_replayed() {
    let h = harness().await;
    let id = seed_one(
        &h,
        request(
            "POST /login HTTP/1.1",
            true,
            json!({"access": "credential"}),
        ),
    )
    .await;
    let dee = h.token("dee", &["deception"]);
    let ada = h.token("ada", &["admin"]);
    for who in [&dee, &ada] {
        let r = replay(&h, &id, who).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    }
    let r = replay(&h, &id, &ada).await;
    assert_eq!(r.code(), "grant_required", "{}", r.text());
    assert!(r.text().contains("credential"), "{}", r.text());

    // Nobody grants themselves: another administrator does.
    let bob = h.token("bob", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/grants",
            &bob,
            json!({"principal": "user:ada", "permission": "credentials.cleartext",
                   "reason": "INC-9: a lab replay of a login request", "expires_at": "2026-01-01T06:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = replay(&h, &id, &ada).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let reveal = h
        .audit
        .records()
        .into_iter()
        .find(|a| a.action == "revealCredentialSecret")
        .expect("the reveal is recorded");
    assert_eq!(reveal.actor.id, "user:ada");
    let detail = reveal.detail.expect("detail");
    assert_eq!(detail["replay"], true);
    assert_eq!(detail["request_sha256"], SHA);
}

#[tokio::test]
async fn old_misses_go_when_this_server_applies_retention() {
    let old = "2024-12-01T00:00:00Z";
    let recent = "2025-06-01T00:00:00Z";
    let request = || request("GET /a HTTP/1.1", false, json!({}));
    let records = || {
        vec![
            miss(old, "open", request()),
            miss(recent, "open", request()),
            miss(old, "replaying", request()),
            miss(old, "closed", request()),
        ]
    };

    // A deployment that applies no retention (the stand-in may not answer) removes nothing.
    let h = Harness::build(relaxed(), |b| b.with_stand_ins(StandInPolicy::Development)).await;
    seed(&h, records()).await;
    assert_eq!(purge_misses(h.app.state()).await.unwrap(), 0);

    let applier: Arc<dyn RetentionApplier> = Arc::new(MemoryRetentionApplier::default());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn RetentionApplier>(applier)
    })
    .await;
    let ids = seed(&h, records()).await;
    // Events are kept 365 days unless set otherwise: the old open and closed records go.
    assert_eq!(purge_misses(h.app.state()).await.unwrap(), 2);
    let repo = h.app.port::<dyn Repository<Miss>>().unwrap();
    for (i, kept) in [false, true, true, false].into_iter().enumerate() {
        assert_eq!(repo.get(&ids[i]).await.unwrap().is_some(), kept, "{i}");
    }
    let record = h
        .audit
        .records()
        .into_iter()
        .find(|a| a.action == "profiles.miss.purge")
        .expect("the purge is recorded");
    assert_eq!(record.detail.expect("detail")["records"], 2);
    // Nothing left to do, nothing recorded.
    assert_eq!(purge_misses(h.app.state()).await.unwrap(), 0);
}
