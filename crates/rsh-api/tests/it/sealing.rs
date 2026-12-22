//! Stored secrets across restarts: a second application on the same stores and key file reads
//! what the first one wrote, a rotated key file opens the old values until they are re-sealed,
//! and a key file without the key says which one is missing. "Restart" here is a new
//! application over the same storage adapters (`rsh-store`'s in-memory doubles).

use super::common;

use std::sync::Arc;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use rsh_api::audit::AuditOutcome;
use rsh_api::backend::StoreBackend;
use rsh_api::modules::honeytokens::model::StoredHoneytoken;
use rsh_api::secrets::KeyFileSecretBox;
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::ports::SecretBox;
use serde_json::{Value, json};

const FIRST: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SECOND: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f";
const INTEGRATION_SECRET: &str = "hec-3b9d-SECRET-77aa";

fn keys(lines: &[(&str, &str)]) -> Arc<dyn SecretBox> {
    let text: String = lines.iter().map(|(id, k)| format!("{id} {k}\n")).collect();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 11));
    Arc::new(KeyFileSecretBox::parse(&text, env).unwrap())
}

/// An application on `backend` with `sbox`: what a (re)start of the server builds.
async fn start(backend: &Arc<StoreBackend>, sbox: Arc<dyn SecretBox>) -> Harness {
    Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn SecretBox>(sbox)
    })
    .await
}

struct Stored {
    token: String,
    value: String,
    hook: String,
}

async fn reveal(h: &Harness, token: &str) -> common::Resp {
    let dan = h.token("dan", &["deception"]);
    let r = h
        .post(
            &format!("/api/v1/honeytokens/{token}/reveal"),
            &dan,
            json!({"reason": "Re-planting on the file server"}),
        )
        .await;
    h.contract().check("revealHoneytokenValue", &r);
    r
}

async fn ping(h: &Harness, hook: &str) -> common::Resp {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/webhooks/{hook}/test"),
            Some(&ada),
            None,
        )
        .await;
    h.contract().check("testWebhook", &r);
    r
}

async fn reseal(h: &Harness) -> Value {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .call(
            Method::POST,
            "/api/v1/admin/secrets/reseal",
            Some(&ada),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("resealSecrets", &r);
    assert!(!r.text().contains(INTEGRATION_SECRET));
    r.json
}

/// One stored secret of each kind.
async fn fill(h: &Harness) -> Stored {
    let dan = h.token("dan", &["deception"]);
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/honeytokens",
            &dan,
            json!({"name": "key in the wiki", "kind": "api_key"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let token = r.json["token"]["id"]
        .as_str()
        .or_else(|| r.json["id"].as_str())
        .unwrap()
        .to_owned();
    let value = r.json["value"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/webhooks",
            &ada,
            json!({"name": "soc", "url": "https://hooks.example.org/rsh", "events": ["alert.raised"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let hook = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/admin/integrations",
            &ada,
            json!({"name": "SIEM", "kind": "siem", "endpoint": "https://siem.example.org/in",
                   "secrets": {"hec_token": INTEGRATION_SECRET}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    Stored { token, value, hook }
}

#[tokio::test]
async fn stored_secrets_survive_a_restart_a_rotation_and_a_reseal() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 7));
    let backend = Arc::new(StoreBackend::memory(env));

    let first = start(&backend, keys(&[("2026-01", FIRST)])).await;
    let stored = fill(&first).await;
    drop(first);

    // Restart: the same file opens what the first process sealed.
    let again = start(&backend, keys(&[("2026-01", FIRST)])).await;
    let r = reveal(&again, &stored.token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["value"], stored.value.as_str());
    assert_eq!(
        ping(&again, &stored.hook).await.status,
        StatusCode::ACCEPTED
    );
    drop(again);

    // A file without the key names the one it needs, and reveals nothing.
    let other = start(&backend, keys(&[("2027-01", SECOND)])).await;
    for r in [
        reveal(&other, &stored.token).await,
        ping(&other, &stored.hook).await,
    ] {
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
        assert!(r.text().contains("`2026-01`"), "{}", r.text());
        assert!(!r.text().contains(&stored.value), "{}", r.text());
    }
    let report = reseal(&other).await;
    assert_eq!(report["unreadable_count"], 3, "{report}");
    assert_eq!(report["resealed"], 0, "{report}");
    drop(other);

    // Rotation: the new key first, the old one kept, then everything sealed again.
    let both = start(&backend, keys(&[("2027-01", SECOND), ("2026-01", FIRST)])).await;
    assert_eq!(
        reveal(&both, &stored.token).await.json["value"],
        stored.value.as_str()
    );
    let ann = both.token("ann", &["analyst"]);
    let refused = both
        .call(
            Method::POST,
            "/api/v1/admin/secrets/reseal",
            Some(&ann),
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    both.contract().check("resealSecrets", &refused);
    assert!(both.audit.records().iter().any(|a| {
        a.action == "resealSecrets" && a.outcome == AuditOutcome::Denied && a.actor.id == "user:ann"
    }));
    let report = reseal(&both).await;
    assert_eq!(report["sealing_key_id"], "2027-01", "{report}");
    assert_eq!(report["resealed"], 3, "{report}");
    assert_eq!(report["unreadable_count"], 0, "{report}");
    let report = reseal(&both).await;
    assert_eq!(report["current"], 3, "{report}");
    assert_eq!(report["resealed"], 0, "{report}");
    let audit = serde_json::to_string(&both.audit.records()).unwrap();
    assert!(audit.contains("admin.secrets.reseal"));
    assert!(!audit.contains(INTEGRATION_SECRET) && !audit.contains(&stored.value));
    drop(both);

    // The old key can now leave the file.
    let new_only = start(&backend, keys(&[("2027-01", SECOND)])).await;
    assert_eq!(
        reveal(&new_only, &stored.token).await.json["value"],
        stored.value.as_str()
    );
    assert_eq!(
        ping(&new_only, &stored.hook).await.status,
        StatusCode::ACCEPTED
    );
}

/// A sealed token value copied into another token's record does not open there.
#[tokio::test]
async fn a_sealed_token_value_opens_only_in_its_own_token() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 7));
    let backend = Arc::new(StoreBackend::memory(env));
    let h = start(&backend, keys(&[("2026-01", FIRST)])).await;
    let first = fill(&h).await;
    let dan = h.token("dan", &["deception"]);
    let r = h
        .post(
            "/api/v1/honeytokens",
            &dan,
            json!({"name": "key in the backup script", "kind": "api_key"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let other = r.json["token"]["id"]
        .as_str()
        .or_else(|| r.json["id"].as_str())
        .unwrap()
        .to_owned();

    let repo = h.app.port::<dyn Repository<StoredHoneytoken>>().unwrap();
    let from = repo.get(&first.token).await.unwrap().unwrap();
    let to = repo.get(&other).await.unwrap().unwrap();
    let mut moved = to.value.clone();
    moved.sealed_value = from.value.sealed_value.clone();
    repo.update(&other, to.revision, moved).await.unwrap();

    let r = reveal(&h, &other).await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.text());
    assert!(!r.text().contains(&first.value), "{}", r.text());
}
