//! Authentication: OIDC access tokens (issuer keys fetched from an identity provider on port
//! 0), API keys and node credentials.

mod common;

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Harness, eddsa_key, es256_key, mint, now_secs, rsa_key};
use http::{Method, StatusCode};
use serde_json::{Value, json};

async fn whoami(h: &Harness, token: &str) -> common::Resp {
    let r = h.get("/api/v1/auth/whoami", token).await;
    h.contract().check("whoAmI", &r);
    r
}

#[tokio::test]
async fn valid_token_maps_groups_to_roles() {
    let h = Harness::new().await;
    let r = whoami(&h, &h.token("alice", &["analyst", "intel"])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["id"], "user:alice");
    assert_eq!(r.json["kind"], "user");
    assert_eq!(r.json["roles"], json!(["analyst", "intel"]));
    let perms: Vec<&str> = r.json["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["permission"].as_str().unwrap())
        .collect();
    assert!(perms.contains(&"killswitch.trigger"));
    assert!(!perms.contains(&"admin.manage"));
    // Unknown groups give no role: authenticated, allowed nothing.
    let mut c = h.claims("bob", &[]);
    c["groups"] = json!(["somebody-else", "rsh-root"]);
    let t = mint(&h.key, &c);
    let r = whoami(&h, &t).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["roles"], json!([]));
    let r = h.get("/api/v1/decoys", &t).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "forbidden");
}

async fn refused(h: &Harness, token: &str, code: &str) {
    let r = whoami(h, token).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert_eq!(r.code(), code, "{}", r.text());
    let www = r.headers.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(www.starts_with("Bearer"), "{www}");
    // Never echo token material or internal reasons.
    assert!(!r.text().contains(token));
}

#[tokio::test]
async fn claim_checks() {
    let h = Harness::new().await;
    let now = now_secs(&h.env);
    let base = h.claims("alice", &["viewer"]);
    let with = |k: &str, v: Value| {
        let mut c = base.clone();
        c[k] = v;
        mint(&h.key, &c)
    };
    refused(
        &h,
        &with("iss", json!("https://evil.example/dex")),
        "invalid_token",
    )
    .await;
    refused(&h, &with("aud", json!("someone-else")), "invalid_token").await;
    refused(&h, &with("aud", json!(["a", "b"])), "invalid_token").await;
    refused(&h, &with("exp", json!(now - 3600)), "token_expired").await;
    refused(&h, &with("nbf", json!(now + 3600)), "invalid_token").await;
    refused(&h, &with("iat", json!(now + 3600)), "invalid_token").await;
    refused(&h, &with("sub", json!("")), "invalid_token").await;
    let mut no_exp = base.clone();
    no_exp.as_object_mut().unwrap().remove("exp");
    refused(&h, &mint(&h.key, &no_exp), "invalid_token").await;
    // Audience as an array containing ours is accepted; skew of 60 s tolerated.
    let r = whoami(&h, &with("aud", json!(["other", "rsh-api"]))).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = whoami(&h, &with("exp", json!(now - 30))).await;
    assert_eq!(r.status, StatusCode::OK);
    // Expiry by the passing of time.
    let t = h.token("alice", &["viewer"]);
    h.env.advance(Duration::from_secs(3600 + 61));
    refused(&h, &t, "token_expired").await;
}

#[tokio::test]
async fn signature_checks() {
    let h = Harness::new().await;
    let t = h.token("alice", &["admin"]);
    let parts: Vec<&str> = t.split('.').collect();
    // Tampered payload, signature kept.
    let mut claims = h.claims("alice", &["admin"]);
    claims["sub"] = json!("mallory");
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        parts[2]
    );
    refused(&h, &forged, "invalid_token").await;
    // Tampered signature.
    let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    sig[0] ^= 1;
    refused(
        &h,
        &format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(sig)),
        "invalid_token",
    )
    .await;
    // `alg: none`, and HS256 with the public key as secret.
    for alg in ["none", "HS256"] {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": "k1"}).to_string());
        refused(&h, &format!("{header}.{}.", parts[1]), "invalid_token").await;
        refused(
            &h,
            &format!("{header}.{}.{}", parts[1], parts[2]),
            "invalid_token",
        )
        .await;
    }
    // Signed by a key the provider does not publish, under a known kid.
    let other = rsa_key(1, "k1");
    refused(
        &h,
        &mint(&other, &h.claims("alice", &["admin"])),
        "invalid_token",
    )
    .await;
    // Garbage.
    for bad in ["x", "a.b.c", "....", &"a".repeat(20_000)] {
        let r = whoami(&h, bad).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{bad:.20}");
    }
    // Other schemes and duplicate headers.
    let r = h
        .call_with(
            Method::GET,
            "/api/v1/auth/whoami",
            None,
            None,
            &[("authorization", "Basic YTpi")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let bearer = format!("Bearer {t}");
    let r = h
        .call_with(
            Method::GET,
            "/api/v1/auth/whoami",
            None,
            None,
            &[("authorization", &bearer), ("authorization", &bearer)],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ec_and_edwards_keys() {
    let h = Harness::new().await;
    let es = es256_key("ec1");
    let ed = eddsa_key("ed1");
    h.idp.publish(&[&h.key, &es, &ed]);
    for k in [&es, &ed] {
        let r = whoami(&h, &mint(k, &h.claims("carol", &["viewer"]))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }
}

#[tokio::test]
async fn unknown_kid_and_rotation() {
    let h = Harness::new().await;
    assert_eq!(
        whoami(&h, &h.token("alice", &["viewer"])).await.status,
        StatusCode::OK
    );
    let fetches = *h.idp.fetches.lock();
    // A flood of unknown key ids triggers at most one fetch per refresh interval.
    let stranger = rsa_key(1, "k2");
    for _ in 0..20 {
        refused(
            &h,
            &mint(&stranger, &h.claims("alice", &["viewer"])),
            "invalid_token",
        )
        .await;
    }
    assert!(*h.idp.fetches.lock() <= fetches + 1);
    // The provider rotates to k2 and drops k1.
    h.idp.publish(&[&stranger]);
    h.env.advance(Duration::from_secs(31));
    let r = whoami(&h, &mint(&stranger, &h.claims("alice", &["viewer"]))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    refused(&h, &h.token("alice", &["viewer"]), "invalid_token").await;
}

#[tokio::test]
async fn readiness_follows_the_key_set() {
    // An identity provider that does not answer: not ready, and tokens cannot be checked.
    let dead = Harness::build(rsh_api::ApiConfig::default(), |b| {
        let env: std::sync::Arc<dyn rsh_base::Env> =
            std::sync::Arc::new(rsh_base::TestEnv::new(common::START, 3));
        let oidc = rsh_api::auth::oidc::OidcVerifier::new(
            rsh_api::auth::oidc::OidcConfig::new("http://127.0.0.1:1/dex", common::AUDIENCE),
            std::sync::Arc::new(
                rsh_api::auth::fetch::ReqwestFetcher::new(Duration::from_secs(2)).unwrap(),
            ),
            env,
        );
        b.with_oidc(std::sync::Arc::new(oidc))
    })
    .await;
    let r = dead.call(Method::GET, "/readyz", None, None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    dead.contract().check("getReadiness", &r);
    let r = whoami(&dead, &dead.token("a", &["viewer"])).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    // A provider that answers: ready.
    let h = Harness::new().await;
    let r = h.call(Method::GET, "/readyz", None, None).await;
    h.contract().check("getReadiness", &r);
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.call(Method::GET, "/healthz", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = h.call(Method::GET, "/api/v1/auth/config", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["issuer"], h.idp.issuer);
    assert!(r.text().contains("rsh-console"));
    h.contract().check("getAuthConfig", &r);
}

#[tokio::test]
async fn api_key_lifecycle() {
    let h = Harness::new().await;
    let admin = h.token("ada", &["admin"]);
    let c = h.contract();
    // Created by a person, shown once.
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "soar", "roles": ["viewer"], "description": "lookups"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createApiKey", &r);
    let token = r.json["token"].as_str().unwrap().to_owned();
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert!(token.starts_with("rshk_"));
    assert_eq!(r.json["owner"], "user:ada");
    // The secret is never served again.
    let r = h.get(&format!("/api/v1/admin/api-keys/{id}"), &admin).await;
    c.check("getApiKey", &r);
    assert!(!r.text().contains(&token[token.len() - 43..]));
    assert!(r.json.get("token").is_none() && r.json.get("secret_sha256").is_none());
    let r = h.get("/api/v1/admin/api-keys", &admin).await;
    c.check("listApiKeys", &r);
    assert!(!r.text().contains("secret"));
    // Usable, scoped to its roles, tracked.
    let r = whoami(&h, &token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["kind"], "api_key");
    assert_eq!(r.json["roles"], json!(["viewer"]));
    assert_eq!(h.get("/api/v1/decoys", &token).await.status, StatusCode::OK);
    assert_eq!(
        h.get("/api/v1/admin/api-keys", &token).await.status,
        StatusCode::FORBIDDEN
    );
    let r = h.get(&format!("/api/v1/admin/api-keys/{id}"), &admin).await;
    assert!(r.json["last_used_at"].is_string(), "{}", r.text());
    // A wrong secret for a real key id is refused.
    let mut wrong = token.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == 'A' { 'B' } else { 'A' });
    refused(&h, &wrong, "invalid_token").await;
    // Keys cannot mint keys, even admin keys.
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "ops", "roles": ["admin"]}),
        )
        .await;
    let admin_key = r.json["token"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin_key,
            json!({"name": "x", "roles": ["viewer"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "human_required");
    c.check("createApiKey", &r);
    // Expiry is mandatory and bounded.
    let far = rsh_core::Timestamp::from_unix_seconds(now_secs(&h.env) + 400 * 86_400).unwrap();
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "x", "roles": ["viewer"], "expires_at": far}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("createApiKey", &r);
    // Revocation needs the current entity tag, and takes effect at once.
    let r = h
        .call(
            Method::DELETE,
            &format!("/api/v1/admin/api-keys/{id}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    c.check("revokeApiKey", &r);
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/admin/api-keys/{id}"),
            Some(&admin),
            None,
            &[("if-match", "\"stale\"")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let etag = h
        .get(&format!("/api/v1/admin/api-keys/{id}"), &admin)
        .await
        .etag();
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/admin/api-keys/{id}"),
            Some(&admin),
            None,
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("revokeApiKey", &r);
    refused(&h, &token, "invalid_token").await;
    let r = h.get(&format!("/api/v1/admin/api-keys/{id}"), &admin).await;
    assert_eq!(r.json["state"], "revoked");
    // Expired keys are refused as expired.
    let soon = rsh_core::Timestamp::from_unix_seconds(now_secs(&h.env) + 3600).unwrap();
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "short", "roles": ["viewer"], "expires_at": soon}),
        )
        .await;
    let short = r.json["token"].as_str().unwrap().to_owned();
    assert_eq!(whoami(&h, &short).await.status, StatusCode::OK);
    h.env.advance(Duration::from_secs(3601));
    refused(&h, &short, "token_expired").await;
    // Every step was audited, with the actor.
    let actions: Vec<String> = h.audit.records().iter().map(|r| r.action.clone()).collect();
    assert!(actions.iter().filter(|a| *a == "createApiKey").count() >= 3);
    assert!(actions.iter().any(|a| a == "revokeApiKey"));
}

#[tokio::test]
async fn api_keys_cannot_use_named_grants_or_approve() {
    let h = Harness::new().await;
    let admin = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "intel-bot", "roles": ["intel"]}),
        )
        .await;
    let key = r.json["token"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/credentials/attempts/cra_01kc2v4m5d8y7q3w9e6r2t1y0u/reveal",
            &key,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "grant_required");
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &admin,
            json!({"name": "dep-bot", "roles": ["deception"]}),
        )
        .await;
    let key = r.json["token"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/approvals",
            &key,
            json!({"kind": "decoy.exposure", "object_id": "dcy_01kc2v4m5d8y7q3w9e6r2t1y0u", "change": {}, "reason": "test"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.code(), "human_required");
}

#[tokio::test]
async fn node_credentials_reach_node_routes_only() {
    let h = Harness::new().await;
    let eng = h.token("dee", &["deception"]);
    let r = h
        .post(
            "/api/v1/farm-nodes",
            &eng,
            json!({"name": "farm-a", "region": "eu-west", "max_sessions": 4, "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .post(
            "/api/v1/farm-nodes/farm-a/credentials",
            &eng,
            json!({"ttl_days": 30}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("issueFarmNodeCredential", &r);
    let node = r.json["token"].as_str().unwrap().to_owned();
    let cred_id = r.json["id"].as_str().unwrap().to_owned();
    assert!(node.starts_with("rshn_"));
    // Users cannot pull; nodes cannot use user routes.
    let r = h.get("/api/v1/nodes/kill-switches", &eng).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.get("/api/v1/decoys", &node).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.get("/api/v1/auth/whoami", &node).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Authorised: nothing is published yet, so 404 (the fleet tests cover a real pull).
    let r = h.get("/api/v1/nodes/kill-switches", &node).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    h.contract().check("pullKillSwitches", &r);
    // Revoked: refused.
    let r = h.get("/api/v1/node-credentials", &eng).await;
    let etag = r.json["items"][0]["etag"].as_str().unwrap().to_owned();
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/node-credentials/{cred_id}"),
            Some(&eng),
            None,
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let r = h.get("/api/v1/nodes/kill-switches", &node).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn no_password_login() {
    let h = Harness::new().await;
    for path in ["/api/v1/auth/login", "/api/v1/auth/token", "/api/v1/login"] {
        let r = h
            .call(
                Method::POST,
                path,
                None,
                Some(json!({"username": "ada", "password": "x"})),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}
