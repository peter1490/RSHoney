//! Honeytokens module: creation (value shown once), audited reveal, edits under If-Match,
//! lists, trips and the token graph, the link to honey credentials, and arbitrary input.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Resp, START, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::ids::TokenTripId;
use rsh_api::modules::credentials::honey::{HoneyCredentialStore, MemoryHoneyCredentials};
use rsh_api::modules::honeytokens::keyring::KeyringMinter;
use rsh_api::modules::honeytokens::{
    MemoryTripStore, ObservedOn, TokenMinter, TokenTrip, TripMethod, TripSource, TripStore,
};
use rsh_base::Env;
use rsh_core::event::HoneytokenKind;
use rsh_core::{HoneytokenId, Timestamp};
use rsh_store::state::Entity as _;
use rsh_store::state::ListQuery as StateQuery;
use serde_json::{Value, json};

struct Fx {
    h: Harness,
    trips: Arc<MemoryTripStore>,
}

async fn setup() -> Fx {
    let trips = Arc::new(MemoryTripStore::new(10_000));
    let honey: Arc<dyn HoneyCredentialStore> = Arc::new(MemoryHoneyCredentials::new(1000));
    let t = trips.clone();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn TripStore>(t)
            .with_port::<dyn HoneyCredentialStore>(honey)
    })
    .await;
    Fx { h, trips }
}

fn enc(q: &str) -> String {
    q.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn create(h: &Harness, token: &str, body: Value) -> Resp {
    h.post("/api/v1/honeytokens", token, body).await
}

async fn patch(h: &Harness, path: &str, token: &str, etag: Option<&str>, body: Value) -> Resp {
    let headers: Vec<(&str, &str)> = etag.map(|e| vec![("if-match", e)]).unwrap_or_default();
    h.call_with(Method::PATCH, path, Some(token), Some(body), &headers)
        .await
}

fn trip(
    token: HoneytokenId,
    kind: HoneytokenKind,
    secs: i64,
    system: &str,
    env: &dyn Env,
) -> TokenTrip {
    TokenTrip {
        id: TokenTripId::generate(env),
        token_id: token,
        kind,
        at: Timestamp::from_unix_seconds(START as i64 + secs).unwrap(),
        observed_on: ObservedOn::Production,
        observed_system: system.into(),
        trip_source: TripSource::Siem,
        method: TripMethod::SiemMatch,
        key_standing: None,
        placement_id: None,
        session_id: None,
        decoy_id: None,
        source_ip: Some("203.0.113.9".parse().unwrap()),
        transformations: vec![],
        context: None,
        field: None,
        alert_id: None,
    }
}

#[tokio::test]
async fn the_value_is_shown_once_then_only_through_an_audited_reveal() {
    let Fx { h, trips } = setup().await;
    let c = h.contract();
    let dan = h.token("dan", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    let ann = h.token("ann", &["analyst"]);

    // Refused roles.
    for t in [&vic, &ann] {
        let r = create(&h, t, json!({"name": "x", "kind": "api_key"})).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        c.check("createHoneytoken", &r);
    }

    let r = create(
        &h,
        &dan,
        json!({"name": "Backup operator on the file server", "kind": "credential", "campaign": "store-2026",
               "tags": ["internal"], "placements": [{"location": "\\\\files\\it\\backup.txt"}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createHoneytoken", &r);
    let value = r.json["value"].as_str().unwrap().to_owned();
    let id: HoneytokenId = r.json["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(r.etag(), r.json["etag"].as_str().unwrap());
    assert_eq!(r.json["placements"].as_array().unwrap().len(), 1);
    let rec = h
        .audit
        .records()
        .into_iter()
        .rfind(|r| r.action == "createHoneytoken")
        .unwrap();
    assert_eq!(rec.actor.id, "user:dan");

    trips
        .insert(trip(
            id,
            HoneytokenKind::Credential,
            120,
            "vpn-gw-1",
            h.env.as_ref(),
        ))
        .unwrap();

    // Nowhere else: list, detail, graph, trips, honey credentials, the audit log.
    let reads = [
        ("listHoneytokens", "/api/v1/honeytokens".to_owned()),
        ("getHoneytoken", format!("/api/v1/honeytokens/{id}")),
        (
            "getHoneytokenGraph",
            format!("/api/v1/honeytokens/{id}/graph"),
        ),
        ("listTokenTrips", "/api/v1/honeytokens/trips".to_owned()),
        (
            "listHoneyCredentials",
            "/api/v1/credentials/honey".to_owned(),
        ),
    ];
    for (op, path) in &reads {
        let r = h.get(path, &vic).await;
        assert_eq!(r.status, StatusCode::OK, "{op}: {}", r.text());
        c.check(op, &r);
        assert!(!r.text().contains(&value), "{op} carries the value");
    }
    for rec in h.audit.records() {
        assert!(
            !serde_json::to_string(&rec).unwrap().contains(&value),
            "value in the audit log"
        );
    }

    // Reveal: refused roles, a reason is required, audited before the value is opened.
    let reveal = format!("/api/v1/honeytokens/{id}/reveal");
    let reason = json!({"reason": "Re-planting on the new file server"});
    for t in [&vic, &ann] {
        let r = h.post(&reveal, t, reason.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        c.check("revealHoneytokenValue", &r);
        assert!(!r.text().contains(&value));
    }
    for bad in [
        json!({}),
        json!({"reason": "x"}),
        json!({"reason": "ok reason", "extra": 1}),
    ] {
        let r = h.post(&reveal, &dan, bad).await;
        assert_eq!(r.code(), "validation_failed", "{}", r.text());
        c.check("revealHoneytokenValue", &r);
    }
    h.audit.set_failing(true);
    let r = h.post(&reveal, &dan, reason.clone()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    c.check("revealHoneytokenValue", &r);
    assert!(!r.text().contains(&value));
    h.audit.set_failing(false);
    let r = h.post(&reveal, &dan, reason).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("revealHoneytokenValue", &r);
    assert_eq!(r.json["value"], value.as_str());
    let rec = h
        .audit
        .records()
        .into_iter()
        .rfind(|r| r.action == "revealHoneytokenValue" && r.outcome.as_str() == "success")
        .unwrap();
    assert_eq!(rec.actor.id, "user:dan");
    let detail = serde_json::to_value(&rec).unwrap()["detail"].clone();
    assert_eq!(detail["reason"], "Re-planting on the new file server");

    // The credential token was handed to credential intelligence, without its secret.
    let r = h
        .get(
            &format!(
                "/api/v1/credentials/honey?q={}",
                enc(&format!("honeytoken:{id}"))
            ),
            &vic,
        )
        .await;
    c.check("listHoneyCredentials", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());
    assert_eq!(
        r.json["items"][0]["planted_at"],
        "\\\\files\\it\\backup.txt"
    );

    // Unknown and malformed identifiers.
    let r = h
        .get(
            &format!(
                "/api/v1/honeytokens/{}",
                HoneytokenId::generate(h.env.as_ref())
            ),
            &vic,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getHoneytoken", &r);
    let r = h.get("/api/v1/honeytokens/nope/graph", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("getHoneytokenGraph", &r);
}

#[tokio::test]
async fn creation_is_validated() {
    let Fx { h, .. } = setup().await;
    let c = h.contract();
    let ada = h.token("ada", &["admin"]);
    let many: Vec<Value> = (0..101)
        .map(|i| json!({"location": format!("l{i}")}))
        .collect();
    let tags: Vec<String> = (0..33).map(|i| format!("t{i}")).collect();
    for body in [
        json!({}),
        json!({"name": "", "kind": "api_key"}),
        json!({"name": "ok", "kind": "rocket"}),
        json!({"name": "ok", "kind": "api_key", "secret": "mine"}),
        json!({"name": "ok", "kind": "api_key", "descriptor": "no-such-descriptor"}),
        json!({"name": "ok", "kind": "api_key", "descriptor": "dev-url"}),
        json!({"name": "ok", "kind": "api_key", "expires_at": "2025-01-01T00:00:00Z"}),
        json!({"name": "ok", "kind": "api_key", "tags": tags}),
        json!({"name": "ok", "kind": "api_key", "placements": many}),
        json!({"name": "bad\u{7}name", "kind": "api_key"}),
    ] {
        let r = create(&h, &ada, body.clone()).await;
        assert_eq!(r.code(), "validation_failed", "{body}: {}", r.text());
        c.check("createHoneytoken", &r);
    }
    let r = h.get("/api/v1/honeytokens/descriptors", &ada).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("listTokenDescriptors", &r);
    assert_eq!(r.json.as_array().unwrap().len(), HoneytokenKind::ALL.len());
    // The admin may create (deception.manage).
    let r = create(&h, &ada, json!({"name": "Admin token", "kind": "url"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createHoneytoken", &r);
}

#[tokio::test]
async fn edits_need_the_current_entity_tag() {
    let Fx { h, .. } = setup().await;
    let c = h.contract();
    let dan = h.token("dan", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    let r = create(
        &h,
        &dan,
        json!({"name": "API key in the CI config", "kind": "api_key"}),
    )
    .await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let tag = r.etag();
    let path = format!("/api/v1/honeytokens/{id}");

    let r = patch(&h, &path, &vic, Some(&tag), json!({"name": "renamed"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("updateHoneytoken", &r);
    let r = patch(&h, &path, &dan, None, json!({"name": "renamed"})).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    c.check("updateHoneytoken", &r);
    let r = patch(&h, &path, &dan, Some(&tag), json!({})).await;
    assert_eq!(r.code(), "validation_failed");
    c.check("updateHoneytoken", &r);
    let r = patch(
        &h,
        &path,
        &dan,
        Some(&tag),
        json!({"name": "renamed", "state": "retired"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("updateHoneytoken", &r);
    assert_eq!(r.json["state"], "retired");
    assert_ne!(r.etag(), tag);
    let rec = h
        .audit
        .records()
        .into_iter()
        .rfind(|r| r.action == "updateHoneytoken")
        .unwrap();
    assert_eq!(rec.outcome.as_str(), "success");
    assert!(rec.before.is_some() && rec.after.is_some());
    // The old tag is stale now.
    let r = patch(&h, &path, &dan, Some(&tag), json!({"name": "again"})).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("updateHoneytoken", &r);
    let g = h.get(&path, &vic).await;
    c.check("getHoneytoken", &g);
    assert_eq!(g.json["name"], "renamed");
}

#[tokio::test]
async fn lists_filter_sort_and_page() {
    let Fx { h, trips } = setup().await;
    let c = h.contract();
    let dan = h.token("dan", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    let kinds = [
        "api_key",
        "url",
        "dns_name",
        "document",
        "config_secret",
        "session_cookie",
        "api_key",
    ];
    let mut ids = Vec::new();
    for (i, k) in kinds.iter().enumerate() {
        h.env.advance(Duration::from_secs(10));
        let r = create(&h, &dan, json!({"name": format!("token {i}"), "kind": k})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        ids.push(
            r.json["id"]
                .as_str()
                .unwrap()
                .parse::<HoneytokenId>()
                .unwrap(),
        );
    }
    let r = h
        .get(
            &format!("/api/v1/honeytokens?q={}", enc("kind:api_key")),
            &vic,
        )
        .await;
    c.check("listHoneytokens", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2);
    let r = h.get("/api/v1/honeytokens", &vic).await;
    assert_eq!(
        r.json["items"][0]["name"], "token 6",
        "newest first by default"
    );

    let mut names = Vec::new();
    let mut url = "/api/v1/honeytokens?limit=3&sort=name".to_owned();
    loop {
        let r = h.get(&url, &vic).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        c.check("listHoneytokens", &r);
        names.extend(
            r.json["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["name"].as_str().unwrap().to_owned()),
        );
        match r.json["next_cursor"].as_str() {
            Some(cur) => url = format!("/api/v1/honeytokens?limit=3&sort=name&cursor={cur}"),
            None => break,
        }
    }
    assert_eq!(
        names,
        (0..7).map(|i| format!("token {i}")).collect::<Vec<_>>()
    );
    for bad in ["sort=nosuch", "limit=0", "cursor=AAAA"] {
        let r = h.get(&format!("/api/v1/honeytokens?{bad}"), &vic).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        c.check("listHoneytokens", &r);
    }

    // Trips of the first token, newest first, and its graph.
    for (n, system) in ["mail-1", "vpn-1", "mail-1"].iter().enumerate() {
        trips
            .insert(trip(
                ids[0],
                HoneytokenKind::ApiKey,
                1000 + n as i64,
                system,
                h.env.as_ref(),
            ))
            .unwrap();
    }
    trips
        .insert(trip(
            ids[1],
            HoneytokenKind::Url,
            5000,
            "proxy-1",
            h.env.as_ref(),
        ))
        .unwrap();
    let r = h
        .get(
            &format!(
                "/api/v1/honeytokens/trips?q={}",
                enc(&format!("token:{}", ids[0]))
            ),
            &vic,
        )
        .await;
    c.check("listTokenTrips", &r);
    let items = r.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert!(items[0]["at"].as_str() > items[2]["at"].as_str());
    let r = h
        .get("/api/v1/honeytokens/trips?sort=at&limit=2", &vic)
        .await;
    c.check("listTokenTrips", &r);
    assert!(r.json["next_cursor"].is_string());
    let r = h
        .get(&format!("/api/v1/honeytokens/{}", ids[0]), &vic)
        .await;
    c.check("getHoneytoken", &r);
    assert_eq!(r.json["trip_count"], 3);
    let g = h
        .get(&format!("/api/v1/honeytokens/{}/graph", ids[0]), &vic)
        .await;
    assert_eq!(g.status, StatusCode::OK);
    c.check("getHoneytokenGraph", &g);
    let systems = g.json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "system")
        .count();
    assert_eq!(systems, 2);
    assert_eq!(g.json["truncated"], false);
}

/// The request examples of this module's operations match their schemas.
#[tokio::test]
async fn request_examples_match_their_schemas() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let ops = ["createHoneytoken"];
    let mut n = 0;
    for (_, item) in c.doc["paths"].as_object().unwrap() {
        for (_, op) in item.as_object().unwrap() {
            if !ops.iter().any(|o| op["operationId"] == *o) {
                continue;
            }
            let Some(m) = op["requestBody"]["content"].as_object() else {
                continue;
            };
            for (_, media) in m {
                if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                    let errs: Vec<String> = c
                        .validator(s)
                        .iter_errors(ex)
                        .map(|e| e.to_string())
                        .collect();
                    assert!(errs.is_empty(), "{}: {errs:?}", op["operationId"]);
                    n += 1;
                }
            }
        }
    }
    assert_eq!(n, 1);
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "\\PC{0,40}".prop_map(Value::String),
        Just(json!("credential")),
        Just(json!("api_key")),
        Just(json!("Re-planting the token on a decoy")),
        Just(json!("retired")),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map(
                prop_oneof![
                    Just("name".to_owned()),
                    Just("kind".to_owned()),
                    Just("reason".to_owned()),
                    Just("tags".to_owned()),
                    Just("state".to_owned()),
                    Just("placements".to_owned()),
                    Just("location".to_owned()),
                    "[a-z_]{1,12}",
                ],
                inner,
                0..5
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

#[test]
fn arbitrary_inputs_never_fail_inside_or_leak_values() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let Fx { h, .. } = rt.block_on(setup());
    let c = h.contract();
    let dan = h.token("dan", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    let created = rt.block_on(create(
        &h,
        &dan,
        json!({"name": "Probe target", "kind": "config_secret"}),
    ));
    let value = created.json["value"].as_str().unwrap().to_owned();
    let known = created.json["id"].as_str().unwrap().to_owned();
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        0usize..6,
        prop_oneof![Just(known.clone()), "tok_[0-9a-z]{26}", "\\PC{1,20}"],
        json_value(),
        "[a-z_.:\\- ]{0,30}",
        any::<bool>(),
    );
    let result = runner.run(&strategy, |(op, id, body, q, as_dan)| {
        let token = if as_dan { &dan } else { &vic };
        let id_enc = enc(&id);
        let (op_id, r) = rt.block_on(async {
            match op {
                0 => (
                    "listHoneytokens",
                    h.get(&format!("/api/v1/honeytokens?q={}", enc(&q)), token)
                        .await,
                ),
                1 => ("createHoneytoken", create(&h, token, body.clone()).await),
                2 => (
                    "getHoneytoken",
                    h.get(&format!("/api/v1/honeytokens/{id_enc}"), token).await,
                ),
                3 => (
                    "getHoneytokenGraph",
                    h.get(&format!("/api/v1/honeytokens/{id_enc}/graph"), token)
                        .await,
                ),
                4 => {
                    let path = format!("/api/v1/honeytokens/{id_enc}");
                    let r = h
                        .call_with(
                            Method::PATCH,
                            &path,
                            Some(token),
                            Some(body.clone()),
                            &[("if-match", "*")],
                        )
                        .await;
                    ("updateHoneytoken", r)
                }
                _ => (
                    "revealHoneytokenValue",
                    h.post(
                        &format!("/api/v1/honeytokens/{id_enc}/reveal"),
                        token,
                        body.clone(),
                    )
                    .await,
                ),
            }
        });
        prop_assert!(
            r.status.as_u16() < 500,
            "{op_id} {}: {}",
            r.status,
            r.text()
        );
        // `trips` and `descriptors` are other routes.
        if op == 0 || op == 1 || (id != "trips" && id != "descriptors") {
            c.check(op_id, &r);
        }
        // Only a successful, audited reveal of that token carries its value.
        if op_id == "revealHoneytokenValue" && r.status == StatusCode::OK {
            prop_assert!(
                h.audit
                    .records()
                    .iter()
                    .any(|a| a.action == op_id && a.outcome.as_str() == "success")
            );
        } else {
            prop_assert!(!r.text().contains(&value), "{op_id} leaked the value");
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

/// A draft decoy to plant on: a persona, a profile version and the decoy record.
async fn draft_decoy(h: &Harness, token: &str) -> String {
    let r = h
        .post(
            "/api/v1/personas",
            token,
            json!({"persona": "files-01",
                   "host": {"hostname": "files-01", "fqdn": "files-01.corp.example", "dns_domain": "corp.example"},
                   "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
                   "timezone": "UTC", "install_date": "2025-01-01T00:00:00Z",
                   "last_boot": "2025-12-01T00:00:00Z", "accounts": []}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let persona = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/profile-versions",
            token,
            json!({"profile": "example-files@1.0.0", "bundle_sha256": "cd".repeat(32), "channel": "development"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = rsh_core::DecoyId::generate(h.env.as_ref()).to_string();
    let r = h
        .post(
            "/api/v1/decoys",
            token,
            json!({"id": id, "persona": persona,
                   "profiles": [{"profile": "example-files@1.0.0", "surfaces": [{"port": 445, "protocol": "smb"}]}],
                   "addresses": ["198.51.100.20"], "sensor_group": "eu", "exposure": "internal",
                   "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    id
}

/// A SIEM reports what it saw in production logs: by token identifier, by value, or something
/// that is no token. Each sighting is recorded once and raises one critical alert per token,
/// system and day; neither the value nor a line is kept. On the stores the token's row names
/// the decoy it is planted on.
#[tokio::test]
async fn production_sightings_are_recorded_once_and_alerted() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let dee = h.token("dee", &["deception"]);
    let sam = h.token("sam", &["detection"]);
    let vic = h.token("vic", &["viewer"]);
    let decoy = draft_decoy(&h, &dee).await;
    let r = create(
        &h,
        &dee,
        json!({"name": "Backup key", "kind": "api_key",
               "placements": [{"location": "/etc/backup.env", "decoy_id": decoy}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let value = r.json["value"].as_str().unwrap().to_owned();
    let id = r.json["id"].as_str().unwrap().to_owned();
    h.env.advance(Duration::from_secs(600));
    let path = "/api/v1/honeytokens/trips";
    let report = json!({"reports": [
        {"token_id": id, "system": "vpn-gw-1", "at": "2026-01-01T00:01:00Z",
         "source_ip": "203.0.113.9", "field": "authorization"},
        {"value": value, "system": "mail-1", "reference": "siem-77"},
        {"value": "not one of ours", "system": "mail-1"},
    ]});
    for t in [&dee, &vic] {
        let r = h.post(path, t, report.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
        c.check("reportTokenTrips", &r);
    }
    let r = h.post(path, &sam, report.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("reportTokenTrips", &r);
    assert_eq!(r.json["recorded"], 2, "{}", r.text());
    assert_eq!(r.json["unrecognised"], 1);
    assert!(!r.text().contains(&value));
    let results = r.json["results"].as_array().unwrap().clone();
    assert_eq!(results[2]["outcome"], "unrecognised");

    // Sent again, later: the same sightings, the same alerts.
    h.env.advance(Duration::from_secs(90_000));
    let sam = h.token("sam", &["detection"]);
    let vic = h.token("vic", &["viewer"]);
    let r = h.post(path, &sam, report).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["duplicates"], 2, "{}", r.text());
    assert_eq!(r.json["recorded"], 0);
    for (i, again) in r.json["results"]
        .as_array()
        .unwrap()
        .iter()
        .take(2)
        .enumerate()
    {
        assert_eq!(again["trip_id"], results[i]["trip_id"]);
        assert_eq!(again["alert_id"], results[i]["alert_id"]);
    }

    let r = h.get("/api/v1/honeytokens/trips", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listTokenTrips", &r);
    let trips = r.json["items"].as_array().unwrap();
    assert_eq!(trips.len(), 2, "{}", r.text());
    assert!(trips.iter().all(|t| t["observed_on"] == "production"));
    assert!(!r.text().contains(&value));
    let r = h.get("/api/v1/alerts", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let alerts: Vec<&Value> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["rule"] == "honeytoken.production")
        .collect();
    assert_eq!(alerts.len(), 2, "{}", r.text());
    assert!(alerts.iter().all(|a| a["severity"] == "critical"));
    let r = h.get(&format!("/api/v1/honeytokens/{id}"), &vic).await;
    assert_eq!(r.json["trip_count"], 2, "{}", r.text());
    for rec in h.audit.records() {
        let text = serde_json::to_string(&rec).unwrap();
        assert!(
            !text.contains(&value) && !text.contains("not one of ours"),
            "{text}"
        );
    }

    // What no token may be found in, or is not a report, is refused.
    for bad in [
        json!({"reports": []}),
        json!({"reports": [{"system": "x"}]}),
        json!({"reports": [{"token_id": id, "value": "v", "system": "x"}]}),
        json!({"reports": [{"token_id": id, "system": "a\nb"}]}),
        json!({"reports": [{"token_id": id, "system": "x", "at": "2099-01-01T00:00:00Z"}]}),
        json!({"reports": [{"line": "GET /?k=abc", "system": "x"}]}),
    ] {
        let r = h.post(path, &sam, bad.clone()).await;
        assert_eq!(r.code(), "validation_failed", "{bad}: {}", r.text());
        c.check("reportTokenTrips", &r);
    }

    // On the stores, the token's row names its decoy.
    if let Some(backend) = h.backend() {
        let page = backend
            .shared()
            .state()
            .list_rows(
                rsh_store::state::model::Honeytoken::TABLE,
                &StateQuery::new(10),
            )
            .await
            .unwrap();
        let rows: Vec<rsh_store::state::model::Honeytoken> = page
            .rows
            .into_iter()
            .map(|r| {
                rsh_store::state::model::Honeytoken::from_row(
                    rsh_core::ids::Id::from_uuid(r.id).unwrap(),
                    r.values,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            rows[0].decoy_id.map(|d| d.to_string()),
            Some(decoy),
            "{rows:?}"
        );
        assert_eq!(
            rows[0].state,
            rsh_store::state::model::TokenState::Tripped,
            "{rows:?}"
        );
    }
}

/// What else a reported line says (other people's passwords, card numbers) is not kept: not
/// in the answer, the trip, an alert or the audit log. Nor does a system name that differs by
/// blanks make a second sighting of one.
#[tokio::test]
async fn nothing_else_of_a_reported_line_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keyring.yaml");
    let kinds = dir.path().join("kinds.yaml");
    let entry = format!(
        "- {{ id: 1, secret: \"{}\", state: active }}\n",
        "5a".repeat(32)
    );
    std::fs::write(&keyring, entry).unwrap();
    std::fs::write(
        &kinds,
        "- type: template\n  id: illustrative-test-api-key\n  class: api_key\n  carriers:\n    \
         - role: secret\n      format:\n        templates:\n          - - literal: \"tkn_\"\n  \
         \x20         - { chars: base62, len: 30 }\n",
    )
    .unwrap();
    let env: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::new(START, 9));
    let minter: Arc<dyn TokenMinter> =
        Arc::new(KeyringMinter::from_files(&keyring, &kinds, env).unwrap());
    let h = Harness::build(relaxed(), move |b| b.with_port::<dyn TokenMinter>(minter)).await;
    let dee = h.token("dee", &["deception"]);
    let sam = h.token("sam", &["detection"]);
    let vic = h.token("vic", &["viewer"]);
    let r = create(&h, &dee, json!({"name": "Key", "kind": "api_key"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let value = r.json["value"].as_str().unwrap().to_owned();
    let id = r.json["id"].as_str().unwrap().to_owned();
    let path = "/api/v1/honeytokens/trips";
    let line = format!("password=Winter2026! key={value} card=4111111111111111");
    let report = |system: &str| {
        json!({"reports": [
            {"line": line, "system": system, "reference": "e-1", "field": "message"},
            {"value": format!("Winter2026! {value}"), "system": system, "reference": "e-2"},
        ]})
    };
    let r = h.post(path, &sam, report("vpn")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["recorded"], 2, "{}", r.text());
    let answered = r.text();
    let r = h.post(path, &sam, report(" vpn ")).await;
    assert_eq!(r.json["duplicates"], 2, "{}", r.text());
    assert_eq!(r.json["recorded"], 0, "{}", r.text());

    let mut shown = vec![answered, r.text()];
    for read in [
        path.to_owned(),
        "/api/v1/alerts".to_owned(),
        format!("/api/v1/honeytokens/{id}"),
        format!("/api/v1/honeytokens/{id}/graph"),
    ] {
        let r = h.get(&read, &vic).await;
        assert_eq!(r.status, StatusCode::OK, "{read}: {}", r.text());
        shown.push(r.text());
    }
    shown.extend(
        h.audit
            .records()
            .iter()
            .map(|r| serde_json::to_string(r).unwrap()),
    );
    for text in shown {
        for canary in ["Winter2026", "4111111111111111", value.as_str()] {
            assert!(!text.contains(canary), "{canary}: {text}");
        }
    }
    let trips = h.get(path, &vic).await;
    let trips = trips.json["items"].as_array().unwrap().clone();
    assert_eq!(trips.len(), 2);
    assert!(
        trips
            .iter()
            .all(|t| t.get("context").is_none_or(Value::is_null))
    );
    assert!(trips.iter().all(|t| t["method"] == "mac"), "{trips:?}");
    let alerts = h.get("/api/v1/alerts", &vic).await;
    let alerts = alerts.json["items"].as_array().unwrap().clone();
    assert_eq!(alerts.len(), 1, "one per token, system and day: {alerts:?}");
}

/// The intake has a rate of its own, per caller, counted in reports.
#[tokio::test]
async fn the_intake_is_rate_limited() {
    let config = rsh_api::ApiConfig {
        intake_rate: 1.0,
        intake_burst: 100,
        ..relaxed()
    };
    let h = Harness::build(config, |b| b).await;
    let sam = h.token("sam", &["detection"]);
    let path = "/api/v1/honeytokens/trips";
    let many: Vec<Value> = (0..100)
        .map(|i| json!({"value": format!("v{i}"), "system": "x"}))
        .collect();
    let r = h.post(path, &sam, json!({"reports": many})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .post(
            path,
            &sam,
            json!({"reports": [{"value": "v", "system": "x"}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text());
    h.contract().check("reportTokenTrips", &r);
    h.env.advance(Duration::from_secs(5));
    let r = h
        .post(
            path,
            &sam,
            json!({"reports": [{"value": "v", "system": "x"}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // A sender of batches who waits as long as `Retry-After` says is accepted: a refused
    // batch takes nothing from the budget.
    let batch: Vec<Value> = (0..60)
        .map(|i| json!({"value": format!("b{i}"), "system": "x"}))
        .collect();
    let batch = json!({"reports": batch});
    let mut accepted = 0;
    for _ in 0..4 {
        let mut r = h.post(path, &sam, batch.clone()).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            let wait: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
            assert!((1..=60).contains(&wait), "{wait}");
            h.env.advance(Duration::from_secs(wait));
            r = h.post(path, &sam, batch.clone()).await;
        }
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        accepted += 1;
    }
    assert_eq!(accepted, 4);
}
