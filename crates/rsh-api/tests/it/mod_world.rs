//! World builder: fictional organisations, their consistency check, content generation, fact
//! sheets, and the rule that a world never contains a real person or a real domain.
//!
//! Records come from `tests/fixtures/mod-estate/illustrative-estate.json` (invented; reserved
//! domains, documentation addresses).

use super::common;

use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::modules::world::model::{GeneratedWorld, WorldFinding, WorldSeverity};
use rsh_api::modules::world::ports::{ContentQueue, DenyLists, MemoryContentQueue, WorldPolicy};
use rsh_core::Sha256Digest;
use serde_json::{Value, json};

fn estate() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/mod-estate/illustrative-estate.json"
    ))
    .unwrap()
}

fn world(i: usize) -> Value {
    estate()["worlds"][i].clone()
}

struct Fx {
    h: Harness,
    queue: Arc<MemoryContentQueue>,
}

async fn setup() -> Fx {
    let queue = Arc::new(MemoryContentQueue::new(100));
    let policy = WorldPolicy {
        deny: DenyLists {
            people: vec!["Pat Realname".into()],
            organisations: vec!["Globex Holdings".into()],
            ..DenyLists::default()
        },
        ..WorldPolicy::default()
    };
    let q = queue.clone();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ContentQueue>(q)
            .with_port::<WorldPolicy>(Arc::new(policy))
    })
    .await;
    Fx { h, queue }
}

fn check(h: &Harness, op: &str, r: &Resp) {
    h.contract().check(op, r);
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

async fn put(h: &Harness, path: &str, token: &str, etag: &str, body: Value) -> Resp {
    h.call_with(
        Method::PUT,
        path,
        Some(token),
        Some(body),
        &[("if-match", etag)],
    )
    .await
}

fn persona(name: &str, world_ref: &str, email: &str) -> Value {
    json!({
        "persona": name,
        "world": {"id": world_ref, "organisation": "Northwind Trading Ltd"},
        "host": {"hostname": name, "fqdn": format!("{name}.northwind-trading.example"),
                 "dns_domain": "northwind-trading.example"},
        "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
        "timezone": "UTC",
        "install_date": "2025-01-01T00:00:00Z",
        "last_boot": "2025-12-01T00:00:00Z",
        "accounts": [{"username": "jsmith", "role": "user", "password": "Example-Honey-7", "honey": true,
                      "display_name": "Jo Smith", "email": email}]
    })
}

fn audited(h: &Harness, action: &str, actor: &str) -> bool {
    h.audit.records().iter().any(|r| {
        r.action == action
            && r.actor.id == actor
            && format!("{:?}", r.outcome).to_lowercase() == "success"
    })
}

fn denied(h: &Harness, action: &str, actor: &str) -> bool {
    h.audit.records().iter().any(|r| {
        r.action == action
            && r.actor.id == actor
            && format!("{:?}", r.outcome).to_lowercase() == "denied"
    })
}

#[tokio::test]
async fn worlds_crud_lists_roles_audit_and_etags() {
    let Fx { h, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);

    // Create: deception yes, analyst no; validation.
    let r = h.post("/api/v1/worlds", &ann, world(0)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(&h, "createWorld", &r);
    assert!(denied(&h, "createWorld", "user:ann"));
    let mut bad = world(0);
    bad["unexpected"] = json!(1);
    let r = h.post("/api/v1/worlds", &dee, bad).await;
    assert!(r.status.is_client_error(), "{}", r.text());
    check(&h, "createWorld", &r);
    let mut bad = world(0);
    bad["people"] = json!(0);
    bad["slug"] = json!("Not A Slug");
    let r = h.post("/api/v1/worlds", &dee, bad).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert_eq!(r.code(), "validation_failed");
    check(&h, "createWorld", &r);
    let mut ids = Vec::new();
    for i in 0..3 {
        let r = h.post("/api/v1/worlds", &dee, world(i)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        check(&h, "createWorld", &r);
        assert!(!r.etag().is_empty());
        ids.push(r.json["id"].as_str().unwrap().to_owned());
    }
    assert!(audited(&h, "createWorld", "user:dee"));
    let r = h.post("/api/v1/worlds", &dee, world(0)).await;
    assert_eq!(r.code(), "already_exists", "{}", r.text());
    check(&h, "createWorld", &r);

    // Read: every role.
    let path = format!("/api/v1/worlds/{}", ids[0]);
    let r = h.get(&path, &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "getWorld", &r);
    assert_eq!(r.json["spec"]["slug"], "northwind");
    let etag = r.etag();
    let r = h
        .get("/api/v1/worlds/wrl_00000000000000000000000000", &vic)
        .await;
    assert!(r.status.is_client_error());
    check(&h, "getWorld", &r);

    // Lists: pagination, filter, sort.
    let r = h.get("/api/v1/worlds?limit=2", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "listWorlds", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2);
    let cursor = r.json["next_cursor"].as_str().unwrap().to_owned();
    let r = h
        .get(
            &format!("/api/v1/worlds?limit=2&cursor={}", enc(&cursor)),
            &vic,
        )
        .await;
    check(&h, "listWorlds", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert!(r.json.get("next_cursor").is_none());
    let r = h.get("/api/v1/worlds?q=sector:retail", &vic).await;
    check(&h, "listWorlds", &r);
    let items = r.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["spec"]["slug"], "northwind");
    let r = h.get("/api/v1/worlds?sort=-people", &vic).await;
    check(&h, "listWorlds", &r);
    assert_eq!(r.json["items"][0]["spec"]["slug"], "tailspin");
    let r = h.get("/api/v1/worlds?sort=nonsense", &vic).await;
    assert_eq!(r.code(), "invalid_sort");
    check(&h, "listWorlds", &r);

    // Replace: If-Match required, stale refused, slug immutable, analyst refused.
    let mut next = world(0);
    next["people"] = json!(450);
    let r = h
        .call(Method::PUT, &path, Some(&dee), Some(next.clone()))
        .await;
    assert_eq!(r.code(), "precondition_required", "{}", r.text());
    check(&h, "replaceWorld", &r);
    let r = put(&h, &path, &ann, &etag, next.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(&h, "replaceWorld", &r);
    let r = put(&h, &path, &dee, "\"world-stale\"", next.clone()).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    check(&h, "replaceWorld", &r);
    let mut renamed = next.clone();
    renamed["slug"] = json!("northwind-2");
    let r = put(&h, &path, &dee, &etag, renamed).await;
    assert!(r.status.is_client_error(), "{}", r.text());
    check(&h, "replaceWorld", &r);
    let r = put(&h, &path, &dee, &etag, next.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "replaceWorld", &r);
    assert_eq!(r.json["spec"]["people"], 450);
    let r = put(&h, &path, &dee, &etag, next).await;
    assert_eq!(
        r.status,
        StatusCode::PRECONDITION_FAILED,
        "the old tag is spent"
    );
    assert!(audited(&h, "replaceWorld", "user:dee"));

    // Check: every role may run it; it is recorded and audited.
    let r = h.post(&format!("{path}/check"), &vic, json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "checkWorld", &r);
    assert_eq!(r.json["blocking"], false, "{}", r.text());
    assert!(audited(&h, "world.check", "user:vic"));
    let r = h.get(&path, &vic).await;
    assert_eq!(r.json["status"]["last_check"]["checked_by"], "user:vic");
    let r = h
        .call(Method::POST, &format!("{path}/check"), None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn real_people_and_domains_never_enter_a_world() {
    let Fx { h, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);

    // The definition's own rules.
    for (field, value) in [
        ("domains", json!(["northwind.com"])),
        ("external_domains", json!(["mail.google.com"])),
        ("organisation_name", json!("Globex Holdings")),
        ("notes", json!("Board chaired by Pat Realname")),
        ("private_supernet", json!("8.8.0.0/16")),
    ] {
        let mut w = world(0);
        w[field] = value;
        let r = h.post("/api/v1/worlds", &dee, w).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}: {}",
            r.text()
        );
        assert_eq!(r.code(), "policy_violation", "{field}: {}", r.text());
        check(&h, "createWorld", &r);
    }
    let r = h.post("/api/v1/worlds", &dee, world(0)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let wid = r.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/worlds/{wid}");
    let etag = r.etag();
    let mut real = world(0);
    real["domains"] = json!(["northwind-trading.example", "northwindtraders.com"]);
    let r = put(&h, &path, &dee, &etag, real).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    check(&h, "replaceWorld", &r);
    assert!(r.text().contains("northwindtraders.com"), "{}", r.text());

    // A clean persona of the world deploys.
    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            persona("vpn01", "northwind", "j.smith@northwind-trading.example"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let clean = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/profile-versions",
            &dee,
            json!({"profile": "example-portal@1.0.0", "bundle_sha256": "11".repeat(32), "channel": "development"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let ids = rsh_base::TestEnv::new(common::START, 4321);
    let new_decoy = |prs: &str| {
        json!({
            "id": rsh_core::DecoyId::generate(&ids).to_string(), "persona": prs,
            "profiles": [{"profile": "example-portal@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
            "addresses": ["10.40.0.5"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"
        })
    };
    let d1 = new_decoy(&clean);
    let r = h.post("/api/v1/decoys", &dee, d1.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let d1_path = format!("/api/v1/decoys/{}", d1["id"].as_str().unwrap());
    let d2 = new_decoy(&clean);
    let r = h.post("/api/v1/decoys", &dee, d2.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let d2_path = format!("/api/v1/decoys/{}", d2["id"].as_str().unwrap());
    let activate = |p: String| {
        let h = &h;
        let dee = dee.clone();
        async move {
            let tag = h.get(&p, &dee).await.etag();
            h.call_with(
                Method::POST,
                &format!("{p}/lifecycle"),
                Some(&dee),
                Some(json!({"state": "active"})),
                &[("if-match", &tag)],
            )
            .await
        }
    };
    let r = activate(d1_path.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // A persona claiming the world with a real person's mailbox domain poisons the world:
    // the check blocks, replacing the world is refused, deploying any persona of it is refused.
    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            persona("vpn02", "northwind", "pat@gmail.com"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let poisoned = r.json["id"].as_str().unwrap().to_owned();
    let r = h.post(&format!("{path}/check"), &ann, json!({})).await;
    check(&h, "checkWorld", &r);
    assert_eq!(r.json["blocking"], true, "{}", r.text());
    assert!(r.json["errors"].as_u64().unwrap() >= 1);
    assert_eq!(r.json["personas_checked"], 2);
    assert!(r.text().contains("gmail.com"), "{}", r.text());
    let etag = h.get(&path, &ann).await.etag();
    let r = put(&h, &path, &dee, &etag, world(0)).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    check(&h, "replaceWorld", &r);
    let r = activate(d2_path.clone()).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    check(&h, "setDecoyLifecycle", &r);
    assert!(r.text().contains("world["), "{}", r.text());
    let r = h.post(&format!("{path}/content"), &dee, json!({})).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    check(&h, "generateWorldContent", &r);
    // The decoy already deployed with a persona of this world is not republished either.
    let r = h
        .post("/api/v1/desired-state/publish", &dee, json!({}))
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("world["), "{}", r.text());
    check(&h, "publishDesiredState", &r);

    // A persona claiming an unregistered world cannot deploy either.
    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            persona("vpn03", "no-such-world", "j@northwind-trading.example"),
        )
        .await;
    let orphan = r.json["id"].as_str().unwrap().to_owned();
    let d3 = new_decoy(&orphan);
    assert_eq!(
        h.post("/api/v1/decoys", &dee, d3.clone()).await.status,
        StatusCode::CREATED
    );
    let r = activate(format!("/api/v1/decoys/{}", d3["id"].as_str().unwrap())).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("unknown_world"), "{}", r.text());

    // Fixing the persona unblocks the world.
    let ppath = format!("/api/v1/personas/{poisoned}");
    let cur = h.get(&ppath, &dee).await;
    let mut spec = cur.json["spec"].clone();
    spec["accounts"][0]["email"] = json!("pat@northwind-trading.example");
    let r = put(&h, &ppath, &dee, &cur.etag(), spec).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.post(&format!("{path}/check"), &ann, json!({})).await;
    assert_eq!(r.json["blocking"], false, "{}", r.text());
    let r = activate(d2_path).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn content_generation_is_queued_and_builder_findings_block_deployment() {
    let Fx { h, queue } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let r = h.post("/api/v1/worlds", &dee, world(0)).await;
    let wid = r.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/worlds/{wid}");

    let r = h.post(&format!("{path}/content"), &ann, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(&h, "generateWorldContent", &r);
    let r = h
        .post(
            &format!("{path}/content"),
            &dee,
            json!({"refresh_to": "2020-01-01T00:00:00Z"}),
        )
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    check(&h, "generateWorldContent", &r);
    let r = h
        .post(
            &format!("{path}/content"),
            &dee,
            json!({"kinds": ["mailboxes", "directory"], "reason": "first build"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    check(&h, "generateWorldContent", &r);
    assert_eq!(r.json["state"], "queued");
    assert!(audited(&h, "generateWorldContent", "user:dee"));
    let jobs = queue.all();
    assert_eq!(jobs.len(), 1);
    let r = h.get(&path, &ann).await;
    assert_eq!(
        r.json["status"]["jobs"][0]["state"],
        "queued",
        "{}",
        r.text()
    );

    // The builder finds a real domain in a generated mailbox.
    let out = GeneratedWorld {
        world: jobs[0].world,
        world_revision: jobs[0].world_revision,
        job: jobs[0].id,
        frozen_sha256: Sha256Digest::of(b"frozen"),
        frozen_bytes: Some(6),
        generated_at: common::env_now(&h.env),
        counts: [("mailboxes".to_owned(), 400u64)].into_iter().collect(),
        findings: vec![WorldFinding {
            rule: "real_domain".into(),
            severity: WorldSeverity::Error,
            path: "mailboxes/jsmith/3".into(),
            message: "a message links to a registered domain".into(),
        }],
    };
    assert!(queue.complete(jobs[0].id, out));
    let r = h.post(&format!("{path}/check"), &ann, json!({})).await;
    check(&h, "checkWorld", &r);
    assert_eq!(r.json["blocking"], true, "{}", r.text());
    assert_eq!(
        r.json["frozen_sha256"],
        Sha256Digest::of(b"frozen").to_hex()
    );
    // Builder findings do not lock the definition (it must stay fixable)...
    let etag = h.get(&path, &ann).await.etag();
    let mut w = world(0);
    w["notes"] = json!("regenerate mailboxes");
    let r = put(&h, &path, &dee, &etag, w).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // ...but they block deployment of its personas.
    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            persona("vpn01", "northwind", "j.smith@northwind-trading.example"),
        )
        .await;
    let prs = r.json["id"].as_str().unwrap().to_owned();
    h.post(
        "/api/v1/profile-versions",
        &dee,
        json!({"profile": "example-portal@1.0.0", "bundle_sha256": "11".repeat(32), "channel": "development"}),
    )
    .await;
    let ids = rsh_base::TestEnv::new(common::START, 99);
    let dcy = rsh_core::DecoyId::generate(&ids).to_string();
    let r = h
        .post(
            "/api/v1/decoys",
            &dee,
            json!({"id": dcy, "persona": prs,
                   "profiles": [{"profile": "example-portal@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
                   "addresses": ["10.40.0.9"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/decoys/{dcy}/lifecycle"),
            Some(&dee),
            Some(json!({"state": "active"})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("real_domain"), "{}", r.text());
}

#[tokio::test]
async fn fact_sheets_redact_passwords_and_are_audited() {
    let Fx { h, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let r = h.post("/api/v1/worlds", &dee, world(0)).await;
    let wid = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            "/api/v1/personas",
            &dee,
            persona("vpn01", "northwind", "j.smith@northwind-trading.example"),
        )
        .await;
    let prs = r.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/personas/{prs}/fact-sheet");
    let r = h.get(&path, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "getPersonaFactSheet", &r);
    assert!(!r.text().contains("Example-Honey-7"));
    assert!(r.text().contains("[redacted]"));
    assert_eq!(
        r.json["world"]["organisation"],
        "Northwind Trading Ltd",
        "{}",
        r.text()
    );
    assert_eq!(r.json["world"]["blocking"], false);
    assert_eq!(r.json["world"]["world"], wid.as_str(), "{}", r.text());
    let r = h.get(&path, &dee).await;
    check(&h, "getPersonaFactSheet", &r);
    assert!(r.text().contains("Example-Honey-7"));
    let r = h.get(&path, &vic).await;
    check(&h, "getPersonaFactSheet", &r);
    let recs = h.audit.records();
    let reads: Vec<_> = recs
        .iter()
        .filter(|r| r.action == "world.persona.fact_sheet")
        .collect();
    assert_eq!(reads.len(), 3, "every access is audited");
    assert!(reads.iter().any(|r| r.actor.id == "user:ann"));
    let r = h
        .get(
            "/api/v1/personas/prs_00000000000000000000000000/fact-sheet",
            &ann,
        )
        .await;
    assert!(r.status.is_client_error());
    check(&h, "getPersonaFactSheet", &r);
}

/// The module's operations are implemented, and their request examples match their schemas
/// (the crate-wide example test stops at the first invalid example of any module).
#[tokio::test]
async fn operations_are_implemented_and_examples_match() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let ops = [
        "listWorlds",
        "createWorld",
        "getWorld",
        "replaceWorld",
        "checkWorld",
        "generateWorldContent",
        "getPersonaFactSheet",
    ];
    for id in ops {
        let spec = h
            .app
            .state()
            .operations()
            .iter()
            .find(|o| o.id == id)
            .cloned();
        assert!(spec.is_some_and(|o| o.implemented), "{id} is implemented");
        let (_, _, op) = c.find(id).expect("documented");
        if let Some(media) = op["requestBody"]["content"]["application/json"].as_object()
            && let (Some(ex), Some(s)) = (media.get("example"), media.get("schema"))
        {
            let errs: Vec<String> = c
                .validator(s)
                .iter_errors(ex)
                .map(|e| e.to_string())
                .collect();
            assert!(errs.is_empty(), "{id}: example invalid: {errs:?}");
        }
    }
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u32>().prop_map(|n| json!(n)),
        "\\PC{0,40}".prop_map(Value::String),
        Just(json!("northwind")),
        Just(json!("northwind-trading.example")),
        Just(json!("2025-12-01T09:00:00Z")),
        Just(json!("10.40.0.0/16")),
        Just(json!(["mailboxes"])),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map(
                prop_oneof![
                    Just("slug".to_owned()),
                    Just("organisation_name".to_owned()),
                    Just("domains".to_owned()),
                    Just("public_ranges".to_owned()),
                    Just("private_supernet".to_owned()),
                    Just("reference_time".to_owned()),
                    Just("kinds".to_owned()),
                    Just("refresh_to".to_owned()),
                    "[a-z_]{1,12}",
                ],
                inner,
                0..6
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// A world body with one field replaced by an arbitrary value.
fn mutated_world() -> impl Strategy<Value = Value> {
    (
        prop_oneof![
            Just("slug"),
            Just("organisation_name"),
            Just("sector"),
            Just("seed"),
            Just("people"),
            Just("sites"),
            Just("reference_time"),
            Just("domains"),
            Just("external_domains"),
            Just("public_ranges"),
            Just("private_supernet"),
            Just("products"),
            Just("content"),
            Just("notes"),
        ],
        json_value(),
    )
        .prop_map(|(k, v)| {
            let mut w = world(0);
            w[k] = v;
            w
        })
}

#[test]
fn arbitrary_inputs_never_fail_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let fx = rt.block_on(setup());
    let h = &fx.h;
    let c = h.contract();
    let tokens = [h.token("dee", &["deception"]), h.token("vic", &["viewer"])];
    let wid = rt.block_on(async {
        let r = h.post("/api/v1/worlds", &tokens[0], world(1)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        r.json["id"].as_str().unwrap().to_owned()
    });
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(192);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        0usize..6,
        prop_oneof![Just(wid.clone()), "\\PC{0,30}", "wrl_[0-9a-z]{26}"],
        prop_oneof![json_value(), mutated_world()],
        "[a-z_.:\\-* ]{0,30}",
        0usize..2,
    );
    let result = runner.run(&strategy, |(op, seg, body, q, who)| {
        let seg_enc = enc(&seg);
        let token = &tokens[who];
        let (op_id, r) = rt.block_on(async {
            match op {
                0 => (
                    "listWorlds",
                    h.get(&format!("/api/v1/worlds?q={}", enc(&q)), token).await,
                ),
                1 => (
                    "createWorld",
                    h.post("/api/v1/worlds", token, body.clone()).await,
                ),
                2 => {
                    let path = format!("/api/v1/worlds/{seg_enc}");
                    let tag = h.get(&path, token).await.etag();
                    let tag = if tag.is_empty() { "*".to_owned() } else { tag };
                    (
                        "replaceWorld",
                        put(h, &path, token, &tag, body.clone()).await,
                    )
                }
                3 => (
                    "checkWorld",
                    h.post(
                        &format!("/api/v1/worlds/{seg_enc}/check"),
                        token,
                        body.clone(),
                    )
                    .await,
                ),
                4 => (
                    "generateWorldContent",
                    h.post(
                        &format!("/api/v1/worlds/{seg_enc}/content"),
                        token,
                        body.clone(),
                    )
                    .await,
                ),
                _ => (
                    "getPersonaFactSheet",
                    h.get(&format!("/api/v1/personas/{seg_enc}/fact-sheet"), token)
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
        if !seg.is_empty() || op <= 1 {
            c.check(op_id, &r);
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}
