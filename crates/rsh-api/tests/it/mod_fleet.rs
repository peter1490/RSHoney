//! Fleet additions: decoy rotation, fleet health and burn status, campaign templates. Every
//! change that reaches nodes goes out as a new signed desired state, after the world rules and
//! the desired-state validation; widening exposure goes through the two-person request.
//!
//! Records come from `tests/fixtures/mod-estate/illustrative-estate.json` (invented; reserved
//! domains, documentation addresses).

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::modules::fleet::health::{
    DecoyTelemetry, FleetTelemetry, MemoryTelemetry, NodeTelemetry,
};
use rsh_api::modules::fleet::model::{
    LocalSigner, ProfileVersion, Published, ReleaseChannel, Signer,
};
use rsh_api::modules::fleet::templates::CampaignTemplate;
use rsh_api::modules::profiles::model::BundleRecord;
use rsh_api::modules::profiles::ports::{MemoryProfileRegistry, ProfileRegistry};
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_base::TestEnv;
use rsh_core::fleet::signing::TrustedKeys;
use serde_json::{Value, json};

fn estate() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/mod-estate/illustrative-estate.json"
    ))
    .unwrap()
}

fn items(v: &Value, key: &str) -> Vec<Value> {
    v[key].as_array().cloned().unwrap_or_default()
}

struct Fx {
    h: Harness,
    telemetry: Arc<MemoryTelemetry>,
    trusted: TrustedKeys,
    ids: TestEnv,
    /// Personas without a world.
    personas: Vec<String>,
    /// A persona claiming a world that is not registered (cannot deploy).
    orphan: String,
    dee: String,
}

const EU: [&str; 6] = [
    "198.51.100.10",
    "198.51.100.11",
    "198.51.100.12",
    "198.51.100.13",
    "198.51.100.14",
    "198.51.100.15",
];

fn persona(name: &str, world: Option<&str>) -> Value {
    let mut p = json!({
        "persona": name,
        "host": {"hostname": name, "fqdn": format!("{name}.corp.example"), "dns_domain": "corp.example"},
        "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
        "timezone": "UTC", "install_date": "2025-01-01T00:00:00Z", "last_boot": "2025-12-01T00:00:00Z",
        "accounts": []
    });
    if let Some(w) = world {
        p["world"] = json!({"id": w});
    }
    p
}

async fn setup() -> Fx {
    let e = estate();
    let reg = Arc::new(MemoryProfileRegistry::default());
    for b in items(&e, "bundles") {
        reg.insert(serde_json::from_value::<BundleRecord>(b).unwrap());
    }
    let telemetry = Arc::new(MemoryTelemetry::default());
    let signer = Arc::new(LocalSigner::generate(&TestEnv::new(common::START, 99)));
    let mut trusted = TrustedKeys::new();
    trusted.insert(signer.key_id(), signer.verifying_key());
    let t = telemetry.clone();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ProfileRegistry>(reg)
            .with_port::<dyn FleetTelemetry>(t)
            .with_port::<dyn Signer>(signer)
    })
    .await;
    let templates = h.app.port::<dyn Repository<CampaignTemplate>>().unwrap();
    for t in items(&e, "templates") {
        let t: CampaignTemplate = serde_json::from_value(t).unwrap();
        templates.insert(&t.name.clone(), t).await.unwrap();
    }
    let dee = h.token("dee", &["deception"]);
    for (p, d, c) in [
        ("example-portal@1.0.0", "11", "fleet"),
        ("example-portal@1.1.0", "22", "development"),
    ] {
        common::seed_profile_version(&h, &dee, p, &d.repeat(32), c).await;
    }
    let ids = TestEnv::new(common::START, 777);
    for (name, group, addrs) in [
        ("sensor-eu-1", "eu", EU.to_vec()),
        ("sensor-us-1", "us", vec!["203.0.113.5"]),
    ] {
        let r = h
            .post(
                "/api/v1/sensors",
                &dee,
                json!({"id": rsh_core::SensorId::generate(&ids).to_string(), "name": name, "group": group,
                       "addresses": addrs, "tunnel_public_key": "dGVzdC1rZXk", "state": "active"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    let mut personas = Vec::new();
    for i in 0..6 {
        let r = h
            .post(
                "/api/v1/personas",
                &dee,
                persona(&format!("host-{i}"), None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        personas.push(r.json["id"].as_str().unwrap().to_owned());
    }
    let r = h
        .post("/api/v1/personas", &dee, persona("orphan", Some("nowhere")))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let orphan = r.json["id"].as_str().unwrap().to_owned();
    Fx {
        h,
        telemetry,
        trusted,
        ids,
        personas,
        orphan,
        dee,
    }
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

fn audited(h: &Harness, action: &str, actor: &str) -> bool {
    h.audit.records().iter().any(|r| {
        r.action == action
            && r.actor.id == actor
            && format!("{:?}", r.outcome).to_lowercase() == "success"
    })
}

/// Creates a decoy on `addresses` with `persona`; `active` deploys it.
async fn decoy(fx: &Fx, persona: &str, addresses: &[&str], active: bool) -> String {
    let h = &fx.h;
    let id = rsh_core::DecoyId::generate(&fx.ids).to_string();
    let r = h
        .post(
            "/api/v1/decoys",
            &fx.dee,
            json!({"id": id, "name": "portal", "persona": persona,
                   "profiles": [{"profile": "example-portal@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
                   "addresses": addresses, "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    if active {
        let r = lifecycle(h, &fx.dee, &id, "active").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }
    id
}

async fn decoy_count(h: &Harness, token: &str) -> usize {
    items(
        &h.get("/api/v1/decoys?limit=100", token).await.json,
        "items",
    )
    .len()
}

async fn lifecycle(h: &Harness, token: &str, id: &str, state: &str) -> Resp {
    let path = format!("/api/v1/decoys/{id}");
    let tag = h.get(&path, token).await.etag();
    h.call_with(
        Method::POST,
        &format!("{path}/lifecycle"),
        Some(token),
        Some(json!({"state": state})),
        &[("if-match", &tag)],
    )
    .await
}

async fn rotate(h: &Harness, token: &str, id: &str, body: Value) -> Resp {
    let path = format!("/api/v1/decoys/{id}");
    let tag = h.get(&path, token).await.etag();
    h.call_with(
        Method::POST,
        &format!("{path}/rotate"),
        Some(token),
        Some(body),
        &[("if-match", &tag)],
    )
    .await
}

async fn signed_state(fx: &Fx) -> (u64, Value) {
    let p =
        fx.h.app
            .port::<dyn Repository<Published>>()
            .unwrap()
            .get("desired_state")
            .await
            .unwrap()
            .expect("a published desired state")
            .value;
    let doc = &p.documents["farm"];
    (
        p.generation,
        doc.verify(&doc.kind, &fx.trusted, 1 << 22)
            .expect("signature verifies"),
    )
}

fn decoy_in(state: &Value, id: &str) -> Option<Value> {
    state["decoys"]
        .as_array()?
        .iter()
        .find(|d| d["id"] == id)
        .cloned()
}

#[tokio::test]
async fn rotation_moves_a_burned_decoy_through_a_signed_desired_state() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let dan = h.token("dan", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let dcy = decoy(&fx, &fx.personas[0], &[EU[0]], true).await;
    let path = format!("/api/v1/decoys/{dcy}");
    let good = json!({"addresses": [EU[1]], "persona": fx.personas[1], "reason": "tagged by a public search engine"});

    let r = h.post(&format!("{path}/rotate"), &dee, good.clone()).await;
    assert_eq!(r.code(), "precondition_required");
    check(h, "rotateDecoy", &r);
    for t in [&ann, &vic] {
        let r = rotate(h, t, &dcy, good.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        check(h, "rotateDecoy", &r);
    }
    for (body, needle) in [
        (
            json!({"addresses": [], "persona": fx.personas[1], "reason": "x"}),
            "addresses",
        ),
        (
            json!({"addresses": [EU[0]], "persona": fx.personas[1], "reason": "x"}),
            "current address",
        ),
        (
            json!({"addresses": [EU[1], EU[1]], "persona": fx.personas[1], "reason": "x"}),
            "twice",
        ),
        (
            json!({"addresses": [EU[1]], "persona": fx.personas[0], "reason": "x"}),
            "new persona",
        ),
        (
            json!({"addresses": [EU[1]], "persona": fx.personas[1], "reason": " "}),
            "reason",
        ),
        (
            json!({"addresses": [EU[1]], "persona": rsh_core::PersonaId::generate(&fx.ids).to_string(), "reason": "x"}),
            "persona",
        ),
        (
            json!({"addresses": ["not-an-ip"], "persona": fx.personas[1], "reason": "x"}),
            "addresses",
        ),
    ] {
        let r = rotate(h, &dee, &dcy, body).await;
        assert_eq!(r.code(), "validation_failed", "{needle}: {}", r.text());
        assert!(r.text().contains(needle), "{needle}: {}", r.text());
        check(h, "rotateDecoy", &r);
    }
    // Widening to the internet is the two-person request's business.
    let mut wide = good.clone();
    wide["exposure"] = json!("external_branded");
    let r = rotate(h, &dee, &dcy, wide).await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    check(h, "rotateDecoy", &r);
    // The desired state would refuse an address no sensor of the group owns: nothing written.
    let before = h.get(&path, &dee).await;
    let mut stray = good.clone();
    stray["addresses"] = json!(["192.0.2.99"]);
    let r = rotate(h, &dee, &dcy, stray).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("address_not_owned"), "{}", r.text());
    check(h, "rotateDecoy", &r);
    assert_eq!(
        h.get(&path, &dee).await.etag(),
        before.etag(),
        "nothing was written"
    );
    // A persona whose world cannot deploy.
    let mut orphan = good.clone();
    orphan["persona"] = json!(fx.orphan);
    let r = rotate(h, &dee, &dcy, orphan).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("unknown_world"), "{}", r.text());

    // Rotation: new addresses and persona, `rotating`, a new signed desired state.
    let (before, _) = signed_state(&fx).await;
    let r = rotate(h, &dee, &dcy, good.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "rotateDecoy", &r);
    assert_eq!(r.json["decoy"]["spec"]["lifecycle"], "rotating");
    assert_eq!(r.json["decoy"]["spec"]["addresses"], json!([EU[1]]));
    assert_eq!(r.json["previous"]["addresses"], json!([EU[0]]));
    assert_eq!(r.json["previous"]["persona"], fx.personas[0].as_str());
    assert_eq!(
        r.json["publication"]["generation"],
        before + 1,
        "{}",
        r.text()
    );
    assert!(audited(h, "fleet.decoy.rotate", "user:dee"));
    let (generation, state) = signed_state(&fx).await;
    assert_eq!(generation, before + 1);
    let d = decoy_in(&state, &dcy).unwrap();
    assert_eq!(d["addresses"], json!([EU[1]]));
    assert_eq!(d["persona"], fx.personas[1].as_str());
    assert!(
        !items(&state, "decoys")
            .iter()
            .any(|d| d["addresses"].to_string().contains(EU[0])),
        "no decoy answers on the old address"
    );
    // The rotation ends with activation.
    let r = lifecycle(h, &dee, &dcy, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "setDecoyLifecycle", &r);
    // A draft is not rotated.
    let draft = decoy(&fx, &fx.personas[2], &[EU[2]], false).await;
    let r = rotate(
        h,
        &dee,
        &draft,
        json!({"addresses": [EU[3]], "persona": fx.personas[3], "reason": "x"}),
    )
    .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());

    // An internet-facing decoy (approved by two persons) does not widen by rotating.
    let req = json!({"kind": "decoy.exposure", "object_id": dcy,
                     "change": {"exposure": "external_unattributed"}, "reason": "CHG-7"});
    let r = h.post("/api/v1/approvals", &dee, req).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let apv = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(&format!("/api/v1/approvals/{apv}/approve"), &dan, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .post(&format!("/api/v1/approvals/{apv}/execute"), &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = rotate(
        h,
        &dee,
        &dcy,
        json!({"addresses": [EU[4], EU[5]], "persona": fx.personas[4], "reason": "burned again"}),
    )
    .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("as many addresses"), "{}", r.text());
    let (before, _) = signed_state(&fx).await;
    let r = rotate(
        h,
        &dee,
        &dcy,
        json!({"addresses": [EU[4]], "persona": fx.personas[4], "reason": "burned again", "exposure": "internal"}),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "narrowing is direct: {}",
        r.text()
    );
    assert_eq!(r.json["decoy"]["spec"]["exposure"], "internal");
    assert_eq!(
        r.json["publication"]["generation"],
        before + 1,
        "{}",
        r.text()
    );
}

#[tokio::test]
async fn health_reports_burn_status_and_node_state() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let vic = h.token("vic", &["viewer"]);
    let tagged = decoy(&fx, &fx.personas[0], &[EU[0]], true).await;
    let scanned = decoy(&fx, &fx.personas[1], &[EU[1]], true).await;
    let quiet = decoy(&fx, &fx.personas[2], &[EU[2]], true).await;
    let busy = decoy(&fx, &fx.personas[3], &[EU[3]], true).await;
    let draft = decoy(&fx, &fx.personas[4], &[EU[4]], false).await;
    let r = h
        .post("/api/v1/desired-state/publish", &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    // Every change to a deployed decoy published already; this is the latest.
    let generation = r.json["generation"].as_u64().unwrap();
    let now = common::env_now(&h.env);
    let ago = |s: u64| -> rsh_core::Timestamp {
        rsh_core::Timestamp::from_unix_seconds(now.unix_seconds() - i64::try_from(s).unwrap())
            .unwrap()
    };
    fx.telemetry.set_decoy(
        &tagged,
        DecoyTelemetry {
            last_session_at: Some(ago(60)),
            sessions_24h: 40,
            honeypot_tags: vec!["search-engine: honeypot".into()],
            ..DecoyTelemetry::default()
        },
    );
    fx.telemetry.set_decoy(
        &scanned,
        DecoyTelemetry {
            last_session_at: Some(ago(60)),
            sessions_24h: 100,
            scanner_sessions_24h: 99,
            degraded_answers_24h: 2,
            ..DecoyTelemetry::default()
        },
    );
    fx.telemetry.set_decoy(
        &busy,
        DecoyTelemetry {
            last_session_at: Some(ago(60)),
            sessions_24h: 100,
            scanner_sessions_24h: 10,
            ..DecoyTelemetry::default()
        },
    );
    let sensors = h.get("/api/v1/sensors?sort=name", &vic).await;
    let eu = sensors.json["items"][0]["id"].as_str().unwrap().to_owned();
    let us = sensors.json["items"][1]["id"].as_str().unwrap().to_owned();
    fx.telemetry.set_node(
        &eu,
        NodeTelemetry {
            last_report_at: Some(ago(30)),
            applied_generation: Some(generation),
            active_sessions: Some(3),
            error: None,
        },
    );
    fx.telemetry.set_node(
        &us,
        NodeTelemetry {
            last_report_at: Some(ago(30)),
            applied_generation: Some(generation - 1),
            ..NodeTelemetry::default()
        },
    );

    let r = h.get("/api/v1/fleet/health", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "getFleetHealth", &r);
    let burn = |id: &str| {
        r.json["decoys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id)
            .map(|d| d["burn"].as_str().unwrap().to_owned())
            .unwrap()
    };
    assert_eq!(burn(&tagged), "burned");
    assert_eq!(burn(&scanned), "suspected");
    assert_eq!(burn(&quiet), "quiet");
    assert_eq!(burn(&busy), "ok");
    assert_eq!(burn(&draft), "not_exposed");
    assert_eq!(r.json["decoys"][0]["id"], tagged.as_str(), "worst first");
    assert_eq!(r.json["totals"]["burned"], 1);
    assert_eq!(r.json["totals"]["exposed"], 4);
    assert_eq!(r.json["published_generation"], generation);
    let node = |id: &str| {
        r.json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .map(|n| n["status"].as_str().unwrap().to_owned())
            .unwrap()
    };
    assert_eq!(node(&eu), "ok");
    assert_eq!(node(&us), "lagging");
    // Time passes without reports.
    h.env.advance(Duration::from_secs(3 * 86_400));
    let vic = h.token("vic", &["viewer"]);
    let r = h.get("/api/v1/fleet/health", &vic).await;
    check(h, "getFleetHealth", &r);
    assert!(
        r.json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["status"] == "stale"),
        "{}",
        r.text()
    );
    // Tags and scanner share still win over silence.
    assert_eq!(r.json["totals"]["quiet"], 2, "{}", r.text());
    let r = h
        .call(Method::GET, "/api/v1/fleet/health", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    check(h, "getFleetHealth", &r);
}

#[tokio::test]
async fn campaign_templates_list_and_apply() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);

    // List.
    let r = h.get("/api/v1/fleet/templates", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "listCampaignTemplates", &r);
    assert_eq!(items(&r.json, "items").len(), 2);
    assert_eq!(r.json["items"][0]["name"], "edge-portals");
    let r = h
        .get("/api/v1/fleet/templates?q=exposure:internal", &vic)
        .await;
    check(h, "listCampaignTemplates", &r);
    assert_eq!(items(&r.json, "items").len(), 1);
    let r = h
        .get("/api/v1/fleet/templates?sort=-name&limit=1", &vic)
        .await;
    check(h, "listCampaignTemplates", &r);
    assert_eq!(r.json["items"][0]["name"], "internal-portals");
    assert!(r.json["next_cursor"].is_string());
    let r = h.get("/api/v1/fleet/templates?sort=shoe_size", &vic).await;
    assert_eq!(r.code(), "invalid_sort");
    check(h, "listCampaignTemplates", &r);

    // Apply: roles and validation.
    let apply = |name: &str| format!("/api/v1/fleet/templates/{name}/apply");
    let two = json!({"personas": [fx.personas[0], fx.personas[1]], "reason": "Q1 campaign"});
    let r = h.post(&apply("internal-portals"), &ann, two.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(h, "applyCampaignTemplate", &r);
    let r = h.post(&apply("no-such-template"), &dee, two.clone()).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    check(h, "applyCampaignTemplate", &r);
    for (body, needle) in [
        (
            json!({"personas": [fx.personas[0]], "reason": "x"}),
            "one persona per decoy",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[0]], "reason": "x"}),
            "twice",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[1]], "reason": ""}),
            "reason",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[1]], "reason": "x", "vuln_packs": ["nope"]}),
            "no pack",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[1]], "reason": "x", "addresses": {"us": ["203.0.113.5"]}}),
            "addresses.us",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[1]], "reason": "x", "addresses": {"eu": ["192.0.2.1", EU[0]]}}),
            "owns",
        ),
        (
            json!({"personas": [fx.personas[0], fx.personas[1]], "reason": "x", "name_prefix": "bad prefix!"}),
            "name_prefix",
        ),
    ] {
        let r = h.post(&apply("internal-portals"), &dee, body).await;
        assert_eq!(r.code(), "validation_failed", "{needle}: {}", r.text());
        assert!(r.text().contains(needle), "{needle}: {}", r.text());
        check(h, "applyCampaignTemplate", &r);
    }

    // Drafts: labelled, on free addresses, packs from the template; nothing published.
    let r = h.post(&apply("internal-portals"), &dee, two.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "applyCampaignTemplate", &r);
    let campaign = r.json["campaign"].as_str().unwrap().to_owned();
    assert!(campaign.starts_with("cmp_"));
    let decoys = items(&r.json, "decoys");
    assert_eq!(decoys.len(), 2);
    assert_eq!(decoys[0]["spec"]["lifecycle"], "draft");
    assert_eq!(
        decoys[0]["spec"]["labels"]["rsh.campaign"],
        campaign.as_str()
    );
    assert_eq!(
        decoys[0]["spec"]["labels"]["rsh.template"],
        "internal-portals"
    );
    assert_eq!(decoys[0]["spec"]["labels"]["team"], "deception");
    assert_eq!(decoys[0]["spec"]["addresses"], json!([EU[0]]));
    assert_eq!(decoys[1]["spec"]["addresses"], json!([EU[1]]));
    assert_eq!(
        decoys[0]["spec"]["profiles"][0]["vuln_packs"],
        json!(["example-path-traversal"])
    );
    assert!(r.json.get("publication").is_none());
    assert!(items(&r.json, "approvals_needed").is_empty());
    assert!(audited(h, "fleet.campaign.apply", "user:dee"));
    let r = h.post(&apply("internal-portals"), &dee, two.clone()).await;
    assert_eq!(
        r.code(),
        "validation_failed",
        "personas in use: {}",
        r.text()
    );

    // Activation checks the world and the desired state before writing, then publishes.
    let before = decoy_count(h, &vic).await;
    let r = h
        .post(
            &apply("internal-portals"),
            &dee,
            json!({"personas": [fx.personas[2], fx.orphan], "reason": "x", "activate": true}),
        )
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("unknown_world"), "{}", r.text());
    assert_eq!(decoy_count(h, &vic).await, before, "nothing was written");
    let r = h
        .post(
            &apply("internal-portals"),
            &dee,
            json!({"personas": [fx.personas[2], fx.personas[3]], "reason": "x", "activate": true,
                   "vuln_packs": [], "name_prefix": "q1"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "applyCampaignTemplate", &r);
    assert_eq!(r.json["publication"]["generation"], 1, "{}", r.text());
    assert_eq!(r.json["decoys"][0]["spec"]["name"], "q1-001");
    let (_, state) = signed_state(&fx).await;
    for d in items(&r.json, "decoys") {
        let id = d["id"].as_str().unwrap();
        let s = decoy_in(&state, id).expect("the signed state carries the campaign");
        assert_eq!(s["lifecycle"], "active");
    }
    // Out of addresses.
    let r = h
        .post(
            &apply("internal-portals"),
            &dee,
            json!({"personas": [fx.personas[4], fx.personas[5]], "reason": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .post("/api/v1/personas", &dee, persona("extra-1", None))
        .await;
    let p1 = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post("/api/v1/personas", &dee, persona("extra-2", None))
        .await;
    let p2 = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            &apply("internal-portals"),
            &dee,
            json!({"personas": [p1, p2], "reason": "x"}),
        )
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("free addresses"), "{}", r.text());

    // Internet-facing: drafts with a lab exposure and the two-person requests to file.
    let r = h
        .post("/api/v1/personas", &dee, persona("edge-1", None))
        .await;
    let edge = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            &apply("edge-portals"),
            &dee,
            json!({"personas": [edge], "reason": "x", "activate": true}),
        )
        .await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    check(h, "applyCampaignTemplate", &r);
    let r = h
        .post(
            &apply("edge-portals"),
            &dee,
            json!({"personas": [edge], "reason": "x", "addresses": {}}),
        )
        .await;
    // Every eu address is taken by now.
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    let dcy = items(
        &h.get("/api/v1/decoys?q=lifecycle:draft&limit=100", &vic)
            .await
            .json,
        "items",
    )[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let tag = h.get(&format!("/api/v1/decoys/{dcy}"), &dee).await.etag();
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/decoys/{dcy}"),
            Some(&dee),
            None,
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let r = h
        .post(
            &apply("edge-portals"),
            &dee,
            json!({"personas": [edge], "reason": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "applyCampaignTemplate", &r);
    assert_eq!(r.json["decoys"][0]["spec"]["exposure"], "lab");
    assert_eq!(r.json["approvals_needed"][0]["kind"], "decoy.exposure");
    assert_eq!(
        r.json["approvals_needed"][0]["change"]["exposure"],
        "external_unattributed"
    );
    assert_eq!(
        r.json["approvals_needed"][0]["decoy"],
        r.json["decoys"][0]["id"]
    );
}

/// The module's operations are implemented, and their request examples match their schemas
/// (the crate-wide example test stops at the first invalid example of any module).
#[tokio::test]
async fn operations_are_implemented_and_examples_match() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let ops = [
        "rotateDecoy",
        "getFleetHealth",
        "listCampaignTemplates",
        "applyCampaignTemplate",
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
        "\\PC{0,40}".prop_map(Value::String),
        Just(json!("198.51.100.12")),
        Just(json!(["198.51.100.13"])),
        Just(json!("external_branded")),
        Just(json!("internal")),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map(
                prop_oneof![
                    Just("addresses".to_owned()),
                    Just("persona".to_owned()),
                    Just("personas".to_owned()),
                    Just("sensor_group".to_owned()),
                    Just("exposure".to_owned()),
                    Just("reason".to_owned()),
                    Just("activate".to_owned()),
                    Just("vuln_packs".to_owned()),
                    Just("name_prefix".to_owned()),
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
fn arbitrary_inputs_never_fail_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let fx = rt.block_on(setup());
    let h = &fx.h;
    let c = h.contract();
    let tokens = [fx.dee.clone(), h.token("vic", &["viewer"])];
    let dcy = rt.block_on(decoy(&fx, &fx.personas[0], &[EU[0]], true));
    let persona = fx.personas[1].clone();
    let segs = vec![
        dcy.clone(),
        "internal-portals".to_owned(),
        "edge-portals".to_owned(),
    ];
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
        0usize..5,
        prop_oneof![proptest::sample::select(segs), "\\PC{0,30}"],
        json_value(),
        "[a-z_.:\\-* 0-9]{0,30}",
        0usize..2,
        any::<bool>(),
    );
    let result = runner.run(&strategy, |(op, seg, mut body, q, who, valid_persona)| {
        let s = enc(&seg);
        let token = &tokens[who];
        if valid_persona && let Some(o) = body.as_object_mut() {
            o.insert("persona".into(), json!(persona));
            o.insert("personas".into(), json!([persona]));
        }
        let (op_id, r) = rt.block_on(async {
            match op {
                0 => (
                    "listCampaignTemplates",
                    h.get(&format!("/api/v1/fleet/templates?q={}", enc(&q)), token)
                        .await,
                ),
                1 => ("getFleetHealth", h.get("/api/v1/fleet/health", token).await),
                2 => (
                    "applyCampaignTemplate",
                    h.post(
                        &format!("/api/v1/fleet/templates/{s}/apply"),
                        token,
                        body.clone(),
                    )
                    .await,
                ),
                3 => {
                    let tag = h.get(&format!("/api/v1/decoys/{s}"), token).await.etag();
                    let tag = if tag.is_empty() { "*".to_owned() } else { tag };
                    let r = h
                        .call_with(
                            Method::POST,
                            &format!("/api/v1/decoys/{s}/rotate"),
                            Some(token),
                            Some(body.clone()),
                            &[("if-match", &tag)],
                        )
                        .await;
                    ("rotateDecoy", r)
                }
                _ => {
                    let r = h
                        .call_with(
                            Method::POST,
                            &format!("/api/v1/decoys/{s}/rotate"),
                            Some(token),
                            Some(body.clone()),
                            &[("if-match", "*")],
                        )
                        .await;
                    ("rotateDecoy", r)
                }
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

#[tokio::test]
async fn campaign_templates_are_written_by_deployers_and_audited() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let base = "/api/v1/fleet/templates";
    let one = "/api/v1/fleet/templates/new-campaign";
    let template = json!({
        "name": "new-campaign", "profile": "example-portal@1.0.0",
        "surfaces": [{"port": 443, "protocol": "https"}],
        "exposure": "external_unattributed",
        "placements": [{"sensor_group": "eu", "count": 1}]
    });
    let put = |tag: &str, body: Value, who: &str| {
        let (tag, who) = (tag.to_owned(), who.to_owned());
        async move {
            h.call_with(
                Method::PUT,
                one,
                Some(&who),
                Some(body),
                &[("if-match", &tag)],
            )
            .await
        }
    };
    let delete = |tag: &str, who: &str| {
        let (tag, who) = (tag.to_owned(), who.to_owned());
        async move {
            h.call_with(Method::DELETE, one, Some(&who), None, &[("if-match", &tag)])
                .await
        }
    };

    // Only those who may deploy write templates.
    for who in [&vic, &ann] {
        let r = h.post(base, who, template.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
        check(h, "createCampaignTemplate", &r);
    }
    assert_eq!(h.get(one, &vic).await.status, StatusCode::NOT_FOUND);

    // A log that cannot record the change does not let it happen.
    h.audit.set_failing(true);
    let r = h.post(base, &dee, template.clone()).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    h.audit.set_failing(false);
    assert_eq!(h.get(one, &vic).await.status, StatusCode::NOT_FOUND);

    // Refused as written.
    for (field, value, needle) in [
        ("name", json!(".."), "name"),
        ("name", json!("a/b"), "name"),
        ("surfaces", json!([]), "surfaces"),
        ("placements", json!([]), "placements"),
        (
            "placements",
            json!([{"sensor_group": "eu", "count": 100000}]),
            "1000",
        ),
        ("addresses_per_decoy", json!(17), "addresses_per_decoy"),
        ("duration_days", json!(0), "duration_days"),
        ("labels", json!({"rsh.campaign": "mine"}), "labels"),
        ("vuln_packs", json!(["nope"]), "no pack"),
    ] {
        let mut bad = template.clone();
        bad[field] = value;
        let r = h.post(base, &dee, bad).await;
        assert_eq!(r.code(), "validation_failed", "{field}: {}", r.text());
        assert!(r.text().contains(needle), "{needle}: {}", r.text());
        check(h, "createCampaignTemplate", &r);
    }
    let mut unknown = template.clone();
    unknown["profile"] = json!("example-portal@9.9.9");
    let r = h.post(base, &dee, unknown).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    check(h, "createCampaignTemplate", &r);

    // Create.
    let r = h.post(base, &dee, template.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "createCampaignTemplate", &r);
    assert!(audited(h, "fleet.template.create", "user:dee"));
    let r = h.post(base, &dee, template.clone()).await;
    assert_eq!(r.code(), "already_exists", "{}", r.text());
    check(h, "createCampaignTemplate", &r);
    let got = h.get(one, &vic).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    check(h, "getCampaignTemplate", &got);
    let tag = got.etag();

    // Writing it for the Internet exposes nothing: applying it still takes a second person.
    let r = h
        .post("/api/v1/personas", &dee, persona("template-1", None))
        .await;
    let edge = r.json["id"].as_str().unwrap().to_owned();
    let apply = format!("{one}/apply");
    let r = h
        .post(
            &apply,
            &dee,
            json!({"personas": [edge], "reason": "x", "activate": true}),
        )
        .await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    let r = h
        .post(&apply, &dee, json!({"personas": [edge], "reason": "x"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json["decoys"][0]["spec"]["exposure"], "lab");
    assert_eq!(r.json["decoys"][0]["spec"]["lifecycle"], "draft");
    assert_eq!(items(&r.json, "approvals_needed").len(), 1);

    // Replace: permission, precondition, name, audit.
    let mut changed = template.clone();
    changed["description"] = json!("edge devices");
    let r = put(&tag, changed.clone(), &ann).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = put("\"stale\"", changed.clone(), &dee).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    check(h, "replaceCampaignTemplate", &r);
    let mut renamed = changed.clone();
    renamed["name"] = json!("another");
    let r = put(&tag, renamed, &dee).await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    h.audit.set_failing(true);
    let r = put(&tag, changed.clone(), &dee).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    h.audit.set_failing(false);
    assert_eq!(h.get(one, &vic).await.json["description"], "");
    let r = put(&tag, changed.clone(), &dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "replaceCampaignTemplate", &r);
    assert_eq!(r.json["description"], "edge devices");
    assert!(audited(h, "fleet.template.replace", "user:dee"));
    let fresh = r.etag();
    assert_ne!(fresh, tag);
    let r = delete(&tag, &dee).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    check(h, "deleteCampaignTemplate", &r);

    // Delete.
    let r = delete(&fresh, &ann).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    h.audit.set_failing(true);
    let r = delete(&fresh, &dee).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    h.audit.set_failing(false);
    assert_eq!(h.get(one, &vic).await.status, StatusCode::OK);
    let r = delete(&fresh, &dee).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteCampaignTemplate", &r);
    assert!(audited(h, "fleet.template.delete", "user:dee"));
    assert_eq!(h.get(one, &vic).await.status, StatusCode::NOT_FOUND);
}

/// Templates written on one application are read, replaced and deleted on another over the same
/// stores.
#[allow(dead_code)]
pub(crate) async fn templates_survive(first: &Harness, second: &Harness) {
    let dee = first.token("dee", &["deception"]);
    common::seed_profile_version(
        first,
        &dee,
        "stored-portal@1.0.0",
        &"7a".repeat(32),
        "fleet",
    )
    .await;
    let template = json!({
        "name": "kept", "profile": "stored-portal@1.0.0",
        "surfaces": [{"port": 443, "protocol": "https"}], "exposure": "internal",
        "placements": [{"sensor_group": "eu", "count": 1}]
    });
    let r = first
        .post("/api/v1/fleet/templates", &dee, template.clone())
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let created = r.etag();
    let elsewhere = second.token("dee", &["deception"]);
    let path = "/api/v1/fleet/templates/kept";
    let r = second.get(path, &elsewhere).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.etag(), created);
    let mut changed = template;
    changed["duration_days"] = json!(14);
    let r = second
        .call_with(
            Method::PUT,
            path,
            Some(&elsewhere),
            Some(changed),
            &[("if-match", &created)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let replaced = r.etag();
    let r = first.get(path, &dee).await;
    assert_eq!(r.json["duration_days"], 14, "{}", r.text());
    let r = first
        .call_with(
            Method::DELETE,
            path,
            Some(&dee),
            None,
            &[("if-match", &replaced)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(
        second.get(path, &elsewhere).await.status,
        StatusCode::NOT_FOUND
    );
}

/// A withdrawn version is deployed by nothing: a template naming it cannot be written, and
/// one written before the withdrawal can no longer be applied.
#[tokio::test]
async fn a_template_naming_a_withdrawn_profile_is_refused() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let base = "/api/v1/fleet/templates";
    let template = |name: &str, profile: &str| {
        json!({
            "name": name, "profile": profile,
            "surfaces": [{"port": 443, "protocol": "https"}],
            "exposure": "lab",
            "placements": [{"sensor_group": "eu", "count": 1}]
        })
    };
    common::seed_profile_version(
        h,
        &dee,
        "example-portal@1.2.0",
        &"33".repeat(32),
        "withdrawn",
    )
    .await;
    let r = h
        .post(base, &dee, template("late", "example-portal@1.2.0"))
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("is withdrawn"), "{}", r.text());
    assert_eq!(
        h.get(&format!("{base}/late"), &dee).await.status,
        StatusCode::NOT_FOUND
    );

    common::seed_profile_version(h, &dee, "example-portal@1.3.0", &"44".repeat(32), "fleet").await;
    let r = h
        .post(base, &dee, template("early", "example-portal@1.3.0"))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let versions = h
        .app
        .port::<dyn Repository<Stored<ProfileVersion>>>()
        .unwrap();
    let current = versions.get("example-portal@1.3.0").await.unwrap().unwrap();
    let mut withdrawn = current.value.clone();
    withdrawn.spec.channel = ReleaseChannel::Withdrawn;
    versions
        .update("example-portal@1.3.0", current.revision, withdrawn)
        .await
        .unwrap();
    let before = items(&h.get("/api/v1/decoys", &dee).await.json, "items").len();
    let r = h
        .post(
            &format!("{base}/early/apply"),
            &dee,
            json!({"personas": [fx.personas[0]], "reason": "x"}),
        )
        .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("is withdrawn"), "{}", r.text());
    let after = items(&h.get("/api/v1/decoys", &dee).await.json, "items").len();
    assert_eq!(after, before);
}

/// Item of docs/03 §12: a decoy publicly tagged as a honeypot is a stored finding with its
/// source and date, recorded by an analyst or imported, shown in health with the advice to
/// rotate, and over once the decoy has moved or somebody clears it.
#[tokio::test]
async fn a_public_honeypot_tag_shows_in_health_and_advises_rotation() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = fx.dee.clone();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let one = decoy(&fx, &fx.personas[0], &[EU[0]], true).await;
    let two = decoy(&fx, &fx.personas[1], &[EU[1]], true).await;
    let draft = decoy(&fx, &fx.personas[2], &[EU[2]], false).await;
    let path = "/api/v1/fleet/honeypot-tags";
    let body = json!({"decoy": one, "source": "a search engine", "tag": "honeypot",
                      "reference": "https://search.example/host/198.51.100.10"});
    let r = h.post(path, &vic, body.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    check(h, "recordHoneypotTag", &r);
    let r = h.post(path, &ann, body.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "recordHoneypotTag", &r);
    assert_eq!(r.json["standing"], true);
    assert_eq!(r.json["origin"], "analyst");
    assert_eq!(r.json["addresses"], json!([EU[0]]));
    let first = r.json["id"].as_str().unwrap().to_owned();
    assert!(audited(h, "recordHoneypotTag", "user:ann"));
    // Said again: the standing finding is refreshed, not doubled.
    let r = h.post(path, &ann, body).await;
    assert_eq!(r.json["id"], first.as_str(), "{}", r.text());

    // What is not a finding is refused.
    for bad in [
        json!({"decoy": one, "source": "  ", "tag": "honeypot"}),
        json!({"decoy": one, "source": "x", "tag": "a\nb"}),
        json!({"decoy": one, "source": "x", "tag": "t", "address": "203.0.113.200"}),
        json!({"decoy": one, "source": "x", "tag": "t", "observed_at": "2099-01-01T00:00:00Z"}),
        json!({"decoy": one, "source": "x", "tag": "t", "extra": 1}),
    ] {
        let r = h.post(path, &ann, bad.clone()).await;
        assert_eq!(r.code(), "validation_failed", "{bad}: {}", r.text());
    }

    // An import by address: one decoy matches, one address belongs to nobody.
    let import = format!("{path}/import");
    let items = json!({"items": [
        {"address": EU[1], "source": "shared list", "tag": "honeypot"},
        {"address": "203.0.113.200", "source": "shared list", "tag": "honeypot"},
    ]});
    let r = h.post(&import, &dee, items.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "importHoneypotTags", &r);
    assert_eq!(r.json["recorded"], 1);
    assert_eq!(r.json["refreshed"], 0);
    assert_eq!(r.json["unmatched"], json!(["203.0.113.200"]));
    let r = h.post(&import, &dee, items).await;
    assert_eq!(r.json["recorded"], 0, "{}", r.text());
    assert_eq!(r.json["refreshed"], 1);

    let r = h.get("/api/v1/fleet/health", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "getFleetHealth", &r);
    let entry = |v: &Value, id: &str| {
        v["decoys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id)
            .cloned()
            .unwrap()
    };
    for id in [&one, &two] {
        let d = entry(&r.json, id);
        assert_eq!(d["burn"], "burned", "{d}");
        assert_eq!(d["rotation"]["because"], "honeypot_tag", "{d}");
        assert!(d["rotation"]["since"].is_string(), "{d}");
        let tags = d["honeypot_tags"].as_array().unwrap();
        assert!(tags[0].as_str().unwrap().contains("honeypot ("), "{d}");
        // Nobody reported on these decoys: the findings are no telemetry of zeros.
        assert!(d.get("telemetry").is_none(), "{d}");
    }
    // Seen again later: the advice still says since when.
    let since = entry(&r.json, &one)["rotation"]["since"].clone();
    let later = rsh_core::Timestamp::from_unix_seconds(
        rsh_core::Timestamp::now(h.env.as_ref()).unix_seconds() + 3600,
    )
    .unwrap();
    let r = h
        .post(
            path,
            &ann,
            json!({"decoy": one, "source": "a search engine", "tag": "honeypot",
                   "observed_at": later}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_ne!(
        r.json["observed_at"],
        r.json["first_observed_at"],
        "{}",
        r.text()
    );
    let r = h.get("/api/v1/fleet/health", &vic).await;
    assert_eq!(entry(&r.json, &one)["rotation"]["since"], since);

    // A draft decoy answers nowhere: the finding is shown, and no rotation is advised.
    let r = h
        .post(
            path,
            &ann,
            json!({"decoy": draft, "source": "a report", "tag": "honeypot"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let draft_finding = r.json["id"].as_str().unwrap().to_owned();
    let r = h.get("/api/v1/fleet/health", &vic).await;
    let d = entry(&r.json, &draft);
    assert_eq!(d["burn"], "not_exposed", "{d}");
    assert!(d.get("rotation").is_none(), "{d}");
    assert!(d.get("telemetry").is_none(), "{d}");
    assert!(
        d["reasons"].to_string().contains("tagged as a honeypot"),
        "{d}"
    );
    let r = h
        .post(&format!("{path}/{draft_finding}/clear"), &ann, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .get(&format!("{path}?q={}", enc("standing:true")), &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "listHoneypotTags", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2, "{}", r.text());

    // A finding judged wrong stays listed and counts no longer.
    let clear = format!("{path}/{first}/clear");
    let r = h
        .post(&clear, &ann, json!({"note": "a test of theirs"}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "clearHoneypotTag", &r);
    assert_eq!(r.json["standing"], false);
    assert_eq!(r.json["cleared_by"], "user:ann");
    let r = h.get("/api/v1/fleet/health", &vic).await;
    let d = entry(&r.json, &one);
    assert_ne!(d["burn"], "burned", "{d}");
    assert!(d.get("rotation").is_none(), "{d}");

    // Moving the decoy ends a finding about the address it left.
    let r = rotate(
        h,
        &dee,
        &two,
        json!({"addresses": [EU[5]], "persona": fx.personas[5],
               "reason": "publicly listed as a honeypot"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get("/api/v1/fleet/health", &vic).await;
    let d = entry(&r.json, &two);
    assert_ne!(d["burn"], "burned", "{d}");
    let r = h
        .get(&format!("{path}?q={}", enc("standing:false")), &vic)
        .await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 3, "{}", r.text());
}
