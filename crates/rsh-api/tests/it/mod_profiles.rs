//! Profile studio and fidelity lab: the profile list, scorecards and diffs, corpora, the miss
//! queue, the release pipeline with its gate and two-person override, and vuln packs carried
//! by a signed desired state.
//!
//! Records come from `tests/fixtures/mod-estate/illustrative-estate.json` (invented: a fictional
//! product, fictional packs and CVE numbers, documentation addresses).

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::ids::MissId;
use rsh_api::modules::fleet::model::{LocalSigner, Published, Signer};
use rsh_api::modules::profiles::model::{BundleRecord, CorpusSet, DiffReport, Miss, Scorecard};
use rsh_api::modules::profiles::ports::{
    FidelityLab, MemoryLab, MemoryProfileRegistry, ProfileRegistry,
};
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
    reg: Arc<MemoryProfileRegistry>,
    lab: Arc<MemoryLab>,
    /// Miss identifiers in fixture order.
    misses: Vec<String>,
    trusted: TrustedKeys,
    key_id: String,
    ids: TestEnv,
}

async fn setup() -> Fx {
    let e = estate();
    let reg = Arc::new(MemoryProfileRegistry::default());
    for b in items(&e, "bundles") {
        reg.insert(serde_json::from_value::<BundleRecord>(b).unwrap());
    }
    let lab = Arc::new(MemoryLab::default());
    for s in items(&e, "scorecards") {
        lab.insert_scorecard(serde_json::from_value::<Scorecard>(s).unwrap());
    }
    for d in items(&e, "diffs") {
        lab.insert_diff(serde_json::from_value::<DiffReport>(d).unwrap());
    }
    let signer = Arc::new(LocalSigner::generate(&TestEnv::new(common::START, 99)));
    let mut trusted = TrustedKeys::new();
    trusted.insert(signer.key_id(), signer.verifying_key());
    let key_id = signer.key_id();
    let (r, l) = (reg.clone(), lab.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ProfileRegistry>(r)
            .with_port::<dyn FidelityLab>(l)
            .with_port::<dyn Signer>(signer)
    })
    .await;
    let corpora = h.app.port::<dyn Repository<CorpusSet>>().unwrap();
    for c in items(&e, "corpora") {
        let c: CorpusSet = serde_json::from_value(c).unwrap();
        corpora.insert(&c.id.clone(), c).await.unwrap();
    }
    let ids = TestEnv::new(common::START, 555);
    let repo = h.app.port::<dyn Repository<Miss>>().unwrap();
    let mut misses = Vec::new();
    for mut m in items(&e, "misses") {
        let id = MissId::generate(&ids).to_string();
        m["id"] = json!(id);
        let m: Miss = serde_json::from_value(m).unwrap();
        repo.insert(&id, m).await.unwrap();
        misses.push(id);
    }
    Fx {
        h,
        reg,
        lab,
        misses,
        trusted,
        key_id,
        ids,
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

async fn post_if(h: &Harness, path: &str, token: &str, etag: &str, body: Value) -> Resp {
    h.call_with(
        Method::POST,
        path,
        Some(token),
        Some(body),
        &[("if-match", etag)],
    )
    .await
}

async fn register(h: &Harness, token: &str, profile: &str, digest: &str, channel: &str) {
    common::seed_profile_version(h, token, profile, &digest.repeat(32), channel).await;
}

fn audited(h: &Harness, action: &str, actor: &str) -> bool {
    h.audit.records().iter().any(|r| {
        r.action == action
            && r.actor.id == actor
            && format!("{:?}", r.outcome).to_lowercase() == "success"
    })
}

#[tokio::test]
async fn profiles_scorecards_diffs_and_corpora() {
    let Fx { h, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    register(&h, &dee, "example-portal@1.0.0", "11", "fleet").await;
    register(&h, &dee, "example-portal@1.1.0", "22", "canary").await;
    register(&h, &dee, "example-portal@1.2.0", "33", "development").await;

    // Profile list: registered versions beside registry bundles.
    let r = h.get("/api/v1/profiles", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "listProfiles", &r);
    let rows = items(&r.json, "items");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["name"], "example-gateway");
    let portal = &rows[1];
    assert_eq!(portal["fleet"], "1.0.0");
    assert_eq!(portal["canary"], "1.1.0");
    assert_eq!(portal["open_misses"], 2);
    assert_eq!(portal["versions"].as_array().unwrap().len(), 4);
    assert_eq!(portal["versions"][3]["signature"], "rejected");
    assert!(
        portal["versions"][3].get("channel").is_none(),
        "registry only"
    );
    assert_eq!(portal["versions"][0]["digest_matches"], true);
    let r = h.get("/api/v1/profiles?limit=1", &vic).await;
    check(&h, "listProfiles", &r);
    assert_eq!(items(&r.json, "items").len(), 1);
    let cursor = r.json["next_cursor"].as_str().unwrap().to_owned();
    let r = h
        .get(
            &format!("/api/v1/profiles?limit=1&cursor={}", enc(&cursor)),
            &vic,
        )
        .await;
    check(&h, "listProfiles", &r);
    assert_eq!(r.json["items"][0]["name"], "example-portal");
    let r = h.get("/api/v1/profiles?q=gate:failed", &vic).await;
    check(&h, "listProfiles", &r);
    assert_eq!(items(&r.json, "items").len(), 1);
    let r = h.get("/api/v1/profiles?sort=-open_misses", &vic).await;
    assert_eq!(r.json["items"][0]["name"], "example-portal");
    let r = h.get("/api/v1/profiles?q=colour:red", &vic).await;
    assert_eq!(r.code(), "invalid_filter", "{}", r.text());
    check(&h, "listProfiles", &r);
    let r = h.call(Method::GET, "/api/v1/profiles", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    check(&h, "listProfiles", &r);

    // Scorecard: most advanced channel first, with the lab's layers and the miss statistics.
    let r = h
        .get("/api/v1/profiles/example-portal/scorecard", &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "getFidelityScorecard", &r);
    assert_eq!(r.json["versions"][0]["profile"], "example-portal@1.0.0");
    assert_eq!(r.json["versions"][0]["scorecard"]["verdict"], "pass");
    assert_eq!(
        r.json["versions"][0]["scorecard"]["layers"][3]["state"],
        "not-measured"
    );
    assert_eq!(r.json["versions"][1]["gate"]["status"], "failed");
    assert_eq!(r.json["misses"]["open"], 2);
    assert_eq!(r.json["misses"]["requests"], 17);
    let r = h
        .get(
            "/api/v1/profiles/example-portal/scorecard?version=1.1.0",
            &vic,
        )
        .await;
    check(&h, "getFidelityScorecard", &r);
    assert_eq!(r.json["versions"].as_array().unwrap().len(), 1);
    let r = h
        .get(
            "/api/v1/profiles/example-portal/scorecard?version=9.9.9",
            &vic,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    check(&h, "getFidelityScorecard", &r);
    let r = h.get("/api/v1/profiles/Bad%20Name/scorecard", &vic).await;
    assert_eq!(r.code(), "invalid_parameter", "{}", r.text());
    check(&h, "getFidelityScorecard", &r);
    let r = h
        .get("/api/v1/profiles/no-such-profile/scorecard", &vic)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = h
        .get("/api/v1/profiles/example-portal/scorecard?colour=red", &vic)
        .await;
    assert_eq!(r.code(), "invalid_parameter", "{}", r.text());
    check(&h, "getFidelityScorecard", &r);

    // Diff: the fleet version by default; reference bytes beside decoy bytes.
    let r = h.get("/api/v1/profiles/example-portal/diff", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "getProfileDiff", &r);
    assert_eq!(r.json["profile"], "example-portal@1.0.0");
    assert_eq!(r.json["probes"].as_array().unwrap().len(), 3);
    assert_eq!(r.json["omitted"], 0);
    let r = h
        .get(
            "/api/v1/profiles/example-portal/diff?failed_only=true",
            &vic,
        )
        .await;
    check(&h, "getProfileDiff", &r);
    assert_eq!(r.json["probes"].as_array().unwrap().len(), 1);
    assert_eq!(
        r.json["probes"][0]["findings"][0]["expected"],
        "ExampleHTTPd/1.0"
    );
    assert_eq!(
        r.json["probes"][0]["findings"][0]["actual"],
        "ExampleHTTPd/1.1"
    );
    assert_eq!(r.json["omitted"], 2);
    let r = h
        .get("/api/v1/profiles/example-portal/diff?limit=1", &vic)
        .await;
    assert_eq!(r.json["omitted"], 2);
    let r = h
        .get("/api/v1/profiles/example-portal/diff?limit=0", &vic)
        .await;
    assert_eq!(r.code(), "invalid_parameter");
    check(&h, "getProfileDiff", &r);
    let r = h
        .get("/api/v1/profiles/example-portal/diff?version=1.1.0", &vic)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "no diff measured");
    check(&h, "getProfileDiff", &r);

    // Corpora.
    let r = h.get("/api/v1/corpora", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "listCorpora", &r);
    assert_eq!(items(&r.json, "items").len(), 3);
    assert_eq!(r.json["items"][0]["set"], "ssh-baseline");
    let r = h.get("/api/v1/corpora?q=service:ssh", &vic).await;
    check(&h, "listCorpora", &r);
    assert_eq!(items(&r.json, "items").len(), 1);
    let r = h.get("/api/v1/corpora?sort=-probes&limit=2", &vic).await;
    check(&h, "listCorpora", &r);
    assert_eq!(r.json["items"][0]["id"], "web-baseline@3");
    assert!(r.json["next_cursor"].is_string());
}

#[tokio::test]
async fn miss_queue_replay_and_close() {
    let Fx { h, lab, misses, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    register(&h, &dee, "example-portal@1.0.0", "11", "fleet").await;
    register(&h, &dee, "example-portal@1.1.0", "22", "canary").await;

    let r = h.get("/api/v1/misses", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "listMisses", &r);
    assert_eq!(items(&r.json, "items").len(), 3);
    assert_eq!(
        r.json["items"][0]["profile"], "example-gateway@2.0.0",
        "newest first"
    );
    let r = h.get("/api/v1/misses?q=method:PROPFIND", &vic).await;
    check(&h, "listMisses", &r);
    assert_eq!(items(&r.json, "items").len(), 1);
    let r = h.get("/api/v1/misses?sort=-count&limit=1", &vic).await;
    check(&h, "listMisses", &r);
    assert_eq!(r.json["items"][0]["count"], 14);
    assert!(r.json["next_cursor"].is_string());

    // Replay.
    let replay = |i: usize| format!("/api/v1/misses/{}/replay", misses[i]);
    let r = h.post(&replay(0), &ann, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(&h, "replayMiss", &r);
    let r = h
        .post(&replay(0), &dee, json!({"reference": "Not Valid"}))
        .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    check(&h, "replayMiss", &r);
    let r = h
        .post(&replay(0), &dee, json!({"reference": "unpatched"}))
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    check(&h, "replayMiss", &r);
    assert_eq!(r.json["job"]["state"], "queued");
    assert_eq!(r.json["miss"]["status"], "replaying");
    assert_eq!(lab.replays.lock().len(), 1);
    assert!(audited(&h, "profiles.miss.replay", "user:dee"));
    let r = h.post(&replay(0), &dee, json!({})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    check(&h, "replayMiss", &r);
    let r = h.post(&replay(1), &dee, json!({})).await;
    assert_eq!(
        r.code(),
        "policy_violation",
        "no raw request kept: {}",
        r.text()
    );
    check(&h, "replayMiss", &r);

    // Close.
    let get_tag = |i: usize| {
        let h = &h;
        let vic = vic.clone();
        let id = misses[i].clone();
        async move {
            let r = h.get(&format!("/api/v1/misses?q=id:{id}"), &vic).await;
            r.json["items"][0]["etag"].as_str().unwrap().to_owned()
        }
    };
    let close = |i: usize| format!("/api/v1/misses/{}/close", misses[i]);
    let tag = get_tag(0).await;
    let fixed =
        json!({"resolution": "fixed", "fixed_in": "example-portal@1.1.0", "note": "route added"});
    let r = h.post(&close(0), &dee, fixed.clone()).await;
    assert_eq!(r.code(), "precondition_required");
    check(&h, "closeMiss", &r);
    let r = post_if(&h, &close(0), &dee, "\"miss-stale\"", fixed.clone()).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    check(&h, "closeMiss", &r);
    let r = post_if(&h, &close(0), &ann, &tag, fixed.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for (body, field) in [
        (json!({"resolution": "fixed"}), "fixed_in"),
        (
            json!({"resolution": "fixed", "fixed_in": "example-gateway@2.0.0"}),
            "fixed_in",
        ),
        (
            json!({"resolution": "fixed", "fixed_in": "example-portal@1.0.0"}),
            "fixed_in",
        ),
        (
            json!({"resolution": "fixed", "fixed_in": "example-portal@7.7.7"}),
            "fixed_in",
        ),
        (
            json!({"resolution": "accepted", "fixed_in": "example-portal@1.1.0"}),
            "fixed_in",
        ),
        (json!({"resolution": "duplicate"}), "duplicate_of"),
        (
            json!({"resolution": "accepted", "note": "x".repeat(2001)}),
            "note",
        ),
    ] {
        let r = post_if(&h, &close(0), &dee, &tag, body).await;
        assert_eq!(r.code(), "validation_failed", "{field}: {}", r.text());
        assert!(r.text().contains(field), "{}", r.text());
        check(&h, "closeMiss", &r);
    }
    let r = post_if(&h, &close(0), &dee, &tag, fixed.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "closeMiss", &r);
    assert_eq!(r.json["status"], "closed");
    assert_eq!(r.json["closure"]["closed_by"], "user:dee");
    assert_eq!(r.json["closure"]["fixed_in"], "example-portal@1.1.0");
    assert_eq!(r.etag(), r.json["etag"].as_str().unwrap());
    assert!(audited(&h, "profiles.miss.close", "user:dee"));
    let r = post_if(&h, &close(0), &dee, &r.etag(), fixed.clone()).await;
    assert_eq!(r.code(), "conflict", "already closed: {}", r.text());
    let r = h.post(&replay(0), &dee, json!({})).await;
    assert_eq!(r.code(), "conflict", "a closed miss is not replayed");

    // Duplicate.
    let tag = get_tag(1).await;
    let r = post_if(
        &h,
        &close(1),
        &dee,
        &tag,
        json!({"resolution": "duplicate", "duplicate_of": misses[1]}),
    )
    .await;
    assert_eq!(r.code(), "validation_failed");
    let r = post_if(
        &h,
        &close(1),
        &dee,
        &tag,
        json!({"resolution": "duplicate", "duplicate_of": misses[0]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .get("/api/v1/profiles/example-portal/scorecard", &vic)
        .await;
    assert_eq!(r.json["misses"]["closed"], 2);
    assert_eq!(r.json["misses"]["open"], 0);
}

#[tokio::test]
async fn promotion_needs_a_passed_gate_and_a_verified_signature_or_a_two_person_override() {
    let Fx { h, reg, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    for (p, d) in [
        ("example-portal@1.0.0", "11"),
        ("example-portal@1.1.0", "22"),
        ("example-portal@1.2.0", "33"),
        ("example-portal@1.3.0", "44"),
        ("example-gateway@2.0.0", "55"),
        ("example-portal@1.5.0", "88"),
        ("example-portal@9.0.0", "99"),
    ] {
        register(&h, &dee, p, d, "development").await;
    }
    let mut mismatch: BundleRecord =
        serde_json::from_value(estate()["bundles"][0].clone()).unwrap();
    mismatch.profile = "example-portal@1.5.0".parse().unwrap();
    reg.insert(mismatch);
    let path = |p: &str| format!("/api/v1/profile-versions/{p}/promote");
    let canary = json!({"channel": "canary"});

    // A passing version moves development → canary → fleet, one step at a time.
    let p = "example-portal@1.0.0";
    let r = h.post(&path(p), &dee, canary.clone()).await;
    assert_eq!(r.code(), "precondition_required");
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(
        &h,
        &path(p),
        &dee,
        "\"profile_version-stale\"",
        canary.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(&h, &path(p), &ann, &vtag(&h, &dee, p).await, canary.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "fleet"}),
    )
    .await;
    assert_eq!(r.code(), "policy_violation", "canary first: {}", r.text());
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"reason": "x"}}),
    )
    .await;
    assert_eq!(
        r.code(),
        "validation_failed",
        "no override needed: {}",
        r.text()
    );
    let r = post_if(&h, &path(p), &dee, &vtag(&h, &dee, p).await, canary.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    assert_eq!(r.json["status"], "promoted");
    assert_eq!(r.json["version"]["spec"]["channel"], "canary");
    assert!(audited(&h, "profiles.version.promote", "user:dee"));
    let r = post_if(&h, &path(p), &dee, &vtag(&h, &dee, p).await, canary.clone()).await;
    assert_eq!(r.code(), "conflict");
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "fleet"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "withdrawn"}),
    )
    .await;
    assert_eq!(r.code(), "policy_violation");

    // Gate failed, signature unverified, not measured, unknown to the registry: refused.
    for (p, needle) in [
        ("example-portal@1.1.0", "gate: bytes: parity 0.91"),
        ("example-portal@1.2.0", "signature: unverified"),
        ("example-gateway@2.0.0", "gate: not measured"),
        ("example-portal@9.0.0", "registry"),
    ] {
        let r = post_if(&h, &path(p), &dee, &vtag(&h, &dee, p).await, canary.clone()).await;
        assert_eq!(r.code(), "policy_violation", "{p}: {}", r.text());
        assert!(r.text().contains(needle), "{p}: {}", r.text());
        check(&h, "promoteProfileVersion", &r);
    }
    // A rejected signature or a digest that differs from the registry's: never, even overridden.
    for (p, needle) in [
        ("example-portal@1.3.0", "signature: rejected"),
        ("example-portal@1.5.0", "digest"),
    ] {
        let r = post_if(
            &h,
            &path(p),
            &dee,
            &vtag(&h, &dee, p).await,
            json!({"channel": "canary", "override": {"reason": "ship it"}}),
        )
        .await;
        assert_eq!(r.code(), "policy_violation", "{p}: {}", r.text());
        assert!(r.text().contains(needle), "{p}: {}", r.text());
    }

    // Two-person override: requested by one person, executed by another.
    let p = "example-portal@1.1.0";
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {}}),
    )
    .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"reason": "  "}}),
    )
    .await;
    assert_eq!(r.code(), "validation_failed", "{}", r.text());
    let request = json!({"channel": "canary", "override": {"reason": "CHG-42: timing drift is a lab artefact"}});
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        request.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    assert_eq!(r.json["status"], "pending_approval");
    assert_eq!(
        r.json["version"]["spec"]["channel"], "development",
        "nothing moved yet"
    );
    let ovr = r.json["gate_override"]["id"].as_str().unwrap().to_owned();
    assert!(ovr.starts_with("apv_"));
    assert!(audited(&h, "profiles.version.override_request", "user:dee"));
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        request.clone(),
    )
    .await;
    assert_eq!(
        r.code(),
        "conflict",
        "one pending request per promotion: {}",
        r.text()
    );
    assert_eq!(r.json["approval_id"], ovr.as_str());
    let execute = json!({"channel": "canary", "override": {"request": ovr, "comment": "agreed"}});
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        execute.clone(),
    )
    .await;
    assert_eq!(r.code(), "self_approval_forbidden", "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(
        &h,
        &path(p),
        &ann,
        &vtag(&h, &dee, p).await,
        execute.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A machine key cannot be the second person.
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "ci", "roles": ["deception"], "description": "ci"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let machine = r.json["token"].as_str().unwrap().to_owned();
    let r = post_if(
        &h,
        &path(p),
        &machine,
        &vtag(&h, &dee, p).await,
        execute.clone(),
    )
    .await;
    assert_eq!(r.code(), "human_required", "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    let r = post_if(
        &h,
        &path(p),
        &machine,
        &vtag(&h, &dee, p).await,
        request.clone(),
    )
    .await;
    assert_eq!(r.code(), "human_required", "{}", r.text());
    let both = json!({"channel": "canary", "override": {"reason": "x", "request": ovr}});
    assert_eq!(
        post_if(&h, &path(p), &dan, &vtag(&h, &dee, p).await, both)
            .await
            .code(),
        "validation_failed"
    );
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        execute.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    assert_eq!(r.json["status"], "promoted");
    assert_eq!(r.json["version"]["spec"]["channel"], "canary");
    assert_eq!(r.json["gate_override"]["status"], "executed");
    assert_eq!(r.json["gate_override"]["requested_by"], "user:dee");
    assert_eq!(r.json["gate_override"]["approved_by"], "user:dan");
    let recs = h.audit.records();
    let rec = recs
        .iter()
        .find(|r| r.action == "profiles.version.promote_override")
        .expect("the promotion is audited");
    assert_eq!(rec.actor.id, "user:dan");
    assert_eq!(rec.approval.map(|a| a.to_string()), Some(ovr.clone()));
    // The request is spent.
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        json!({"channel": "fleet", "override": {"request": ovr}}),
    )
    .await;
    assert_eq!(
        r.code(),
        "validation_failed",
        "another channel: {}",
        r.text()
    );

    // The override stays on the version, wherever the version is shown.
    let r = h.get("/api/v1/profiles", &dee).await;
    let shown = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|i| i["versions"].as_array().unwrap().clone())
        .find(|v| v["profile"] == p)
        .unwrap_or_else(|| panic!("{}", r.text()));
    assert_eq!(shown["gate_override"]["status"], "executed", "{shown}");
    let r = h
        .get(
            "/api/v1/profiles/example-portal/scorecard?version=1.1.0",
            &dee,
        )
        .await;
    assert_eq!(
        r.json["versions"][0]["gate_override"]["status"],
        "executed",
        "{}",
        r.text()
    );

    // A bundle the registry does not know was measured by nobody: never `passed`, neither on
    // its scorecard nor after an override released it.
    let unknown = "example-portal@9.0.0";
    let r = h
        .get(
            "/api/v1/profiles/example-portal/scorecard?version=9.0.0",
            &dee,
        )
        .await;
    assert_eq!(
        r.json["versions"][0]["gate"]["status"],
        "not_measured",
        "{}",
        r.text()
    );
    let r = post_if(
        &h,
        &path(unknown),
        &dee,
        &vtag(&h, &dee, unknown).await,
        json!({"channel": "canary", "override": {"reason": "lab build"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let released = r.json["gate_override"]["id"].clone();
    let r = post_if(
        &h,
        &path(unknown),
        &dan,
        &vtag(&h, &dee, unknown).await,
        json!({"channel": "canary", "override": {"request": released}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["gate"], "not_measured", "{}", r.text());

    // Expired.
    let p = "example-gateway@2.0.0";
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"reason": "pilot"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let expiring = r.json["gate_override"]["id"].as_str().unwrap().to_owned();
    h.env.advance(Duration::from_secs(86_400 + 1));
    // Tokens are minted against the test clock: new ones after the jump.
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"request": expiring}}),
    )
    .await;
    assert_eq!(r.code(), "approval_expired", "{}", r.text());
    check(&h, "promoteProfileVersion", &r);

    // Stale: the version changed, or its gate changed, after the request.
    let p = "example-portal@1.2.0";
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"reason": "key rotation"}}),
    )
    .await;
    let stale = r.json["gate_override"]["id"].as_str().unwrap().to_owned();
    let cur = h.get(&format!("/api/v1/profile-versions/{p}"), &dee).await;
    let mut spec = cur.json["spec"].clone();
    spec["notes"] = json!("edited");
    let r = h
        .call_with(
            Method::PUT,
            &format!("/api/v1/profile-versions/{p}"),
            Some(&dee),
            Some(spec),
            &[("if-match", &cur.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"request": stale}}),
    )
    .await;
    assert_eq!(r.code(), "approval_stale", "{}", r.text());
    check(&h, "promoteProfileVersion", &r);
    let p = "example-gateway@2.0.0";
    let r = post_if(
        &h,
        &path(p),
        &dee,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"reason": "again"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let regated = r.json["gate_override"]["id"].as_str().unwrap().to_owned();
    let mut b: BundleRecord = serde_json::from_value(estate()["bundles"][4].clone()).unwrap();
    b.gate.status = rsh_api::modules::profiles::model::GateStatus::Failed;
    b.gate.reasons = vec!["detectors: flagged by a public detector".into()];
    reg.insert(b);
    let r = post_if(
        &h,
        &path(p),
        &dan,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"request": regated}}),
    )
    .await;
    assert_eq!(r.code(), "approval_stale", "{}", r.text());
    let r = h.get(&format!("/api/v1/profile-versions/{p}"), &dee).await;
    assert_eq!(r.json["spec"]["channel"], "development");
}

async fn vtag(h: &Harness, token: &str, p: &str) -> String {
    h.get(&format!("/api/v1/profile-versions/{p}"), token)
        .await
        .etag()
}

async fn deployed_decoy(fx: &Fx, token: &str) -> String {
    let h = &fx.h;
    register(h, token, "example-portal@1.0.0", "11", "fleet").await;
    let r = h
        .post(
            "/api/v1/personas",
            token,
            json!({
                "persona": "portal-01",
                "host": {"hostname": "portal-01", "fqdn": "portal-01.corp.example", "dns_domain": "corp.example"},
                "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
                "timezone": "UTC", "install_date": "2025-01-01T00:00:00Z", "last_boot": "2025-12-01T00:00:00Z",
                "accounts": []
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let prs = r.json["id"].as_str().unwrap().to_owned();
    let sns = rsh_core::SensorId::generate(&fx.ids).to_string();
    let r = h
        .post(
            "/api/v1/sensors",
            token,
            json!({"id": sns, "name": "sensor-eu-1", "group": "eu", "addresses": ["198.51.100.10", "198.51.100.11"],
                   "tunnel_public_key": "dGVzdC1rZXk", "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let dcy = rsh_core::DecoyId::generate(&fx.ids).to_string();
    let r = h
        .post(
            "/api/v1/decoys",
            token,
            json!({"id": dcy, "persona": prs,
                   "profiles": [{"profile": "example-portal@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
                   "addresses": ["198.51.100.10"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    dcy
}

#[tokio::test]
async fn vuln_packs_reach_nodes_only_through_a_signed_desired_state() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = h.token("dee", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let dcy = deployed_decoy(&fx, &dee).await;
    let decoy = format!("/api/v1/decoys/{dcy}");
    let path = format!("{decoy}/vuln-packs");
    let put = |body: Value, etag: String, token: String| {
        let path = path.clone();
        async move {
            h.call_with(
                Method::PUT,
                &path,
                Some(&token),
                Some(body),
                &[("if-match", &etag)],
            )
            .await
        }
    };
    let packs = |list: Value| json!({"profiles": [{"profile": "example-portal@1.0.0", "vuln_packs": list}], "reason": "campaign"});

    // A draft is not in the desired state: the change is recorded, nothing is published.
    let tag = h.get(&decoy, &dee).await.etag();
    let r = h
        .call(
            Method::PUT,
            &path,
            Some(&dee),
            Some(packs(json!(["example-path-traversal"]))),
        )
        .await;
    assert_eq!(r.code(), "precondition_required");
    check(h, "setDecoyVulnPacks", &r);
    let r = put(
        packs(json!(["example-path-traversal"])),
        tag.clone(),
        ann.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    check(h, "setDecoyVulnPacks", &r);
    for (body, needle) in [
        (packs(json!(["no-such-pack"])), "no pack"),
        (
            packs(json!(["example-path-traversal", "example-path-traversal"])),
            "listed twice",
        ),
        (
            json!({"profiles": [{"profile": "example-portal@1.1.0", "vuln_packs": []}]}),
            "not bound",
        ),
        (json!({"profiles": []}), "profiles"),
    ] {
        let r = put(body, tag.clone(), dee.clone()).await;
        assert_eq!(r.code(), "validation_failed", "{needle}: {}", r.text());
        assert!(r.text().contains(needle), "{}", r.text());
        check(h, "setDecoyVulnPacks", &r);
    }
    let r = put(
        packs(json!(["example-path-traversal"])),
        "\"decoy-stale\"".into(),
        dee.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = put(
        packs(json!(["example-path-traversal"])),
        tag.clone(),
        dee.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "setDecoyVulnPacks", &r);
    assert!(r.json.get("publication").is_none(), "{}", r.text());
    assert_eq!(
        r.json["decoy"]["spec"]["profiles"][0]["vuln_packs"][0],
        "example-path-traversal"
    );
    assert!(audited(h, "profiles.decoy.vuln_packs", "user:dee"));

    // Deployed: every change goes out as a new signed desired state.
    let r = h
        .call_with(
            Method::POST,
            &format!("{decoy}/lifecycle"),
            Some(&dee),
            Some(json!({"state": "active"})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = put(packs(json!(["example-auth-bypass"])), r.etag(), dee.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "setDecoyVulnPacks", &r);
    // Activating the decoy published generation 1; this change publishes the next.
    assert_eq!(r.json["publication"]["generation"], 2, "{}", r.text());
    assert_eq!(r.json["publication"]["key_id"], fx.key_id.as_str());
    assert!(audited(h, "fleet.desired_state.publish", "user:dee"));
    let published = h.app.port::<dyn Repository<Published>>().unwrap();
    let p = published.get("desired_state").await.unwrap().unwrap().value;
    let doc = &p.documents["farm"];
    let state: Value = doc
        .verify(&doc.kind, &fx.trusted, 1 << 22)
        .expect("signature verifies");
    let d = state["decoys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == dcy.as_str())
        .unwrap()
        .clone();
    assert_eq!(
        d["profiles"][0]["vuln_packs"],
        json!(["example-auth-bypass"])
    );

    // A change the desired state would refuse is refused before anything is written.
    let other = rsh_core::DecoyId::generate(&fx.ids).to_string();
    let prs = h.get(&decoy, &dee).await.json["spec"]["persona"].clone();
    let r = h
        .post(
            "/api/v1/decoys",
            &dee,
            json!({"id": other, "persona": prs,
                   "profiles": [{"profile": "example-portal@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
                   "addresses": ["198.51.100.10"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/decoys/{other}/lifecycle"),
            Some(&dee),
            Some(json!({"state": "active"})),
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let before = h.get(&decoy, &dee).await;
    let generation = published
        .get("desired_state")
        .await
        .unwrap()
        .unwrap()
        .value
        .generation;
    let r = put(packs(json!([])), before.etag(), dee.clone()).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    assert!(r.text().contains("address_conflict"), "{}", r.text());
    check(h, "setDecoyVulnPacks", &r);
    let after = h.get(&decoy, &dee).await;
    assert_eq!(before.etag(), after.etag(), "nothing was written");
    assert_eq!(
        published
            .get("desired_state")
            .await
            .unwrap()
            .unwrap()
            .value
            .generation,
        generation,
        "nothing was published"
    );
}

/// The module's operations are implemented, and their request examples match their schemas
/// (the crate-wide example test stops at the first invalid example of any module).
#[tokio::test]
async fn operations_are_implemented_and_examples_match() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let ops = [
        "listProfiles",
        "getFidelityScorecard",
        "getProfileDiff",
        "listCorpora",
        "listMisses",
        "replayMiss",
        "closeMiss",
        "promoteProfileVersion",
        "setDecoyVulnPacks",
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
        Just(json!("canary")),
        Just(json!("fleet")),
        Just(json!("fixed")),
        Just(json!("duplicate")),
        Just(json!("example-portal@1.1.0")),
        Just(json!("apv_0123456789abcdefghjkmnpqrs")),
        Just(json!(["example-auth-bypass"])),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map(
                prop_oneof![
                    Just("channel".to_owned()),
                    Just("override".to_owned()),
                    Just("reason".to_owned()),
                    Just("request".to_owned()),
                    Just("resolution".to_owned()),
                    Just("fixed_in".to_owned()),
                    Just("duplicate_of".to_owned()),
                    Just("reference".to_owned()),
                    Just("profiles".to_owned()),
                    Just("profile".to_owned()),
                    Just("vuln_packs".to_owned()),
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
    let tokens = [h.token("dee", &["deception"]), h.token("vic", &["viewer"])];
    let dcy = rt.block_on(deployed_decoy(&fx, &tokens[0]));
    rt.block_on(register(
        h,
        &tokens[0],
        "example-portal@1.1.0",
        "22",
        "development",
    ));
    let segs = vec![
        fx.misses[0].clone(),
        fx.misses[1].clone(),
        dcy.clone(),
        "example-portal".to_owned(),
        "example-portal@1.1.0".to_owned(),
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
        0usize..9,
        prop_oneof![proptest::sample::select(segs), "\\PC{0,30}"],
        json_value(),
        "[a-z_.:@\\-* 0-9]{0,30}",
        0usize..2,
        any::<bool>(),
    );
    let result = runner.run(&strategy, |(op, seg, body, q, who, fresh)| {
        let s = enc(&seg);
        let token = &tokens[who];
        let (op_id, r) = rt.block_on(async {
            let tagged = |get: String, path: String, method: Method| {
                let body = body.clone();
                async move {
                    let tag = if fresh {
                        let t = h.get(&get, token).await;
                        let t = if t.etag().is_empty() {
                            t.json["items"][0]["etag"]
                                .as_str()
                                .unwrap_or("*")
                                .to_owned()
                        } else {
                            t.etag()
                        };
                        if t.is_empty() { "*".to_owned() } else { t }
                    } else {
                        "*".to_owned()
                    };
                    h.call_with(
                        method,
                        &path,
                        Some(token),
                        Some(body),
                        &[("if-match", &tag)],
                    )
                    .await
                }
            };
            match op {
                0 => (
                    "listProfiles",
                    h.get(&format!("/api/v1/profiles?q={}", enc(&q)), token)
                        .await,
                ),
                1 => (
                    "getFidelityScorecard",
                    h.get(
                        &format!("/api/v1/profiles/{s}/scorecard?version={}", enc(&q)),
                        token,
                    )
                    .await,
                ),
                2 => (
                    "getProfileDiff",
                    h.get(
                        &format!(
                            "/api/v1/profiles/{s}/diff?probe={}&limit={}",
                            enc(&q),
                            q.len()
                        ),
                        token,
                    )
                    .await,
                ),
                3 => (
                    "listCorpora",
                    h.get(&format!("/api/v1/corpora?sort={}", enc(&q)), token)
                        .await,
                ),
                4 => (
                    "listMisses",
                    h.get(&format!("/api/v1/misses?q={}", enc(&q)), token).await,
                ),
                5 => (
                    "replayMiss",
                    h.post(&format!("/api/v1/misses/{s}/replay"), token, body.clone())
                        .await,
                ),
                6 => (
                    "closeMiss",
                    tagged(
                        format!("/api/v1/misses?q=id:{s}"),
                        format!("/api/v1/misses/{s}/close"),
                        Method::POST,
                    )
                    .await,
                ),
                7 => (
                    "promoteProfileVersion",
                    tagged(
                        format!("/api/v1/profile-versions/{s}"),
                        format!("/api/v1/profile-versions/{s}/promote"),
                        Method::POST,
                    )
                    .await,
                ),
                _ => (
                    "setDecoyVulnPacks",
                    tagged(
                        format!("/api/v1/decoys/{s}"),
                        format!("/api/v1/decoys/{s}/vuln-packs"),
                        Method::PUT,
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
        if !seg.is_empty() || op == 0 || op == 3 || op == 4 {
            c.check(op_id, &r);
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

#[tokio::test]
async fn one_person_cannot_arm_an_internet_facing_decoy_with_more_packs() {
    let fx = setup().await;
    let h = &fx.h;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let dcy = deployed_decoy(&fx, &dee).await;
    let decoy = format!("/api/v1/decoys/{dcy}");
    let tag = h.get(&decoy, &dee).await.etag();
    let r = h
        .call_with(
            Method::POST,
            &format!("{decoy}/lifecycle"),
            Some(&dee),
            Some(json!({"state": "active"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .post(
            "/api/v1/approvals",
            &dee,
            json!({"kind": "decoy.exposure", "object_id": dcy,
                   "change": {"exposure": "external_unattributed"}, "reason": "CHG-1"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let approval = format!("/api/v1/approvals/{}", r.json["id"].as_str().unwrap());
    let r = h
        .post(&format!("{approval}/approve"), &dan, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .post(&format!("{approval}/execute"), &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let put = async |packs: Value| {
        let tag = h.get(&decoy, &dee).await.etag();
        h.call_with(
            Method::PUT,
            &format!("{decoy}/vuln-packs"),
            Some(&dee),
            Some(
                json!({"profiles": [{"profile": "example-portal@1.0.0", "vuln_packs": packs}],
                        "reason": "campaign"}),
            ),
            &[("if-match", &tag)],
        )
        .await
    };
    let r = put(json!(["example-path-traversal"])).await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    let kept = h.get(&decoy, &dee).await;
    assert_eq!(kept.json["spec"]["profiles"][0]["vuln_packs"], json!([]));
}

#[tokio::test]
async fn an_override_rejected_through_the_approvals_is_closed_at_once() {
    let Fx { h, .. } = setup().await;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let p = "example-gateway@2.0.0";
    register(&h, &dee, p, "55", "development").await;
    let route = format!("/api/v1/profile-versions/{p}/promote");
    let ask = json!({"channel": "canary", "override": {"reason": "CHG-43: pilot"}});
    let tag = vtag(&h, &dee, p).await;
    let r = post_if(&h, &route, &dee, &tag, ask.clone()).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let id = r.json["gate_override"]["id"].as_str().unwrap().to_owned();

    let r = h
        .post(
            &format!("/api/v1/approvals/{id}/reject"),
            &dan,
            json!({"comment": "not before the lab run"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // The version page says so, and another can be asked for at once.
    let r = h.get(&format!("/api/v1/profile-versions/{p}"), &dee).await;
    let shown = h.get("/api/v1/profiles", &dee).await;
    let version = shown.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|i| i["versions"].as_array().cloned().unwrap_or_default())
        .find(|v| v["profile"] == p)
        .unwrap_or_else(|| panic!("{} {}", r.text(), shown.text()));
    assert_eq!(version["gate_override"]["status"], "rejected", "{version}");
    assert_eq!(
        version["gate_override"]["comment"],
        "not before the lab run"
    );
    let r = post_if(
        &h,
        &route,
        &dan,
        &vtag(&h, &dee, p).await,
        json!({"channel": "canary", "override": {"request": id}}),
    )
    .await;
    assert_eq!(r.code(), "approval_not_pending", "{}", r.text());
    let tag = vtag(&h, &dee, p).await;
    let r = post_if(&h, &route, &dee, &tag, ask).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    assert_eq!(r.json["gate_override"]["status"], "pending");
    assert!(audited(
        &h,
        "profiles.version.override_settle",
        "system:approvals"
    ));
}
