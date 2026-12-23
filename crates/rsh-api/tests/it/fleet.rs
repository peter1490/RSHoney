//! Fleet: personas, profile versions, sensors, decoys, the two-person flow for exposure and
//! policy, kill switches, and the signed desired state pulled by nodes.
//!
//! The persona below is invented for the test (a fictional host on documentation addresses);
//! no product facts are claimed.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use rsh_api::inventory::StandInPolicy;
use rsh_api::modules::fleet::model::{
    KillSwitch, KillSwitchNotifier, LocalSigner, MemoryNotifier, Signer,
};
use rsh_base::{BoxFuture, TestEnv};
use rsh_core::fleet::signing::TrustedKeys;
use serde_json::{Value, json};

struct Fleet {
    h: Harness,
    signer_key_id: String,
    trusted: TrustedKeys,
    notifier: Arc<MemoryNotifier>,
    ids: TestEnv,
}

async fn fleet() -> Fleet {
    let signer_env = TestEnv::new(common::START, 99);
    let signer = Arc::new(LocalSigner::generate(&signer_env));
    let mut trusted = TrustedKeys::new();
    trusted.insert(signer.key_id(), signer.verifying_key());
    let signer_key_id = signer.key_id();
    let notifier = Arc::new(MemoryNotifier::default());
    let (s, n) = (signer.clone(), notifier.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn Signer>(s)
            .with_port::<dyn KillSwitchNotifier>(n)
    })
    .await;
    Fleet {
        h,
        signer_key_id,
        trusted,
        notifier,
        ids: TestEnv::new(common::START, 1234),
    }
}

fn persona() -> Value {
    json!({
        "persona": "edge-01",
        "host": {"hostname": "edge-01", "fqdn": "edge-01.corp.example", "dns_domain": "corp.example"},
        "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
        "timezone": "UTC",
        "install_date": "2025-01-01T00:00:00Z",
        "last_boot": "2025-12-01T00:00:00Z",
        "accounts": [{"username": "admin", "role": "administrator", "password": "Example-Honey-1", "honey": true}]
    })
}

fn check(h: &Harness, op: &str, r: &Resp) {
    h.contract().check(op, r);
}

async fn lifecycle(h: &Harness, path: &str, token: &str, state: &str) -> Resp {
    let etag = h.get(path, token).await.etag();
    h.call_with(
        Method::POST,
        &format!("{path}/lifecycle"),
        Some(token),
        Some(json!({"state": state})),
        &[("if-match", &etag)],
    )
    .await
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

#[tokio::test]
async fn decoy_lifecycle_two_person_exposure_and_desired_state() {
    let f = fleet().await;
    let h = &f.h;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let ada = h.token("ada", &["admin"]);
    let abe = h.token("abe", &["admin"]);

    // Persona: honey passwords are shown only to holders of deception.manage.
    let r = h.post("/api/v1/personas", &dee, persona()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "createPersona", &r);
    let prs = r.json["id"].as_str().unwrap().to_owned();
    assert!(prs.starts_with("prs_"));
    let r = h.get(&format!("/api/v1/personas/{prs}"), &ann).await;
    check(h, "getPersona", &r);
    assert!(!r.text().contains("Example-Honey-1"), "{}", r.text());
    assert!(r.text().contains("[redacted]"));
    let r = h.get(&format!("/api/v1/personas/{prs}"), &dee).await;
    assert!(r.text().contains("Example-Honey-1"));
    let r = h
        .post(&format!("/api/v1/personas/{prs}/check"), &ann, json!({}))
        .await;
    check(h, "checkPersona", &r);

    // Profile version and sensor.
    let r = h
        .post(
            "/api/v1/profile-versions",
            &dee,
            json!({"profile": "example-edge@1.0.0", "bundle_sha256": "ab".repeat(32), "channel": "development"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "registerProfileVersion", &r);
    let sns = rsh_core::SensorId::generate(&f.ids).to_string();
    let r = h
        .post(
            "/api/v1/sensors",
            &dee,
            json!({"id": sns, "name": "sensor-eu-1", "group": "eu", "addresses": ["198.51.100.10"],
                   "tunnel_public_key": "dGVzdC1rZXk", "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "createSensor", &r);

    // A decoy starts as an internal draft; exposure, egress and twin promotion are refused.
    let dcy = rsh_core::DecoyId::generate(&f.ids).to_string();
    let decoy = json!({
        "id": dcy, "name": "edge vpn", "persona": prs,
        "profiles": [{"profile": "example-edge@1.0.0", "surfaces": [{"port": 443, "protocol": "https"}]}],
        "addresses": ["10.20.0.5"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"
    });
    let mut exposed = decoy.clone();
    exposed["exposure"] = json!("external_unattributed");
    let r = h.post("/api/v1/decoys", &dee, exposed).await;
    assert_eq!(r.code(), "approval_required", "{}", r.text());
    check(h, "createDecoy", &r);
    let mut egress = decoy.clone();
    egress["egress"] = json!({"mode": "fake_internet"});
    assert_eq!(
        h.post("/api/v1/decoys", &dee, egress).await.code(),
        "approval_required"
    );
    assert_eq!(
        h.post("/api/v1/decoys", &ann, decoy.clone()).await.status,
        StatusCode::FORBIDDEN
    );
    let mut unknown = decoy.clone();
    unknown["persona"] = json!(rsh_core::PersonaId::generate(&f.ids).to_string());
    let r = h.post("/api/v1/decoys", &dee, unknown).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = h.post("/api/v1/decoys", &dee, decoy.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "createDecoy", &r);
    assert_eq!(
        h.post("/api/v1/decoys", &dee, decoy.clone()).await.code(),
        "already_exists"
    );
    let path = format!("/api/v1/decoys/{dcy}");
    let r = lifecycle(h, &path, &dee, "active").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "setDecoyLifecycle", &r);

    // ETags: a stale edit is refused; exposure cannot be changed by an edit.
    let cur = h.get(&path, &ann).await;
    check(h, "getDecoy", &cur);
    let etag = cur.etag();
    let mut spec = cur.json["spec"].clone();
    spec["name"] = json!("edge vpn 2");
    let r = put(h, &path, &dee, "\"decoy-stale\"", spec.clone()).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    check(h, "replaceDecoy", &r);
    let r = put(h, &path, &dee, &etag, spec.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "replaceDecoy", &r);
    let r = put(h, &path, &dee, &etag, spec.clone()).await;
    assert_eq!(
        r.status,
        StatusCode::PRECONDITION_FAILED,
        "the old tag is spent"
    );
    let etag = r.etag();
    let _ = etag;
    let mut spec2 = h.get(&path, &ann).await.json["spec"].clone();
    spec2["exposure"] = json!("external_branded");
    let r = put(h, &path, &dee, &h.get(&path, &ann).await.etag(), spec2).await;
    assert_eq!(r.code(), "approval_required");

    // Two-person exposure.
    let req = json!({"kind": "decoy.exposure", "object_id": dcy,
                     "change": {"exposure": "external_unattributed"}, "reason": "CHG-1: campaign"});
    let r = h.post("/api/v1/approvals", &ann, req.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h.post("/api/v1/approvals", &dee, req.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "createApproval", &r);
    let apv = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["status"], "pending");
    let a = |s: &str| format!("/api/v1/approvals/{apv}/{s}");
    let r = h.post(&a("approve"), &dee, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.code(), "self_approval_forbidden");
    check(h, "approveApproval", &r);
    assert_eq!(
        h.post(&a("approve"), &ann, json!({})).await.code(),
        "forbidden"
    );
    let r = h.post(&a("execute"), &dee, json!({})).await;
    assert_eq!(r.code(), "approval_not_approved", "{}", r.text());
    check(h, "executeApproval", &r);
    let r = h
        .post(
            &a("approve"),
            &dan,
            json!({"comment": "checked the fidelity gate"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "approveApproval", &r);
    assert_eq!(
        h.post(&a("approve"), &dan, json!({})).await.code(),
        "approval_not_pending"
    );
    // Executed once, by the requester or the approver.
    let r = h.post(&a("execute"), &abe, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = h.post(&a("execute"), &dee, json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "executeApproval", &r);
    assert_eq!(r.json["status"], "executed");
    let r = h.post(&a("execute"), &dan, json!({})).await;
    assert_eq!(r.code(), "approval_already_executed", "{}", r.text());
    let d = h.get(&path, &ann).await;
    assert_eq!(d.json["spec"]["exposure"], "external_unattributed");
    let approvers: Vec<&str> = d.json["spec"]["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["approver"].as_str().unwrap())
        .collect();
    assert_eq!(approvers, ["user:dee", "user:dan"]);
    let r = h.get(&format!("/api/v1/approvals/{apv}"), &dan).await;
    check(h, "getApproval", &r);
    let r = h.get("/api/v1/approvals?q=status:executed", &dan).await;
    check(h, "listApprovals", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);

    // Egress policy: admins only, two of them; expiry.
    let egress_req = json!({"kind": "decoy.egress_policy", "object_id": dcy,
                            "change": {"egress": {"mode": "fake_internet"}}, "reason": "lab callback", "ttl_seconds": 60});
    assert_eq!(
        h.post("/api/v1/approvals", &dee, egress_req.clone())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = h.post("/api/v1/approvals", &ada, egress_req.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let expiring = r.json["id"].as_str().unwrap().to_owned();
    h.env.advance(Duration::from_secs(120));
    let r = h
        .post(
            &format!("/api/v1/approvals/{expiring}/approve"),
            &abe,
            json!({}),
        )
        .await;
    assert_eq!(r.code(), "approval_expired", "{}", r.text());
    // Stale: the decoy changes between approval and execution.
    let r = h.post("/api/v1/approvals", &ada, egress_req.clone()).await;
    let stale = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        h.post(
            &format!("/api/v1/approvals/{stale}/approve"),
            &abe,
            json!({})
        )
        .await
        .status,
        StatusCode::OK
    );
    let cur = h.get(&path, &ann).await;
    let mut spec = cur.json["spec"].clone();
    spec["name"] = json!("edge vpn 3");
    assert_eq!(
        put(h, &path, &dee, &cur.etag(), spec).await.status,
        StatusCode::OK
    );
    let r = h
        .post(
            &format!("/api/v1/approvals/{stale}/execute"),
            &ada,
            json!({}),
        )
        .await;
    assert_eq!(r.code(), "approval_stale", "{}", r.text());
    // Reject and cancel.
    let r = h.post("/api/v1/approvals", &ada, egress_req.clone()).await;
    let rej = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            &format!("/api/v1/approvals/{rej}/reject"),
            &abe,
            json!({"comment": "no"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "rejectApproval", &r);
    let r = h.post("/api/v1/approvals", &ada, egress_req.clone()).await;
    let can = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        h.post(&format!("/api/v1/approvals/{can}/cancel"), &abe, json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = h
        .post(&format!("/api/v1/approvals/{can}/cancel"), &ada, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "cancelApproval", &r);
    // Each record names the permission the kind asked for, not the first the caller holds.
    let records = h.audit.records();
    for (ids, permission) in [
        (vec![&apv], "decoys.expose"),
        (vec![&expiring, &stale, &rej, &can], "policy.change"),
    ] {
        for id in ids {
            let named: Vec<Value> = records
                .iter()
                .filter(|a| a.approval.is_some_and(|x| x.to_string() == *id))
                .map(|a| serde_json::to_value(a).unwrap())
                .collect();
            assert!(!named.is_empty(), "{id}");
            for a in named {
                assert_eq!(a["permission"], permission, "{a}");
                assert_eq!(a["mode"], "two_person", "{a}");
            }
        }
    }

    // Desired state: validated, signed, per group; nodes pull with their credential.
    let r = h.get("/api/v1/desired-state/preview", &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "previewDesiredState", &r);
    let r = h
        .post("/api/v1/desired-state/publish", &ann, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The decoy's address is not owned by a sensor of its group: it is left out and reported,
    // and the rest of the fleet is published without waiting for it.
    let r = h
        .post("/api/v1/desired-state/publish", &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "publishDesiredState", &r);
    assert_eq!(r.json["left_out"][0]["object"], format!("decoy:{dcy}"));
    assert_eq!(r.json["left_out"][0]["code"], "address_not_owned");
    let without = r.json["generation"].as_u64().unwrap();
    assert_eq!(
        h.get("/api/v1/desired-state", &ann).await.status,
        StatusCode::OK
    );
    let sp = format!("/api/v1/sensors/{sns}");
    let cur = h.get(&sp, &ann).await;
    let mut spec = cur.json["spec"].clone();
    spec["addresses"] = json!(["198.51.100.10", "10.20.0.5"]);
    assert_eq!(
        put(h, &sp, &dee, &cur.etag(), spec).await.status,
        StatusCode::OK
    );
    let r = h
        .post("/api/v1/desired-state/publish", &dee, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "publishDesiredState", &r);
    assert!(r.json.get("left_out").is_none(), "{}", r.text());
    assert!(r.json["generation"].as_u64().unwrap() > without);
    let r = h.get("/api/v1/desired-state", &ann).await;
    check(h, "getPublishedDesiredState", &r);
    let r = h
        .post(
            &format!("/api/v1/sensors/{sns}/credentials"),
            &dee,
            json!({"ttl_days": 30}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "issueSensorCredential", &r);
    let node = r.json["token"].as_str().unwrap().to_owned();
    let r = h.get("/api/v1/nodes/desired-state", &node).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "pullDesiredState", &r);
    assert_eq!(r.json["key_id"], f.signer_key_id);
    let doc: rsh_core::fleet::signing::SignedDocument =
        serde_json::from_value(r.json.clone()).unwrap();
    let state: Value = doc
        .verify(&doc.kind, &f.trusted, 1 << 22)
        .expect("signature verifies");
    let text = state.to_string();
    assert!(text.contains(&dcy) && text.contains(&sns), "{text}");
    let mut forged = doc.clone();
    forged.payload = forged.payload.replace("edge vpn", "evil vpn");
    assert!(
        forged
            .verify::<Value>(&doc.kind, &f.trusted, 1 << 22)
            .is_err()
    );
    let etag = r.etag();
    let r = h
        .call_with(
            Method::GET,
            "/api/v1/nodes/desired-state",
            Some(&node),
            None,
            &[("if-none-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    check(h, "pullDesiredState", &r);

    // Retire, then delete with the entity tag.
    let r = h.call(Method::DELETE, &path, Some(&dee), None).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    let r = h
        .call_with(
            Method::DELETE,
            &path,
            Some(&dee),
            None,
            &[("if-match", &h.get(&path, &ann).await.etag())],
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::CONFLICT,
        "active decoys are retired first: {}",
        r.text()
    );
    check(h, "deleteDecoy", &r);
    assert_eq!(
        lifecycle(h, &path, &dee, "retired").await.status,
        StatusCode::OK
    );
    let r = h
        .call_with(
            Method::DELETE,
            &path,
            Some(&dee),
            None,
            &[("if-match", &h.get(&path, &ann).await.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteDecoy", &r);
    assert_eq!(h.get(&path, &ann).await.status, StatusCode::NOT_FOUND);

    // The audit trail names every actor of the two-person change.
    let recs = h.audit.records();
    let find = |action: &str, actor: &str| {
        recs.iter()
            .any(|r| r.action == action && r.actor.id == actor)
    };
    assert!(find("createApproval", "user:dee"));
    assert!(find("approveApproval", "user:dan"));
    assert!(find("fleet.decoy.exposure", "user:dee"));
    assert!(
        recs.iter().any(|r| r.action == "approveApproval"
            && format!("{:?}", r.outcome).to_lowercase() == "denied")
    );
}

#[tokio::test]
async fn kill_switches() {
    let f = fleet().await;
    let h = &f.h;
    let dee = h.token("dee", &["deception"]);
    let dan = h.token("dan", &["deception"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let prs = h.post("/api/v1/personas", &dee, persona()).await.json["id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.post(
        "/api/v1/profile-versions",
        &dee,
        json!({"profile": "example-edge@1.0.0", "bundle_sha256": "cd".repeat(32), "channel": "development"}),
    )
    .await;
    let dcy = rsh_core::DecoyId::generate(&f.ids).to_string();
    let r = h
        .post(
            "/api/v1/decoys",
            &dee,
            json!({"id": dcy, "persona": prs, "profiles": [{"profile": "example-edge@1.0.0", "surfaces": [{"port": 22, "protocol": "ssh"}]}],
                   "addresses": ["10.0.0.9"], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let path = format!("/api/v1/decoys/{dcy}");
    lifecycle(h, &path, &dee, "active").await;

    // Anyone who can see an attack can stop a decoy; viewers cannot.
    let body = json!({"scope": "decoy", "target": dcy, "reason": "INC-7: suspected breakout"});
    assert_eq!(
        h.post("/api/v1/kill-switches", &vic, body.clone())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = h
        .post(
            "/api/v1/kill-switches",
            &ann,
            json!({"scope": "decoy", "reason": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    check(h, "engageKillSwitch", &r);
    let r = h.post("/api/v1/kill-switches", &ann, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    check(h, "engageKillSwitch", &r);
    let ksw = r.json["id"].as_str().unwrap().to_owned();
    let d = h.get(&path, &ann).await;
    assert_eq!(d.json["spec"]["lifecycle"], "paused");
    assert_eq!(f.notifier.sent.lock().len(), 1);
    // Covered decoys cannot be reactivated while the switch is engaged.
    let r = lifecycle(h, &path, &dee, "active").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    check(h, "setDecoyLifecycle", &r);
    let r = h.get(&format!("/api/v1/kill-switches/{ksw}"), &vic).await;
    check(h, "getKillSwitch", &r);
    let r = h.get("/api/v1/kill-switches?q=state:engaged", &vic).await;
    check(h, "listKillSwitches", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    // Nodes see the engaged switch in a signed document.
    let r = h
        .post(
            "/api/v1/farm-nodes",
            &dee,
            json!({"name": "farm-1", "max_sessions": 2, "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let node = h
        .post("/api/v1/farm-nodes/farm-1/credentials", &dee, json!({}))
        .await
        .json["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = h.get("/api/v1/nodes/kill-switches", &node).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "pullKillSwitches", &r);
    let doc: rsh_core::fleet::signing::SignedDocument =
        serde_json::from_value(r.json.clone()).unwrap();
    let list: Value = doc.verify(&doc.kind, &f.trusted, 1 << 20).unwrap();
    assert!(list.to_string().contains(&ksw));
    // Releasing makes the platform more exposed again: two people.
    let rel = json!({"kind": "killswitch.release", "object_id": ksw, "change": {}, "reason": "contained"});
    let r = h.post("/api/v1/approvals", &dee, rel).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let apv = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        h.post(&format!("/api/v1/approvals/{apv}/approve"), &dee, json!({}))
            .await
            .code(),
        "self_approval_forbidden"
    );
    assert_eq!(
        h.post(&format!("/api/v1/approvals/{apv}/approve"), &dan, json!({}))
            .await
            .status,
        StatusCode::OK
    );
    let r = h
        .post(&format!("/api/v1/approvals/{apv}/execute"), &dan, json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get(&format!("/api/v1/kill-switches/{ksw}"), &vic).await;
    assert_eq!(r.json["state"], "released", "{}", r.text());
    // The two-person release puts back the state from before the switch.
    assert_eq!(h.get(&path, &ann).await.json["spec"]["lifecycle"], "active");
    // A global switch pauses everything.
    let r = h
        .post(
            "/api/v1/kill-switches",
            &ann,
            json!({"scope": "global", "reason": "drill"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(h.get(&path, &ann).await.json["spec"]["lifecycle"], "paused");
}

#[tokio::test]
async fn fleet_resources_crud() {
    let f = fleet().await;
    let h = &f.h;
    let dee = h.token("dee", &["deception"]);
    let vic = h.token("vic", &["viewer"]);
    // Twin pools and farm nodes: create, list with filter, replace with ETag, delete.
    let pool = json!({"name": "pool-a", "hypervisor": "firecracker", "image": "example/image:1",
        "image_sha256": "ef".repeat(32), "min_warm": 1, "max_size": 4, "idle_timeout_seconds": 600,
        "max_session_seconds": 3600, "limits": {"vcpus": 1, "memory_mib": 512, "disk_mib": 2048, "bandwidth_kbps": 1000}});
    let r = h.post("/api/v1/twin-pools", &dee, pool.clone()).await;
    if r.status != StatusCode::CREATED {
        // Limits differ from the guess above: the problem names the field.
        panic!("{}", r.text());
    }
    check(h, "createTwinPool", &r);
    let r = h.get("/api/v1/twin-pools?q=name:pool-a", &vic).await;
    check(h, "listTwinPools", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let cur = h.get("/api/v1/twin-pools/pool-a", &vic).await;
    check(h, "getTwinPool", &cur);
    let mut spec = cur.json["spec"].clone();
    spec["max_size"] = json!(6);
    let r = put(h, "/api/v1/twin-pools/pool-a", &dee, &cur.etag(), spec).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "replaceTwinPool", &r);
    let r = h
        .call_with(
            Method::DELETE,
            "/api/v1/twin-pools/pool-a",
            Some(&dee),
            None,
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteTwinPool", &r);
    // Farm node and sensor replace and delete.
    h.post(
        "/api/v1/farm-nodes",
        &dee,
        json!({"name": "farm-z", "max_sessions": 1, "state": "provisioning"}),
    )
    .await;
    let cur = h.get("/api/v1/farm-nodes/farm-z", &vic).await;
    check(h, "getFarmNode", &cur);
    let mut spec = cur.json["spec"].clone();
    spec["state"] = json!("active");
    let r = put(h, "/api/v1/farm-nodes/farm-z", &dee, &cur.etag(), spec).await;
    check(h, "replaceFarmNode", &r);
    let r = h
        .call_with(
            Method::DELETE,
            "/api/v1/farm-nodes/farm-z",
            Some(&dee),
            None,
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteFarmNode", &r);
    let r = h.get("/api/v1/farm-nodes", &vic).await;
    check(h, "listFarmNodes", &r);
    let sns = rsh_core::SensorId::generate(&f.ids).to_string();
    h.post("/api/v1/sensors", &dee, json!({"id": sns, "name": "s", "group": "g", "addresses": [], "tunnel_public_key": "k", "state": "active"})).await;
    let p = format!("/api/v1/sensors/{sns}");
    let cur = h.get(&p, &vic).await;
    check(h, "getSensor", &cur);
    let mut spec = cur.json["spec"].clone();
    spec["region"] = json!("eu-west");
    let r = put(h, &p, &dee, &cur.etag(), spec).await;
    check(h, "replaceSensor", &r);
    let r = h.get("/api/v1/sensors?q=region:eu-west", &vic).await;
    check(h, "listSensors", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .call_with(
            Method::DELETE,
            &p,
            Some(&dee),
            None,
            &[("if-match", &h.get(&p, &vic).await.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteSensor", &r);
    // Personas and profile versions in use cannot be deleted; unused ones can.
    let prs = h.post("/api/v1/personas", &dee, persona()).await.json["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let p = format!("/api/v1/personas/{prs}");
    let cur = h.get(&p, &dee).await;
    let mut spec = cur.json["spec"].clone();
    spec["timezone"] = json!("Europe/Paris");
    let r = put(h, &p, &dee, &cur.etag(), spec).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "replacePersona", &r);
    let r = h.get("/api/v1/personas", &vic).await;
    check(h, "listPersonas", &r);
    assert!(!r.text().contains("Example-Honey-1"));
    let r = h
        .call_with(
            Method::DELETE,
            &p,
            Some(&dee),
            None,
            &[("if-match", &h.get(&p, &dee).await.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deletePersona", &r);
    // Registration and replacement never move a version past the fidelity gate.
    for channel in ["canary", "fleet"] {
        let r = h
            .post(
                "/api/v1/profile-versions",
                &dee,
                json!({"profile": "x@1", "bundle_sha256": "01".repeat(32), "channel": channel}),
            )
            .await;
        assert_eq!(r.code(), "policy_violation", "{}", r.text());
        check(h, "registerProfileVersion", &r);
    }
    let r = h
        .post(
            "/api/v1/profile-versions",
            &dee,
            json!({"profile": "x@1", "bundle_sha256": "01".repeat(32), "channel": "development"}),
        )
        .await;
    check(h, "registerProfileVersion", &r);
    let p = "/api/v1/profile-versions/x@1";
    let cur = h.get(p, &vic).await;
    check(h, "getProfileVersion", &cur);
    let mut spec = cur.json["spec"].clone();
    for channel in ["canary", "fleet"] {
        spec["channel"] = json!(channel);
        let r = put(h, p, &dee, &cur.etag(), spec.clone()).await;
        assert_eq!(r.code(), "policy_violation", "{}", r.text());
        check(h, "replaceProfileVersion", &r);
    }
    spec["channel"] = json!("development");
    spec["notes"] = json!("built from the 1.0 tree");
    let r = put(h, p, &dee, &cur.etag(), spec.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    check(h, "replaceProfileVersion", &r);
    spec["channel"] = json!("withdrawn");
    let r = put(h, p, &dee, &r.etag(), spec.clone()).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "withdrawal is allowed: {}",
        r.text()
    );
    spec["channel"] = json!("development");
    let r2 = put(h, p, &dee, &r.etag(), spec.clone()).await;
    assert_eq!(
        r2.code(),
        "policy_violation",
        "a withdrawn version stays withdrawn"
    );
    spec["channel"] = json!("withdrawn");
    spec["bundle_sha256"] = json!("02".repeat(32));
    let r = put(h, p, &dee, &r.etag(), spec).await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a version's bundle is immutable: {}",
        r.text()
    );
    let r = h.get("/api/v1/profile-versions", &vic).await;
    check(h, "listProfileVersions", &r);
    let r = h
        .call_with(
            Method::DELETE,
            p,
            Some(&dee),
            None,
            &[("if-match", &h.get(p, &vic).await.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    check(h, "deleteProfileVersion", &r);
    let r = h.get("/api/v1/node-credentials", &dee).await;
    check(h, "listNodeCredentials", &r);
    let r = h.get("/api/v1/decoys?q=lifecycle:active", &vic).await;
    check(h, "listDecoys", &r);
}

/// A notification channel that takes nothing, as a full delivery queue does.
struct Refuses;

impl KillSwitchNotifier for Refuses {
    fn notify<'a>(&'a self, _: &'a KillSwitch) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("the queue is full".to_owned()) })
    }
}

#[tokio::test]
async fn a_kill_switch_engages_and_says_when_nobody_was_told() {
    let full = Harness::build(relaxed(), |b| {
        b.with_port::<dyn KillSwitchNotifier>(Arc::new(Refuses))
    })
    .await;
    // A deployment without a notification receiver.
    let unconfigured =
        Harness::build(relaxed(), |b| b.with_stand_ins(StandInPolicy::Development)).await;
    for (h, why) in [
        (full, "the notification could not be queued"),
        (
            unconfigured,
            "no notification channel is configured for kill switches",
        ),
    ] {
        let ann = h.token("ann", &["analyst"]);
        let r = h
            .post(
                "/api/v1/kill-switches",
                &ann,
                json!({"scope": "twin_farm", "reason": "INC-9"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        check(&h, "engageKillSwitch", &r);
        assert_eq!(r.json["state"], "engaged", "{}", r.text());
        assert_eq!(r.json["notification_failure"], why, "{}", r.text());
        let id = r.json["id"].as_str().unwrap();
        let r = h.get(&format!("/api/v1/kill-switches/{id}"), &ann).await;
        check(&h, "getKillSwitch", &r);
        assert_eq!(r.json["notification_failure"], why, "{}", r.text());
    }
}
