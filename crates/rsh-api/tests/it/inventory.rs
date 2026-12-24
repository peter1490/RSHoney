//! The port inventory: every in-memory default is classified, a strict build refuses the ones
//! nobody classified or that need an adapter, and every capability without an adapter answers
//! `not_configured` with nothing stored and nothing audited as done.
//!
//! The applications under test keep their storage in memory (the classes, not the adapters, are
//! what is exercised), except where the storage adapters' wiring is the subject.

use super::common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use rsh_api::audit::AuditOutcome;
use rsh_api::backend::StoreBackend;
use rsh_api::etag::RecordMeta;
use rsh_api::ids::{CredentialAttemptId, MissId};
use rsh_api::inventory::{CAPABILITIES, HANDOFFS, PortClass, PortSource, StandInPolicy};
use rsh_api::modules::artifacts::model::{
    ArtifactCatalog, MemoryArtifactCatalog, ShareDestination, ShareSettings, StoredArtifact, Tlp,
};
use rsh_api::modules::credentials::validity::{ValidityApproval, ValiditySettings};
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_api::modules::fleet::model::{LocalSigner, Signer};
use rsh_api::modules::profiles::model::{BundleRecord, Miss};
use rsh_api::modules::profiles::ports::{MemoryProfileRegistry, ProfileRegistry};
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_api::{ApiBuilder, ApiConfig};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::fleet::Decoy;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use serde_json::{Value, json};

fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(common::START, 7))
}

fn estate() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/mod-estate/illustrative-estate.json"
    ))
    .unwrap()
}

/// A port no module of this crate registers, as a new module would.
trait ForgottenPort: Send + Sync + 'static {}
struct ForgottenDouble;
impl ForgottenPort for ForgottenDouble {}

const EXTRA: rsh_api::contract::ModuleInfo = rsh_api::contract::ModuleInfo {
    name: "extra",
    title: "Extra",
    description: "Registers a port nobody classified.",
    status: rsh_api::contract::ModuleStatus::Contract,
};

#[test]
fn every_default_port_is_classified() {
    let app = ApiBuilder::new(env(), ApiConfig::default())
        .build()
        .unwrap();
    let inventory = app.state().inventory();
    let unclassified: Vec<_> = inventory
        .iter()
        .filter(|e| e.source == PortSource::Default && e.class.is_none())
        .map(|e| e.port)
        .collect();
    assert_eq!(
        unclassified,
        Vec::<&str>::new(),
        "add the new port to `inventory::classify`, with what its in-memory default is worth"
    );
    // Every capability name is some port's: none is left over from a port that went away.
    for c in CAPABILITIES {
        assert!(
            inventory
                .iter()
                .any(|e| matches!(e.class, Some(PortClass::Capability(x)) if x == *c)),
            "no port stands for capability `{}`",
            c.name
        );
    }
}

#[test]
fn a_port_nobody_classified_stops_a_strict_build() {
    for policy in [StandInPolicy::Development, StandInPolicy::Production] {
        let err = ApiBuilder::new(env(), ApiConfig::default())
            .with_stand_ins(policy)
            .with_module(EXTRA, |r| {
                r.port(|| Arc::new(ForgottenDouble) as Arc<dyn ForgottenPort>);
            })
            .build()
            .err()
            .expect("refused")
            .0;
        assert!(err.contains("ForgottenPort"), "{err}");
        assert!(err.contains("classify"), "{err}");
    }
    // Keeping stand-ins (tests, in-memory development) does not care.
    ApiBuilder::new(env(), ApiConfig::default())
        .with_module(EXTRA, |r| {
            r.port(|| Arc::new(ForgottenDouble) as Arc<dyn ForgottenPort>);
        })
        .build()
        .unwrap();
}

#[test]
fn production_does_not_start_without_adapters() {
    let err = ApiBuilder::new(env(), ApiConfig::default())
        .with_stand_ins(StandInPolicy::Production)
        .build()
        .err()
        .expect("refused")
        .0;
    for port in [
        "AuditLog",
        "SessionStore",
        "ObjectStore",
        "SecretBox",
        "Signer",
        "SampleVault",
        "ReportRenderer",
        "Repository<",
    ] {
        assert!(err.contains(port), "{port} is not named: {err}");
    }
    // Development on real stores tolerates them: that is what the log is for.
    ApiBuilder::new(env(), ApiConfig::default())
        .with_stand_ins(StandInPolicy::Development)
        .build()
        .unwrap();
}

/// The wiring of the binary on its storage adapters, with the keys a production deployment
/// gives it: it starts, and what is left in memory is either unconfigured or reviewed.
#[tokio::test]
async fn the_storage_wiring_leaves_only_reviewed_stand_ins() {
    let env = env();
    let backend = Arc::new(StoreBackend::memory(env.clone()));
    let signer = Arc::new(LocalSigner::generate(env.as_ref()));
    let sbox = Arc::new(MemorySecretBox::new([3; 32], "test", env.clone()));
    let app = backend
        .install_engines(backend.install(ApiBuilder::new(env.clone(), ApiConfig::default())))
        .with_port::<dyn Signer>(signer)
        .with_port::<dyn SecretBox>(sbox)
        .with_stand_ins(StandInPolicy::Production)
        .build()
        .unwrap();
    let mut unconfigured = Vec::new();
    for e in app.state().inventory() {
        if !e.is_stand_in() {
            assert_eq!(e.unconfigured, None, "{}", e.port);
            continue;
        }
        match (e.class, e.unconfigured) {
            (Some(PortClass::Capability(c)), Some(u)) => {
                assert_eq!(c, u);
                unconfigured.push(c.name);
            }
            (Some(PortClass::Reviewed(_)), None) => {}
            other => panic!("{} is a stand-in left as {other:?}", e.port),
        }
    }
    for name in ["backups", "case_sync", "session_control", "webhooks"] {
        assert!(unconfigured.contains(&name), "{name}: {unconfigured:?}");
    }
}

struct Strict {
    h: Harness,
    session: String,
    sample: Sha256Digest,
    miss: String,
    /// The decoy of the session.
    decoy: String,
}

/// An application under the binary's development policy, with just enough records for every
/// capability to be asked for.
async fn strict() -> Strict {
    let ids = TestEnv::new(common::START, 4242);
    let sessions = Arc::new(MemorySessionStore::default());
    let sid = SessionId::generate(&ids);
    let mut e = Event::new(
        Timestamp::from_unix_seconds(common::START as i64 - 60).unwrap(),
        Dataset::Http,
    );
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new("198.51.100.7".parse::<IpAddr>().unwrap(), 50_000);
    conn.session_id = sid.to_string();
    let decoy = rsh_core::DecoyId::generate(&ids).to_string();
    conn.decoy_id = decoy.as_str().into();
    e.set_conn(&conn);
    sessions
        .insert(record_from_events(sid, vec![(TransactionId::generate(&ids), e)]).unwrap())
        .unwrap();

    let catalog = Arc::new(MemoryArtifactCatalog::new(10));
    let sample = Sha256Digest::of(b"an illustrative sample");
    let hex = sample.to_hex();
    let stored: StoredArtifact = serde_json::from_value(json!({
        "sha256": hex, "sha1": hex[..40], "md5": hex[..32], "size": 22, "file_type": "script:sh",
        "names": ["a.sh"], "capabilities": [], "detonation": "not_submitted",
        "first_seen": "2025-12-31T00:00:00Z", "last_seen": "2025-12-31T00:00:00Z",
        "sightings": 1, "decoys": [], "source_ips": [], "channels": [], "tags": [],
        "sample_held": false
    }))
    .unwrap();
    catalog.upsert(stored).await.unwrap();

    let stats = Arc::new(MemoryExploitStats::new(10));
    let exploits: Value = serde_json::from_str(include_str!(
        "../fixtures/mod-analytics/illustrative-exploits.json"
    ))
    .unwrap();
    for e in exploits["exploits"].as_array().unwrap() {
        stats
            .upsert(serde_json::from_value::<ExploitRecord>(e.clone()).unwrap())
            .unwrap();
    }
    let registry = Arc::new(MemoryProfileRegistry::default());
    for b in estate()["bundles"].as_array().unwrap() {
        registry.insert(serde_json::from_value::<BundleRecord>(b.clone()).unwrap());
    }

    let share = ShareSettings {
        destinations: vec![ShareDestination {
            id: "partner-cert".into(),
            name: "Partner CERT".into(),
            kind: "misp".into(),
            approved_by: "user:ciso".into(),
            approved_at: Timestamp::from_unix_seconds(common::START as i64 - 86_400).unwrap(),
            reference: "SHARE-2026-01".into(),
            allows_samples: false,
            max_tlp: Tlp::Amber,
        }],
    };
    let validity = ValiditySettings {
        enabled: true,
        approval: Some(ValidityApproval {
            approver: "user:dpo".into(),
            approved_at: Timestamp::from_unix_seconds(common::START as i64 - 86_400).unwrap(),
            reference: "DPO-2026-01".into(),
        }),
        ..ValiditySettings::default()
    };
    let s = sessions.clone();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn SessionStore>(s)
            .with_port::<dyn ArtifactCatalog>(catalog)
            .with_port::<dyn ExploitStats>(stats)
            .with_port::<dyn ProfileRegistry>(registry)
            .with_port::<ShareSettings>(Arc::new(share))
            .with_port::<ValiditySettings>(Arc::new(validity))
            .with_stand_ins(StandInPolicy::Development)
    })
    .await;

    let mut miss = estate()["misses"][0].clone();
    let miss_id = MissId::generate(&ids).to_string();
    miss["id"] = json!(miss_id);
    let miss: Miss = serde_json::from_value(miss).unwrap();
    h.app
        .port::<dyn Repository<Miss>>()
        .unwrap()
        .insert(&miss_id, miss)
        .await
        .unwrap();
    Strict {
        h,
        session: sid.to_string(),
        sample,
        miss: miss_id,
        decoy,
    }
}

/// `r` is `op`'s `not_configured` answer for `capability`, as the contract declares it.
#[track_caller]
fn refused(h: &Harness, op: &str, capability: &str, r: &Resp) {
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{op}: {}", r.text());
    assert_eq!(r.code(), "not_configured", "{op}: {}", r.text());
    assert_eq!(r.json["capability"], capability, "{op}: {}", r.text());
    h.contract().check(op, r);
    let done: Vec<_> = h
        .audit
        .records()
        .into_iter()
        .filter(|a| a.outcome == AuditOutcome::Success && a.route.contains(&route_of(h, op)))
        .collect();
    assert!(done.is_empty(), "{op} was recorded as done: {done:?}");
}

/// `METHOD /path/template` of `op`.
fn route_of(h: &Harness, op: &str) -> String {
    let (path, method, _) = h.contract().find(op).unwrap();
    format!("{} {path}", method.to_ascii_uppercase())
}

async fn empty(h: &Harness, path: &str, token: &str) {
    let r = h.get(path, token).await;
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
    assert_eq!(r.json["items"], json!([]), "{path} stored something");
}

#[tokio::test]
async fn administration_capabilities_answer_not_configured() {
    let s = strict().await;
    let h = &s.h;
    let admin = h.token("ada", &["admin"]);

    let r = h.post("/api/v1/admin/backups", &admin, json!({})).await;
    refused(h, "startBackup", "backups", &r);
    empty(h, "/api/v1/admin/backups", &admin).await;

    let current = h.get("/api/v1/admin/retention", &admin).await;
    assert_eq!(current.json["enforced"], false, "{}", current.text());
    h.contract().check("getRetention", &current);
    let r = h
        .call_with(
            Method::PUT,
            "/api/v1/admin/retention",
            Some(&admin),
            Some(current.json["settings"].clone()),
            &[("if-match", &current.etag())],
        )
        .await;
    refused(h, "replaceRetention", "retention", &r);
    let after = h.get("/api/v1/admin/retention", &admin).await;
    assert_eq!(after.json["revision"], 0, "{}", after.text());

    // Nobody is asked to approve what nothing could apply.
    let sso = json!({"reason": "move to the new directory", "change": {"kind": "sso_settings", "settings": {
        "issuer": "https://id.example.org", "audiences": ["rsh-api"],
        "role_map": [{"group": "rsh-admin", "role": "admin"}]}}});
    let r = h.post("/api/v1/admin/changes", &admin, sso).await;
    refused(h, "requestAdminChange", "single_sign_on", &r);
    let mut settings = current.json["settings"].clone();
    settings["captures_days"] = json!(1);
    let low = json!({"reason": "disk is short this week",
                     "change": {"kind": "retention", "settings": settings}});
    let r = h.post("/api/v1/admin/changes", &admin, low).await;
    refused(h, "requestAdminChange", "retention", &r);
    empty(h, "/api/v1/admin/changes", &admin).await;

    let siem = |forward: bool| {
        json!({"name": "SIEM", "kind": "siem", "endpoint": "https://siem.example.org/in",
               "forward_audit": forward})
    };
    let r = h
        .post("/api/v1/admin/integrations", &admin, siem(true))
        .await;
    refused(h, "createIntegration", "audit_forwarding", &r);
    empty(h, "/api/v1/admin/integrations", &admin).await;
    // An integration that claims nothing is an ordinary record.
    let r = h
        .post("/api/v1/admin/integrations", &admin, siem(false))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .call_with(
            Method::PUT,
            &format!("/api/v1/admin/integrations/{id}"),
            Some(&admin),
            Some(siem(true)),
            &[("if-match", &r.etag())],
        )
        .await;
    refused(h, "replaceIntegration", "audit_forwarding", &r);
}

#[tokio::test]
async fn detection_and_analysis_capabilities_answer_not_configured() {
    let s = strict().await;
    let h = &s.h;
    let dee = h.token("dee", &["detection"]);
    let ann = h.token("ann", &["analyst"]);
    let admin = h.token("ada", &["admin"]);

    let hook = json!({"name": "soc", "url": "https://hooks.example.org/rsh",
                      "events": ["alert.raised"]});
    let r = h.post("/api/v1/webhooks", &admin, hook).await;
    refused(h, "createWebhook", "webhooks", &r);
    empty(h, "/api/v1/webhooks", &admin).await;

    // Nothing applies the console's alert configuration: what only the engine could act on is
    // not taken, and a rule, which drafts and back-tests need, says it is not enforced.
    let route = json!({"name": "soc-chat", "channel": "chat", "min_severity": "low"});
    let r = h.post("/api/v1/detection/routes", &dee, route).await;
    refused(h, "createNotificationRoute", "live_alert_config", &r);
    empty(h, "/api/v1/detection/routes", &dee).await;
    let window = json!({"reason": "patching", "start": "2026-01-02T00:00:00Z",
                        "end": "2026-01-02T04:00:00Z"});
    let r = h
        .post("/api/v1/detection/maintenance-windows", &dee, window)
        .await;
    refused(h, "createMaintenanceWindow", "live_alert_config", &r);
    empty(h, "/api/v1/detection/maintenance-windows", &dee).await;
    let mute = json!({"name": "noisy", "kind": "mute", "filter": "severity:low",
                      "reason": "known noise", "expires_at": "2026-01-02T00:00:00Z"});
    let r = h.post("/api/v1/suppressions", &dee, mute).await;
    refused(h, "createSuppression", "live_alert_config", &r);
    empty(h, "/api/v1/suppressions", &dee).await;
    let rule = json!({"id": "login.seen", "version": 1, "severity": "low", "title": "Login",
                      "when": {"field": "url.original", "contains": "login"}});
    let r = h.post("/api/v1/detection/rules", &dee, rule).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("createAlertRule", &r);
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    for path in [
        "/api/v1/detection/rules/login.seen",
        "/api/v1/detection/rules",
    ] {
        let r = h.get(path, &dee).await;
        let rule = r.json.get("items").map_or(&r.json, |i| &i[0]);
        assert_eq!(rule["enforced"], false, "{}", r.text());
    }

    let r = h.get("/api/v1/honeytokens/descriptors", &dee).await;
    refused(h, "listTokenDescriptors", "honeytoken_minting", &r);
    let token = json!({"name": "key in the wiki", "kind": "api_key"});
    let r = h.post("/api/v1/honeytokens", &admin, token).await;
    refused(h, "createHoneytoken", "honeytoken_minting", &r);
    empty(h, "/api/v1/honeytokens", &dee).await;

    let exploits = h.get("/api/v1/exploits", &ann).await;
    let vuln = exploits.json["items"][0]["vuln"]
        .as_str()
        .unwrap_or_else(|| panic!("no exploit: {}", exploits.text()))
        .to_owned();
    // Nothing imported: the report answers, and says that no asset source does.
    let r = h
        .get(&format!("/api/v1/exploits/{vuln}/exposure"), &ann)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getExposure", &r);
    assert_eq!(r.json["assets"], json!([]), "{}", r.text());
    for source in r.json["sources"].as_array().unwrap() {
        assert_eq!(source["available"], false, "{}", r.text());
        assert!(source.get("as_of").is_none(), "{}", r.text());
    }

    let bundle = estate()["bundles"][0].clone();
    let name = bundle["profile"]["name"]
        .as_str()
        .or_else(|| bundle["profile"].as_str().and_then(|p| p.split('@').next()))
        .unwrap()
        .to_owned();
    let r = h
        .get(&format!("/api/v1/profiles/{name}/scorecard"), &dee)
        .await;
    refused(h, "getFidelityScorecard", "fidelity_lab", &r);
    let r = h
        .post(
            &format!("/api/v1/misses/{}/replay", s.miss),
            &admin,
            json!({}),
        )
        .await;
    refused(h, "replayMiss", "fidelity_lab", &r);
    let misses = h.get("/api/v1/misses", &dee).await;
    let miss = misses.json["items"]
        .as_array()
        .and_then(|m| m.iter().find(|m| m["id"] == s.miss.as_str()))
        .unwrap_or_else(|| panic!("the miss is gone: {}", misses.text()));
    assert_eq!(miss["status"], "open", "{miss}");

    let path = format!("/api/v1/artifacts/{}/share", s.sample.to_hex());
    let artifact = h
        .get(&format!("/api/v1/artifacts/{}", s.sample.to_hex()), &ann)
        .await;
    let share = json!({"destination": "partner-cert", "reason": "New loader family",
                       "tlp": "green"});
    let r = h
        .call_with(
            Method::POST,
            &path,
            Some(&ann),
            Some(share),
            &[("if-match", &artifact.etag())],
        )
        .await;
    refused(h, "shareArtifact", "cti_sharing", &r);
    let r = h.get("/api/v1/share-destinations", &ann).await;
    assert_eq!(r.json["connector_configured"], false, "{}", r.text());

    // A named-grant capability: granted first, so that the missing checker is what refuses.
    let r = h
        .post(
            "/api/v1/admin/grants",
            &admin,
            json!({"principal": "user:ida", "permission": "credentials.cleartext",
                   "reason": "INC-7: identity team asked for a validity check",
                   "expires_at": "2026-01-01T06:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let ida = h.token("ida", &["intel"]);
    let attempt = CredentialAttemptId::generate(h.env.as_ref() as &dyn Env);
    let r = h
        .post(
            &format!("/api/v1/credentials/attempts/{attempt}/validity-check"),
            &ida,
            json!({"reason": "suspected reuse of a live password"}),
        )
        .await;
    refused(h, "checkCredentialValidity", "credential_validity", &r);

    let schedule = json!({"name": "SOC weekly", "kind": "weekly_soc_digest", "cadence": "weekly",
                          "weekday": "monday", "hour_utc": 7, "recipients": ["group:soc"]});
    let r = h.post("/api/v1/report-schedules", &admin, schedule).await;
    refused(h, "createReportSchedule", "report_schedules", &r);
    empty(h, "/api/v1/report-schedules", &ann).await;
}

#[tokio::test]
async fn response_capabilities_answer_not_configured() {
    let s = strict().await;
    let h = &s.h;
    let ann = h.token("ann", &["analyst"]);
    let act = |action: &str| format!("/api/v1/sessions/{}/actions/{action}", s.session);

    for (action, body, capability) in [
        ("replay_in_lab", json!({}), "lab_replay"),
        ("watch", json!({}), "notifications"),
    ] {
        let r = h.post(&act(action), &ann, body).await;
        refused(h, "runSessionAction", capability, &r);
    }
    // Handing a session to a twin follows the decoy's twin policy; with one enabled, what is
    // missing is the channel to the farm.
    let persona = rsh_core::PersonaId::generate(h.env.as_ref() as &dyn Env);
    let spec: Decoy = serde_json::from_value(json!({
        "id": s.decoy, "name": "edge", "persona": persona, "profiles": [], "addresses": [],
        "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft",
        "twin_policy": {"enabled": true, "pool": "edge-twins", "max_concurrent": 1,
                        "max_session_seconds": 900}
    }))
    .unwrap();
    let now = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    h.app
        .port::<dyn Repository<Stored<Decoy>>>()
        .unwrap()
        .insert(
            &s.decoy,
            Stored {
                spec,
                meta: RecordMeta::new(now, "user:fixture"),
            },
        )
        .await
        .unwrap();
    let dec = h.token("dec", &["deception"]);
    let r = h
        .post(
            &act("hand_over_to_twin"),
            &dec,
            json!({"reason": "contain"}),
        )
        .await;
    refused(h, "runSessionAction", "session_control", &r);
    // Ending a session needs no control channel: a session kill switch carries it to the nodes.
    let r = h
        .post(&act("end_session"), &ann, json!({"reason": "stop it now"}))
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let switch = r.json["command"].as_str().unwrap_or_default();
    assert!(switch.starts_with("ksw_"), "{}", r.text());
    let pin = json!({"target": "session", "target_id": s.session});
    let r = h.post("/api/v1/live/pins", &ann, pin).await;
    refused(h, "pinForNotification", "notifications", &r);
    empty(h, "/api/v1/live/pins", &ann).await;

    let r = h
        .post("/api/v1/cases", &ann, json!({"title": "Sprayer"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let case = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/cases/{case}/sync"),
            Some(&ann),
            None,
        )
        .await;
    refused(h, "syncCase", "case_sync", &r);
    let r = h.get(&format!("/api/v1/cases/{case}"), &ann).await;
    assert_eq!(r.json.get("external"), None, "{}", r.text());

    let dee = h.token("dee", &["admin"]);
    let world = h
        .post("/api/v1/worlds", &dee, estate()["worlds"][0].clone())
        .await;
    assert_eq!(world.status, StatusCode::CREATED, "{}", world.text());
    let world = world.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(&format!("/api/v1/worlds/{world}/content"), &dee, json!({}))
        .await;
    refused(h, "generateWorldContent", "world_content", &r);
    // Reading and checking a world do not need a content builder.
    let r = h.get(&format!("/api/v1/worlds/{world}"), &dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .call(
            Method::POST,
            &format!("/api/v1/worlds/{world}/check"),
            Some(&dee),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// Stores this API writes (or keeps in step) and reads itself.
const OWN: &[&str] = &[
    "actor_operation",
    "actor_overlay",
    "alert",
    "api_key",
    "approval",
    "archive_job",
    "asset_inventory",
    "asset_inventory_chunk",
    "audit_cursor",
    "backtest_run",
    "backup_record",
    "built_object",
    "bundle_release",
    "case_sync_state",
    "campaign_template",
    "case",
    "content_job",
    "decoy",
    "detection_job",
    "disclosure",
    "disclosure_archive",
    "draft_record",
    "event_cursor",
    "evidence_export",
    "evidence_package",
    "farm_leaving",
    "farm_node",
    "feed",
    "feed_entry",
    "feed_key",
    "feed_tombstone",
    "grant",
    "honey_credentials",
    "honeypot_tag",
    "corpus_set",
    "gate_override",
    "internal_ranges",
    "kill_node_report",
    "lab_diff",
    "lab_done",
    "lab_drift",
    "lab_job",
    "lab_score",
    "lab_session",
    "lab_slot",
    "lab_worker",
    "licence",
    "miss",
    "node_credential",
    "node_release_report",
    "node_runtime_report",
    "novelty_triage",
    "outbox",
    "partner_names",
    "pending_publication",
    "pin",
    "profile_record",
    "recording_object",
    "report",
    "report_job",
    "report_author",
    "report_restricted_object",
    "report_run",
    "report_schedule",
    "retention_pass",
    "retention_record",
    "runner_lease",
    "saved_search",
    "sensor",
    "share_record",
    "sso_record",
    "stored_honeytoken",
    "taxii_object",
    "taxii_status",
    "twin_pool",
    "validity_check",
    "webhook_record",
    "world",
    "world_check",
    "world_token",
    "table:AlertRow",
    "table:CaseRow",
    "table:ItemRow",
    "table:SearchRow",
    "table:Setting",
    "table:User",
];

/// Tables other components write and this API reads.
const READ_HERE: &[&str] = &[
    "table:ActorLink",
    "table:ActorRow",
    "table:CampaignRow",
    "table:FeedRow",
    "table:FindingRow",
    "table:IndicatorRow",
    "table:ObjectRecord",
    "table:SessionRow",
    "table:TripRow",
];

/// Every Rust source under `dir`, by path.
fn sources(dir: &Path, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            out.insert(path.to_string_lossy().into_owned(), text);
        }
    }
}

/// `const NAME: &str = "value";` of all sources.
fn string_constants(files: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    for line in files.values().flat_map(|t| t.lines()) {
        let Some((_, rest)) = line.split_once("const ") else {
            continue;
        };
        let Some((name, rest)) = rest.split_once(": &str = \"") else {
            continue;
        };
        if let Some((value, _)) = rest.split_once('"')
            && out
                .insert(name.to_owned(), value.to_owned())
                .is_some_and(|other| other != value)
        {
            ambiguous.insert(name.to_owned());
        }
    }
    // A name with two values is not guessed at: using it is reported.
    out.retain(|name, _| !ambiguous.contains(name));
    out
}

/// Each type's `KIND`, from its `impl … for Type` block.
fn type_kinds(files: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for text in files.values() {
        let mut of = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("impl ") {
                of = rest
                    .split_once(" for ")
                    .map(|(_, t)| t.trim_end_matches([' ', '{']));
            } else if let Some((_, rest)) = line.split_once("const KIND: &'static str = \"")
                && let Some((value, _)) = rest.split_once('"')
                && let Some(t) = of
            {
                out.insert(t.to_owned(), value.to_owned());
            }
        }
    }
    out
}

/// The second argument of every `DocRepository::new` in `text`: the collection it opens.
fn opened_directly(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("DocRepository") {
        let mut rest = &text[at + "DocRepository".len()..];
        if let Some(generic) = rest.strip_prefix("::<") {
            let mut depth = 1u32;
            let end = generic.find(|c| {
                depth = match c {
                    '<' => depth + 1,
                    '>' => depth - 1,
                    _ => depth,
                };
                depth == 0
            });
            rest = &generic[end.unwrap() + 1..];
        }
        let Some(arguments) = rest.strip_prefix("::new(") else {
            continue;
        };
        let second = arguments.split(',').nth(1).unwrap().trim();
        out.push(second);
    }
    out
}

/// The typed tables `text` names: `Name::TABLE`.
fn tables(text: &str) -> Vec<&str> {
    text.match_indices("::TABLE")
        .filter_map(|(at, _)| {
            let head = &text[..at];
            let from = head
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1);
            // A type parameter is not a table.
            (at - from > 1).then(|| &head[from..])
        })
        .collect()
}

/// A port inventory cannot see a store that keeps what it is given and is read by nobody. So
/// every store written here is listed: as the API's own, or in `inventory::HANDOFFS` with who
/// takes it up.
#[test]
fn every_store_written_here_says_who_reads_it() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = BTreeMap::new();
    sources(&manifest.join("src"), &mut files);
    let constants = string_constants(&files);
    let kinds = type_kinds(&files);

    let app = ApiBuilder::new(env(), ApiConfig::default())
        .build()
        .unwrap();
    let mut written: BTreeSet<String> = app
        .state()
        .collections()
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    for (path, text) in &files {
        for named in opened_directly(text) {
            // The registrar's own, which is in `collections`.
            if named == "collection" {
                continue;
            }
            let literal = named.strip_prefix('"').and_then(|n| n.strip_suffix('"'));
            let of_a_type = || kinds.get(named.strip_suffix("::KIND")?).cloned();
            let constant = || constants.get(named.rsplit("::").next().unwrap()).cloned();
            match literal
                .map(str::to_owned)
                .or_else(of_a_type)
                .or_else(constant)
            {
                Some(name) => {
                    written.insert(name);
                }
                None => panic!("{path}: which store is `{named}`?"),
            }
        }
        if path.contains("backend") {
            written.extend(tables(text).iter().map(|t| format!("table:{t}")));
        }
    }
    written.extend(
        constants
            .iter()
            .filter(|(name, _)| name.ends_with("_NAMESPACE"))
            .map(|(_, value)| value.clone()),
    );

    let mut listed = BTreeSet::new();
    let handed = HANDOFFS.iter().map(|h| h.store);
    for store in handed
        .chain(OWN.iter().copied())
        .chain(READ_HERE.iter().copied())
    {
        assert!(listed.insert(store.to_owned()), "{store} is listed twice");
    }
    assert_eq!(
        written.difference(&listed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "say who reads each new store: `inventory::HANDOFFS`, or `OWN` here"
    );
    assert_eq!(
        listed.difference(&written).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "listed, but not written any more"
    );

    let crates = manifest.parent().unwrap();
    for handoff in HANDOFFS {
        let Some((file, at)) = handoff.reader else {
            continue;
        };
        let text = std::fs::read_to_string(crates.join(file))
            .unwrap_or_else(|e| panic!("{}: {file}: {e}", handoff.store));
        assert!(
            text.contains(at),
            "{}: {file} no longer has `{at}`: who reads it now?",
            handoff.store
        );
    }
}
