//! `listCapabilities` says what the `501 not_configured` answers say: every entry of the list is
//! asked for on a server without the adapter, and the answer is compared with it.
//!
//! Three applications share one storage: `full` keeps the development stand-ins and files the
//! records some operations act on, `bare` has only the adapters the stores bring, `undelivered`
//! also runs report schedules but tells nobody. A fourth, `storeless`, has not even the stores:
//! it is asked for what the stores bring.

use super::common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use rsh_api::backend::StoreBackend;
use rsh_api::etag::RecordMeta;
use rsh_api::ids::{CredentialAttemptId, DeliveryId, MissId, RuleDraftId};
use rsh_api::inventory::{CAPABILITIES, REFUSALS, StandInPolicy};
use rsh_api::modules::artifacts::model::{
    ArtifactCatalog, MemoryArtifactCatalog, ShareDestination, ShareSettings, StoredArtifact, Tlp,
};
use rsh_api::modules::credentials::validity::{ValidityApproval, ValiditySettings};
use rsh_api::modules::credentials::{
    CredentialAttempt, CredentialStore, MemoryCredentialStore, StoredAttempt,
};
use rsh_api::modules::detection::drafts::DraftRecord;
use rsh_api::modules::detection::live::{
    LiveAlertConfig, LoadedAlertConfig, MemoryLiveAlertConfig,
};
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_api::modules::profiles::model::{BundleRecord, Miss};
use rsh_api::modules::profiles::ports::{MemoryProfileRegistry, ProfileRegistry};
use rsh_api::modules::reports::{MemoryScheduleRunner, ScheduleRunner};
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_api::{ApiBuilder, ApiConfig};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_core::event::credential::SECRET_CONTEXT;
use rsh_core::event::{Dataset, Event, SecretField};
use rsh_core::fleet::Decoy;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use serde_json::{Value, json};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_seconds(common::START as i64 + seconds).unwrap()
}

fn estate() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/mod-estate/illustrative-estate.json"
    ))
    .unwrap()
}

/// What every application of the test sees.
struct Shared {
    backend: Arc<StoreBackend>,
    sessions: Arc<MemorySessionStore>,
    catalog: Arc<MemoryArtifactCatalog>,
    stats: Arc<MemoryExploitStats>,
    registry: Arc<MemoryProfileRegistry>,
    credentials: Arc<MemoryCredentialStore>,
    sbox: Arc<MemorySecretBox>,
    session: String,
    decoy: String,
    sample: String,
    profile: String,
    attempts: Vec<CredentialAttemptId>,
}

impl Shared {
    async fn new() -> Shared {
        let ids: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 4242));
        let sessions = Arc::new(MemorySessionStore::default());
        let sid = SessionId::generate(ids.as_ref());
        let decoy = rsh_core::DecoyId::generate(ids.as_ref()).to_string();
        let mut e = Event::new(at(-60), Dataset::Http);
        let mut conn = ConnInfo::for_test();
        conn.peer = SocketAddr::new("198.51.100.7".parse::<IpAddr>().unwrap(), 50_000);
        conn.session_id = sid.to_string();
        conn.decoy_id = decoy.as_str().into();
        e.set_conn(&conn);
        let event = (TransactionId::generate(ids.as_ref()), e);
        sessions
            .insert(record_from_events(sid, vec![event]).unwrap())
            .unwrap();

        let catalog = Arc::new(MemoryArtifactCatalog::new(10));
        let sample = Sha256Digest::of(b"an illustrative sample").to_hex();
        let stored: StoredArtifact = serde_json::from_value(json!({
            "sha256": sample, "sha1": sample[..40], "md5": sample[..32], "size": 22,
            "file_type": "script:sh", "names": ["a.sh"], "capabilities": [],
            "detonation": "not_submitted", "first_seen": "2025-12-31T00:00:00Z",
            "last_seen": "2025-12-31T00:00:00Z", "sightings": 1, "decoys": [], "source_ips": [],
            "channels": [], "tags": [], "sample_held": false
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
        let bundles = estate()["bundles"].clone();
        for b in bundles.as_array().unwrap() {
            registry.insert(serde_json::from_value::<BundleRecord>(b.clone()).unwrap());
        }
        let profile = bundles[0]["profile"]["name"]
            .as_str()
            .or_else(|| bundles[0]["profile"].as_str()?.split('@').next())
            .unwrap()
            .to_owned();

        let sbox = Arc::new(MemorySecretBox::new([9; 32], "test", ids.clone()));
        let credentials = Arc::new(MemoryCredentialStore::new(10));
        let mut attempts = Vec::new();
        for user in ["CORP\\alice", "CORP\\bob"] {
            let attempt = CredentialAttempt {
                id: CredentialAttemptId::generate(ids.as_ref()),
                at: at(-120),
                session_id: sid,
                decoy_id: None,
                source_ip: Some("198.51.100.7".parse().unwrap()),
                service: "ssh".into(),
                mechanism: "password".into(),
                username: user.into(),
                domain: None,
                secret_kind: "plaintext".into(),
                secret_hash: Some("cd".repeat(32)),
                result: "rejected".into(),
                honey_account: false,
            };
            attempts.push(attempt.id);
            let sealed = sbox
                .seal(SECRET_CONTEXT, b"Illustrative-Secret-1")
                .await
                .unwrap();
            credentials
                .insert(StoredAttempt {
                    attempt,
                    secret: SecretField::Sealed(sealed),
                })
                .unwrap();
        }

        Shared {
            backend: Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
                common::START,
                7,
            )))),
            sessions,
            catalog,
            stats,
            registry,
            credentials,
            sbox,
            session: sid.to_string(),
            decoy,
            sample,
            profile,
            attempts,
        }
    }

    async fn app(&self, f: impl FnOnce(ApiBuilder) -> ApiBuilder) -> Harness {
        Harness::build_on(self.backend.clone(), relaxed(), |b| f(self.ports(b))).await
    }

    /// An application without the stores, and without any other adapter.
    async fn storeless(&self) -> Harness {
        Harness::build(relaxed(), |b| {
            self.ports(b).with_stand_ins(StandInPolicy::Development)
        })
        .await
    }

    /// What every application of the test is given.
    fn ports(&self, b: ApiBuilder) -> ApiBuilder {
        let share = ShareSettings {
            destinations: vec![ShareDestination {
                id: "partner-cert".into(),
                name: "Partner CERT".into(),
                kind: "misp".into(),
                approved_by: "user:ciso".into(),
                approved_at: at(-86_400),
                reference: "SHARE-2026-01".into(),
                allows_samples: false,
                max_tlp: Tlp::Amber,
            }],
        };
        let validity = ValiditySettings {
            enabled: true,
            approval: Some(ValidityApproval {
                approver: "user:dpo".into(),
                approved_at: at(-86_400),
                reference: "DPO-2026-01".into(),
            }),
            ..ValiditySettings::default()
        };
        b.with_port::<dyn SessionStore>(self.sessions.clone())
            .with_port::<dyn ArtifactCatalog>(self.catalog.clone())
            .with_port::<dyn ExploitStats>(self.stats.clone())
            .with_port::<dyn ProfileRegistry>(self.registry.clone())
            .with_port::<dyn CredentialStore>(self.credentials.clone())
            .with_port::<dyn SecretBox>(self.sbox.clone())
            .with_port::<ShareSettings>(Arc::new(share))
            .with_port::<ValiditySettings>(Arc::new(validity))
    }
}

/// The records of `full` that requests to the other applications act on.
struct Records {
    /// Approved administrative changes, two of each kind.
    retention_changes: Vec<String>,
    sso_changes: Vec<String>,
    release_changes: Vec<String>,
    /// A case on legal hold.
    held_case: String,
    sharing_approval: String,
    validity_approval: String,
    /// Id and etag.
    validity_check: (String, String),
    /// The pending approval of that check.
    pending_approval: String,
    route: (String, String),
    window: (String, String),
    suppression: (String, String),
    webhook: (String, String),
    pin: (String, String),
    schedule: (String, String),
    retention_etag: String,
    settings: Value,
    artifact_etag: String,
}

async fn created(h: &Harness, path: &str, token: &str, body: Value) -> (String, String) {
    let r = h.post(path, token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
    (r.json["id"].as_str().unwrap().to_owned(), r.etag())
}

fn sso_change() -> Value {
    json!({"kind": "sso_settings", "settings": {
        "issuer": "https://id.example.org", "audiences": ["rsh-api"],
        "role_map": [{"group": "rsh-admin", "role": "admin"}]}})
}

fn retention_change(settings: &Value) -> Value {
    let mut low = settings.clone();
    low["captures_days"] = json!(1);
    json!({"kind": "retention", "settings": low})
}

fn release_change(case: &str) -> Value {
    json!({"kind": "legal_hold_release", "case_id": case})
}

fn route() -> Value {
    json!({"name": "soc-chat", "channel": "chat", "min_severity": "low"})
}

fn window() -> Value {
    json!({"reason": "patching", "start": "2026-01-02T00:00:00Z", "end": "2026-01-02T04:00:00Z",
           "sensor_groups": ["eu"]})
}

fn suppression() -> Value {
    json!({"name": "noisy", "kind": "mute", "filter": "severity:low", "reason": "known noise",
           "expires_at": "2026-01-02T00:00:00Z"})
}

fn webhook() -> Value {
    json!({"name": "soc", "url": "https://hooks.example.org/rsh", "events": ["alert.raised"]})
}

fn pin(session: &str) -> Value {
    json!({"target": "session", "target_id": session})
}

fn schedule() -> Value {
    json!({"name": "SOC weekly", "kind": "weekly_soc_digest", "cadence": "weekly",
           "weekday": "monday", "hour_utc": 7, "recipients": ["group:soc"]})
}

fn share() -> Value {
    json!({"destination": "partner-cert", "reason": "New loader family", "tlp": "green"})
}

async fn records(full: &Harness, shared: &Shared) -> Records {
    let ada = full.token("ada", &["admin"]);
    let bea = full.token("bea", &["admin"]);
    let ann = full.token("ann", &["analyst"]);
    let ben = full.token("ben", &["analyst"]);
    let dee = full.token("dee", &["detection"]);

    let current = full.get("/api/v1/admin/retention", &ada).await;
    let settings = current.json["settings"].clone();
    let mut changes = BTreeMap::new();
    let (held_case, _) = created(full, "/api/v1/cases", &ann, json!({"title": "held"})).await;
    let r = full
        .post(
            &format!("/api/v1/cases/{held_case}/legal-hold"),
            &ada,
            json!({"reason": "police complaint"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    for (kind, change) in [
        ("retention", retention_change(&settings)),
        ("sso", sso_change()),
        ("release", release_change(&held_case)),
    ] {
        for _ in 0..2 {
            let body = json!({"reason": "agreed last week", "change": change});
            let (id, etag) = created(full, "/api/v1/admin/changes", &ada, body).await;
            let r = full
                .call_with(
                    Method::POST,
                    &format!("/api/v1/admin/changes/{id}/approve"),
                    Some(&bea),
                    Some(json!({})),
                    &[("if-match", &etag)],
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
            changes.entry(kind).or_insert_with(Vec::new).push(id);
        }
    }

    let artifact = full
        .get(&format!("/api/v1/artifacts/{}", shared.sample), &ann)
        .await;
    let body = json!({"kind": "artifact.sharing", "object_id": shared.sample, "change": share(),
                      "reason": "the partner asked"});
    let (sharing_approval, _) = created(full, "/api/v1/approvals", &ann, body).await;
    let r = full
        .post(
            &format!("/api/v1/approvals/{sharing_approval}/approve"),
            &ben,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    for who in ["ida", "ivy"] {
        let body = json!({"principal": format!("user:{who}"),
                          "permission": "credentials.cleartext",
                          "reason": "INC-7: identity team asked for a validity check",
                          "expires_at": "2026-01-01T06:00:00Z"});
        created(full, "/api/v1/admin/grants", &ada, body).await;
    }
    let ida = full.token("ida", &["intel"]);
    let ivy = full.token("ivy", &["intel"]);
    let mut checks = Vec::new();
    for attempt in &shared.attempts {
        let r = full
            .post(
                &format!("/api/v1/credentials/attempts/{attempt}/validity-check"),
                &ida,
                json!({"reason": "suspected reuse of a live password"}),
            )
            .await;
        assert!(r.status.is_success(), "{}", r.text());
        let id = r.json["id"].as_str().unwrap().to_owned();
        let approval = r.json["approval_id"].as_str().unwrap().to_owned();
        checks.push((id, r.etag(), approval));
    }
    let validity_approval = checks[1].2.clone();
    let r = full
        .post(
            &format!("/api/v1/approvals/{validity_approval}/approve"),
            &ivy,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    Records {
        retention_changes: changes.remove("retention").unwrap(),
        sso_changes: changes.remove("sso").unwrap(),
        release_changes: changes.remove("release").unwrap(),
        held_case,
        sharing_approval,
        validity_approval,
        validity_check: (checks[0].0.clone(), checks[0].1.clone()),
        pending_approval: checks[0].2.clone(),
        route: created(full, "/api/v1/detection/routes", &dee, route()).await,
        window: created(
            full,
            "/api/v1/detection/maintenance-windows",
            &dee,
            window(),
        )
        .await,
        suppression: created(full, "/api/v1/suppressions", &dee, suppression()).await,
        webhook: created(full, "/api/v1/webhooks", &ada, webhook()).await,
        pin: created(full, "/api/v1/live/pins", &ann, pin(&shared.session)).await,
        schedule: created(full, "/api/v1/report-schedules", &ada, schedule()).await,
        retention_etag: current.etag(),
        settings,
        artifact_etag: artifact.etag(),
    }
}

/// Files a miss in `h`.
async fn file_miss(h: &Harness) -> String {
    let ids = TestEnv::new(common::START, 99);
    let id = MissId::generate(&ids).to_string();
    let mut miss = estate()["misses"][0].clone();
    miss["id"] = json!(id);
    h.app
        .port::<dyn Repository<Miss>>()
        .unwrap()
        .insert(&id, serde_json::from_value::<Miss>(miss).unwrap())
        .await
        .unwrap();
    id
}

/// What only `bare` needs, filed through it.
struct Local {
    case: String,
    world: String,
    miss: String,
    integration: (String, String),
    draft: (String, String),
    vuln: String,
}

async fn local(bare: &Harness, shared: &Shared) -> Local {
    let ada = bare.token("ada", &["admin"]);
    let ann = bare.token("ann", &["analyst"]);
    let det = bare.token("dee", &["detection"]);

    let (case, _) = created(bare, "/api/v1/cases", &ann, json!({"title": "Sprayer"})).await;
    let (world, _) = created(bare, "/api/v1/worlds", &ada, estate()["worlds"][0].clone()).await;
    let body = json!({"name": "SIEM", "kind": "siem", "endpoint": "https://siem.example.org/in",
                      "forward_audit": false});
    let integration = created(bare, "/api/v1/admin/integrations", &ada, body).await;

    let miss_id = file_miss(bare).await;
    let ids = TestEnv::new(common::START, 100);
    let persona = rsh_core::PersonaId::generate(&ids);
    let spec: Decoy = serde_json::from_value(json!({
        "id": shared.decoy, "name": "edge", "persona": persona, "profiles": [],
        "addresses": [], "sensor_group": "eu", "exposure": "internal", "lifecycle": "draft",
        "twin_policy": {"enabled": true, "pool": "edge-twins", "max_concurrent": 1,
                        "max_session_seconds": 900}
    }))
    .unwrap();
    bare.app
        .port::<dyn Repository<Stored<Decoy>>>()
        .unwrap()
        .insert(
            &shared.decoy,
            Stored {
                spec,
                meta: RecordMeta::new(at(0), "user:fixture"),
            },
        )
        .await
        .unwrap();

    // Export wants a passing test of the definition; the test itself is not the subject.
    let body = json!({"name": "probe", "format": "sigma",
                      "conditions": [{"field": "http.uri", "value": "/remote/logincheck"}]});
    let (draft, _) = created(bare, "/api/v1/detection/drafts", &det, body).await;
    let drafts = bare.app.port::<dyn Repository<DraftRecord>>().unwrap();
    let stored = drafts.get(&draft).await.unwrap().unwrap();
    let mut record = serde_json::to_value(&stored.value).unwrap();
    record["last_test"] = json!({
        "job": rsh_api::ids::DetectionJobId::generate(&ids),
        "definition_revision": stored.value.definition_revision, "state": "succeeded",
        "result": {"sessions_scanned": 1, "cluster_size": 1, "true_positives": 1,
                   "false_positives": 0, "truncated": false, "passed": true}
    });
    drafts
        .update(
            &draft,
            stored.revision,
            serde_json::from_value(record).unwrap(),
        )
        .await
        .unwrap();
    let id: RuleDraftId = draft.parse().unwrap();
    let read = bare
        .get(&format!("/api/v1/detection/drafts/{id}"), &det)
        .await;

    let exploits = bare.get("/api/v1/exploits", &ann).await;
    let vuln = exploits.json["items"][0]["vuln"]
        .as_str()
        .unwrap_or_else(|| panic!("no exploit: {}", exploits.text()))
        .to_owned();
    Local {
        case,
        world,
        miss: miss_id,
        integration,
        draft: (draft, read.etag()),
        vuln,
    }
}

/// A request that must be refused.
struct Ask {
    role: (&'static str, &'static str),
    method: Method,
    path: String,
    body: Option<Value>,
    if_match: Option<String>,
}

fn post(role: (&'static str, &'static str), path: impl Into<String>, body: Value) -> Ask {
    Ask {
        role,
        method: Method::POST,
        path: path.into(),
        body: Some(body),
        if_match: None,
    }
}

fn get(role: (&'static str, &'static str), path: impl Into<String>) -> Ask {
    Ask {
        role,
        method: Method::GET,
        path: path.into(),
        body: None,
        if_match: None,
    }
}

fn put(
    role: (&'static str, &'static str),
    path: impl Into<String>,
    body: Value,
    etag: &str,
) -> Ask {
    Ask {
        method: Method::PUT,
        if_match: Some(etag.to_owned()),
        ..post(role, path, body)
    }
}

fn matching(ask: Ask, etag: &str) -> Ask {
    Ask {
        if_match: Some(etag.to_owned()),
        ..ask
    }
}

/// The requests of one entry of the list: `n` tells the two uses of a kind of record apart.
fn request(
    operation: &str,
    value: Option<&str>,
    shared: &Shared,
    r: &Records,
    local: Option<&Local>,
) -> Ask {
    const ADA: (&str, &str) = ("ada", "admin");
    const ANN: (&str, &str) = ("ann", "analyst");
    const DEE: (&str, &str) = ("dee", "detection");
    const DEC: (&str, &str) = ("dec", "deception");
    const IDA: (&str, &str) = ("ida", "intel");
    const IVY: (&str, &str) = ("ivy", "intel");
    let local = || local.expect("a record of the application itself");
    let approval = |kind: &str, object: &str, change: Value, role| {
        post(
            role,
            "/api/v1/approvals",
            json!({"kind": kind, "object_id": object, "change": change, "reason": "asked"}),
        )
    };
    let execute = |id: &str, role| post(role, format!("/api/v1/approvals/{id}/execute"), json!({}));
    let act = |action: &str, role, body| {
        post(
            role,
            format!("/api/v1/sessions/{}/actions/{action}", shared.session),
            body,
        )
    };
    match (operation, value) {
        ("startBackup", _) => post(ADA, "/api/v1/admin/backups", json!({})),
        ("syncCase", _) => post(
            ANN,
            format!("/api/v1/cases/{}/sync", local().case),
            json!({}),
        ),
        ("runSessionAction", Some("hand_over_to_twin")) => {
            act("hand_over_to_twin", DEC, json!({"reason": "contain"}))
        }
        ("runSessionAction", Some(action)) => act(action, ANN, json!({})),
        ("getFidelityScorecard", _) => get(
            DEE,
            format!("/api/v1/profiles/{}/scorecard", shared.profile),
        ),
        ("getProfileDiff", _) => get(DEE, format!("/api/v1/profiles/{}/diff", shared.profile)),
        ("replayMiss", _) => post(
            ADA,
            format!("/api/v1/misses/{}/replay", local().miss),
            json!({}),
        ),
        ("createProfileLabJob", _) => post(
            DEC,
            format!("/api/v1/profiles/{}/lab-jobs", shared.profile),
            json!({"version": "1.0.0", "kind": "score"}),
        ),
        ("replaceRetention", _) => put(
            ADA,
            "/api/v1/admin/retention",
            r.settings.clone(),
            &r.retention_etag,
        ),
        ("previewRetention", _) => get(ADA, "/api/v1/admin/retention/preview"),
        ("holdCase", _) => post(
            ADA,
            format!("/api/v1/cases/{}/legal-hold", local().case),
            json!({"reason": "police complaint"}),
        ),
        ("requestAdminChange", Some(kind)) => {
            let change = match kind {
                "retention" => retention_change(&r.settings),
                "legal_hold_release" => release_change(&r.held_case),
                _ => sso_change(),
            };
            post(
                ADA,
                "/api/v1/admin/changes",
                json!({"reason": "asked again", "change": change}),
            )
        }
        ("executeAdminChange", Some(kind)) => {
            let id = match kind {
                "retention" => &r.retention_changes[0],
                "legal_hold_release" => &r.release_changes[0],
                _ => &r.sso_changes[0],
            };
            post(
                ADA,
                format!("/api/v1/admin/changes/{id}/execute"),
                json!({}),
            )
        }
        ("createApproval", Some("admin.retention_below_floor")) => approval(
            "admin.retention_below_floor",
            "retention:current",
            retention_change(&r.settings),
            ADA,
        ),
        ("createApproval", Some("admin.sso_change")) => {
            approval("admin.sso_change", "sso:current", sso_change(), ADA)
        }
        ("createApproval", Some("admin.legal_hold_release")) => approval(
            "admin.legal_hold_release",
            &r.held_case,
            release_change(&r.held_case),
            ADA,
        ),
        ("createApproval", Some("artifact.sharing")) => {
            approval("artifact.sharing", &shared.sample, share(), ANN)
        }
        ("executeApproval", Some("admin.retention_below_floor")) => {
            execute(&r.retention_changes[1], ADA)
        }
        ("executeApproval", Some("admin.sso_change")) => execute(&r.sso_changes[1], ADA),
        ("executeApproval", Some("admin.legal_hold_release")) => {
            execute(&r.release_changes[1], ADA)
        }
        ("executeApproval", Some("artifact.sharing")) => execute(&r.sharing_approval, ANN),
        ("executeApproval", Some("credentials.validity_check")) => {
            execute(&r.validity_approval, IVY)
        }
        ("createIntegration", _) => post(
            ADA,
            "/api/v1/admin/integrations",
            json!({"name": "SIEM 2", "kind": "siem", "endpoint": "https://siem.example.org/in",
                   "forward_audit": true}),
        ),
        ("resetAuditForwarding", _) => post(
            ADA,
            format!(
                "/api/v1/admin/integrations/{}/audit-forwarding/reset",
                local().integration.0
            ),
            json!({"reason": "the log was restored"}),
        ),
        ("replaceIntegration", _) => put(
            ADA,
            format!("/api/v1/admin/integrations/{}", local().integration.0),
            json!({"name": "SIEM", "kind": "siem", "endpoint": "https://siem.example.org/in",
                   "forward_audit": true}),
            &local().integration.1,
        ),
        ("createNotificationRoute", _) => post(DEE, "/api/v1/detection/routes", route()),
        ("replaceNotificationRoute", _) => put(
            DEE,
            format!("/api/v1/detection/routes/{}", r.route.0),
            route(),
            &r.route.1,
        ),
        ("createMaintenanceWindow", _) => {
            post(DEE, "/api/v1/detection/maintenance-windows", window())
        }
        ("replaceMaintenanceWindow", _) => put(
            DEE,
            format!("/api/v1/detection/maintenance-windows/{}", r.window.0),
            window(),
            &r.window.1,
        ),
        ("createSuppression", _) => post(DEE, "/api/v1/suppressions", suppression()),
        ("replaceSuppression", _) => put(
            DEE,
            format!("/api/v1/suppressions/{}", r.suppression.0),
            suppression(),
            &r.suppression.1,
        ),
        ("createWebhook", _) => post(ADA, "/api/v1/webhooks", webhook()),
        ("replaceWebhook", _) => put(
            ADA,
            format!("/api/v1/webhooks/{}", r.webhook.0),
            webhook(),
            &r.webhook.1,
        ),
        ("testWebhook", _) => post(
            ADA,
            format!("/api/v1/webhooks/{}/test", r.webhook.0),
            json!({}),
        ),
        ("retryDelivery", _) => {
            let id = DeliveryId::generate(&TestEnv::new(common::START, 5));
            post(ADA, format!("/api/v1/deliveries/{id}/retry"), json!({}))
        }
        ("pinForNotification", _) => post(ANN, "/api/v1/live/pins", pin(&shared.session)),
        ("replacePin", _) => put(
            ANN,
            format!("/api/v1/live/pins/{}", r.pin.0),
            json!({"id": r.pin.0, "target": "session", "target_id": shared.session}),
            &r.pin.1,
        ),
        ("exportRuleDraft", _) => matching(
            post(
                DEE,
                format!("/api/v1/detection/drafts/{}/export", local().draft.0),
                json!({}),
            ),
            &local().draft.1,
        ),
        ("listTokenDescriptors", _) => get(DEE, "/api/v1/honeytokens/descriptors"),
        ("createHoneytoken", _) => post(
            ADA,
            "/api/v1/honeytokens",
            json!({"name": "key in the wiki", "kind": "api_key"}),
        ),
        ("generateWorldContent", _) => post(
            ADA,
            format!("/api/v1/worlds/{}/content", local().world),
            json!({}),
        ),
        ("getExposure", _) => get(ANN, format!("/api/v1/exploits/{}/exposure", local().vuln)),
        ("shareArtifact", _) => matching(
            post(
                ANN,
                format!("/api/v1/artifacts/{}/share", shared.sample),
                share(),
            ),
            &r.artifact_etag,
        ),
        ("checkCredentialValidity", _) => post(
            IDA,
            format!(
                "/api/v1/credentials/attempts/{}/validity-check",
                shared.attempts[0]
            ),
            json!({"reason": "suspected reuse of a live password"}),
        ),
        ("approveValidityCheck", _) => matching(
            post(
                IVY,
                format!(
                    "/api/v1/credentials/validity-checks/{}/approve",
                    r.validity_check.0
                ),
                json!({}),
            ),
            &r.validity_check.1,
        ),
        ("createReportSchedule", _) => post(ADA, "/api/v1/report-schedules", schedule()),
        ("replaceReportSchedule", _) => put(
            ADA,
            format!("/api/v1/report-schedules/{}", r.schedule.0),
            schedule(),
            &r.schedule.1,
        ),
        other => panic!("teach this test how to ask for {other:?}"),
    }
}

async fn list(h: &Harness, role: &str) -> Vec<Value> {
    let token = h.token("someone", &[role]);
    let r = h.get("/api/v1/capabilities", &token).await;
    assert_eq!(r.status, StatusCode::OK, "{role}: {}", r.text());
    h.contract().check("listCapabilities", &r);
    r.json["capabilities"].as_array().unwrap().clone()
}

/// Sends the request of every operation listed for `entry` and compares the answer with it.
async fn refused_as_listed(
    h: &Harness,
    entry: &Value,
    shared: &Shared,
    records: &Records,
    local: Option<&Local>,
) {
    for op in entry["operations"].as_array().unwrap() {
        let id = op["operation_id"].as_str().unwrap();
        let value = op["variant"]["value"].as_str();
        let ask = request(id, value, shared, records, local);
        let token = h.token(ask.role.0, &[ask.role.1]);
        let headers: Vec<(&str, &str)> = ask
            .if_match
            .as_deref()
            .map(|e| ("if-match", e))
            .into_iter()
            .collect();
        let r = h
            .call_with(ask.method, &ask.path, Some(&token), ask.body, &headers)
            .await;
        let what = format!("{id} {value:?}: {}", r.text());
        assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{what}");
        assert_eq!(r.code(), "not_configured", "{what}");
        assert_eq!(r.json["capability"], entry["id"], "{what}");
        assert_eq!(r.json["detail"], entry["detail"], "{what}");
        h.contract().check(id, &r);
    }
}

#[tokio::test]
async fn the_list_says_what_the_refusals_say() {
    let shared = Shared::new().await;
    // The workers of `full` say they deliver to the destination its route names.
    let engines = Arc::new(MemoryLiveAlertConfig::default());
    engines.report(Some(LoadedAlertConfig {
        loaded_at: at(0),
        rules: BTreeMap::new(),
        channels: BTreeMap::from([("soc-chat".to_owned(), "chat".to_owned())]),
        refused: None,
        lists_refused: None,
    }));
    let full = shared
        .app(|b| b.with_port::<dyn LiveAlertConfig>(engines))
        .await;
    let records = records(&full, &shared).await;
    let bare = shared
        .app(|b| b.with_stand_ins(StandInPolicy::Development))
        .await;
    let undelivered = shared
        .app(|b| {
            b.with_port::<dyn ScheduleRunner>(Arc::new(MemoryScheduleRunner))
                .with_stand_ins(StandInPolicy::Development)
        })
        .await;
    let local = local(&bare, &shared).await;
    let storeless = shared.storeless().await;

    let without = list(&bare, "viewer").await;
    let ids: Vec<&str> = without.iter().map(|c| c["id"].as_str().unwrap()).collect();
    let names: Vec<&str> = CAPABILITIES.iter().map(|c| c.name).collect();
    assert_eq!(ids, names);
    for (entry, capability) in without.iter().zip(CAPABILITIES) {
        // The labs have their adapter on the stores, and no worker to take their jobs.
        assert_eq!(entry["configured"], false, "{entry}");
        assert_eq!(entry["detail"], capability.detail, "{entry}");
        // Compared as a set: a test build keeps members in the order they were written.
        let members: BTreeSet<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            BTreeSet::from(["configured", "detail", "id", "operations"]),
            "names and fixed texts only"
        );
    }
    // Without a worker the labs list what refuses, not what reads their records.
    let asked: Vec<&str> = without
        .iter()
        .filter(|c| c["id"] == "fidelity_lab")
        .flat_map(|c| c["operations"].as_array().unwrap())
        .map(|o| o["operation_id"].as_str().unwrap())
        .collect();
    assert_eq!(asked, ["replayMiss", "createProfileLabJob"]);
    for entry in without.iter().filter(|c| brought_by_the_stores(c)) {
        refused_as_listed(&bare, entry, &shared, &records, Some(&local)).await;
    }
    let nothing = list(&storeless, "viewer").await;
    let adm = bare.token("adm", &["admin"]);
    let worker = json!({"name": "lab-1"});
    let r = bare.post("/api/v1/lab/workers", &adm, worker).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    // With an adapter behind each, and a lab worker, the same list says configured.
    let with = list(&full, "auditor").await;
    for (entry, other) in with.iter().zip(&nothing) {
        assert_eq!(entry["configured"], true, "{entry}");
        assert_eq!(entry["operations"], other["operations"], "{entry}");
    }
    let partly = list(&undelivered, "analyst").await;
    for entry in &partly {
        let expected = entry["id"] == "report_schedules" || brought_by_the_stores(entry);
        assert_eq!(entry["configured"], expected, "{entry}");
    }

    for entry in &without {
        // In `bare` schedules are refused first; delivery needs the runner.
        if entry["id"] != "report_delivery" && !brought_by_the_stores(entry) {
            refused_as_listed(&bare, entry, &shared, &records, Some(&local)).await;
        }
    }
    let at_all: Vec<_> = nothing
        .iter()
        .filter(|c| c["configured"] != false)
        .collect();
    assert!(at_all.is_empty(), "{at_all:?}");
    let delivery = partly
        .iter()
        .find(|c| c["id"] == "report_delivery")
        .unwrap();
    refused_as_listed(&undelivered, delivery, &shared, &records, None).await;

    // Nothing was decided or recorded as executed by a server that could not act.
    let ivy = bare.token("ivy", &["intel"]);
    let path = format!("/api/v1/approvals/{}", records.pending_approval);
    let approval = bare.get(&path, &ivy).await;
    assert_eq!(approval.json["status"], "pending", "{}", approval.text());
    let executed: Vec<_> = bare
        .audit
        .records()
        .into_iter()
        .filter(|a| a.action == "admin.change.execute")
        .collect();
    assert!(executed.is_empty(), "{executed:?}");

    let local = Local {
        miss: file_miss(&storeless).await,
        ..local
    };
    for entry in nothing.iter().filter(|c| brought_by_the_stores(c)) {
        refused_as_listed(&storeless, entry, &shared, &records, Some(&local)).await;
    }
}

/// The capabilities every server on the stores has the adapter of: the lab keeps its records
/// there. They are configured once a lab worker is registered.
fn brought_by_the_stores(entry: &Value) -> bool {
    ["lab_replay", "fidelity_lab"].contains(&entry["id"].as_str().unwrap())
}

#[tokio::test]
async fn every_signed_in_role_reads_the_list_and_nobody_else() {
    let h = Harness::build(relaxed(), |b| b).await;
    for role in [
        "viewer",
        "analyst",
        "intel",
        "detection",
        "deception",
        "admin",
        "auditor",
    ] {
        assert_eq!(list(&h, role).await.len(), CAPABILITIES.len(), "{role}");
    }
    let r = h
        .call(Method::GET, "/api/v1/capabilities", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

/// An operation that declares `501` is in the list, and the other way round.
#[test]
fn the_list_covers_every_operation_that_declares_501() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 7));
    let app = ApiBuilder::new(env, ApiConfig::default()).build().unwrap();
    let declared: BTreeSet<&str> = app.state().contract()["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|path| path.as_object().unwrap().values())
        .filter(|op| op["responses"].get("501").is_some())
        .map(|op| op["operationId"].as_str().unwrap())
        .collect();
    let listed: BTreeSet<&str> = REFUSALS
        .iter()
        .flat_map(|(_, operations)| operations.iter())
        .map(|o| o.operation)
        .collect();
    assert_eq!(declared, listed);
    let capabilities: Vec<&str> = REFUSALS.iter().map(|(c, _)| c.name).collect();
    let mut expected: Vec<&str> = CAPABILITIES.iter().map(|c| c.name).collect();
    expected.retain(|c| capabilities.contains(c));
    assert_eq!(capabilities, expected, "each capability once, in order");
    assert_eq!(capabilities.len(), CAPABILITIES.len());
}
