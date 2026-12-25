//! Credentials module: patterns, directory matches (names by keyed hash, no secret opened),
//! honey credentials, and validity checks (off by default, two people, a checker that refuses
//! by default), plus arbitrary input.

use super::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{Harness, Resp, START, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::ids::CredentialAttemptId;
use rsh_api::modules::credentials::directory::{
    AccountFlags, DirectoryAccount, DirectoryIndex, MemoryDirectoryIndex,
};
use rsh_api::modules::credentials::honey::{
    HoneyCredential, HoneyCredentialStore, MemoryHoneyCredentials,
};
use rsh_api::modules::credentials::patterns::{
    CredentialPattern, MemoryPatternStore, PatternStore,
};
use rsh_api::modules::credentials::validity::{
    ValidityApproval, ValidityChecker, ValidityOrder, ValidityOutcome, ValidityRefusal,
    ValiditySettings,
};
use rsh_api::modules::credentials::{
    CredentialAttempt, CredentialStore, MemoryCredentialStore, StoredAttempt,
};
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_core::event::credential::SECRET_CONTEXT;
use rsh_core::event::{SealedSecret, SecretField};
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::ports::{PortError, SecretBox};
use rsh_core::{SessionId, Timestamp};
use serde_json::{Value, json};

/// Clear secrets of the captured attempts and planted credentials; none may leave the store.
const SECRETS: &[&str] = &[
    "Alice-Spring-2026!",
    "Bob-Admin-Secret-9",
    "Mallory-Guess-123",
    "Carol-Elsewhere-77",
    "Planted-Honey-Secret",
];

/// A secret box that counts `open` calls.
struct CountingBox {
    inner: MemorySecretBox,
    opens: AtomicUsize,
}

impl SecretBox for CountingBox {
    fn seal<'a>(
        &'a self,
        context: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedSecret, PortError>> {
        self.inner.seal(context, plaintext)
    }
    fn open<'a>(
        &'a self,
        context: &'a str,
        sealed: &'a SealedSecret,
    ) -> BoxFuture<'a, Result<Vec<u8>, PortError>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        self.inner.open(context, sealed)
    }
    fn keyed_hash<'a>(
        &'a self,
        context: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<String, PortError>> {
        self.inner.keyed_hash(context, data)
    }
}

/// A checker that answers `valid` and counts calls (the real one is never in this crate).
#[derive(Default)]
struct FakeChecker {
    calls: AtomicUsize,
}

impl ValidityChecker for FakeChecker {
    fn check<'a>(
        &'a self,
        _order: &'a ValidityOrder,
    ) -> BoxFuture<'a, Result<ValidityOutcome, ValidityRefusal>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(ValidityOutcome::Valid) })
    }
}

struct Fx {
    h: Harness,
    sbox: Arc<CountingBox>,
    /// alice (sealed), adm-bob (sealed), mallory (sealed), alice (redacted), carol (sealed).
    attempts: Vec<CredentialAttemptId>,
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(START as i64 + secs).unwrap()
}

fn approved() -> ValiditySettings {
    ValiditySettings {
        enabled: true,
        approval: Some(ValidityApproval {
            approver: "dpo".into(),
            approved_at: at(-86_400),
            reference: "D7-2026-01".into(),
        }),
        ..ValiditySettings::default()
    }
}

fn pattern(i: usize, kind: &str) -> CredentialPattern {
    serde_json::from_value(json!({
        "id": format!("pat-{i}"),
        "kind": kind,
        "severity": if i.is_multiple_of(2) { "high" } else { "low" },
        "detected_at": at(i as i64 * 60),
        "source_ips": ["198.51.100.7"],
        "usernames": ["root", "admin"],
        "secret_hashes": ["ab".repeat(32)],
        "attempts": 10 * (i as u64 + 1),
        "distinct_users": 2,
        "distinct_secrets": 1
    }))
    .unwrap()
}

async fn setup(
    validity: Option<ValiditySettings>,
    checker: Option<Arc<dyn ValidityChecker>>,
) -> Fx {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(START, 42));
    let sbox = Arc::new(CountingBox {
        inner: MemorySecretBox::new([9; 32], "test", env.clone()),
        opens: AtomicUsize::new(0),
    });
    let store = Arc::new(MemoryCredentialStore::new(1000));
    let mut attempts = Vec::new();
    let rows: [(&str, Option<&str>, usize, bool); 5] = [
        ("CORP\\alice", None, 0, true),
        ("adm-bob@corp.example.test", None, 1, true),
        ("mallory", None, 2, true),
        ("alice", Some("corp"), 0, false),
        ("carol@elsewhere.test", None, 3, true),
    ];
    for (n, (user, domain, secret, sealed)) in rows.into_iter().enumerate() {
        let a = CredentialAttempt {
            id: CredentialAttemptId::generate(env.as_ref()),
            at: at(n as i64 * 10),
            session_id: SessionId::generate(env.as_ref()),
            decoy_id: None,
            source_ip: Some("198.51.100.7".parse().unwrap()),
            service: "ssh".into(),
            mechanism: "password".into(),
            username: user.into(),
            domain: domain.map(str::to_owned),
            secret_kind: "plaintext".into(),
            secret_hash: Some("cd".repeat(32)),
            result: "rejected".into(),
            honey_account: false,
        };
        attempts.push(a.id);
        let secret = if sealed {
            SecretField::Sealed(
                sbox.inner
                    .seal(SECRET_CONTEXT, SECRETS[secret].as_bytes())
                    .await
                    .unwrap(),
            )
        } else {
            SecretField::Redacted
        };
        store.insert(StoredAttempt { attempt: a, secret }).unwrap();
    }
    let index = MemoryDirectoryIndex::new(
        env.as_ref(),
        &[
            DirectoryAccount {
                id: "acc-alice".into(),
                sam_account_name: Some("CORP\\alice".into()),
                user_principal_name: Some("alice@corp.example.test".into()),
                ..DirectoryAccount::default()
            },
            DirectoryAccount {
                id: "acc-bob".into(),
                sam_account_name: Some("adm-bob".into()),
                user_principal_name: Some("adm-bob@corp.example.test".into()),
                flags: AccountFlags {
                    privileged: true,
                    ..AccountFlags::default()
                },
                ..DirectoryAccount::default()
            },
            DirectoryAccount {
                id: "acc-carol".into(),
                email: Some("carol@corp.example.test".into()),
                ..DirectoryAccount::default()
            },
        ],
        &["corp", "corp.example.test"],
        3,
    );
    let patterns = Arc::new(MemoryPatternStore::new(100));
    for (i, k) in [
        "password_spraying",
        "brute_force",
        "password_spraying",
        "credential_stuffing",
        "default_credentials",
    ]
    .iter()
    .enumerate()
    {
        patterns.insert(pattern(i, k)).unwrap();
    }
    let honey = Arc::new(MemoryHoneyCredentials::new(100));
    for i in 0..3 {
        honey
            .register(
                HoneyCredential {
                    id: format!("hc-{i}"),
                    username: format!("svc-backup-{i}"),
                    domain: Some("corp".into()),
                    planted_at: format!("\\\\files\\it\\cred-{i}.txt"),
                    planted_on: at(i * 100),
                    decoy_id: None,
                    campaign: Some(if i == 1 { "store".into() } else { "hq".into() }),
                    honeytoken_id: None,
                    uses: i as u64,
                    partial_uses: 0,
                    last_used_at: None,
                    used_from: vec![],
                    used_on: vec![],
                },
                SECRETS[4].as_bytes(),
            )
            .await
            .unwrap();
    }
    let sb = sbox.clone();
    let h = Harness::build(relaxed(), move |mut b| {
        b = b
            .with_port::<dyn CredentialStore>(store)
            .with_port::<dyn SecretBox>(sb)
            .with_port::<dyn DirectoryIndex>(Arc::new(index))
            .with_port::<dyn PatternStore>(patterns)
            .with_port::<dyn HoneyCredentialStore>(honey);
        if let Some(v) = validity {
            b = b.with_port::<ValiditySettings>(Arc::new(v));
        }
        if let Some(c) = checker {
            b = b.with_port::<dyn ValidityChecker>(c);
        }
        b
    })
    .await;
    Fx { h, sbox, attempts }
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

fn no_secret(r: &Resp) {
    let t = r.text();
    for s in SECRETS {
        assert!(!t.contains(s), "secret in a response: {t}");
    }
}

/// Gives `user:<sub>` a named grant for clear-text credentials (by the admin `ada`).
async fn grant(h: &Harness, sub: &str) {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": format!("user:{sub}"), "permission": "credentials.cleartext",
                   "reason": "INC-7: identity team asked for a validity check", "expires_at": "2026-01-01T06:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

async fn decide(h: &Harness, token: &str, id: &str, verb: &str, etag: Option<&str>) -> Resp {
    let path = format!("/api/v1/credentials/validity-checks/{id}/{verb}");
    let headers: Vec<(&str, &str)> = etag.map(|e| vec![("if-match", e)]).unwrap_or_default();
    h.call_with(
        Method::POST,
        &path,
        Some(token),
        Some(json!({"comment": "agreed"})),
        &headers,
    )
    .await
}

async fn request(h: &Harness, token: &str, attempt: CredentialAttemptId, body: Value) -> Resp {
    h.post(
        &format!("/api/v1/credentials/attempts/{attempt}/validity-check"),
        token,
        body,
    )
    .await
}

#[tokio::test]
async fn pattern_and_honey_lists_filter_sort_and_page() {
    let Fx { h, .. } = setup(None, None).await;
    let c = h.contract();
    let vic = h.token("vic", &["viewer"]);

    let r = h.get("/api/v1/credentials/patterns", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listCredentialPatterns", &r);
    let items = r.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert_eq!(items[0]["id"], "pat-4", "newest first");
    let r = h
        .get(
            &format!(
                "/api/v1/credentials/patterns?q={}",
                enc("kind:password_spraying")
            ),
            &vic,
        )
        .await;
    c.check("listCredentialPatterns", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2);
    let mut seen = Vec::new();
    let mut url = "/api/v1/credentials/patterns?limit=2&sort=attempts".to_owned();
    loop {
        let r = h.get(&url, &vic).await;
        c.check("listCredentialPatterns", &r);
        seen.extend(
            r.json["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["attempts"].as_u64().unwrap()),
        );
        match r.json["next_cursor"].as_str() {
            Some(cur) => {
                url = format!("/api/v1/credentials/patterns?limit=2&sort=attempts&cursor={cur}")
            }
            None => break,
        }
    }
    assert_eq!(seen, vec![10, 20, 30, 40, 50]);
    let r = h
        .get("/api/v1/credentials/patterns?sort=nosuch", &vic)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("listCredentialPatterns", &r);
    let r = h
        .call(Method::GET, "/api/v1/credentials/patterns", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    c.check("listCredentialPatterns", &r);

    let r = h
        .get("/api/v1/credentials/honey?sort=-uses&limit=2", &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listHoneyCredentials", &r);
    no_secret(&r);
    assert_eq!(r.json["items"][0]["id"], "hc-2");
    assert!(r.json["next_cursor"].is_string());
    let r = h
        .get(
            &format!("/api/v1/credentials/honey?q={}", enc("campaign:store")),
            &vic,
        )
        .await;
    c.check("listHoneyCredentials", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .call(Method::GET, "/api/v1/credentials/honey", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    c.check("listHoneyCredentials", &r);
}

#[tokio::test]
async fn directory_matches_compare_names_only() {
    let Fx { h, sbox, .. } = setup(None, None).await;
    let c = h.contract();
    let aud = h.token("aud", &["auditor"]);
    let r = h.get("/api/v1/credentials/directory-matches", &aud).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listDirectoryMatches", &r);
    no_secret(&r);
    let items = r.json["items"].as_array().unwrap();
    // alice (two attempts, two spellings), adm-bob, carol; mallory is not in the directory.
    assert_eq!(items.len(), 3, "{}", r.text());
    let find = |u: &str| items.iter().find(|i| i["username"] == u).unwrap().clone();
    assert_eq!(find("alice")["attempts"], 2);
    assert_eq!(find("alice")["class"], "real_account");
    assert_eq!(find("adm-bob")["class"], "real_privileged");
    assert_eq!(find("carol")["strength"], "local_part_only");
    assert!(items.iter().all(|i| i["username"] != "mallory"));

    let r = h
        .get(
            &format!(
                "/api/v1/credentials/directory-matches?q={}",
                enc("privileged:true")
            ),
            &aud,
        )
        .await;
    c.check("listDirectoryMatches", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .get(
            "/api/v1/credentials/directory-matches?sort=attempts&limit=1",
            &aud,
        )
        .await;
    c.check("listDirectoryMatches", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert!(r.json["next_cursor"].is_string());
    let r = h
        .get("/api/v1/credentials/directory-matches?limit=0", &aud)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("listDirectoryMatches", &r);
    let r = h
        .call(
            Method::GET,
            "/api/v1/credentials/directory-matches",
            None,
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    c.check("listDirectoryMatches", &r);

    // No secret was opened to build any of this.
    assert_eq!(sbox.opens.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn validity_checks_are_off_by_default() {
    let Fx { h, attempts, .. } = setup(None, None).await;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ann = h.token("ann", &["analyst"]);
    let body = json!({"reason": "Identity team: is this a live password?"});

    let r = request(&h, &ann, attempts[0], body.clone()).await;
    assert_eq!(r.code(), "forbidden");
    c.check("checkCredentialValidity", &r);
    let r = request(&h, &ivy, attempts[0], body.clone()).await;
    assert_eq!(r.code(), "grant_required", "a role alone is not enough");
    c.check("checkCredentialValidity", &r);

    grant(&h, "ivy").await;
    let r = request(&h, &ivy, attempts[0], body).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert_eq!(r.code(), "policy_violation");
    assert!(r.text().contains("off"));
    c.check("checkCredentialValidity", &r);
    let r = h.get("/api/v1/credentials/validity-checks", &ivy).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listValidityChecks", &r);
    assert_eq!(r.json["items"], json!([]));
}

#[tokio::test]
async fn validity_checks_need_two_people_and_the_default_checker_refuses() {
    let Fx { h, sbox, attempts } = setup(Some(approved()), None).await;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ian = h.token("ian", &["intel"]);
    let vic = h.token("vic", &["viewer"]);
    grant(&h, "ivy").await;
    grant(&h, "ian").await;
    let body = json!({"reason": "Identity team: is this a live password?"});

    // Validation and preconditions.
    for (b, code) in [
        (json!({"reason": "short"}), "validation_failed"),
        (
            json!({"reason": "Identity team asks", "ttl_seconds": 999_999}),
            "validation_failed",
        ),
        (
            json!({"reason": "Identity team asks", "x": 1}),
            "validation_failed",
        ),
    ] {
        let r = request(&h, &ivy, attempts[0], b.clone()).await;
        assert_eq!(r.code(), code, "{b}: {}", r.text());
        c.check("checkCredentialValidity", &r);
    }
    let r = request(&h, &ivy, attempts[3], body.clone()).await;
    assert_eq!(
        r.code(),
        "policy_violation",
        "redacted secret: {}",
        r.text()
    );
    c.check("checkCredentialValidity", &r);
    let r = request(
        &h,
        &ivy,
        CredentialAttemptId::generate(h.env.as_ref()),
        body.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("checkCredentialValidity", &r);

    let r = request(&h, &ivy, attempts[0], body.clone()).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("checkCredentialValidity", &r);
    no_secret(&r);
    assert_eq!(r.json["status"], "pending");
    let id = r.json["id"].as_str().unwrap().to_owned();
    let tag = r.etag();
    let rec = h
        .audit
        .records()
        .into_iter()
        .rfind(|r| r.action == "credentials.validity_check.request")
        .expect("request audited");
    assert_eq!(rec.actor.id, "user:ivy");
    assert!(rec.grant.is_some(), "the named grant is recorded");

    // Reads need the grant and are audited.
    let r = h
        .get(&format!("/api/v1/credentials/validity-checks/{id}"), &vic)
        .await;
    assert_eq!(r.code(), "forbidden");
    c.check("getValidityCheck", &r);
    let r = h
        .get(&format!("/api/v1/credentials/validity-checks/{id}"), &ian)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getValidityCheck", &r);
    assert_eq!(r.etag(), tag);
    assert!(
        h.audit
            .records()
            .iter()
            .any(|r| r.action == "getValidityCheck" && r.actor.id == "user:ian")
    );

    // The requester cannot approve; the second person needs the current entity tag.
    let r = decide(&h, &ivy, &id, "approve", Some(&tag)).await;
    assert_eq!(r.code(), "self_approval_forbidden");
    c.check("approveValidityCheck", &r);
    let r = decide(&h, &ian, &id, "approve", None).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    c.check("approveValidityCheck", &r);
    let r = decide(&h, &ian, &id, "approve", Some("\"validity_check-stale\"")).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("approveValidityCheck", &r);
    let r = decide(&h, &vic, &id, "approve", Some(&tag)).await;
    assert_eq!(r.code(), "forbidden");
    c.check("approveValidityCheck", &r);

    // Approved by a second person: the default checker refuses; nothing is checked.
    let r = decide(&h, &ian, &id, "approve", Some(&tag)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert!(r.text().contains("nothing was checked"));
    c.check("approveValidityCheck", &r);
    assert!(
        h.audit
            .records()
            .iter()
            .any(|r| r.action == "credentials.validity_check.approve" && r.actor.id == "user:ian")
    );
    let r = h
        .get(&format!("/api/v1/credentials/validity-checks/{id}"), &ivy)
        .await;
    assert_eq!(r.json["status"], "refused");
    assert_eq!(r.json["refusal"], "no_checker");
    let r = decide(&h, &ian, &id, "approve", Some(&r.etag())).await;
    assert_eq!(r.code(), "approval_not_pending");
    c.check("approveValidityCheck", &r);

    // A request not decided in time expires.
    let r = request(
        &h,
        &ivy,
        attempts[1],
        json!({"reason": "Identity team asks again", "ttl_seconds": 60}),
    )
    .await;
    let (id2, tag2) = (r.json["id"].as_str().unwrap().to_owned(), r.etag());
    h.env.advance(Duration::from_secs(120));
    let r = decide(&h, &ian, &id2, "reject", Some(&tag2)).await;
    assert_eq!(r.code(), "approval_expired");
    c.check("rejectValidityCheck", &r);
    let r = h
        .get(
            &format!(
                "/api/v1/credentials/validity-checks?q={}",
                enc("status:pending")
            ),
            &ivy,
        )
        .await;
    c.check("listValidityChecks", &r);
    assert_eq!(r.json["items"][0]["effective_status"], "expired");

    // The secret was never opened, and never appears.
    assert_eq!(sbox.opens.load(Ordering::SeqCst), 0);
    for rec in h.audit.records() {
        let s = serde_json::to_string(&rec).unwrap();
        assert!(SECRETS.iter().all(|x| !s.contains(x)));
    }
}

#[tokio::test]
async fn an_injected_checker_runs_once_after_approval() {
    let checker = Arc::new(FakeChecker::default());
    let Fx { h, attempts, .. } = setup(Some(approved()), Some(checker.clone())).await;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ian = h.token("ian", &["intel"]);
    grant(&h, "ivy").await;
    grant(&h, "ian").await;
    let body = json!({"reason": "Identity team: is this a live password?"});

    let r = request(&h, &ivy, attempts[1], body.clone()).await;
    let (id, tag) = (r.json["id"].as_str().unwrap().to_owned(), r.etag());
    let r = decide(&h, &ian, &id, "approve", Some(&tag)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("approveValidityCheck", &r);
    assert_eq!(r.json["status"], "executed");
    assert_eq!(r.json["outcome"], "valid");
    assert_eq!(r.json["decided_by"], "user:ian");
    no_secret(&r);
    let r = decide(&h, &ian, &id, "approve", Some(&r.etag())).await;
    assert_eq!(r.code(), "approval_not_pending");
    assert_eq!(checker.calls.load(Ordering::SeqCst), 1, "runs once");

    // A rejection runs nothing.
    let r = request(&h, &ian, attempts[2], body).await;
    let (id, tag) = (r.json["id"].as_str().unwrap().to_owned(), r.etag());
    let r = decide(&h, &ivy, &id, "reject", Some(&tag)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("rejectValidityCheck", &r);
    assert_eq!(r.json["status"], "rejected");
    assert_eq!(checker.calls.load(Ordering::SeqCst), 1);
    let r = h
        .get(
            "/api/v1/credentials/validity-checks?sort=requested_at&limit=1",
            &ivy,
        )
        .await;
    c.check("listValidityChecks", &r);
    assert!(r.json["next_cursor"].is_string());
}

/// The request examples of this module's operations match their schemas.
#[tokio::test]
async fn request_examples_match_their_schemas() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let ops = ["checkCredentialValidity"];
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
        Just(json!("Identity team: is this a live password?")),
        Just(json!(60)),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map(
                prop_oneof![
                    Just("reason".to_owned()),
                    Just("ttl_seconds".to_owned()),
                    Just("comment".to_owned()),
                    "[a-z_]{1,12}",
                ],
                inner,
                0..4
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

#[test]
fn arbitrary_inputs_never_fail_inside_or_leak_secrets() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let Fx { h, sbox, attempts } = rt.block_on(setup(Some(approved()), None));
    rt.block_on(grant(&h, "ivy"));
    rt.block_on(grant(&h, "ian"));
    let c = h.contract();
    let tokens = [
        h.token("ivy", &["intel"]),
        h.token("ian", &["intel"]),
        h.token("vic", &["viewer"]),
    ];
    let known = attempts[0].to_string();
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
        0usize..8,
        prop_oneof![Just(known), "vck_[0-9a-z]{26}", "\\PC{1,20}"],
        json_value(),
        "[a-z_.:\\- ]{0,30}",
        0usize..3,
    );
    let result = runner.run(&strategy, |(op, id, body, q, who)| {
        let token = &tokens[who];
        let id_enc = enc(&id);
        let qe = enc(&q);
        let (op_id, r) = rt.block_on(async {
            match op {
                0 => (
                    "listCredentialPatterns",
                    h.get(&format!("/api/v1/credentials/patterns?q={qe}"), token)
                        .await,
                ),
                1 => (
                    "listDirectoryMatches",
                    h.get(
                        &format!("/api/v1/credentials/directory-matches?q={qe}"),
                        token,
                    )
                    .await,
                ),
                2 => (
                    "listHoneyCredentials",
                    h.get(&format!("/api/v1/credentials/honey?q={qe}"), token)
                        .await,
                ),
                3 => (
                    "checkCredentialValidity",
                    request(&h, token, attempts[0], body.clone()).await,
                ),
                4 => (
                    "listValidityChecks",
                    h.get(
                        &format!("/api/v1/credentials/validity-checks?q={qe}"),
                        token,
                    )
                    .await,
                ),
                5 => (
                    "getValidityCheck",
                    h.get(
                        &format!("/api/v1/credentials/validity-checks/{id_enc}"),
                        token,
                    )
                    .await,
                ),
                6 => {
                    let path = format!("/api/v1/credentials/validity-checks/{id_enc}/approve");
                    let r = h
                        .call_with(
                            Method::POST,
                            &path,
                            Some(token),
                            Some(body.clone()),
                            &[("if-match", "*")],
                        )
                        .await;
                    ("approveValidityCheck", r)
                }
                _ => {
                    let path = format!("/api/v1/credentials/attempts/{id_enc}/validity-check");
                    (
                        "checkCredentialValidity",
                        h.post(&path, token, body.clone()).await,
                    )
                }
            }
        });
        prop_assert!(
            r.status.as_u16() < 500,
            "{op_id} {}: {}",
            r.status,
            r.text()
        );
        c.check(op_id, &r);
        let t = r.text();
        prop_assert!(
            SECRETS.iter().all(|s| !t.contains(s)),
            "{op_id} leaked a secret"
        );
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    assert_eq!(sbox.opens.load(Ordering::SeqCst), 0, "a secret was opened");
}

#[tokio::test]
async fn a_check_rejected_or_withdrawn_through_the_approvals_is_closed_at_once() {
    let checker = Arc::new(FakeChecker::default());
    let Fx { h, attempts, .. } = setup(Some(approved()), Some(checker.clone())).await;
    grant(&h, "ivy").await;
    grant(&h, "ian").await;
    let ivy = h.token("ivy", &["intel"]);
    let ian = h.token("ian", &["intel"]);

    let filed = |who: CredentialAttemptId| {
        let (h, ivy) = (&h, &ivy);
        async move {
            let r = request(
                h,
                ivy,
                who,
                json!({"reason": "INC-7: identity team request"}),
            )
            .await;
            assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
            (
                r.json["id"].as_str().unwrap().to_owned(),
                r.json["approval_id"].as_str().unwrap().to_owned(),
                r.etag(),
            )
        }
    };
    let (rejected, apv, etag) = filed(attempts[0]).await;
    let (withdrawn, apv_withdrawn, _) = filed(attempts[1]).await;

    // Decided on the generic approval routes, which know nothing of the module's record.
    let r = h
        .post(
            &format!("/api/v1/approvals/{apv}/reject"),
            &ian,
            json!({"comment": "not needed"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h
        .post(
            &format!("/api/v1/approvals/{apv_withdrawn}/cancel"),
            &ivy,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let list = |q: &str| {
        let path = format!("/api/v1/credentials/validity-checks?q={}", enc(q));
        let (h, ivy) = (&h, &ivy);
        async move {
            let r = h.get(&path, ivy).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
            h.contract().check("listValidityChecks", &r);
            r
        }
    };
    let r = list("status:pending").await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 0, "{}", r.text());
    let r = list("status:rejected").await;
    assert_eq!(r.json["items"][0]["id"], rejected.as_str(), "{}", r.text());
    assert_eq!(r.json["items"][0]["decided_by"], "user:ian");
    assert_eq!(r.json["items"][0]["decision_comment"], "not needed");
    let r = h
        .get(
            &format!("/api/v1/credentials/validity-checks/{withdrawn}"),
            &ivy,
        )
        .await;
    assert_eq!(r.json["status"], "cancelled", "{}", r.text());
    assert_eq!(r.json["effective_status"], "cancelled");

    // Neither can be decided any more, and nothing was checked.
    let r = h
        .get(
            &format!("/api/v1/credentials/validity-checks/{rejected}"),
            &ivy,
        )
        .await;
    let current = r.etag();
    assert_ne!(current, etag, "the record changed");
    let r = decide(&h, &ian, &rejected, "approve", Some(&current)).await;
    assert_eq!(r.code(), "approval_not_pending", "{}", r.text());
    assert_eq!(checker.calls.load(Ordering::SeqCst), 0);
    let settled: Vec<_> = h
        .audit
        .records()
        .into_iter()
        .filter(|a| a.action == "credentials.validity_check.settle")
        .collect();
    assert_eq!(settled.len(), 2, "once each: {settled:?}");
    assert!(settled.iter().all(|a| a.actor.id == "system:approvals"));
}
