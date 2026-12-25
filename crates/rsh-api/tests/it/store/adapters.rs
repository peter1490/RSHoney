//! What only the `rsh-store` adapters do: the session search translated to the events store
//! (checked against the in-memory evaluator on random sessions and queries), hostile queries
//! and cursors, typed projections, a write and its audit record committed together, secrets
//! at rest, the download rule on the buckets, readiness from the stores' health.
//!
//! Part of the store-backend tree of the `it` target only. Events are synthetic (documentation addresses,
//! invented URLs); no product behaviour is claimed.

use super::common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{Harness, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use rsh_api::backend::StoreBackend;
use rsh_api::list::filter::{FilterLimits, parse};
use rsh_api::list::{ListQuery, SortSpec};
use rsh_api::modules::sessions::model::{
    MemorySessionStore, SessionRecord, SessionStore, record_from_events, session_fields,
};
use rsh_api::store::Repository;
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_core::event::{Dataset, Event, Url, UserAgent};
use rsh_core::vocab::{AttackStage, Severity};
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_store::state::model::{ApiKey, NamedGrant, ObjectKind, ObjectRecord, Setting, User};
use rsh_store::state::{Entity, ListQuery as StateQuery, SessionRow, StateStoreExt};
use serde_json::{Value, json};

fn backend(h: &Harness) -> Arc<StoreBackend> {
    h.backend()
        .expect("the store_backend target runs on rsh-store")
}

/// Every row of `E`'s table (tests hold few).
pub async fn rows<E: Entity>(b: &StoreBackend) -> Vec<E> {
    let page = b
        .shared()
        .state()
        .list_rows(E::TABLE, &StateQuery::new(1000))
        .await
        .unwrap();
    page.rows
        .into_iter()
        .map(|r| E::from_row(rsh_core::ids::Id::from_uuid(r.id).unwrap(), r.values).unwrap())
        .collect()
}

pub fn enc(q: &str) -> String {
    q.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ------------------------------------------------------------------------------------------
// Session search on the events store
// ------------------------------------------------------------------------------------------

/// One synthetic event of a session.
#[derive(Clone, Debug)]
pub struct Ev {
    pub after_secs: u64,
    pub ip: &'static str,
    pub port: u16,
    pub decoy: &'static str,
    pub url: &'static str,
    pub ua: &'static str,
    pub vuln: Option<&'static str>,
    pub stage: Option<AttackStage>,
    pub alert: Option<Severity>,
}

const IPS: &[&str] = &["203.0.113.1", "203.0.113.77", "198.51.100.5", "2001:db8::1"];
const PORTS: &[u16] = &[22, 80, 443, 8443];
const DECOYS: &[&str] = &["dcy-edge-a", "dcy-edge-b", "DCY-Files"];
const URLS: &[&str] = &[
    "/login",
    "/Admin/Panel",
    "/x?q=caf\u{e9}",
    "/remote/login?i=7",
];
const UAS: &[&str] = &["curl/8.5.0", "Mozilla/5.0 (X11)", "=HYPERLINK(\"x\")"];
const VULNS: &[&str] = &["CVE-2024-3400", "cve-2021-44228"];

fn ev() -> impl Strategy<Value = Ev> {
    (
        0u64..7200,
        0..IPS.len(),
        0..PORTS.len(),
        0..DECOYS.len(),
        0..URLS.len(),
        0..UAS.len(),
        proptest::option::of(0..VULNS.len()),
        proptest::option::of(prop_oneof![
            Just(AttackStage::Check),
            Just(AttackStage::Trigger)
        ]),
        proptest::option::of(prop_oneof![Just(Severity::Low), Just(Severity::High)]),
    )
        .prop_map(|(t, ip, port, decoy, url, ua, vuln, stage, alert)| Ev {
            after_secs: t,
            ip: IPS[ip],
            port: PORTS[port],
            decoy: DECOYS[decoy],
            url: URLS[url],
            ua: UAS[ua],
            vuln: vuln.map(|v| VULNS[v]),
            stage,
            alert,
        })
}

/// Queries over every kind of field and combinator the session catalogue offers.
pub const QUERIES: &[&str] = &[
    "",
    "source.ip:203.0.113.0/24",
    "source.ip:2001:db8::1",
    "source.ip:203.0.113.77 OR source.ip:198.51.100.5",
    "NOT source.ip:203.0.113.0/24",
    "decoy:dcy-edge-a",
    "decoy:DCY*",
    "decoy:*edge*",
    "vuln:CVE-2024-3400",
    "vuln:*",
    "-vuln:*",
    "stage:trigger",
    "severity:high",
    "severity:low OR stage:check",
    "destination.port:>=443",
    "destination.port:<100",
    "destination.port:80",
    "transactions:>1",
    "credentials:0",
    "event.url.original:\"/Admin/Panel\"",
    "event.url.original:*admin*",
    "event.user_agent.original:curl*",
    "event.destination.port:>=8000",
    "event.source.ip:198.51.100.0/24",
    "admin",
    "HYPERLINK",
    "caf\u{e9}",
    "started_at:>=2026-01-01T00:30:00Z",
    "started_at:<2026-01-01T01:00:00Z",
    "ended_at:>=2026-01-01T01:30:00Z",
    "(decoy:dcy-edge-b OR vuln:*) AND NOT severity:low",
    "source.ip:203.0.113.1 destination.port:22",
];

pub fn event_of(sid: SessionId, start: Timestamp, e: &Ev) -> Event {
    let at = start
        .checked_add(Duration::from_secs(e.after_secs))
        .unwrap();
    let mut ev = Event::new(at, Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new(e.ip.parse::<IpAddr>().unwrap(), 50_000);
    conn.local = SocketAddr::new("192.0.2.10".parse::<IpAddr>().unwrap(), e.port);
    conn.decoy_id = e.decoy.into();
    conn.session_id = sid.to_string();
    ev.set_conn(&conn);
    ev.url = Some(Url {
        original: Some(e.url.into()),
        ..Default::default()
    });
    ev.user_agent = Some(UserAgent {
        original: Some(e.ua.into()),
        ..Default::default()
    });
    if e.vuln.is_some() || e.stage.is_some() {
        let a = ev.attribution_mut();
        a.vuln = e.vuln.map(|v| vec![v.to_owned()]);
        a.stage = e.stage.map(Some);
    }
    if let Some(s) = e.alert {
        ev.rshoney
            .alert
            .get_or_insert_with(Default::default)
            .severity = Some(s);
    }
    ev
}

/// The same sessions in the in-memory store and in the events store.
fn seed(
    env: &TestEnv,
    backend: &StoreBackend,
    memory: &MemorySessionStore,
    sessions: &[(u64, Vec<Ev>)],
) {
    for (offset, events) in sessions {
        env.advance(Duration::from_secs(*offset));
        let sid = SessionId::generate(env);
        let start = Timestamp::now(env);
        let mut evs: Vec<(TransactionId, Event)> = events
            .iter()
            .map(|e| {
                let id = TransactionId::generate(env);
                let mut event = event_of(sid, start, e);
                event.event.id = Some(id.to_string());
                (id, event)
            })
            .collect();
        // As the store reads them: by time, then by the event's identifier.
        evs.sort_by_key(|(id, e)| (e.timestamp, *id));
        let rec: SessionRecord = record_from_events(sid, evs).unwrap();
        common::seed_events(backend, &rec);
        memory.insert(rec).unwrap();
    }
}

pub fn query(q: &str, sort: &str, limit: usize) -> ListQuery {
    let set = session_fields();
    ListQuery {
        fields: set,
        filter: parse(q, set, FilterLimits::default()).unwrap(),
        sort: SortSpec::parse(sort, set).unwrap(),
        after: None,
        limit,
        fingerprint: format!("{q}|{sort}"),
    }
}

pub async fn ids(store: &dyn SessionStore, q: &ListQuery) -> (Vec<String>, Option<u64>) {
    let page = store.search(q).await.unwrap();
    (
        page.items.iter().map(|s| s.id.to_string()).collect(),
        page.total,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    /// The events adapter finds exactly what the in-memory evaluator finds, in the same order,
    /// for every query of the catalogue: the pushed-down filter never drops a session.
    #[test]
    fn search_matches_the_in_memory_evaluator(
        sessions in proptest::collection::vec(
            (0u64..900, proptest::collection::vec(ev(), 1..4)),
            1..10,
        ),
        sort in prop_oneof![
            Just("-started_at"),
            Just("started_at"),
            Just("-severity,started_at"),
            Just("source.ip,-transactions"),
            Just("decoy,stage"),
        ],
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let env = Arc::new(TestEnv::new(common::START, 99));
            let backend = StoreBackend::memory(env.clone());
            let memory = MemorySessionStore::default();
            seed(&env, &backend, &memory, &sessions);
            // Searched once every event has happened (the adapter allows one hour of skew
            // into the future, not more).
            env.advance(Duration::from_secs(7300));
            let events = backend.sessions();
            for q in QUERIES {
                let lq = query(q, sort, 500);
                let want = ids(&memory, &lq).await;
                let got = ids(events.as_ref(), &lq).await;
                prop_assert_eq!(&got, &want, "query {:?} sort {:?}", q, sort);
            }
            // Keyset pagination walks the same sequence.
            let mut lq = query("", sort, 3);
            let mut walked = Vec::new();
            loop {
                let page = events.search(&lq).await.unwrap();
                walked.extend(page.items.iter().map(|s| s.id.to_string()));
                match page.next {
                    Some(c) => lq.after = Some(c),
                    None => break,
                }
            }
            prop_assert_eq!(walked, ids(&memory, &query("", sort, 500)).await.0);
            Ok(())
        })?;
    }
}

#[tokio::test]
async fn session_detail_and_severity_come_from_the_events() {
    let env = Arc::new(TestEnv::new(common::START, 5));
    let backend = StoreBackend::memory(env.clone());
    let memory = MemorySessionStore::default();
    let mk = |t: u64, alert: Option<Severity>| Ev {
        after_secs: t,
        ip: "203.0.113.9",
        port: 443,
        decoy: "dcy-edge-a",
        url: "/a",
        ua: "x",
        vuln: Some("CVE-2024-3400"),
        stage: Some(AttackStage::Trigger),
        alert,
    };
    seed(
        &env,
        &backend,
        &memory,
        &[(
            0,
            vec![
                mk(1, Some(Severity::Low)),
                mk(2, Some(Severity::High)),
                mk(3, None),
            ],
        )],
    );
    let all = query("", "-started_at", 10);
    let sid = memory.search(&all).await.unwrap().items[0].id;
    let (rec, more) = backend.sessions().get(sid, 2).await.unwrap().unwrap();
    assert!(more, "three transactions, two served");
    assert_eq!(rec.transactions.len(), 2);
    assert_eq!(rec.summary.transaction_count, 3);
    assert_eq!(
        rec.summary.severity,
        Some(Severity::High),
        "the highest alert"
    );
    let (mem, _) = memory.get(sid, 2).await.unwrap().unwrap();
    assert_eq!(rec.summary, mem.summary);
    let other = SessionId::generate(env.as_ref());
    assert!(backend.sessions().get(other, 10).await.unwrap().is_none());
}

#[tokio::test]
async fn hostile_session_queries_and_cursors() {
    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let env = TestEnv::new(common::START, 8);
    let memory = MemorySessionStore::default();
    let e = Ev {
        after_secs: 0,
        ip: "203.0.113.9",
        port: 80,
        decoy: "dcy-edge-a",
        url: "/'; DROP TABLE events; --",
        ua: "\\\" OR 1=1 --",
        vuln: None,
        stage: None,
        alert: None,
    };
    seed(&env, &b, &memory, &[(0, vec![e])]);
    let vic = h.token("vic", &["viewer"]);
    let get = |q: String| {
        let h = &h;
        let vic = vic.clone();
        async move {
            h.get(&format!("/api/v1/sessions?q={}", enc(&q)), &vic)
                .await
        }
    };
    // Values are typed and bound: quotes, comments, backslashes and LIKE wildcards match
    // themselves and nothing else.
    for (q, n) in [
        ("event.url.original:\"/'; DROP TABLE events; --\"", 1),
        ("event.user_agent.original:\"\\\\\\\" OR 1=1 --\"", 1),
        ("event.url.original:\"%\"", 0),
        ("event.url.original:\"_\"", 0),
        ("\"') OR ('1'='1\"", 0),
        ("decoy:\"dcy-edge-a' OR '1'='1\"", 0),
    ] {
        let r = get(q.to_owned()).await;
        assert_eq!(r.status, StatusCode::OK, "{q}: {}", r.text());
        assert_eq!(r.json["items"].as_array().unwrap().len(), n, "{q}");
    }
    // Field names come from the catalogue only.
    for q in [
        "store_text:x",
        "event_json:x",
        "event.url.original') OR 1=1 --:x",
        "rshoney_session_id:x",
        "event.:x",
    ] {
        let r = get(q.to_owned()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{q}: {}", r.text());
        assert_eq!(r.code(), "invalid_filter", "{q}");
    }
    // A long value, a non-ASCII one, a NUL: answered, never a server error.
    for q in [
        format!("event.url.original:\"{}\"", "a".repeat(900)),
        "\u{212A}elvin".to_owned(),
        "event.url.original:\"a\u{0}b\"".to_owned(),
    ] {
        let r = get(q.clone()).await;
        assert!(
            r.status.is_success() || r.status == StatusCode::BAD_REQUEST,
            "{}",
            r.text()
        );
    }
    // More than the events store allows in one search: refused as the caller's to narrow.
    let r = get("started_at:>=2020-01-01T00:00:00Z".to_owned()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(r.code(), "invalid_time_range");
    // Cursors are opaque, bound and checked before the store sees them.
    for c in [
        "x",
        "AAAA",
        &"A".repeat(5000),
        "%00",
        "eyJ0IjoiJyBPUiAxPTEifQ",
    ] {
        let r = h
            .get(&format!("/api/v1/sessions?cursor={}", enc(c)), &vic)
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{c}: {}", r.text());
    }
}

// ------------------------------------------------------------------------------------------
// State: projections, transactions, secrets
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn typed_projections_follow_the_records() {
    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "soar", "roles": ["viewer"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let key_id = r.json["id"].as_str().unwrap().to_owned();
    let secret = r.json["token"].as_str().unwrap().to_owned();
    let keys: Vec<ApiKey> = rows(&b).await;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].prefix, key_id);
    assert_eq!(keys[0].scopes, vec!["viewer".to_owned()]);
    assert!(!keys[0].key_hash.contains(&secret[secret.len() - 20..]));
    assert!(keys[0].revoked_at.is_none());
    let users: Vec<User> = rows(&b).await;
    assert!(
        users
            .iter()
            .any(|u| u.username == "user:ada" && u.id == keys[0].user_id)
    );
    // Revoked: the row says so.
    let r = h
        .get(&format!("/api/v1/admin/api-keys/{key_id}"), &ada)
        .await;
    let etag = r.etag().to_owned();
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/admin/api-keys/{key_id}"),
            Some(&ada),
            None,
            &[("if-match", &etag)],
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());
    let keys: Vec<ApiKey> = rows(&b).await;
    assert!(keys[0].revoked_at.is_some());
    // A named grant, then its revocation.
    let r = h
        .post(
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": "user:ivy", "permission": "credentials.cleartext", "reason": "INC-2: check"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let gid = r.json["id"].as_str().unwrap().to_owned();
    let grants: Vec<NamedGrant> = rows(&b).await;
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant_name, "credentials.cleartext");
    let etag = r.etag().to_owned();
    let r = h
        .call_with(
            Method::DELETE,
            &format!("/api/v1/admin/grants/{gid}"),
            Some(&ada),
            None,
            &[("if-match", &etag)],
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());
    assert!(rows::<NamedGrant>(&b).await.is_empty());
    // Every document row is in its collection's range of the settings table.
    let settings: Vec<Setting> = rows(&b).await;
    assert!(settings.iter().all(|s| s.key.starts_with("api/")));
    assert!(settings.iter().any(|s| s.key.starts_with("api/api_key/")));
}

#[tokio::test]
async fn a_write_and_its_audit_record_commit_together() {
    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let ann = h.token("ann", &["analyst"]);
    let body = json!({"name": "n", "operation_id": "searchSessions", "q": "vuln:*"});
    let before = rows::<Setting>(&b).await.len();
    h.audit.set_failing(true);
    let r = h.post("/api/v1/saved-searches", &ann, body.clone()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert_eq!(r.code(), "audit_unavailable");
    assert_eq!(rows::<Setting>(&b).await.len(), before, "nothing written");
    h.audit.set_failing(false);
    let r = h.post("/api/v1/saved-searches", &ann, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(rows::<Setting>(&b).await.len(), before + 1);
    let recs = h.audit.records();
    let created: Vec<_> = recs
        .iter()
        .filter(|r| r.action == "createSavedSearch" && r.error.is_none())
        .collect();
    assert_eq!(created.len(), 1, "exactly once");
    // Records other components write to the same chain read as `system` records.
    let rec = ObjectRecord {
        id: rsh_core::ids::Id::generate(h.env.as_ref() as &dyn Env),
        kind: ObjectKind::Capture,
        sha256: "00".repeat(32),
        size: 1,
        session_id: None,
        severity: None,
        flagged: false,
        legal_hold: false,
        source_ip: None,
    };
    b.shared()
        .state()
        .create("system:ingest", &rec)
        .await
        .unwrap();
    let last = h.audit.records().pop().unwrap();
    assert_eq!(last.action, "objects.create");
    assert_eq!(last.actor.kind.as_str(), "system");
    assert_eq!(h.audit.verify_chain(), Ok(()));
}

#[tokio::test]
async fn secrets_never_rest_in_clear_text() {
    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let ada = h.token("ada", &["admin"]);
    let dee = h.token("dee", &["deception"]);
    let mut secrets = Vec::new();
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "soar", "roles": ["viewer"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    secrets.push(r.json["token"].as_str().unwrap().to_owned());
    let r = h
        .post(
            "/api/v1/farm-nodes",
            &dee,
            json!({"name": "farm-a", "region": "eu-west", "max_sessions": 4, "state": "active"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .post(
            "/api/v1/farm-nodes/farm-a/credentials",
            &dee,
            json!({"ttl_days": 30}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let node = r.json["token"].as_str().unwrap().to_owned();
    secrets.push(node.clone());
    let r = h
        .post(
            "/api/v1/honeytokens",
            &dee,
            json!({"name": "Backup operator", "kind": "credential", "placements": [{"location": "\\\\files\\it\\backup.txt"}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    secrets.push(r.json["value"].as_str().unwrap().to_owned());
    // The node token works end to end against the adapters, on node routes only.
    let r = h.get("/api/v1/nodes/kill-switches", &node).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get("/api/v1/decoys", &node).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Nothing at rest holds them: documents, typed rows, audit details.
    let mut at_rest: Vec<String> = rows::<Setting>(&b)
        .await
        .iter()
        .map(|s| s.value.to_string())
        .collect();
    at_rest.extend(
        rows::<ApiKey>(&b)
            .await
            .iter()
            .map(|k| format!("{} {} {}", k.prefix, k.key_hash, k.name)),
    );
    at_rest.extend(
        h.audit
            .records()
            .iter()
            .map(|r| serde_json::to_string(r).unwrap()),
    );
    let audit_raw = b.shared().state().audit_records(0, 10_000).await.unwrap();
    at_rest.extend(audit_raw.iter().map(|r| r.details.clone()));
    for s in &secrets {
        let tail = &s[s.len().saturating_sub(16)..];
        for row in &at_rest {
            assert!(
                !row.contains(tail),
                "a secret is stored in clear text: {row}"
            );
        }
    }
}

// ------------------------------------------------------------------------------------------
// Objects and readiness
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_download_rule_holds_on_the_buckets() {
    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let ann = h.token("ann", &["analyst"]);
    let get = |sha: Sha256Digest| {
        let h = &h;
        let ann = ann.clone();
        async move {
            h.get(&format!("/api/v1/objects/{}", sha.to_hex()), &ann)
                .await
        }
    };
    // A body in the artifacts bucket: captured content, never served raw.
    let body = b
        .buckets()
        .artifacts
        .put(Bytes::from_static(b"plain text that looks harmless"))
        .await
        .unwrap()
        .sha256;
    let r = get(body).await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    // A sample: the same.
    let sample = b
        .buckets()
        .samples
        .put(Bytes::from_static(b"MZ\x90\x00sample"))
        .await
        .unwrap()
        .sha256;
    assert_eq!(get(sample).await.code(), "policy_violation");
    // A capture that no session is known for: whether it holds a credential cannot be read,
    // so only who reads clear passwords is given it.
    let pcap = b
        .buckets()
        .captures
        .put(Bytes::from_static(
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00recording",
        ))
        .await
        .unwrap()
        .sha256;
    let r = get(pcap).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.json["required_permission"], "credentials.cleartext");
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/grants",
            &ada,
            json!({"principal": "user:ivy", "permission": "credentials.cleartext", "reason": "INC-3: a capture"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let ivy = h.token("ivy", &["intel"]);
    let r = h
        .get(&format!("/api/v1/objects/{}", pcap.to_hex()), &ivy)
        .await;
    // Served as an opaque attachment, audited.
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers["content-type"], "application/octet-stream");
    let rec = h
        .audit
        .records()
        .into_iter()
        .rev()
        .find(|r| r.action == "downloadObject")
        .unwrap();
    assert_eq!(rec.detail.as_ref().unwrap()["kind"], "recording");
    // The same bytes also kept as an artifact: captured content wins.
    b.buckets()
        .artifacts
        .put(Bytes::from_static(
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00recording",
        ))
        .await
        .unwrap();
    assert_eq!(get(pcap).await.code(), "policy_violation");
    // The `objects` table marks a captures-bucket object as a sample: refused too.
    let other = b
        .buckets()
        .captures
        .put(Bytes::from_static(b"\xd4\xc3\xb2\xa1other"))
        .await
        .unwrap()
        .sha256;
    let rec = ObjectRecord {
        id: rsh_core::ids::Id::generate(h.env.as_ref() as &dyn Env),
        kind: ObjectKind::Sample,
        sha256: other.to_hex(),
        size: 9,
        session_id: None,
        severity: None,
        flagged: false,
        legal_hold: false,
        source_ip: None,
    };
    b.shared()
        .state()
        .create("system:ingest", &rec)
        .await
        .unwrap();
    assert_eq!(get(other).await.code(), "policy_violation");
    // The recording of a session the stores know, its manifest readable and nothing marked:
    // an analyst is given it.
    let sid = SessionId::generate(h.env.as_ref() as &dyn Env);
    let manifest = super::mod_sessions::sealed_manifest(sid).await;
    let manifest = b.buckets().captures.put(manifest).await.unwrap().sha256;
    let at = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    let mut e = Event::new(at, Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    e.rshoney
        .capture
        .get_or_insert_with(Default::default)
        .extra
        .insert("manifest_sha256".into(), manifest.to_hex().into());
    let tx = TransactionId::generate(h.env.as_ref() as &dyn Env);
    common::seed_events(&b, &record_from_events(sid, vec![(tx, e)]).unwrap());
    let r = get(manifest).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn readiness_reports_the_stores() {
    let h = Harness::new().await;
    let r = h.call(Method::GET, "/readyz", None, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let checks: Vec<&Value> = r.json["checks"].as_array().unwrap().iter().collect();
    for name in [
        "state_store",
        "events_store",
        "objects_captures",
        "objects_artifacts",
        "objects_samples",
        "objects_profiles",
    ] {
        assert!(
            checks.iter().any(|c| c["name"] == name && c["ok"] == true),
            "{name}: {}",
            r.text()
        );
    }
}

/// A credential-intelligence finding row as the workers' credentials stage writes it.
fn credintel_row(env: &dyn Env, key: &str, finding: Value) -> rsh_store::state::FindingRow {
    let kind = finding["kind"].as_str().unwrap().to_owned();
    rsh_store::state::FindingRow {
        id: rsh_core::ids::Id::generate(env),
        record_key: key.to_owned(),
        stage: "credentials".into(),
        kind,
        severity: Severity::High,
        detected_at: Timestamp::from_unix_millis(1_797_000_000_000).unwrap(),
        source_ip: Some("192.0.2.7".parse().unwrap()),
        session_id: None,
        decoy_id: None,
        event_key: None,
        summary: "credential finding".into(),
        detail: finding,
    }
}

#[tokio::test]
async fn credential_intelligence_is_served_from_the_findings() {
    use rsh_api::backend::credintel::{
        FindingsDirectoryIndex, StoreHoneyCredentials, StorePatternStore,
    };
    use rsh_api::modules::credentials::directory::{AttemptedName, DirectoryIndex, MatchClass};
    use rsh_api::modules::credentials::honey::{
        HoneyCredential, HoneyCredentialStore, honey_fields,
    };
    use rsh_api::modules::credentials::patterns::{PatternKind, PatternStore, pattern_fields};
    use rsh_store::state::StateStoreExt;

    let env = Arc::new(TestEnv::new(common::START, 5));
    let b = Arc::new(StoreBackend::memory(env.clone()));
    let state = b.shared().state().clone();
    let at = "2026-12-16T11:49:28.485Z";
    let findings = [
        json!({"kind": "default_credentials", "counts": {"attempts": 1},
               "detail": {"type": "default_credential", "descriptor_id": "d-1", "product_matched": false},
               "entities": {"usernames": ["root"], "source_ips": ["192.0.2.7"]},
               "evidence": [], "severity": "medium", "finding_id": "fnd_a", "detected_at": at}),
        json!({"kind": "brute_force", "variant": "burst", "counts": {"attempts": 12, "distinct_secrets": 12},
               "detail": {"type": "pattern", "thresholds": {"secrets_per_user": 10.0},
                          "real_accounts_targeted": true, "privileged_targeted": true},
               "entities": {"usernames": ["admin"], "source_ips": ["192.0.2.7"]},
               "evidence": [], "severity": "high", "finding_id": "fnd_b", "detected_at": at}),
        json!({"kind": "directory_match", "counts": {"attempts": 1},
               "detail": {"type": "directory", "class": "real_privileged", "strength": "exact",
                          "flags": {"privileged": true}, "snapshot_version": 4},
               "entities": {"usernames": ["Admin"], "accounts": ["acct-2"], "source_ips": ["192.0.2.7"]},
               "evidence": [], "severity": "high", "finding_id": "fnd_c", "detected_at": at}),
        json!({"kind": "honey_credential_used", "counts": {"attempts": 1},
               "detail": {"type": "honey", "matched": "full", "planted_at": "web-01:/srv/.env",
                          "planted_on": "2026-12-01T00:00:00Z", "secret_presented": true},
               "entities": {"usernames": ["svc-backup"], "honey_credentials": ["honey-1"],
                            "source_ips": ["192.0.2.7"], "decoys": ["dcy-a"]},
               "evidence": [], "severity": "critical", "finding_id": "fnd_d", "detected_at": at}),
        json!({"kind": "not_a_kind_this_api_knows", "detail": {"type": "none"}}),
    ];
    for (i, f) in findings.into_iter().enumerate() {
        let row = credintel_row(env.as_ref(), &format!("evt:{i}/credentials/finding/0"), f);
        state.create("system:workers", &row).await.unwrap();
    }

    let patterns = StorePatternStore::new(state.clone(), 100)
        .search(&ListQuery::all(pattern_fields(), 50))
        .await
        .unwrap();
    let kinds: Vec<PatternKind> = patterns.items.iter().map(|p| p.kind).collect();
    assert_eq!(
        patterns.total,
        Some(2),
        "two pattern findings, the rest are not patterns"
    );
    assert!(
        kinds.contains(&PatternKind::BruteForce)
            && kinds.contains(&PatternKind::DefaultCredentials)
    );
    let bf = patterns
        .items
        .iter()
        .find(|p| p.kind == PatternKind::BruteForce)
        .unwrap();
    assert_eq!((bf.attempts, bf.distinct_secrets), (12, 12));
    assert!(bf.real_accounts_targeted && bf.privileged_targeted);

    let index = FindingsDirectoryIndex::new(state.clone(), 100);
    let names = [
        AttemptedName {
            username: "admin".into(),
            domain: None,
        },
        AttemptedName {
            username: "nobody".into(),
            domain: None,
        },
    ];
    let m = index.classify(&names).await.unwrap();
    assert_eq!(
        m[0].class,
        MatchClass::RealPrivileged,
        "case-insensitive name match"
    );
    assert_eq!(m[0].account_ids, vec!["acct-2".to_owned()]);
    assert_eq!(m[1].class, MatchClass::NoMatch);

    let honey = StoreHoneyCredentials::new(b.shared().clone(), b.trips(), 100);
    let planted = HoneyCredential {
        id: "hc-api".into(),
        username: "svc-report".into(),
        domain: None,
        planted_at: "share".into(),
        planted_on: Timestamp::from_unix_millis(1_796_000_000_000).unwrap(),
        decoy_id: None,
        campaign: None,
        honeytoken_id: None,
        uses: 0,
        partial_uses: 0,
        last_used_at: None,
        used_from: vec![],
        used_on: vec![],
    };
    honey.register(planted, b"Planted-Secret").await.unwrap();
    let all = honey
        .search(&ListQuery::all(honey_fields(), 50))
        .await
        .unwrap();
    assert_eq!(
        all.total,
        Some(2),
        "one registered through the API, one the workers matched"
    );
    let used = all.items.iter().find(|c| c.id == "honey-1").unwrap();
    assert_eq!((used.username.as_str(), used.uses), ("svc-backup", 1));
    assert_eq!(used.used_on, vec!["dcy-a".to_owned()]);
    let stored = serde_json::to_string(
        &rows::<Setting>(&b)
            .await
            .iter()
            .map(|s| &s.value)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(
        !stored.contains("Planted-Secret"),
        "the planted secret is never stored"
    );
}

#[tokio::test]
async fn pipeline_feeds_and_their_indicators_are_served_read_only() {
    use rsh_store::state::StateStoreExt;
    use rsh_store::state::model::{Feed as FeedRow, Indicator, Tlp};

    let h = Harness::with_config(relaxed()).await;
    let b = backend(&h);
    let env: &dyn Env = h.env.as_ref();
    let state = b.shared().state().clone();
    let feed = FeedRow {
        id: rsh_core::ids::Id::generate(env),
        name: "rsh-workers-observed".into(),
        format: "internal".into(),
        audience: "internal".into(),
        tlp: Tlp::Red,
        enabled: false,
    };
    state.create("system:workers", &feed).await.unwrap();
    let published = Timestamp::from_unix_millis(1_797_000_000_000).unwrap();
    for (t, v) in [
        (
            "sha256",
            "f7f8d9c9935624879b4f6ce2b8dd1c45ab871898d7d92686b245e8f0e01b2ecf",
        ),
        ("url", "http://203.0.113.50/kinsing.sh"),
        ("ipv4", "203.0.113.50"),
        ("file_path", "/tmp/.x"),
    ] {
        let row = Indicator {
            id: rsh_core::ids::Id::generate(env),
            feed_id: feed.id,
            indicator_type: t.into(),
            value: v.into(),
            confidence: Some(0.9),
            first_published: published,
            expires_at: None,
            withdrawn_at: None,
        };
        state.create("system:workers", &row).await.unwrap();
    }
    let ana = h.token("ana", &["analyst"]);
    let fid = rsh_api::ids::FeedId::from_uuid(feed.id.uuid())
        .unwrap()
        .to_string();

    let r = h.get("/api/v1/feeds", &ana).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listFeeds", &r);
    let items = r.json["items"].as_array().unwrap();
    let mine = items
        .iter()
        .find(|f| f["id"] == fid.as_str())
        .expect("the pipeline feed is listed");
    assert_eq!(mine["origin"], "pipeline");
    assert_eq!(mine["tlp"], "red");

    let r = h.get(&format!("/api/v1/feeds/{fid}"), &ana).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getFeed", &r);
    assert_eq!(
        r.json["entry_count"], 4,
        "every live row counts; one has no kind in the contract"
    );

    let r = h
        .get(&format!("/api/v1/feeds/{fid}/entries?limit=10"), &ana)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listFeedEntries", &r);
    let keys: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys.len(), 3, "{keys:?}");
    assert!(keys.contains(&"address:203.0.113.50"));
    assert!(keys.iter().any(|k| k.starts_with("file_hash:sha256:")));
    assert_eq!(r.json["total"], 3);

    let admin = h.token("ada", &["admin"]);
    let r = h
        .post(
            &format!("/api/v1/feeds/{fid}/entries"),
            &admin,
            json!({"entries": [{"indicator": {"kind": "address", "value": "203.0.113.9"}, "confidence": 90,
                "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-01T00:00:00Z",
                "source_class": "exploit_sprayer",
                "evidence": [{"session_id": "ses_1", "observed_at": "2026-12-01T00:00:00Z", "stage": "execution"}]}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
}

#[tokio::test]
async fn an_exploit_page_names_the_rules_and_campaigns_about_it() {
    use rsh_api::modules::detection::drafts::DraftRecord;
    use rsh_store::state::StateStoreExt;
    use rsh_store::state::model::{Campaign, CampaignStatus};

    let h = Harness::with_config(relaxed()).await;
    let state = backend(&h).shared().state().clone();
    let env: &dyn Env = h.env.as_ref();
    let at = Timestamp::from_unix_millis(1_797_000_000_000).unwrap();
    let tried = rsh_core::SessionId::generate(env);
    let other = rsh_core::SessionId::generate(env);
    for (i, (vuln, session)) in [("CVE-2026-0001", tried), ("CVE-2026-00012", other)]
        .into_iter()
        .enumerate()
    {
        let row = rsh_store::state::FindingRow {
            id: rsh_core::ids::Id::generate(env),
            record_key: format!("evt:{i}/attribute/finding/0"),
            stage: "attribute".into(),
            kind: "exploit_attempt".into(),
            severity: Severity::High,
            detected_at: at,
            source_ip: Some("192.0.2.7".parse().unwrap()),
            session_id: Some(session.to_string()),
            decoy_id: None,
            event_key: None,
            summary: "attempt".into(),
            detail: json!({"vuln": vuln, "session_id": session.to_string()}),
        };
        state.create("system:workers", &row).await.unwrap();
    }
    let mut campaigns = Vec::new();
    for (name, tag) in [
        ("about-it", "vuln:CVE-2026-0001"),
        ("about-another", "vuln:CVE-2026-00012"),
    ] {
        let row = Campaign {
            id: rsh_core::ids::Id::generate(env),
            name: name.into(),
            status: CampaignStatus::Active,
            summary: None,
            first_seen: at,
            last_seen: at,
            tags: vec![tag.into()],
        };
        state.create("system:workers", &row).await.unwrap();
        campaigns.push(rsh_core::CampaignId::from_uuid(row.id.uuid()).unwrap());
    }
    let drafts = h.app.port::<dyn Repository<DraftRecord>>().unwrap();
    for (n, (name, description, source)) in [
        ("Traversal", Some("seen as CVE-2026-0001."), json!({})),
        (
            "From the session",
            None,
            json!({"session": tried.to_string()}),
        ),
        ("CVE-2026-00012 probe", None, json!({})),
        ("Unrelated", None, json!({"cluster": [other.to_string()]})),
    ]
    .into_iter()
    .enumerate()
    {
        let id = rsh_api::ids::RuleDraftId::generate(env);
        let record: DraftRecord = serde_json::from_value(json!({
            "id": id.to_string(), "name": name, "description": description, "format": "sigma",
            "source": source, "status": "draft", "definition_revision": 1, "sid": 1000 + n,
            "created_at": "2026-01-01T00:00:00Z", "created_by": "user:ann",
            "updated_at": "2026-01-01T00:00:00Z", "updated_by": "user:ann"
        }))
        .unwrap();
        drafts.insert(&id.to_string(), record).await.unwrap();
    }

    let vic = h.token("vic", &["viewer"]);
    let r = h.get("/api/v1/exploits/cve-2026-0001", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getExploit", &r);
    let rules: Vec<&str> = r.json["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["From the session", "Traversal"]);
    assert_eq!(r.json["rules"][0]["format"], "sigma");
    assert_eq!(r.json["rule_count"], 2);
    assert_eq!(r.json["campaigns"], json!([campaigns[0].to_string()]));
    // The list counts and filters on the same links.
    let r = h.get("/api/v1/exploits?q=rules:%3E0&sort=vuln", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let listed: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["vuln"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["CVE-2026-0001", "CVE-2026-00012"]);
}

#[tokio::test]
async fn marked_events_are_asked_about_and_hidden_from_a_search_of_their_text() {
    let env = Arc::new(TestEnv::new(common::START, 41));
    let backend = StoreBackend::memory(env.clone());
    let at = Timestamp::from_unix_seconds(common::START as i64).unwrap();
    let (marked, plain) = (
        Sha256Digest::of(b"marked file"),
        Sha256Digest::of(b"plain file"),
    );
    for (file, access, statement) in [
        (marked, true, "CREATE USER x IDENTIFIED BY 'synthetic'"),
        (plain, false, "SELECT 1 FROM plain"),
    ] {
        let sid = SessionId::generate(env.as_ref() as &dyn Env);
        let mut e = Event::new(at, Dataset::Http);
        let mut conn = ConnInfo::for_test();
        conn.session_id = sid.to_string();
        e.set_conn(&conn);
        let mut doc = serde_json::to_value(&e).unwrap();
        doc["file"]["hash"]["sha256"] = json!(file.to_hex());
        doc["rshoney"]["db"] = json!({ "statement": statement });
        if access {
            doc["rshoney"]["db"]["access"] = json!("credential");
        }
        let e: Event = serde_json::from_value(doc).unwrap();
        let tx = TransactionId::generate(env.as_ref() as &dyn Env);
        common::seed_events(&backend, &record_from_events(sid, vec![(tx, e)]).unwrap());
    }
    let store = backend.sessions();
    assert!(store.marked_naming(&marked, at, at).await.unwrap());
    assert!(!store.marked_naming(&plain, at, at).await.unwrap());

    let found = |q: &str| query(q, "-started_at", 10);
    let guess = found(r#"event.rshoney.db.statement:"*BY 's*""#);
    assert!(store.search(&guess).await.unwrap().items.is_empty());
    assert_eq!(store.search_cleartext(&guess).await.unwrap().items.len(), 1);
    let other = found(r#"event.rshoney.db.statement:"*FROM plain*""#);
    assert_eq!(store.search(&other).await.unwrap().items.len(), 1);
}

#[tokio::test]
async fn newer_sessions_past_the_sighting_bound_do_not_hide_a_marked_one() {
    use rsh_api::backend::artifacts::MAX_SIGHTINGS;

    let engines = Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
        common::START,
        7,
    ))));
    let e = engines.clone();
    let h = Harness::build_on(engines, relaxed(), move |x| e.install_engines(x)).await;
    let b = backend(&h);
    let env = h.env.as_ref() as &dyn Env;
    let sample = Bytes::from_static(b"a file that carries a password");
    let put = b.buckets().artifacts.put(sample).await.unwrap().sha256;
    let object = ObjectRecord {
        id: rsh_core::ids::Id::generate(env),
        kind: ObjectKind::Artifact,
        sha256: put.to_hex(),
        size: 30,
        session_id: None,
        severity: None,
        flagged: false,
        legal_hold: false,
        source_ip: None,
    };
    b.shared()
        .state()
        .create("system:ingest", &object)
        .await
        .unwrap();
    // Marked ten days back, then named by as many newer sessions as the catalogue reads.
    let day = 86_400_i64;
    let start = common::START as i64;
    for i in 0..=i64::from(MAX_SIGHTINGS) {
        let sid = SessionId::generate(env);
        let at = if i == 0 {
            start - 10 * day
        } else {
            start - 5 * day + i
        };
        let at = Timestamp::from_unix_seconds(at).unwrap();
        let mut e = Event::new(at, Dataset::Http);
        let mut conn = ConnInfo::for_test();
        conn.session_id = sid.to_string();
        e.set_conn(&conn);
        let mut doc = serde_json::to_value(&e).unwrap();
        doc["file"]["hash"]["sha256"] = json!(put.to_hex());
        if i == 0 {
            doc["rshoney"]["request_access"] = json!("credential");
        }
        let e: Event = serde_json::from_value(doc).unwrap();
        let tx = TransactionId::generate(env);
        let rec = record_from_events(sid, vec![(tx, e)]).unwrap();
        common::seed_events(&b, &rec);
        let mut row = session_row(env, at);
        row.file_digests = vec![put.to_hex()];
        b.shared()
            .state()
            .create("system:ingest", &row)
            .await
            .unwrap();
    }
    let ann = h.token("ann", &["analyst"]);
    let r = h
        .post(
            &format!("/api/v1/artifacts/{}/archive", put.to_hex()),
            &ann,
            json!({"reason": "Offline analysis for INC-7"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}

#[tokio::test]
async fn a_file_seen_over_years_is_asked_about_window_by_window() {
    let env = Arc::new(TestEnv::new(common::START, 43));
    let backend = StoreBackend::memory(env.clone());
    let ago =
        |days: i64| Timestamp::from_unix_seconds(common::START as i64 - days * 86_400).unwrap();
    let (marked, plain) = (
        Sha256Digest::of(b"marked long ago"),
        Sha256Digest::of(b"plain for years"),
    );
    let sid = SessionId::generate(env.as_ref() as &dyn Env);
    let mut e = Event::new(ago(900), Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let mut doc = serde_json::to_value(&e).unwrap();
    doc["file"]["hash"]["sha256"] = json!(marked.to_hex());
    doc["rshoney"]["request_access"] = json!("credential");
    let e: Event = serde_json::from_value(doc).unwrap();
    let tx = TransactionId::generate(env.as_ref() as &dyn Env);
    common::seed_events(&backend, &record_from_events(sid, vec![(tx, e)]).unwrap());

    let store = backend.sessions();
    assert!(
        store
            .marked_naming(&marked, ago(1000), ago(0))
            .await
            .unwrap()
    );
    assert!(
        !store
            .marked_naming(&plain, ago(1000), ago(0))
            .await
            .unwrap()
    );
    // Five windows of the store's longest span; past them nothing is established.
    assert!(
        store
            .marked_naming(&plain, ago(2500), ago(0))
            .await
            .is_err()
    );
}

/// A session summary that only says when it ran.
fn session_row(env: &dyn Env, at: Timestamp) -> SessionRow {
    SessionRow {
        id: rsh_core::ids::Id::generate(env),
        version: 1,
        closed: true,
        close_reason: None,
        started_at: at,
        last_seen: at,
        duration_ms: 0,
        decoy_id: None,
        sensor_id: None,
        persona: None,
        profile: None,
        exposure: None,
        source_ip: None,
        source_port: None,
        asn: None,
        as_org: None,
        country: None,
        destination_ip: None,
        destination_port: None,
        transport: Some("tcp".into()),
        protocol: None,
        protocols: Vec::new(),
        event_count: 1,
        transaction_count: 1,
        credential_count: 0,
        credentials_accepted: 0,
        file_count: 1,
        command_count: 0,
        token_trip_count: 0,
        response_sources: Vec::new(),
        stage: None,
        outcome: "probe".into(),
        vulns: Vec::new(),
        techniques: Vec::new(),
        tool: None,
        source_class: None,
        actor_ref: None,
        actor_id: None,
        severity: None,
        novelty_max: None,
        ja3: None,
        ja4: None,
        hassh: None,
        user_agent: None,
        usernames: Vec::new(),
        paths: Vec::new(),
        file_digests: Vec::new(),
        honey_credential_used: false,
        capture_sha256: None,
        detail: json!({}),
    }
}
