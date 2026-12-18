//! Overview and global search through the whole application: the selected period compared
//! with the previous one (sessions, sources, breakdowns, top actors, new exploits, novelty,
//! signals, exposure call-outs, decoy health, fidelity), degradation when a store is down,
//! term classification and hits per kind, and arbitrary input that never yields a 500.
//!
//! Data: both `fixtures/mod-analytics/illustrative-*.json` files plus synthetic sessions
//! (documentation addresses, invented products).

use super::common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_api::ids::NoveltyCandidateId;
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::actors::store::{ActorSeed, CampaignSeed, ClusterPort, MemoryClusterPort};
use rsh_api::modules::exploits::exposure::{
    ExposureCorrelator, InventoryEntry, MemoryExposure, ScannerFinding,
};
use rsh_api::modules::exploits::model::{
    CandidateSeed, ExploitDetail, ExploitRecord, ExploitSummary,
};
use rsh_api::modules::exploits::novelty::{MemoryNovelty, NoveltyQueue};
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_api::modules::overview::ports::{
    ActivityFigures, ActivityStats, DecoyHealth, FidelityLevel, FidelityStatus, MemorySignals,
    PlatformSignals, PlatformStatus, SessionActivity, Signal, SignalKind,
};
use rsh_api::modules::sessions::model::{MemorySessionStore, SessionStore, record_from_events};
use rsh_api::store::StoreError;
use rsh_base::{BoxFuture, ConnInfo, Env, TestEnv};
use rsh_core::event::{Dataset, Event};
use rsh_core::vocab::{Severity, SourceClass};
use rsh_core::{ActorId, CampaignId, SessionId, Timestamp, TransactionId};
use serde_json::{Value, json};

const ACTORS: &str = include_str!("../fixtures/mod-analytics/illustrative-actors.json");
const EXPLOITS: &str = include_str!("../fixtures/mod-analytics/illustrative-exploits.json");
const T0: i64 = common::START as i64;
const DAY: i64 = 86_400;

/// A statistics store that does not answer.
struct DownStats;

impl ExploitStats for DownStats {
    fn list<'a>(
        &'a self,
        _: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<ExploitSummary>, StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable("down".into())) })
    }
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Option<ExploitDetail>, StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable("down".into())) })
    }
}

/// An activity store that does not answer.
struct DownActivity;

impl ActivityStats for DownActivity {
    fn window<'a>(
        &'a self,
        _: Timestamp,
        _: Timestamp,
    ) -> BoxFuture<'a, Result<ActivityFigures, StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable("down".into())) })
    }
}

#[derive(Clone, Copy, Default)]
enum Mode {
    #[default]
    Normal,
    StatsDown,
    ActivityDown,
}

struct T {
    h: Harness,
    actors: Vec<ActorId>,
    campaigns: Vec<CampaignId>,
    candidates: Vec<NoveltyCandidateId>,
    sessions: Arc<MemorySessionStore>,
    signals: Arc<MemorySignals>,
    ids_env: TestEnv,
}

async fn setup(mode: Mode) -> T {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 99));
    let cluster = Arc::new(MemoryClusterPort::new(env.clone()));
    let a: Value = serde_json::from_str(ACTORS).unwrap();
    let actors = a["actors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            cluster
                .insert_actor(serde_json::from_value::<ActorSeed>(x.clone()).unwrap())
                .unwrap()
        })
        .collect();
    let campaigns = a["campaigns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            cluster
                .insert_campaign(serde_json::from_value::<CampaignSeed>(x.clone()).unwrap())
                .unwrap()
        })
        .collect();
    let e: Value = serde_json::from_str(EXPLOITS).unwrap();
    let stats = Arc::new(MemoryExploitStats::new(1000));
    for x in e["exploits"].as_array().unwrap() {
        stats
            .upsert(serde_json::from_value::<ExploitRecord>(x.clone()).unwrap())
            .unwrap();
    }
    let exposure = Arc::new(MemoryExposure::new(1000));
    exposure
        .add_entries(serde_json::from_value::<Vec<InventoryEntry>>(e["inventory"].clone()).unwrap())
        .unwrap();
    exposure
        .add_findings(serde_json::from_value::<Vec<ScannerFinding>>(e["findings"].clone()).unwrap())
        .unwrap();
    let novelty = Arc::new(MemoryNovelty::new(env, 1000));
    let candidates = e["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            novelty
                .insert(serde_json::from_value::<CandidateSeed>(x.clone()).unwrap())
                .unwrap()
        })
        .collect();
    let sessions = Arc::new(MemorySessionStore::default());
    let signals = Arc::new(MemorySignals::default());
    let (c, x, n, s, g) = (
        cluster.clone(),
        exposure.clone(),
        novelty.clone(),
        sessions.clone(),
        signals.clone(),
    );
    let s2 = sessions.clone();
    let h = Harness::build(relaxed(), move |b| {
        let b = b
            .with_port::<dyn ClusterPort>(c)
            .with_port::<dyn ExposureCorrelator>(x)
            .with_port::<dyn NoveltyQueue>(n)
            .with_port::<dyn SessionStore>(s)
            .with_port::<dyn PlatformSignals>(g);
        let b = match mode {
            Mode::StatsDown => b.with_port::<dyn ExploitStats>(Arc::new(DownStats)),
            _ => b.with_port::<dyn ExploitStats>(stats),
        };
        // The aggregates follow this test's own sessions (on the store backend the default is
        // the state store's aggregates, exercised by the pipeline proof).
        match mode {
            Mode::ActivityDown => b.with_port::<dyn ActivityStats>(Arc::new(DownActivity)),
            _ => b.with_port::<dyn ActivityStats>(Arc::new(SessionActivity::new(
                s2 as Arc<dyn SessionStore>,
                100_000,
            ))),
        }
    })
    .await;
    T {
        h,
        actors,
        campaigns,
        candidates,
        sessions,
        signals,
        ids_env: TestEnv::new(common::START, 4242),
    }
}

struct S<'a> {
    at: i64,
    ip: &'a str,
    product: &'a str,
    actor: Option<ActorId>,
    vuln: Option<&'a str>,
    class: Option<SourceClass>,
    severity: Option<Severity>,
}

fn session(t: &T, s: S<'_>) -> SessionId {
    let sid = SessionId::generate(&t.ids_env);
    let mut e = Event::new(Timestamp::from_unix_seconds(s.at).unwrap(), Dataset::Http);
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new(s.ip.parse::<IpAddr>().unwrap(), 50_000);
    conn.decoy_id = "dcy_01kc2v4m5d8y7q3w9e6r2t1y0u".into();
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let mut rec = record_from_events(sid, vec![(TransactionId::generate(&t.ids_env), e)]).unwrap();
    rec.summary.profile = Some(format!("{}@1", s.product));
    rec.summary.actor_id = s.actor;
    rec.summary.vulns = s.vuln.map(|v| vec![v.to_owned()]).unwrap_or_default();
    rec.summary.source_class = s.class;
    rec.summary.severity = s.severity;
    t.sessions.insert(rec).unwrap();
    sid
}

/// Eight sessions in the last day, four the day before, two outside both.
fn populate(t: &T) -> Vec<SessionId> {
    let (edge, mail, keys) = (t.actors[0], t.actors[1], t.actors[2]);
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(session(
            t,
            S {
                at: T0 - DAY + 3600 * (i + 1),
                ip: if i % 2 == 0 {
                    "203.0.113.10"
                } else {
                    "203.0.113.11"
                },
                product: "examplegate-vpn",
                actor: Some(edge),
                vuln: Some("CVE-2099-0001"),
                class: Some(SourceClass::ExploitSprayer),
                severity: Some(Severity::Critical),
            },
        ));
    }
    for i in 0..2 {
        ids.push(session(
            t,
            S {
                at: T0 - 3600 * (i + 1),
                ip: "192.0.2.30",
                product: "examplessh",
                actor: Some(keys),
                vuln: Some("CVE-2099-0003"),
                class: Some(SourceClass::HandsOnOperator),
                severity: Some(Severity::Medium),
            },
        ));
    }
    ids.push(session(
        t,
        S {
            at: T0 - 60,
            ip: "198.51.100.40",
            product: "examplegate-vpn",
            actor: None,
            vuln: None,
            class: Some(SourceClass::ResearchScanner),
            severity: None,
        },
    ));
    for i in 0..3 {
        ids.push(session(
            t,
            S {
                at: T0 - 2 * DAY + 3600 * (i + 1),
                ip: "198.51.100.20",
                product: "examplemail",
                actor: Some(mail),
                vuln: Some("CVE-2099-0002"),
                class: Some(SourceClass::CommodityBot),
                severity: Some(Severity::High),
            },
        ));
    }
    ids.push(session(
        t,
        S {
            at: T0 - DAY - 60,
            ip: "203.0.113.10",
            product: "examplegate-vpn",
            actor: Some(edge),
            vuln: Some("CVE-2099-0001"),
            class: Some(SourceClass::ExploitSprayer),
            severity: Some(Severity::Critical),
        },
    ));
    // Outside both periods: the end is exclusive.
    for at in [T0, T0 - 3 * DAY] {
        ids.push(session(
            t,
            S {
                at,
                ip: "192.0.2.99",
                product: "examplegate-vpn",
                actor: None,
                vuln: None,
                class: None,
                severity: None,
            },
        ));
    }
    let at = |s: i64| Timestamp::from_unix_seconds(s).unwrap();
    for (when, kind, severity) in [
        (T0 - 100, SignalKind::InternalHit, None),
        (T0 - 200, SignalKind::InternalHit, None),
        (T0 - DAY - 100, SignalKind::InternalHit, None),
        (T0 - 300, SignalKind::TokenTrip, None),
        (T0 - 400, SignalKind::Alert, Some(Severity::High)),
        (T0 - 500, SignalKind::Alert, Some(Severity::High)),
        (T0 - DAY - 500, SignalKind::Alert, Some(Severity::Critical)),
    ] {
        t.signals
            .record(Signal {
                at: at(when),
                kind,
                severity,
            })
            .unwrap();
    }
    t.signals.set_status(PlatformStatus {
        decoys: DecoyHealth {
            total: 12,
            healthy: 10,
            degraded: 1,
            down: 1,
            burned: 0,
        },
        fidelity: FidelityStatus {
            level: FidelityLevel::Warning,
            profiles_below_gate: 1,
            open_misses: 3,
            as_of: Some(at(T0 - 3600)),
        },
    });
    ids
}

/// A session whose event names a file digest (`related.hash`).
fn hashed_session(t: &T, digest: &str) -> SessionId {
    let sid = SessionId::generate(&t.ids_env);
    let mut e = Event::new(
        Timestamp::from_unix_seconds(T0 - 7200).unwrap(),
        Dataset::Http,
    );
    let mut conn = ConnInfo::for_test();
    conn.peer = SocketAddr::new("192.0.2.77".parse::<IpAddr>().unwrap(), 50_000);
    conn.session_id = sid.to_string();
    e.set_conn(&conn);
    let mut v = e.to_json_value();
    v["related"] = json!({"hash": [digest]});
    let e = Event::from_json_value(v).unwrap();
    let rec = record_from_events(sid, vec![(TransactionId::generate(&t.ids_env), e)]).unwrap();
    t.sessions.insert(rec).unwrap();
    sid
}

fn row<'a>(rows: &'a Value, key: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == key)
        .unwrap_or_else(|| panic!("no row {key} in {rows}"))
}

fn trend(v: &Value) -> (u64, u64) {
    (
        v["current"].as_u64().unwrap(),
        v["previous"].as_u64().unwrap(),
    )
}

fn no_role(h: &Harness) -> String {
    let mut c = h.claims("nobody", &[]);
    c["groups"] = json!(["somebody-else"]);
    common::mint(&h.key, &c)
}

fn enc(q: &str) -> String {
    let mut out = String::new();
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn overview_compares_the_period_with_the_previous_one() {
    let t = setup(Mode::Normal).await;
    populate(&t);
    let (h, c) = (&t.h, t.h.contract());
    let aud = h.token("aud", &["auditor"]);
    let r = h.get("/api/v1/overview", &aud).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getOverview", &r);
    let o = &r.json;
    assert_eq!(
        o["period"],
        json!({"from": "2025-12-31T00:00:00Z", "to": "2026-01-01T00:00:00Z"})
    );
    assert_eq!(
        o["previous"],
        json!({"from": "2025-12-30T00:00:00Z", "to": "2025-12-31T00:00:00Z"})
    );
    assert_eq!(
        o["sessions"],
        json!({"current": 8, "previous": 4, "delta": 4, "change_percent": 100.0})
    );
    assert_eq!(
        o["sources"],
        json!({"current": 4, "previous": 2, "delta": 2, "change_percent": 100.0})
    );
    // Breakdowns: most current first; keys only in the previous period still listed.
    let products: Vec<&str> = o["by_product"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        products,
        vec!["examplegate-vpn", "examplessh", "examplemail"]
    );
    assert_eq!(trend(row(&o["by_product"], "examplegate-vpn")), (6, 1));
    assert_eq!(trend(row(&o["by_product"], "examplemail")), (0, 3));
    assert_eq!(
        row(&o["by_product"], "examplemail")["change_percent"],
        -100.0
    );
    assert_eq!(trend(row(&o["by_exploit"], "CVE-2099-0001")), (5, 1));
    assert_eq!(trend(row(&o["by_exploit"], "CVE-2099-0003")), (2, 0));
    assert!(
        row(&o["by_exploit"], "CVE-2099-0003")
            .get("change_percent")
            .is_none()
    );
    assert_eq!(trend(row(&o["by_severity"], "critical")), (5, 1));
    assert_eq!(trend(row(&o["by_source_class"], "commodity_bot")), (0, 3));
    // Top actors, named from the cluster.
    let top = o["top_actors"].as_array().unwrap();
    assert_eq!(top.len(), 2);
    assert_eq!(top[0]["id"], t.actors[0].to_string());
    assert_eq!(top[0]["name"], "Edge sprayer");
    assert_eq!(
        (top[0]["current"].as_u64(), top[0]["previous"].as_u64()),
        (Some(5), Some(1))
    );
    assert_eq!(top[1]["name"], "Hands on keyboard");
    // First seen in the period, most sessions first.
    let new: Vec<&str> = o["new_exploits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["vuln"].as_str().unwrap())
        .collect();
    assert_eq!(new, vec!["CVE-2099-0003", "EX-PACK-0004"]);
    assert_eq!(o["new_exploit_count"], 2);
    // Novelty: created in each period (closed ones included), open now, best open first.
    assert_eq!(trend(&o["novelty"]["created"]), (3, 1));
    assert_eq!(o["novelty"]["open"], 3);
    assert_eq!(o["novelty"]["top"][0]["id"], t.candidates[0].to_string());
    // Signals.
    assert_eq!(trend(&o["internal_hits"]), (2, 1));
    assert_eq!(trend(&o["token_trips"]), (1, 0));
    assert_eq!(trend(row(&o["alerts"], "high")), (2, 0));
    assert_eq!(trend(row(&o["alerts"], "critical")), (0, 1));
    // Exposure call-outs: counts only, the assets behind the audited report.
    assert_eq!(
        o["exposure"],
        json!([{
            "vuln": "CVE-2099-0001",
            "sessions": 5,
            "assets": 3,
            "scanner_confirmed": 1,
            "internet_facing": 1,
            "href": "/api/v1/exploits/CVE-2099-0001/exposure"
        }])
    );
    assert!(
        !r.text().contains("vpn-1.example.test"),
        "no asset detail in the overview"
    );
    assert_eq!(o["decoys"]["down"], 1);
    assert_eq!(o["fidelity"]["level"], "warning");
    assert_eq!(o["truncated"], false);
    assert_eq!(o["unavailable"], json!([]));
    // Not audited (no sensitive data); refusals are.
    assert!(h.audit.records().iter().all(|r| r.action != "getOverview"));
    let r = h.get("/api/v1/overview", &no_role(h)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("getOverview", &r);
    assert!(h.audit.records().iter().any(|r| r.action == "getOverview"));
    let r = h.call(Method::GET, "/api/v1/overview", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn overview_window_parameters() {
    let t = setup(Mode::Normal).await;
    populate(&t);
    let (h, c) = (&t.h, t.h.contract());
    let vic = h.token("vic", &["viewer"]);
    // A six-hour window compared with the six hours before it.
    let r = h
        .get(
            "/api/v1/overview?from=2025-12-31T18:00:00Z&to=2026-01-01T00:00:00Z",
            &vic,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getOverview", &r);
    assert_eq!(r.json["previous"]["from"], "2025-12-31T12:00:00Z");
    assert_eq!(trend(&r.json["sessions"]), (3, 0));
    // Only `to`: the day before it.
    let r = h
        .get("/api/v1/overview?to=2025-12-31T00:00:00Z", &vic)
        .await;
    assert_eq!(r.json["period"]["from"], "2025-12-30T00:00:00Z");
    assert_eq!(trend(&r.json["sessions"]), (4, 1));
    for (bad, code) in [
        (
            "from=2026-01-01T00:00:00Z&to=2026-01-01T00:00:00Z",
            "invalid_time_range",
        ),
        (
            "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z",
            "invalid_time_range",
        ),
        (
            "from=2025-01-01T00:00:00Z&to=2026-01-01T00:00:00Z",
            "invalid_time_range",
        ),
        ("from=yesterday", "invalid_parameter"),
        ("window=1d", "invalid_parameter"),
    ] {
        let r = h.get(&format!("/api/v1/overview?{bad}"), &vic).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text());
        assert_eq!(r.code(), code, "{bad}");
        c.check("getOverview", &r);
    }
    // At the edge of the clock: answered, never a server error.
    let r = h
        .get("/api/v1/overview?to=0001-01-01T00:00:00Z", &vic)
        .await;
    assert!(!r.status.is_server_error(), "{}", r.text());
    c.check("getOverview", &r);
}

#[tokio::test]
async fn overview_degrades_section_by_section() {
    // Statistics down: new exploits and exposure call-outs are named unavailable.
    let t = setup(Mode::StatsDown).await;
    populate(&t);
    let (h, c) = (&t.h, t.h.contract());
    let vic = h.token("vic", &["viewer"]);
    t.signals.set_unavailable(true);
    let r = h.get("/api/v1/overview", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getOverview", &r);
    assert_eq!(
        r.json["unavailable"],
        json!(["signals", "status", "exploits", "exposure"])
    );
    assert_eq!(r.json["sessions"]["current"], 8);
    assert_eq!(r.json["fidelity"]["level"], "unknown");
    assert!(r.json.get("new_exploit_count").is_none());
    // Global search says which kinds did not answer.
    let r = h.get("/api/v1/search?q=CVE-2099-0001", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("globalSearch", &r);
    assert_eq!(r.json["unavailable"], json!(["exploit"]));
    assert!(
        r.json["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "actor")
    );

    // Session activity down: the overview has nothing to compare and fails as a whole.
    let t = setup(Mode::ActivityDown).await;
    let r =
        t.h.get("/api/v1/overview", &t.h.token("vic", &["viewer"]))
            .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    t.h.contract().check("getOverview", &r);
}

fn groups(r: &Resp) -> Vec<(String, Vec<String>)> {
    r.json["groups"]
        .as_array()
        .unwrap_or_else(|| panic!("{}", r.text()))
        .iter()
        .map(|g| {
            (
                g["kind"].as_str().unwrap().to_owned(),
                g["hits"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| h["id"].as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect()
}

fn hits<'a>(g: &'a [(String, Vec<String>)], kind: &str) -> &'a [String] {
    g.iter()
        .find(|(k, _)| k == kind)
        .map(|(_, h)| h.as_slice())
        .unwrap_or(&[])
}

#[tokio::test]
async fn global_search_classifies_and_finds() {
    let t = setup(Mode::Normal).await;
    let sessions = populate(&t);
    let (h, c) = (&t.h, t.h.contract());
    let vic = h.token("vic", &["viewer"]);
    let search = |q: &str| format!("/api/v1/search?q={}", enc(q));

    let r = h.get(&search("203.0.113.10"), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("globalSearch", &r);
    assert_eq!(r.json["interpreted_as"], "address");
    let g = groups(&r);
    assert_eq!(hits(&g, "session").len(), 4, "{g:?}");
    assert_eq!(hits(&g, "actor"), [t.actors[0].to_string()]);
    assert_eq!(hits(&g, "novelty_candidate"), [t.candidates[0].to_string()]);

    let r = h.get(&search("203.0.113.0/24"), &vic).await;
    c.check("globalSearch", &r);
    assert_eq!(r.json["interpreted_as"], "network");
    assert_eq!(hits(&groups(&r), "session").len(), 6);

    let r = h.get(&search(&t.actors[2].to_string()), &vic).await;
    c.check("globalSearch", &r);
    assert_eq!(r.json["interpreted_as"], "identifier");
    let g = groups(&r);
    assert_eq!(hits(&g, "actor"), [t.actors[2].to_string()]);
    assert_eq!(hits(&g, "session").len(), 2);

    let r = h.get(&search(&sessions[0].to_string()), &vic).await;
    assert_eq!(hits(&groups(&r), "session"), [sessions[0].to_string()]);
    let r = h.get(&search(&t.campaigns[1].to_string()), &vic).await;
    assert_eq!(hits(&groups(&r), "campaign"), [t.campaigns[1].to_string()]);
    let r = h.get(&search(&t.candidates[2].to_string()), &vic).await;
    assert_eq!(
        hits(&groups(&r), "novelty_candidate"),
        [t.candidates[2].to_string()]
    );

    let r = h.get(&search("cve-2099-0001"), &vic).await;
    c.check("globalSearch", &r);
    assert_eq!(r.json["interpreted_as"], "vulnerability");
    let g = groups(&r);
    assert_eq!(hits(&g, "exploit"), ["CVE-2099-0001"]);
    assert_eq!(hits(&g, "session").len(), 6);
    assert_eq!(hits(&g, "actor"), [t.actors[0].to_string()]);
    assert_eq!(hits(&g, "campaign"), [t.campaigns[0].to_string()]);

    let r = h.get(&search("traversal"), &vic).await;
    assert_eq!(r.json["interpreted_as"], "text");
    assert_eq!(hits(&groups(&r), "exploit"), ["CVE-2099-0001"]);
    let r = h.get(&search("EX-PACK-0004"), &vic).await;
    assert_eq!(
        hits(&groups(&r), "exploit"),
        ["EX-PACK-0004"],
        "one group, no duplicate"
    );
    let r = h.get(&search("Hands on keyboard"), &vic).await;
    assert_eq!(hits(&groups(&r), "actor"), [t.actors[2].to_string()]);
    let r = h.get(&search("cgi-bin"), &vic).await;
    assert_eq!(
        hits(&groups(&r), "novelty_candidate"),
        [t.candidates[2].to_string()]
    );
    let digest = "ab".repeat(32);
    let hashed = hashed_session(&t, &digest);
    let r = h.get(&search(&digest.to_uppercase()), &vic).await;
    c.check("globalSearch", &r);
    assert_eq!(r.json["interpreted_as"], "digest");
    assert_eq!(hits(&groups(&r), "session"), [hashed.to_string()]);
    // Nothing found: no groups, still a result.
    let r = h.get(&search("no-such-thing-anywhere"), &vic).await;
    c.check("globalSearch", &r);
    assert_eq!(r.json["groups"], json!([]));

    // Limit per kind, with the total.
    let r = h
        .get(&format!("{}&limit=1", search("cve-2099-0001")), &vic)
        .await;
    c.check("globalSearch", &r);
    let s = r.json["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "session")
        .unwrap()
        .clone();
    assert_eq!(s["hits"].as_array().unwrap().len(), 1);
    assert_eq!(s["total"], 6);

    // Validation.
    for bad in [
        "/api/v1/search",
        "/api/v1/search?q=",
        "/api/v1/search?q=%20%20",
        "/api/v1/search?q=a%07b",
        "/api/v1/search?q=x&limit=0",
        "/api/v1/search?q=x&limit=51",
        "/api/v1/search?q=x&limit=many",
        "/api/v1/search?q=x&scope=all",
    ] {
        let r = h.get(bad, &vic).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text());
        c.check("globalSearch", &r);
    }
    let r = h.get(&search(&"x".repeat(257)), &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Refused.
    let r = h.get(&search("203.0.113.10"), &no_role(h)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("globalSearch", &r);
}

// ---- Arbitrary input ----

fn term() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,60}",
        "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(/[0-9]{1,3})?",
        "[0-9a-f:]{2,40}(/[0-9]{1,3})?",
        "(act|cmp|ses|dcy|nov|aop)_[0-9a-z]{26}",
        "(CVE|cve)-[0-9]{4}-[0-9]{1,14}",
        "[0-9a-fA-F]{32,64}",
        "[*:()\"\\\\ -]{1,20}",
    ]
}

fn stamp() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "(0001|1970|2025|2026|9999)-(01|12|13)-(01|31|32)T(00|23|24):00:00(Z|\\+14:00|)",
        ".{0,20}",
    ]
}

#[test]
fn arbitrary_input_never_fails_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let t = rt.block_on(setup(Mode::Normal));
    populate(&t);
    let c = t.h.contract();
    let token = t.h.token("vic", &["viewer"]);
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
        any::<bool>(),
        term(),
        prop::option::of(any::<i64>()),
        stamp(),
        stamp(),
        prop::option::of("[a-z_]{1,8}=[a-z0-9]{0,8}"),
    );
    let result = runner.run(&strategy, |(overview, q, limit, from, to, extra)| {
        let (op, mut path) = if overview {
            let mut p = "/api/v1/overview?".to_owned();
            if !from.is_empty() {
                p.push_str(&format!("from={}&", enc(&from)));
            }
            if !to.is_empty() {
                p.push_str(&format!("to={}&", enc(&to)));
            }
            ("getOverview", p)
        } else {
            let mut p = format!("/api/v1/search?q={}&", enc(&q));
            if let Some(l) = limit {
                p.push_str(&format!("limit={l}&"));
            }
            ("globalSearch", p)
        };
        if let Some(x) = extra {
            path.push_str(&x);
        }
        let r = rt
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(10), t.h.get(&path, &token))
                    .await
            })
            .map_err(|_| TestCaseError::fail(format!("no answer within 10 s for {path}")))?;
        prop_assert!(r.status.as_u16() != 500, "500 for {path}: {}", r.text());
        c.check(op, &r);
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}
