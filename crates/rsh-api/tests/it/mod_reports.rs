//! The reports module through the application: reports rendered as queued jobs, schedules,
//! and the operational-security filter on what a report carries.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use parking_lot::RwLock;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::audit::AuditOutcome;
use rsh_api::ids::ReportId;
use rsh_api::inventory::StandInPolicy;
use rsh_api::modules::detection::webhooks::{MemorySender, WebhookSender};
use rsh_api::modules::reports::ScheduleRunner;
use rsh_api::modules::reports::render::{MemoryReportRenderer, ReportRenderer};
use rsh_api::modules::reports::schedule::{
    LEASE, MAX_ATTEMPTS, MemoryReportNotifier, ReportNotifier, ReportRun, ReportScheduler, RunState,
};
use rsh_api::modules::sharing::opsec::{OpsecInventory, OpsecSnapshot, StaticOpsecInventory};
use rsh_api::store::Repository;
use rsh_base::TestEnv;
use serde_json::{Value, json};

const DECOY: &str = "91.198.174.10";
const SENSOR_ID: &str = "sns_01j9z3k4m5n6p7q8r9s0t1v2w3";
const INTERNAL_HOST: &str = "fs-paris-01.corp.nimbus-retail.net";

struct World {
    h: Harness,
    renderer: Arc<MemoryReportRenderer>,
}

async fn world(renderer: MemoryReportRenderer) -> World {
    let renderer = Arc::new(renderer);
    let inventory: Arc<dyn OpsecInventory> =
        Arc::new(StaticOpsecInventory(RwLock::new(OpsecSnapshot {
            networks: vec![DECOY.parse().unwrap()],
            strings: vec![SENSOR_ID.into(), "FS-PARIS-01".into()],
            internal_suffixes: vec!["corp.nimbus-retail.net".into()],
        })));
    let r = renderer.clone();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ReportRenderer>(r)
            .with_port::<dyn OpsecInventory>(inventory)
    })
    .await;
    World { h, renderer }
}

fn successes(h: &Harness, action: &str, actor: &str) -> usize {
    h.audit
        .records()
        .iter()
        .filter(|r| r.action == action && r.actor.id == actor && r.outcome == AuditOutcome::Success)
        .count()
}

#[tokio::test]
async fn reports_roles_contract_audit_and_validation() {
    let w = world(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let body = json!({"kind": "weekly_soc_digest", "format": "markdown"});

    for t in [&ann, &vic] {
        let r = h.post("/api/v1/reports", t, body.clone()).await;
        assert_eq!(r.code(), "forbidden", "{}", r.text());
        c.check("createReport", &r);
    }
    let r = h.post("/api/v1/reports", &ivy, body.clone()).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("createReport", &r);
    assert_eq!(r.json["status"]["state"], "ready");
    assert_eq!(r.json["status"]["output"]["media_type"], "text/markdown");
    assert_eq!(
        r.json["status"]["output"]["sha256"].as_str().unwrap().len(),
        64
    );
    assert_eq!(r.json["period"]["to"], "2026-01-01T00:00:00Z");
    assert_eq!(r.json["period"]["from"], "2025-12-25T00:00:00Z");
    assert_eq!(r.json["title"], "Weekly SOC digest");
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(successes(h, "createReport", "user:ivy"), 1);

    let r = h.get(&format!("/api/v1/reports/{id}"), &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getReport", &r);
    assert_eq!(r.etag(), r.json["etag"].as_str().unwrap());
    let missing = ReportId::generate(&TestEnv::new(common::START, 999));
    let r = h.get(&format!("/api/v1/reports/{missing}"), &vic).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getReport", &r);

    for bad in [
        json!({"kind": "weekly_soc_digest", "subject": "CVE-2026-1"}),
        json!({"kind": "vulnerability"}),
        json!({"kind": "vulnerability", "subject": "CVE 2026 1"}),
        json!({"kind": "actor", "subject": "not-an-actor"}),
        json!({"kind": "weekly_soc_digest", "from": "2026-01-02T00:00:00Z",
               "to": "2026-01-01T00:00:00Z"}),
        json!({"kind": "weekly_soc_digest", "from": "2024-01-01T00:00:00Z"}),
        json!({"kind": "weekly_soc_digest", "title": ""}),
        json!({"kind": "weekly_soc_digest", "colour": "red"}),
        json!({"kind": "quarterly"}),
    ] {
        let r = h.post("/api/v1/reports", &ivy, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("createReport", &r);
    }
    assert_eq!(successes(h, "createReport", "user:ivy"), 1);
}

#[tokio::test]
async fn rendering_is_a_queued_job() {
    let w = world(MemoryReportRenderer::queued()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let r = h
        .post(
            "/api/v1/reports",
            &ivy,
            json!({"kind": "vulnerability", "subject": "CVE-2026-1234", "format": "json"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("createReport", &r);
    assert_eq!(r.json["status"]["state"], "queued");
    assert!(r.json["status"].get("output").is_none());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let job = r.json["job"].as_str().unwrap().to_owned();
    assert!(w.renderer.output(&job).is_none());

    assert_eq!(w.renderer.run_pending(common::env_now(&h.env)), 1);
    let r = h.get(&format!("/api/v1/reports/{id}"), &ivy).await;
    c.check("getReport", &r);
    assert_eq!(r.json["status"]["state"], "ready");
    let bytes = w.renderer.output(&job).unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["subject"], "CVE-2026-1234");

    // A PDF is rendered too.
    let r = h
        .post(
            "/api/v1/reports",
            &ivy,
            json!({"kind": "monthly_management", "format": "pdf"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    w.renderer.run_pending(common::env_now(&h.env));
    let r = h
        .get(
            &format!("/api/v1/reports/{}", r.json["id"].as_str().unwrap()),
            &ivy,
        )
        .await;
    c.check("getReport", &r);
    assert_eq!(r.json["status"]["state"], "ready");
    assert_eq!(r.json["status"]["output"]["media_type"], "application/pdf");
    let pdf = w.renderer.output(r.json["job"].as_str().unwrap()).unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
}

#[tokio::test]
async fn reports_listing_pagination_filter_sort() {
    let w = world(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let vic = h.token("vic", &["viewer"]);
    for body in [
        json!({"kind": "weekly_soc_digest", "title": "B digest"}),
        json!({"kind": "vulnerability", "subject": "CVE-2026-1", "title": "A vulnerability"}),
        json!({"kind": "monthly_management", "title": "C management"}),
    ] {
        let r = h.post("/api/v1/reports", &ivy, body).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
        h.env.advance(std::time::Duration::from_secs(60));
    }
    let r = h.get("/api/v1/reports?limit=2", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listReports", &r);
    let titles: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["C management", "A vulnerability"]);
    assert!(r.json["items"][0]["status"]["state"].is_string());
    let cursor = r.json["next_cursor"].as_str().unwrap();
    let r = h
        .get(&format!("/api/v1/reports?limit=2&cursor={cursor}"), &vic)
        .await;
    c.check("listReports", &r);
    assert_eq!(r.json["items"][0]["title"], "B digest");
    let r = h.get("/api/v1/reports?q=kind:vulnerability", &vic).await;
    c.check("listReports", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h.get("/api/v1/reports?sort=title", &vic).await;
    assert_eq!(
        r.json["items"][0]["title"],
        "A vulnerability",
        "{}",
        r.text()
    );
    let r = h.get("/api/v1/reports?q=bogus:1", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    c.check("listReports", &r);
}

#[tokio::test]
async fn reports_carry_no_decoy_internals_unless_an_allowed_role_asks() {
    let w = world(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ada = h.token("ada", &["admin"]);
    let title = format!("Hits on {DECOY} seen by {SENSOR_ID} on {INTERNAL_HOST}");

    let r = h
        .post(
            "/api/v1/reports",
            &ivy,
            json!({"kind": "vulnerability", "subject": "FS-PARIS-01", "title": title,
                   "format": "markdown"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let text = r.text();
    for secret in [DECOY, SENSOR_ID, INTERNAL_HOST, "FS-PARIS-01"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(r.json["redactions"].as_u64().unwrap() >= 4, "{text}");
    let out = w.renderer.output(r.json["job"].as_str().unwrap()).unwrap();
    let out = String::from_utf8(out).unwrap();
    for secret in [DECOY, SENSOR_ID, INTERNAL_HOST, "FS-PARIS-01"] {
        assert!(!out.contains(secret), "{secret} in the rendered report");
    }
    assert!(out.contains("[redacted]"));

    // Including internals needs `deception.manage`: refused for intel (audited), allowed for
    // an administrator who asks explicitly.
    let body = json!({"kind": "weekly_soc_digest", "title": title, "include_internals": true});
    let r = h.post("/api/v1/reports", &ivy, body.clone()).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    c.check("createReport", &r);
    assert!(
        h.audit
            .records()
            .iter()
            .any(|a| a.actor.id == "user:ivy" && a.outcome == AuditOutcome::Denied)
    );
    let r = h.post("/api/v1/reports", &ada, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    assert_eq!(r.json["include_internals"], true);
    assert_eq!(r.json["title"], title);
    let out = w.renderer.output(r.json["job"].as_str().unwrap()).unwrap();
    assert!(String::from_utf8_lossy(&out).contains(DECOY));
}

#[tokio::test]
async fn schedules_roles_validation_and_listing() {
    let w = world(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let vic = h.token("vic", &["viewer"]);
    let weekly = json!({"name": "Monday digest", "kind": "weekly_soc_digest",
                        "cadence": "weekly", "weekday": "monday", "hour_utc": 7,
                        "format": "html", "recipients": ["group:soc", "user:ann"]});

    let r = h
        .post("/api/v1/report-schedules", &vic, weekly.clone())
        .await;
    assert_eq!(r.code(), "forbidden");
    c.check("createReportSchedule", &r);
    let r = h
        .post("/api/v1/report-schedules", &ivy, weekly.clone())
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createReportSchedule", &r);
    // 2026-01-01 is a Thursday.
    assert_eq!(r.json["next_run_at"], "2026-01-05T07:00:00Z");
    assert_eq!(r.json["enabled"], true);
    assert_eq!(successes(h, "createReportSchedule", "user:ivy"), 1);
    for (body, next) in [
        (
            json!({"name": "Daily", "kind": "weekly_soc_digest", "cadence": "daily",
                   "hour_utc": 6, "format": "markdown", "recipients": []}),
            "2026-01-01T06:00:00Z",
        ),
        (
            json!({"name": "Board", "kind": "monthly_management", "cadence": "monthly",
                   "day_of_month": 15, "hour_utc": 8, "format": "pdf",
                   "recipients": ["group:management"]}),
            "2026-01-15T08:00:00Z",
        ),
    ] {
        let r = h.post("/api/v1/report-schedules", &ivy, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        assert_eq!(r.json["next_run_at"], next);
    }

    let mut many = weekly.clone();
    many["recipients"] = json!((0..51).map(|i| format!("user:u{i}")).collect::<Vec<_>>());
    for (field, value) in [
        ("weekday", Value::Null),
        ("hour_utc", json!(24)),
        ("recipients", json!(["bob@partner.example"])),
        ("recipients", many["recipients"].clone()),
        ("cadence", json!("monthly")),
        ("name", json!("")),
        ("subject", json!("CVE-1")),
    ] {
        let mut b = weekly.clone();
        b[field] = value;
        let r = h.post("/api/v1/report-schedules", &ivy, b).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}: {}",
            r.text()
        );
        c.check("createReportSchedule", &r);
    }
    let mut monthly = weekly.clone();
    monthly["cadence"] = json!("monthly");
    monthly["weekday"] = Value::Null;
    monthly["day_of_month"] = json!(29);
    let r = h.post("/api/v1/report-schedules", &ivy, monthly).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut internals = weekly.clone();
    internals["include_internals"] = json!(true);
    let r = h.post("/api/v1/report-schedules", &ivy, internals).await;
    assert_eq!(r.code(), "forbidden");

    let r = h.get("/api/v1/report-schedules", &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("listReportSchedules", &r);
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Daily", "Monday digest", "Board"]);
    let r = h
        .get("/api/v1/report-schedules?q=cadence:weekly", &vic)
        .await;
    c.check("listReportSchedules", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .get("/api/v1/report-schedules?limit=1&sort=-next_run_at", &vic)
        .await;
    assert_eq!(r.json["items"][0]["name"], "Board");
    assert!(r.json["next_cursor"].is_string());
}

#[test]
fn arbitrary_report_requests_never_fail_inside() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let w = rt.block_on(world(MemoryReportRenderer::default()));
    let h = &w.h;
    let ivy = h.token("ivy", &["intel"]);
    let mut runner = TestRunner::new(Config {
        cases: 128,
        failure_persistence: None,
        ..Config::default()
    });
    let kind = prop_oneof![
        Just("weekly_soc_digest".to_owned()),
        Just("monthly_management".to_owned()),
        Just("vulnerability".to_owned()),
        Just("actor".to_owned()),
        "\\PC{0,12}"
    ];
    let strategy = (
        kind,
        prop::option::of("\\PC{0,400}"),
        prop::option::of("\\PC{0,80}"),
        prop::option::of(any::<i64>()),
        any::<bool>(),
    );
    let result = runner.run(&strategy, |(kind, title, subject, from, internals)| {
        let mut body = json!({"kind": kind, "include_internals": internals});
        if let Some(t) = title {
            body["title"] = json!(format!("{t} {DECOY}"));
        }
        if let Some(s) = subject {
            body["subject"] = json!(s);
        }
        if let Some(f) = from {
            body["from"] = json!(f);
        }
        let r = rt.block_on(h.post("/api/v1/reports", &ivy, body));
        prop_assert!(r.status.as_u16() < 500, "{}: {}", r.status, r.text());
        if r.status == StatusCode::ACCEPTED {
            prop_assert!(!r.text().contains(DECOY), "{}", r.text());
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    assert_eq!(h.audit.verify_chain(), Ok(()));
}

#[tokio::test]
async fn request_examples_match_their_schemas() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let mut checked = 0;
    for id in ["createReport", "createReportSchedule"] {
        let (_, _, op) = c.find(id).unwrap_or_else(|| panic!("{id} missing"));
        let Some(content) = op["requestBody"]["content"].as_object() else {
            continue;
        };
        for media in content.values() {
            if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                let errs: Vec<String> = c
                    .validator(s)
                    .iter_errors(ex)
                    .map(|e| e.to_string())
                    .collect();
                assert!(errs.is_empty(), "{id}: example invalid: {errs:?}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 2, "{checked}");
}

// ---------------------------------------------------------------------------------------------
// The schedule runner

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

struct Running {
    h: Harness,
    renderer: Arc<MemoryReportRenderer>,
    notifier: Arc<MemoryReportNotifier>,
    webhooks: Arc<MemorySender>,
}

async fn running(renderer: MemoryReportRenderer) -> Running {
    let renderer = Arc::new(renderer);
    let notifier = Arc::new(MemoryReportNotifier::default());
    let webhooks = Arc::new(MemorySender::default());
    let (r, n, w) = (renderer.clone(), notifier.clone(), webhooks.clone());
    let inventory: Arc<dyn OpsecInventory> =
        Arc::new(StaticOpsecInventory(RwLock::new(OpsecSnapshot {
            networks: vec![DECOY.parse().unwrap()],
            strings: vec!["FS-PARIS-01".into()],
            internal_suffixes: Vec::new(),
        })));
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ReportRenderer>(r)
            .with_port::<dyn OpsecInventory>(inventory)
            .with_port::<dyn ReportNotifier>(n)
            .with_port::<dyn WebhookSender>(w)
    })
    .await;
    Running {
        h,
        renderer,
        notifier,
        webhooks,
    }
}

/// A daily schedule at 07:00 (the clock starts at midnight) sent to the SOC.
fn daily() -> Value {
    json!({"name": "Daily for FS-PARIS-01", "kind": "weekly_soc_digest", "cadence": "daily",
           "hour_utc": 7, "format": "markdown", "recipients": ["group:soc"]})
}

async fn schedule(h: &Harness, body: Value) -> (String, String) {
    let ivy = h.token("ivy", &["intel"]);
    let r = h.post("/api/v1/report-schedules", &ivy, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    (r.json["id"].as_str().unwrap().to_owned(), r.etag())
}

async fn reports_of(h: &Harness, schedule: &str) -> Vec<Value> {
    let vic = h.token("vic", &["viewer"]);
    let r = h
        .get(&format!("/api/v1/reports?q=schedule:{schedule}"), &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json["items"].as_array().unwrap().clone()
}

async fn next_run_of(h: &Harness, schedule: &str) -> String {
    let vic = h.token("vic", &["viewer"]);
    let r = h.get("/api/v1/report-schedules", &vic).await;
    r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == schedule)
        .unwrap()["next_run_at"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn runs(h: &Harness) -> Vec<(String, ReportRun, u64)> {
    h.app
        .port::<dyn Repository<ReportRun>>()
        .unwrap()
        .scan(100)
        .await
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.value, v.revision))
        .collect()
}

#[tokio::test]
async fn a_due_schedule_runs_once_and_its_recipients_are_told() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/webhooks",
            &ada,
            json!({"name": "chat", "url": "https://chat.example.test/hook",
                   "events": ["report.ready"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let (id, _) = schedule(h, daily()).await;
    let runner = ReportScheduler;

    let pass = runner.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced, pass.failed), (0, 0, 0));
    h.env.advance(7 * HOUR + Duration::from_secs(1));
    let pass = runner.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced, pass.failed), (1, 1, 0));

    let made = reports_of(h, &id).await;
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["status"]["state"], "ready");
    assert_eq!(made[0]["period"]["to"], "2026-01-01T07:00:00Z");
    assert_eq!(made[0]["period"]["from"], "2025-12-25T07:00:00Z");
    assert_eq!(made[0]["requested_by"], "user:ivy");
    // The operational-security filter applies to a scheduled report as to any other.
    assert!(!made[0]["title"].as_str().unwrap().contains("FS-PARIS-01"));
    assert_eq!(
        successes(h, "reports.schedule.run", "system:report-scheduler"),
        1
    );
    assert_eq!(next_run_of(h, &id).await, "2026-01-02T07:00:00Z");

    let sent = w.notifier.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].recipients, ["group:soc"]);
    assert_eq!(
        sent[0].report_id.to_string(),
        made[0]["id"].as_str().unwrap()
    );
    assert!(sent[0].output.is_some());
    assert!(!sent[0].title.as_deref().unwrap().contains("FS-PARIS-01"));
    {
        let queued = w.webhooks.queued.lock();
        assert_eq!(queued.len(), 1);
        let body: Value = serde_json::from_str(&queued[0].body).unwrap();
        assert_eq!(body["event"], "report.ready");
        assert_eq!(body["report_id"], made[0]["id"]);
    }
    assert!(runs(h).await.is_empty(), "a finished run leaves no record");

    let pass = runner.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced, pass.failed), (0, 0, 0));

    // Three days without a runner: one report, not three.
    h.env.advance(3 * DAY);
    let pass = runner.run_once(h.app.state()).await;
    assert_eq!(pass.generated, 1);
    assert_eq!(reports_of(h, &id).await.len(), 2);
    assert_eq!(next_run_of(h, &id).await, "2026-01-05T07:00:00Z");
}

#[tokio::test]
async fn two_runners_make_one_report() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let (id, _) = schedule(h, daily()).await;
    h.env.advance(8 * HOUR);
    let (a, b) = tokio::join!(
        ReportScheduler.run_once(h.app.state()),
        ReportScheduler.run_once(h.app.state())
    );
    assert_eq!(a.generated + b.generated, 1, "{a:?} {b:?}");
    assert_eq!(a.announced + b.announced, 1, "{a:?} {b:?}");
    assert_eq!(reports_of(h, &id).await.len(), 1);
    assert_eq!(w.notifier.sent().len(), 1);
}

#[tokio::test]
async fn a_run_left_by_a_dead_process_is_taken_over_when_its_lease_ends() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let (id, _) = schedule(h, daily()).await;
    h.env.advance(8 * HOUR);
    let due: rsh_core::Timestamp = serde_json::from_value(json!("2026-01-01T07:00:00Z")).unwrap();
    // What a process leaves that stopped right after claiming the run.
    let claimed = ReportRun {
        schedule_id: id.parse().unwrap(),
        due,
        report_id: ReportId::generate(h.env.as_ref()),
        lease_until: common::env_now(&h.env).checked_add(LEASE),
        attempts: 1,
        state: RunState::Claimed,
        recipients: vec!["group:soc".into()],
        operators_told: false,
        told: Vec::new(),
    };
    let repo = h.app.port::<dyn Repository<ReportRun>>().unwrap();
    let key = format!("{id}.{}", due.unix_millis());
    repo.insert(&key, claimed.clone()).await.unwrap();
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced, pass.failed), (0, 0, 0));

    h.env.advance(LEASE + Duration::from_secs(1));
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced), (1, 1));
    let made = reports_of(h, &id).await;
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["id"], claimed.report_id.to_string());

    // Stopped after recording the report and before moving the schedule on: the schedule moves,
    // and no second report is made.
    let schedules = h
        .app
        .port::<dyn Repository<rsh_api::modules::reports::model::ReportSchedule>>()
        .unwrap();
    let cur = schedules.get(&id).await.unwrap().unwrap();
    let mut back = cur.value.clone();
    back.next_run_at = due;
    schedules.update(&id, cur.revision, back).await.unwrap();
    repo.insert(
        &key,
        ReportRun {
            lease_until: None,
            ..claimed
        },
    )
    .await
    .unwrap();
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!(pass.failed, 0);
    assert_eq!(reports_of(h, &id).await.len(), 1);
    assert_eq!(next_run_of(h, &id).await, "2026-01-02T07:00:00Z");
    assert!(runs(h).await.is_empty());
}

#[tokio::test]
async fn a_report_is_announced_once_rendered_and_again_until_it_gets_through() {
    let w = running(MemoryReportRenderer::queued()).await;
    let h = &w.h;
    let (id, _) = schedule(h, daily()).await;
    h.env.advance(8 * HOUR);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced), (1, 0));
    assert!(
        w.notifier.sent().is_empty(),
        "nobody is told of a report still queued"
    );
    assert_eq!(next_run_of(h, &id).await, "2026-01-02T07:00:00Z");

    w.renderer.run_pending(common::env_now(&h.env));
    w.notifier.set_failing(true);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.announced, pass.failed), (0, 1));
    // Not before the pause.
    w.notifier.set_failing(false);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.announced, pass.failed), (0, 0));
    h.env.advance(LEASE + Duration::from_secs(1));
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.announced, pass.failed), (1, 0));
    assert_eq!(w.notifier.sent().len(), 1);

    // A receiver that never answers is given up on, and the run does not stay for ever.
    h.env.advance(DAY);
    w.notifier.set_failing(true);
    ReportScheduler.run_once(h.app.state()).await;
    w.renderer.run_pending(common::env_now(&h.env));
    for _ in 0..MAX_ATTEMPTS {
        h.env.advance(LEASE + Duration::from_secs(1));
        ReportScheduler.run_once(h.app.state()).await;
    }
    assert!(runs(h).await.is_empty());
    assert_eq!(reports_of(h, &id).await.len(), 2);
}

#[tokio::test]
async fn an_internal_report_names_nothing_in_its_notification() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let dee = h.token("dee", &["admin"]);
    let mut body = daily();
    body["include_internals"] = json!(true);
    let r = h.post("/api/v1/report-schedules", &dee, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.env.advance(8 * HOUR);
    ReportScheduler.run_once(h.app.state()).await;
    let sent = w.notifier.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].title, None);
    assert!(
        !serde_json::to_string(&sent[0])
            .unwrap()
            .contains("FS-PARIS")
    );
}

#[tokio::test]
async fn schedules_are_changed_and_deleted_with_permission_precondition_and_audit() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ann = h.token("ann", &["analyst"]);
    let (id, tag) = schedule(h, daily()).await;
    let path = format!("/api/v1/report-schedules/{id}");
    let mut paused = daily();
    paused["enabled"] = json!(false);
    let put = async |who: &str, tag: &str, body: Value| {
        h.call_with(
            Method::PUT,
            &path,
            Some(who),
            Some(body),
            &[("if-match", tag)],
        )
        .await
    };
    let delete = async |who: &str, tag: &str| {
        h.call_with(Method::DELETE, &path, Some(who), None, &[("if-match", tag)])
            .await
    };

    let r = put(&ann, &tag, paused.clone()).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    c.check("replaceReportSchedule", &r);
    let r = put(&ivy, "\"stale\"", paused.clone()).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("replaceReportSchedule", &r);
    // Internals need the same permission on a change as on creation.
    let mut internals = daily();
    internals["include_internals"] = json!(true);
    let r = put(&ivy, &tag, internals).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    h.audit.set_failing(true);
    let r = put(&ivy, &tag, paused.clone()).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    h.audit.set_failing(false);
    let r = put(&ivy, &tag, paused).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceReportSchedule", &r);
    assert_eq!(r.json["enabled"], false);
    assert_eq!(r.json["id"], id.as_str());
    assert_eq!(successes(h, "replaceReportSchedule", "user:ivy"), 1);
    let fresh = r.etag();

    // Paused: nothing runs.
    h.env.advance(3 * DAY);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!(pass.generated, 0);
    assert!(reports_of(h, &id).await.is_empty());
    // The tokens of before have expired.
    let ivy = h.token("ivy", &["intel"]);
    let ann = h.token("ann", &["analyst"]);

    let r = delete(&ann, &fresh).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    c.check("deleteReportSchedule", &r);
    let r = delete(&ivy, &tag).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    h.audit.set_failing(true);
    let r = delete(&ivy, &fresh).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    h.audit.set_failing(false);
    let r = delete(&ivy, &fresh).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    c.check("deleteReportSchedule", &r);
    let r = delete(&ivy, &fresh).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn recipients_need_a_way_to_tell_them() {
    let h = Harness::build(relaxed(), |b| {
        b.with_port::<dyn ScheduleRunner>(Arc::new(ReportScheduler))
            .with_stand_ins(StandInPolicy::Development)
    })
    .await;
    let ivy = h.token("ivy", &["intel"]);
    let r = h.post("/api/v1/report-schedules", &ivy, daily()).await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text());
    assert_eq!(r.json["capability"], "report_delivery");
    h.contract().check("createReportSchedule", &r);
    let mut alone = daily();
    alone["recipients"] = json!([]);
    let r = h.post("/api/v1/report-schedules", &ivy, alone).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

/// A [`MemorySender`] that refuses the deliveries of one subscription while told to.
#[derive(Default)]
struct RefusingSender {
    inner: MemorySender,
    refuse: parking_lot::Mutex<Option<String>>,
}

impl WebhookSender for RefusingSender {
    fn enqueue(
        &self,
        d: rsh_api::modules::detection::webhooks::Delivery,
    ) -> rsh_base::BoxFuture<'_, Result<(), String>> {
        let refused = self.refuse.lock().as_deref() == Some(d.webhook.to_string().as_str());
        Box::pin(async move {
            if refused {
                return Err("the queue is full".to_owned());
            }
            self.inner.enqueue(d).await
        })
    }
}

#[tokio::test]
async fn an_announcement_tried_again_leaves_out_who_already_has_it() {
    let renderer = Arc::new(MemoryReportRenderer::default());
    let notifier = Arc::new(MemoryReportNotifier::default());
    let webhooks = Arc::new(RefusingSender::default());
    let (r, n, w) = (renderer.clone(), notifier.clone(), webhooks.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ReportRenderer>(r)
            .with_port::<dyn ReportNotifier>(n)
            .with_port::<dyn WebhookSender>(w)
    })
    .await;
    let ada = h.token("ada", &["admin"]);
    let mut hooks = Vec::new();
    for name in ["told", "refused"] {
        let r = h
            .post(
                "/api/v1/webhooks",
                &ada,
                json!({"name": name, "url": format!("https://{name}.example.test/in"),
                       "events": ["report.ready"]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        hooks.push(r.json["id"].as_str().unwrap().to_owned());
    }
    schedule(&h, daily()).await;
    *webhooks.refuse.lock() = Some(hooks[1].clone());
    h.env.advance(8 * HOUR);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.generated, pass.announced, pass.failed), (1, 0, 1));
    *webhooks.refuse.lock() = None;
    h.env.advance(LEASE + Duration::from_secs(1));
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!((pass.announced, pass.failed), (1, 0));
    let queued = webhooks.inner.queued.lock();
    for hook in &hooks {
        let copies = queued
            .iter()
            .filter(|d| d.webhook.to_string() == *hook)
            .count();
        assert_eq!(copies, 1, "{hook}");
    }
    assert_eq!(notifier.sent().len(), 1, "the operators were told twice");
}

// ---------------------------------------------------------------------------------------------
// Internals: checked again at every run, and read by those who may ask for them

/// A daily schedule keeping internals, written by `who`.
async fn internal_schedule(h: &Harness, who: &str) -> String {
    let mut body = daily();
    body["include_internals"] = json!(true);
    let r = h.post("/api/v1/report-schedules", who, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    r.json["id"].as_str().unwrap().to_owned()
}

/// What `reader` lists of a schedule's reports, oldest first.
async fn listed(h: &Harness, reader: &str, schedule: &str) -> Vec<Value> {
    let r = h
        .get(
            &format!("/api/v1/reports?q=schedule:{schedule}&sort=requested_at"),
            reader,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json["items"].as_array().unwrap().clone()
}

/// The audit details of the runs so far.
fn run_details(h: &Harness) -> Vec<Value> {
    h.audit
        .records()
        .iter()
        .filter(|r| r.action == "reports.schedule.run")
        .filter_map(|r| r.detail.clone())
        .collect()
}

#[tokio::test]
async fn internals_are_kept_only_while_the_author_still_holds_the_permission() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let id = internal_schedule(h, &h.token("dee", &["admin"])).await;
    let next_day = async || {
        h.env.advance(DAY);
        let pass = ReportScheduler.run_once(h.app.state()).await;
        assert_eq!((pass.generated, pass.failed), (1, 0), "{pass:?}");
    };
    next_day().await;
    let admin = h.token("ada", &["admin"]);
    let made = listed(h, &admin, &id).await;
    assert_eq!(made[0]["include_internals"], true);
    assert!(made[0]["title"].as_str().unwrap().contains("FS-PARIS-01"));
    assert_eq!(run_details(h)[0]["readers"], "deception.manage");
    assert_eq!(run_details(h)[0]["internals_dropped"], Value::Null);
    let sent = w.notifier.sent();
    assert_eq!(sent[0].title, None);
    assert_eq!(sent[0].output, None, "the file is read through the API");

    // Who may not ask for internals neither reads nor lists them.
    let vic = h.token("vic", &["viewer"]);
    let report = made[0]["id"].as_str().unwrap().to_owned();
    let r = h.get(&format!("/api/v1/reports/{report}"), &vic).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    h.contract().check("getReport", &r);
    assert!(listed(h, &vic, &id).await.is_empty());
    let r = h.get("/api/v1/reports", &vic).await;
    assert_eq!(r.json["total"], 0, "{}", r.text());

    // The author loses the permission: the next run is scrubbed, and says so.
    h.env.advance(Duration::from_secs(2 * 3600));
    let _ = listed(h, &h.token("dee", &["intel"]), &id).await;
    next_day().await;
    let made = listed(h, &h.token("vic", &["viewer"]), &id).await;
    assert_eq!(made.len(), 1, "the scrubbed run is anybody's to read");
    assert_eq!(made[0]["include_internals"], false);
    assert!(!made[0]["title"].as_str().unwrap().contains("FS-PARIS-01"));
    let why = run_details(h)[1]["internals_dropped"].clone();
    assert!(why.as_str().unwrap().contains("no longer"), "{why}");
    assert_eq!(run_details(h)[1]["readers"], "data.read");

    // It comes back with the permission.
    let _ = listed(h, &h.token("dee", &["deception"]), &id).await;
    next_day().await;
    assert_eq!(run_details(h)[2]["internals_dropped"], Value::Null);

    // Nothing heard of the author for longer than the record stands.
    h.env.advance(31 * DAY);
    let pass = ReportScheduler.run_once(h.app.state()).await;
    assert_eq!(pass.generated, 1);
    let why = run_details(h)[3]["internals_dropped"].clone();
    assert!(why.as_str().unwrap().contains("recently"), "{why}");
}

#[tokio::test]
async fn an_api_keys_schedule_keeps_internals_while_the_key_does() {
    let w = running(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "reporting", "roles": ["admin"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let token = r.json["token"].as_str().unwrap().to_owned();
    let key = r.json["id"].as_str().unwrap().to_owned();
    let id = internal_schedule(h, &token).await;
    h.env.advance(8 * HOUR);
    ReportScheduler.run_once(h.app.state()).await;
    assert_eq!(run_details(h)[0]["internals_dropped"], Value::Null);

    let ada = h.token("ada", &["admin"]);
    let path = format!("/api/v1/admin/api-keys/{key}");
    let tag = h.get(&path, &ada).await.etag();
    let r = h
        .call_with(
            Method::DELETE,
            &path,
            Some(&ada),
            None,
            &[("if-match", &tag)],
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text());
    h.env.advance(DAY);
    ReportScheduler.run_once(h.app.state()).await;
    let why = run_details(h)[1]["internals_dropped"].clone();
    assert!(why.as_str().unwrap().contains("API key"), "{why}");
    let made = listed(h, &h.token("vic", &["viewer"]), &id).await;
    assert_eq!(made.len(), 1);
}

#[tokio::test]
async fn the_file_of_a_report_with_internals_is_downloaded_by_those_who_may_read_it() {
    let h = Harness::build(relaxed(), |b| b).await;
    let objects = h.app.port::<dyn rsh_core::ports::ObjectStore>().unwrap();
    let stored = objects
        .put(bytes::Bytes::from_static(b"a report, as a file"))
        .await
        .unwrap();
    common::built(&h, stored.sha256).await;
    let path = format!("/api/v1/objects/{}", stored.sha256.to_hex());
    let ann = h.token("ann", &["analyst"]);
    assert_eq!(h.get(&path, &ann).await.status, StatusCode::OK);
    let restricted = h
        .app
        .port::<dyn Repository<rsh_api::modules::reports::access::RestrictedObject>>()
        .unwrap();
    restricted
        .insert(
            &stored.sha256.to_hex(),
            rsh_api::modules::reports::access::RestrictedObject {
                report_id: ReportId::generate(h.env.as_ref()),
            },
        )
        .await
        .unwrap();
    let r = h.get(&path, &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    let dee = h.token("dee", &["deception"]);
    assert_eq!(h.get(&path, &dee).await.status, StatusCode::OK);
}

/// A file rendered before files that keep internals were recorded as such. The in-memory
/// renderer records nothing, so putting its output in the object store is that situation.
#[tokio::test]
async fn an_unrecorded_report_with_internals_is_still_restricted() {
    let w = world(MemoryReportRenderer::default()).await;
    let h = &w.h;
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let dee = h.token("dee", &["deception"]);
    let objects = h.app.port::<dyn rsh_core::ports::ObjectStore>().unwrap();
    let mut files = Vec::new();
    for internals in [false, true] {
        let r = h
            .post(
                "/api/v1/reports",
                &ada,
                json!({"kind": "weekly_soc_digest", "format": "markdown",
                       "title": format!("digest of {DECOY}"), "include_internals": internals}),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
        let bytes = w.renderer.output(r.json["job"].as_str().unwrap()).unwrap();
        let stored = objects.put(bytes.into()).await.unwrap();
        common::built(h, stored.sha256).await;
        files.push(format!("/api/v1/objects/{}", stored.sha256.to_hex()));
    }
    let [scrubbed, with_internals] = [&files[0], &files[1]];
    let r = h.get(scrubbed, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get(with_internals, &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
    let r = h.get(with_internals, &dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // It is now recorded like a new one.
    let sha = with_internals.rsplit('/').next().unwrap();
    let records = h
        .app
        .port::<dyn Repository<rsh_api::modules::reports::access::RestrictedObject>>()
        .unwrap();
    assert!(records.get(sha).await.unwrap().is_some());
}
