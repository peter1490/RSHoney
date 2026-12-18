//! The reports module through the application: reports rendered as queued jobs, schedules,
//! and the operational-security filter on what a report carries.

use super::common;

use std::sync::Arc;

use common::{Harness, relaxed};
use http::StatusCode;
use parking_lot::RwLock;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::audit::AuditOutcome;
use rsh_api::ids::ReportId;
use rsh_api::modules::reports::render::{MemoryReportRenderer, ReportRenderer};
use rsh_api::modules::sharing::opsec::{OpsecInventory, OpsecSnapshot, StaticOpsecInventory};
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
