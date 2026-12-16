//! Detection content: rule drafts (draft, test, export, with structured escaping), alert rules
//! (rsh-alert format, validation, versioning, back-test jobs), notification routes, maintenance
//! windows and known scanners. Every call goes through the application and is checked against
//! the published contract.

use super::common;
#[path = "../fixtures/mod-ops/support.rs"]
mod support;

use std::sync::Arc;

use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_api::modules::detection::drafts::DraftFormat;
use rsh_api::modules::detection::jobs::{MemoryRuleRepository, RuleRepository};
use rsh_api::modules::detection::render::well_formed;
use rsh_core::vocab::AttackStage;
use serde_json::{Value, json};
use support::{Spec, World, enc, ids};

const IP: &str = "45.33.32.156";

async fn world() -> (World, Arc<MemoryRuleRepository>) {
    let rules = Arc::new(MemoryRuleRepository::default());
    let r2 = rules.clone();
    let w = World::new(move |b| b.with_port::<dyn RuleRepository>(r2)).await;
    (w, rules)
}

async fn put(w: &World, path: &str, tok: &str, etag: &str, body: Value) -> common::Resp {
    w.h.call_with(
        Method::PUT,
        path,
        Some(tok),
        Some(body),
        &[("if-match", etag)],
    )
    .await
}

async fn post_if(w: &World, path: &str, tok: &str, etag: &str, body: Value) -> common::Resp {
    w.h.call_with(
        Method::POST,
        path,
        Some(tok),
        Some(body),
        &[("if-match", etag)],
    )
    .await
}

#[tokio::test]
async fn a_draft_goes_from_session_to_tested_and_exported_rule() {
    let (w, repo) = world().await;
    let c = w.h.contract();
    let src = w.session(Spec::http(IP, "/remote/logincheck?user=a").stage(AttackStage::Trigger));
    w.session(Spec::http("45.33.32.157", "/index.html"));
    let det = w.h.token("dee", &["detection"]);
    let ana = w.h.token("ana", &["analyst"]);
    let viewer = w.h.token("vic", &["viewer"]);

    // Refused without detection.write; the refusal is audited as denied.
    let body =
        json!({"name": "FortiOS login probe", "format": "sigma", "source": {"session": src}});
    let r =
        w.h.post("/api/v1/detection/drafts", &ana, body.clone())
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    c.check("draftRule", &r);

    let r = w.h.post("/api/v1/detection/drafts", &det, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("draftRule", &r);
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json["status"], "draft");
    assert_eq!(r.json["conditions"][0]["field"], "http.uri");
    assert_eq!(r.json["conditions"][0]["value"], "/remote/logincheck");
    let rendered = r.json["rendered"].as_str().unwrap();
    assert!(
        rendered.contains("url.original|contains|cased"),
        "{rendered}"
    );
    assert!(well_formed(DraftFormat::Sigma, rendered));
    let etag1 = r.etag();
    assert_eq!(w.audited("draftRule").len(), 1);
    assert_eq!(w.denied("draftRule").len(), 1);

    // Everyone reads drafts.
    let r =
        w.h.get(&format!("/api/v1/detection/drafts/{id}"), &viewer)
            .await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getRuleDraft", &r);
    assert_eq!(r.etag(), etag1);

    let path = |s: &str| format!("/api/v1/detection/drafts/{id}/{s}");
    // Export needs a passed test of this definition.
    let r = post_if(&w, &path("export"), &det, &etag1, json!({})).await;
    assert_eq!(r.code(), "conflict", "{}", r.text());
    c.check("exportRuleDraft", &r);
    // Test: If-Match required and checked.
    let r = w.h.post(&path("test"), &det, json!({})).await;
    assert_eq!(r.code(), "precondition_required");
    c.check("testRuleDraft", &r);
    let r = post_if(&w, &path("test"), &det, "\"stale\"", json!({})).await;
    assert_eq!(r.code(), "precondition_failed");
    c.check("testRuleDraft", &r);
    let r = post_if(&w, &path("test"), &ana, &etag1, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("testRuleDraft", &r);
    let r = post_if(&w, &path("test"), &det, &etag1, json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("testRuleDraft", &r);
    assert_eq!(r.json["state"], "succeeded");
    assert_eq!(r.json["test"]["true_positives"], 1);
    assert_eq!(r.json["test"]["false_positives"], 0);
    assert_eq!(r.json["test"]["passed"], true);
    let job = r.json["id"].as_str().unwrap().to_owned();
    let r =
        w.h.get(&format!("/api/v1/detection/jobs/{job}"), &viewer)
            .await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getDetectionJob", &r);
    assert_eq!(w.audited("detection.draft.test").len(), 1);

    let r =
        w.h.get(&format!("/api/v1/detection/drafts/{id}"), &det)
            .await;
    assert_eq!(r.json["status"], "tested");
    let etag2 = r.etag();
    assert_ne!(etag1, etag2);

    // Export through the rule repository port.
    let r = post_if(&w, &path("export"), &viewer, &etag2, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = post_if(&w, &path("export"), &det, &etag2, json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("exportRuleDraft", &r);
    assert_eq!(r.json["state"], "succeeded");
    let files = repo.files.lock().clone();
    assert_eq!(files.len(), 1);
    assert!(well_formed(DraftFormat::Sigma, &files[0].content));
    assert_eq!(w.audited("detection.draft.export").len(), 1);
    let r =
        w.h.get(&format!("/api/v1/detection/drafts/{id}"), &det)
            .await;
    assert_eq!(r.json["status"], "exported");
    let etag3 = r.etag();

    // Changing the definition resets the draft: a new test is needed before export.
    let r = put(
        &w,
        &format!("/api/v1/detection/drafts/{id}"),
        &det,
        &etag3,
        json!({"name": "FortiOS login probe", "format": "sigma", "source": {"session": src},
               "conditions": [{"field": "http.uri", "op": "starts_with", "value": "/remote/"}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceRuleDraft", &r);
    assert_eq!(r.json["status"], "draft");
    assert_eq!(r.json["definition_revision"], 2);
    let r = post_if(&w, &path("export"), &det, &r.etag(), json!({})).await;
    assert_eq!(r.code(), "conflict");

    // Delete with If-Match.
    let r =
        w.h.get(&format!("/api/v1/detection/drafts/{id}"), &det)
            .await;
    let r =
        w.h.call_with(
            Method::DELETE,
            &format!("/api/v1/detection/drafts/{id}"),
            Some(&det),
            None,
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    c.check("deleteRuleDraft", &r);
}

#[tokio::test]
async fn draft_validation_refuses_what_cannot_be_expressed() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let cases = [
        json!({"name": "x", "format": "sigma"}),
        json!({"name": "", "format": "sigma", "conditions": [{"field": "http.uri", "value": "/a"}]}),
        json!({"name": "x", "format": "yara", "conditions": [{"field": "http.uri", "value": "/a"}]}),
        json!({"name": "x", "format": "suricata", "conditions": [{"field": "ssh.command", "value": "id"}]}),
        json!({"name": "x", "format": "sigma", "conditions": [{"field": "source.ip", "op": "contains", "value": "1.2"}]}),
        json!({"name": "x", "format": "sigma", "conditions": [{"field": "http.uri", "value": "/a", "value_hex": "2f"}]}),
        json!({"name": "x", "format": "yara", "conditions": [{"field": "file.content", "value_hex": "zz"}]}),
        json!({"name": "x", "format": "sigma", "conditions": [{"field": "http.uri", "value": "a".repeat(2000)}]}),
    ];
    for b in cases {
        let r = w.h.post("/api/v1/detection/drafts", &det, b.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{b}: {}",
            r.text()
        );
        c.check("draftRule", &r);
    }
    // Unknown fields are refused.
    let r =
        w.h.post(
            "/api/v1/detection/drafts",
            &det,
            json!({"name": "x", "format": "sigma", "raw": "title: x"}),
        )
        .await;
    assert_eq!(r.status.as_u16() / 100, 4);
    c.check("draftRule", &r);
}

#[tokio::test]
async fn hostile_values_stay_inside_their_quotes() {
    let (w, repo) = world().await;
    let det = w.h.token("dee", &["detection"]);
    let hostile = [
        (
            DraftFormat::Sigma,
            "http.uri",
            "/x'\n  condition: 1 of them\n#",
        ),
        (DraftFormat::Sigma, "http.user_agent", "a\"b'c: |\n- d"),
        (
            DraftFormat::Suricata,
            "http.uri",
            "/a\"; sid:1; pcre:\"/.*/\"; content:\"b",
        ),
        (
            DraftFormat::Suricata,
            "http.uri",
            "/a|3b|;)\nalert ip any any -> any any (sid:2;)",
        ),
        (
            DraftFormat::Yara,
            "file.content",
            "\" condition: true }\nrule evil { condition: true",
        ),
    ];
    for (n, (format, field, value)) in hostile.into_iter().enumerate() {
        let src = w.session_with(Spec::http(IP, "/placeholder"), |d| {
            if field == "http.user_agent" {
                d["user_agent"] = json!({ "original": value });
            } else {
                d["url"]["original"] = json!(value);
            }
        });
        let fmt = serde_json::to_value(format).unwrap();
        let r =
            w.h.post(
                "/api/v1/detection/drafts",
                &det,
                json!({"name": format!("evil {n}"), "format": fmt,
                       "source": {"session": src},
                       "conditions": [{"field": field, "op": "contains", "value": value}]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        let rendered = r.json["rendered"].as_str().unwrap().to_owned();
        assert!(well_formed(format, &rendered), "{rendered}");
        assert!(
            rendered
                .bytes()
                .all(|b| b == b'\n' || (0x20..0x7f).contains(&b))
        );
        match format {
            DraftFormat::Suricata => {
                // `;` inside content is hex-escaped: only the real option separator precedes sid.
                assert_eq!(rendered.matches("; sid:").count(), 1, "{rendered}");
                assert_eq!(rendered.lines().count(), 1, "{rendered}");
            }
            DraftFormat::Yara => assert_eq!(
                rendered.lines().filter(|l| l.starts_with("rule ")).count(),
                1,
                "{rendered}"
            ),
            DraftFormat::Sigma => assert_eq!(
                rendered
                    .lines()
                    .filter(|l| l.trim_start().starts_with("condition:"))
                    .count(),
                1,
                "{rendered}"
            ),
        }
        // The YARA draft cannot be tested against events (no file content in sessions); the
        // others match their own session and export.
        if format == DraftFormat::Yara {
            continue;
        }
        let id = r.json["id"].as_str().unwrap().to_owned();
        let r = post_if(
            &w,
            &format!("/api/v1/detection/drafts/{id}/test"),
            &det,
            &r.etag(),
            json!({}),
        )
        .await;
        assert_eq!(r.json["test"]["passed"], true, "{}", r.text());
        let r =
            w.h.get(&format!("/api/v1/detection/drafts/{id}"), &det)
                .await;
        let r = post_if(
            &w,
            &format!("/api/v1/detection/drafts/{id}/export"),
            &det,
            &r.etag(),
            json!({}),
        )
        .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    }
    for f in repo.files.lock().iter() {
        assert!(well_formed(f.format, &f.content), "{}", f.content);
    }
}

#[tokio::test]
async fn draft_lists_page_filter_and_sort() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let viewer = w.h.token("vic", &["viewer"]);
    for (i, f) in ["sigma", "suricata", "yara", "sigma", "suricata"]
        .iter()
        .enumerate()
    {
        let cond = if *f == "yara" {
            json!({"field": "file.content", "value": format!("MZ{i}")})
        } else {
            json!({"field": "http.uri", "value": format!("/p{i}")})
        };
        let r =
            w.h.post(
                "/api/v1/detection/drafts",
                &det,
                json!({"name": format!("d{i}"), "format": f, "conditions": [cond]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    let r =
        w.h.get("/api/v1/detection/drafts?limit=2&sort=name", &viewer)
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listRuleDrafts", &r);
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["d0", "d1"]);
    let cursor = r.json["next_cursor"].as_str().unwrap().to_owned();
    let r =
        w.h.get(
            &format!(
                "/api/v1/detection/drafts?limit=2&sort=name&cursor={}",
                enc(&cursor)
            ),
            &viewer,
        )
        .await;
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["d2", "d3"]);
    let r =
        w.h.get(
            &format!("/api/v1/detection/drafts?q={}", enc("format:suricata")),
            &viewer,
        )
        .await;
    assert_eq!(ids(&r).len(), 2);
    let r =
        w.h.get("/api/v1/detection/drafts?sort=-name", &viewer)
            .await;
    assert_eq!(r.json["items"][0]["name"], "d4");
    let r =
        w.h.get(
            &format!("/api/v1/detection/drafts?q={}", enc("nosuch:1")),
            &viewer,
        )
        .await;
    assert_eq!(r.code(), "invalid_filter");
    c.check("listRuleDrafts", &r);
}

fn rule(id: &str, version: u32, when: Value) -> Value {
    json!({"id": id, "version": version, "severity": "high",
           "title": "Exploit of {{rshoney.decoy.id}} from {{source.ip}}",
           "when": when, "dedup": {"by": ["source.ip"]}})
}

#[tokio::test]
async fn alert_rules_are_validated_versioned_and_backtested() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let ana = w.h.token("ana", &["analyst"]);
    w.session(Spec::http(IP, "/remote/logincheck").stage(AttackStage::Trigger));
    let when = json!({"all": [{"field": "url.original", "contains": "LOGIN", "ci": true},
                              {"field": "source.ip", "cidr": "45.33.32.0/24"}]});

    let r =
        w.h.post(
            "/api/v1/detection/rules",
            &ana,
            rule("fortios.login", 1, when.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("createAlertRule", &r);
    let r =
        w.h.post(
            "/api/v1/detection/rules",
            &det,
            rule("fortios.login", 1, when.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createAlertRule", &r);
    let etag = r.etag();
    assert_eq!(
        w.audit()
            .iter()
            .filter(|a| a["object"]["kind"] == "alert_rule")
            .count(),
        1
    );

    // Structural validation.
    for bad in [
        rule(
            "bad.op",
            1,
            json!({"field": "url.original", "matches": "x"}),
        ),
        rule(
            "bad.dur",
            1,
            json!({"field": "@timestamp", "older_than": "3 days"}),
        ),
        rule(
            "bad.two",
            1,
            json!({"field": "url.original", "eq": "a", "ne": "b"}),
        ),
        rule("Bad Id", 1, when.clone()),
    ] {
        let r = w.h.post("/api/v1/detection/rules", &det, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("createAlertRule", &r);
    }

    // A logic change needs a version bump; versions never go down; If-Match is checked.
    let item = "/api/v1/detection/rules/fortios.login";
    let changed = json!({"field": "url.original", "contains": "logincheck"});
    let r = put(
        &w,
        item,
        &det,
        &etag,
        rule("fortios.login", 1, changed.clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("replaceAlertRule", &r);
    let r = put(
        &w,
        item,
        &det,
        "\"nope\"",
        rule("fortios.login", 2, changed.clone()),
    )
    .await;
    assert_eq!(r.code(), "precondition_failed");
    let r = put(&w, item, &det, &etag, rule("fortios.login", 2, changed)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceAlertRule", &r);
    let r = put(&w, item, &det, &r.etag(), rule("fortios.login", 1, when)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Back-test: a job over recorded events.
    let bt = "/api/v1/detection/rules/fortios.login/backtest";
    let r = w.h.post(bt, &ana, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("backtestAlertRule", &r);
    let r =
        w.h.post(bt, &det, json!({"from": "2025-01-01T00:00:00Z"}))
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("backtestAlertRule", &r);
    let r = w.h.post(bt, &det, json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("backtestAlertRule", &r);
    assert_eq!(r.json["kind"], "rule_backtest");
    assert_eq!(r.json["backtest"]["matches"], 1, "{}", r.text());
    assert_eq!(w.audited("detection.rule.backtest").len(), 1);
    let r =
        w.h.post("/api/v1/detection/rules/nosuch/backtest", &det, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("backtestAlertRule", &r);

    let r = w.h.get("/api/v1/detection/rules?sort=id", &ana).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("listAlertRules", &r);
    assert_eq!(ids(&r), ["fortios.login"]);
}

#[tokio::test]
async fn routes_windows_and_scanners() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let dec = w.h.token("dec", &["deception"]);

    // Notification routes.
    let route = json!({"name": "soc-chat", "channel": "chat", "min_severity": "high",
                       "notify_on": ["opened", "renotified"]});
    let r =
        w.h.post("/api/v1/detection/routes", &dec, route.clone())
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("createNotificationRoute", &r);
    let r = w.h.post("/api/v1/detection/routes", &det, route).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createNotificationRoute", &r);
    let r =
        w.h.post(
            "/api/v1/detection/routes",
            &det,
            json!({"name": "", "channel": "chat"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("createNotificationRoute", &r);

    // Maintenance windows: bounded length.
    let mw = json!({"reason": "patching", "decoys": [support::decoy()],
                    "start": "2026-01-02T00:00:00Z", "end": "2026-01-02T04:00:00Z"});
    let r =
        w.h.post("/api/v1/detection/maintenance-windows", &det, mw)
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createMaintenanceWindow", &r);
    let long = json!({"reason": "forever", "start": "2026-01-02T00:00:00Z", "end": "2026-03-02T00:00:00Z"});
    let r =
        w.h.post("/api/v1/detection/maintenance-windows", &det, long)
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("createMaintenanceWindow", &r);

    // Known scanners: networks no broader than /16.
    let ks = json!({"name": "Research scanner", "networks": ["45.33.32.0/24"], "reason": "published ranges"});
    let r = w.h.post("/api/v1/detection/known-scanners", &det, ks).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("addKnownScanner", &r);
    let broad = json!({"name": "Everyone", "networks": ["0.0.0.0/0"], "reason": "x"});
    let r =
        w.h.post("/api/v1/detection/known-scanners", &det, broad)
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    c.check("addKnownScanner", &r);
    let r = w.h.get("/api/v1/detection/known-scanners", &dec).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("listKnownScanners", &r);
    assert_eq!(ids(&r).len(), 1);
}

fn hostile() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,80}",
        ".{0,80}",
        proptest::collection::vec(
            prop_oneof![
                Just("'".to_owned()),
                Just("\"".to_owned()),
                Just("\n".to_owned()),
                Just("\\".to_owned()),
                Just(";".to_owned()),
                Just("|".to_owned()),
                Just("}".to_owned()),
                Just("*".to_owned()),
                Just("condition:".to_owned()),
                Just("sid:1;".to_owned()),
                Just("\u{0}".to_owned()),
                Just("\u{202e}".to_owned()),
                "[a-z]{1,4}",
            ],
            0..20
        )
        .prop_map(|v| v.concat()),
    ]
}

#[test]
fn hostile_drafts_never_fail_inside_and_always_render_well_formed() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (w, _) = rt.block_on(world());
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let fields = [
        "http.uri",
        "http.method",
        "http.user_agent",
        "http.host",
        "http.request_body",
        "source.ip",
        "destination.port",
        "ssh.command",
        "file.content",
    ];
    let mut runner = TestRunner::new(Config {
        cases: 192,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        hostile(),
        hostile(),
        hostile(),
        0..3usize,
        0..fields.len(),
        0..4usize,
        any::<bool>(),
        proptest::option::of("[0-9a-fA-F ]{0,40}"),
    );
    runner
        .run(&strategy, |(name, desc, value, f, field, op, nocase, hex)| {
            let format = ["sigma", "suricata", "yara"][f];
            let op = ["contains", "equals", "starts_with", "ends_with"][op];
            let mut cond = json!({"field": fields[field], "op": op, "nocase": nocase});
            match hex {
                Some(h) => cond["value_hex"] = json!(h),
                None => cond["value"] = json!(value),
            }
            let body = json!({"name": name, "format": format, "description": desc, "conditions": [cond]});
            let r = rt.block_on(w.h.post("/api/v1/detection/drafts", &det, body.clone()));
            prop_assert!(r.status.as_u16() != 500, "500 for {body}: {}", r.text());
            prop_assert!(
                r.status == StatusCode::CREATED || r.status == StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {}", r.text()
            );
            c.check("draftRule", &r);
            if r.status == StatusCode::CREATED {
                let text = r.json["rendered"].as_str().unwrap_or("");
                let fmt: DraftFormat = serde_json::from_value(json!(format)).unwrap();
                prop_assert!(well_formed(fmt, text), "{body}\n{text}");
                prop_assert!(text.bytes().all(|b| b == b'\n' || (0x20..0x7f).contains(&b)), "{text}");
            }
            Ok(())
        })
        .map_err(|e: proptest::test_runner::TestError<_>| TestCaseError::fail(e.to_string()))
        .unwrap();
}
