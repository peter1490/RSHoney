//! Detection content: rule drafts (draft, test, export, with structured escaping), alert rules
//! (rsh-alert format, validation, versioning, back-test jobs), notification routes, maintenance
//! windows and known scanners. Every call goes through the application and is checked against
//! the published contract.

use super::common;
#[path = "../fixtures/mod-ops/support.rs"]
mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use std::net::SocketAddr;
use std::time::Duration;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use rsh_api::modules::detection::backtest::{
    BacktestScheduler, BacktestSource, EventStoreSource, LEASE, MAX_ATTEMPTS, Pass,
    QueuedRuleTester, Scan,
};
use rsh_api::modules::detection::drafts::DraftFormat;
use rsh_api::modules::detection::export::DirectoryRuleRepository;
use rsh_api::modules::detection::jobs::{
    MemoryRuleRepository, MemoryRuleTester, RuleRepository, RuleTester,
};
use rsh_api::modules::detection::live::{
    LiveAlertConfig, LoadedAlertConfig, MemoryLiveAlertConfig,
};
use rsh_api::modules::detection::render::well_formed;
use rsh_api::modules::detection::rules::AlertRule;
use rsh_api::modules::sessions::model::{MemorySessionStore, record_from_events};
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_base::{ConnInfo, TestEnv};
use rsh_core::event::{Dataset, Url};
use rsh_core::vocab::AttackStage;
use rsh_core::{Event, SessionId, Timestamp, TransactionId};
use rsh_store::config::QueryLimits;
use rsh_store::events::MemoryEventStore;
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

/// A disabled route silences its destination: the answer to a write that leaves no alert
/// destination enabled says so.
#[tokio::test]
async fn disabling_the_last_alert_destination_is_said() {
    let channels = |names: &[(&str, &str)]| {
        Some(LoadedAlertConfig {
            loaded_at: Timestamp::from_unix_seconds(common::START as i64).unwrap(),
            rules: BTreeMap::new(),
            channels: names
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            refused: None,
            lists_refused: None,
        })
    };
    let live = Arc::new(MemoryLiveAlertConfig::default());
    live.report(channels(&[("soc-chat", "chat"), ("siem", "intake")]));
    let port = live.clone();
    let w = World::new(move |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let create = async |name: &str, channel: &str, enabled: bool| {
        let route = json!({"name": name, "channel": channel, "min_severity": "low",
                           "enabled": enabled});
        let r = w.h.post("/api/v1/detection/routes", &det, route).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        c.check("createNotificationRoute", &r);
        r
    };
    // The chat destination has no route: it still gets alerts.
    let siem = create("siem", "siem", false).await;
    assert!(siem.json.get("warning").is_none(), "{}", siem.text());
    let chat = create("soc-chat", "chat", true).await;
    assert!(chat.json.get("warning").is_none(), "{}", chat.text());
    // Disabling it leaves none.
    let mut off = chat.json["spec"].clone();
    off["enabled"] = json!(false);
    let path = format!("/api/v1/detection/routes/{}", off["id"].as_str().unwrap());
    let r = put(&w, &path, &det, &chat.etag(), off).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replaceNotificationRoute", &r);
    let warning = r.json["warning"].as_str().unwrap_or_default().to_owned();
    assert!(
        warning.starts_with("no destination receives alerts"),
        "{}",
        r.text()
    );
    // A read says it too, for as long as it is true.
    let r = w.h.get(&path, &det).await;
    assert_eq!(
        r.json["warning"].as_str(),
        Some(warning.as_str()),
        "{}",
        r.text()
    );
    c.check("getNotificationRoute", &r);
    let r = w.h.get("/api/v1/detection/routes", &det).await;
    c.check("listNotificationRoutes", &r);
    let rows = r.json["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{}", r.text());
    assert!(
        rows.iter().all(|i| i["warning"] == warning.as_str()),
        "{}",
        r.text()
    );
    // A creation says it too, and nothing is said when the destinations are not known.
    live.report(channels(&[
        ("siem", "intake"),
        ("soc-chat", "chat"),
        ("pager", "paging"),
    ]));
    let pager = create("pager", "paging", false).await;
    assert!(pager.json["warning"].is_string(), "{}", pager.text());
    live.report(None);
    let later = create("later", "webhook", false).await;
    assert!(later.json.get("warning").is_none(), "{}", later.text());
}

/// The engines take the console's records as a set: one they cannot take holds back every
/// change. Whoever writes or reads one of them sees why.
#[tokio::test]
async fn a_refused_configuration_is_said_where_it_is_written() {
    const WHY: &str = "rule old.rule: unknown field `colour`";
    let loaded = |refused: Option<&str>| {
        Some(LoadedAlertConfig {
            loaded_at: Timestamp::from_unix_seconds(common::START as i64).unwrap(),
            rules: BTreeMap::new(),
            channels: [("siem".to_owned(), "intake".to_owned())].into(),
            refused: refused.map(str::to_owned),
            lists_refused: None,
        })
    };
    let live = Arc::new(MemoryLiveAlertConfig::default());
    live.report(loaded(Some(WHY)));
    let port = live.clone();
    let w = World::new(move |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let when = json!({"field": "url.original", "contains": "login"});
    let tomorrow = "2026-01-02T00:00:00Z";
    let writes = [
        (
            "/api/v1/detection/rules",
            "createAlertRule",
            "getAlertRule",
            "listAlertRules",
            rule("new.rule", 1, when),
        ),
        (
            "/api/v1/suppressions",
            "createSuppression",
            "getSuppression",
            "listSuppressions",
            json!({"name": "quiet", "kind": "mute", "reason": "noise", "expires_at": tomorrow,
                   "filter": "rule:new.rule"}),
        ),
        (
            "/api/v1/detection/routes",
            "createNotificationRoute",
            "getNotificationRoute",
            "listNotificationRoutes",
            json!({"name": "siem", "channel": "siem", "min_severity": "low"}),
        ),
        (
            "/api/v1/detection/maintenance-windows",
            "createMaintenanceWindow",
            "getMaintenanceWindow",
            "listMaintenanceWindows",
            json!({"reason": "patching", "decoys": ["web-1"], "start": "2026-01-01T06:00:00Z",
                   "end": tomorrow}),
        ),
        (
            "/api/v1/detection/known-scanners",
            "addKnownScanner",
            "getKnownScanner",
            "listKnownScanners",
            json!({"name": "survey", "networks": ["198.51.100.0/24"], "reason": "research"}),
        ),
    ];
    let mut written = Vec::new();
    for (path, create, get, list, body) in writes {
        live.report(loaded(Some(WHY)));
        let r = w.h.post(path, &det, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
        c.check(create, &r);
        assert_eq!(r.json["refused"], WHY, "{path}: {}", r.text());
        let id = r.json["id"].as_str().unwrap().to_owned();
        let one = format!("{path}/{id}");
        let r = w.h.get(&one, &det).await;
        assert_eq!(r.json["refused"], WHY, "{path}: {}", r.text());
        c.check(get, &r);
        let r = w.h.get(path, &det).await;
        assert_eq!(r.json["items"][0]["refused"], WHY, "{path}: {}", r.text());
        c.check(list, &r);
        written.push((one, get));
    }
    // Taken again: nothing is said.
    live.report(loaded(None));
    for (one, get) in written {
        let r = w.h.get(&one, &det).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        assert!(r.json.get("refused").is_none(), "{}", r.text());
        c.check(get, &r);
    }
}

#[tokio::test]
async fn routes_windows_and_scanners() {
    // The engine delivers alerts to a chat and a mail-like intake destination.
    let live = Arc::new(MemoryLiveAlertConfig::default());
    live.report(Some(LoadedAlertConfig {
        loaded_at: Timestamp::from_unix_seconds(common::START as i64).unwrap(),
        rules: BTreeMap::new(),
        channels: [("soc-chat", "chat"), ("siem", "intake")]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .into(),
        refused: None,
        lists_refused: None,
    }));
    let port = live.clone();
    let w = World::new(move |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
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
    // A route nothing could deliver is refused: no such destination, one of another kind,
    // e-mail, an integration of its own, a name already routed.
    for (body, field) in [
        (json!({"name": "pager", "channel": "paging"}), "name"),
        (json!({"name": "siem", "channel": "chat"}), "channel"),
        (json!({"name": "siem", "channel": "email"}), "channel"),
        (
            json!({"name": "siem", "channel": "siem",
                   "integration": "int_01890a5d-ac96-774b-bcce-b302099a8057"}),
            "integration",
        ),
        (json!({"name": "soc-chat", "channel": "chat"}), "name"),
    ] {
        let mut body = body;
        body["min_severity"] = json!("low");
        let r = w.h.post("/api/v1/detection/routes", &det, body).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
        assert!(r.text().contains(field), "{field}: {}", r.text());
        c.check("createNotificationRoute", &r);
    }
    // A SIEM route goes through an intake; a disabled one sends nothing and may wait for its
    // destination, but cannot be enabled before it exists.
    let body = json!({"name": "siem", "channel": "siem", "min_severity": "low"});
    let r = w.h.post("/api/v1/detection/routes", &det, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let mut later = json!({"name": "later", "channel": "paging", "min_severity": "low",
                           "enabled": false});
    let r =
        w.h.post("/api/v1/detection/routes", &det, later.clone())
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["spec"]["id"].as_str().unwrap().to_owned();
    later["id"] = json!(id);
    later["enabled"] = json!(true);
    let path = format!("/api/v1/detection/routes/{id}");
    let r = put(&w, &path, &det, &r.etag(), later).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("replaceNotificationRoute", &r);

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

/// An application whose back-tests are queued and read an events store, as a deployment's do.
async fn queued_world() -> (World, Arc<MemoryEventStore>) {
    let events = Arc::new(MemoryEventStore::new(
        Arc::new(TestEnv::new(common::START, 3)),
        QueryLimits::default(),
        10_000,
    ));
    let source = events.clone();
    let w = World::new(move |b| {
        b.with_port::<dyn RuleTester>(Arc::new(QueuedRuleTester::new(MemoryRuleTester::new(
            Arc::new(MemorySessionStore::default()),
        ))))
        .with_port::<dyn BacktestSource>(Arc::new(EventStoreSource::new(source)))
    })
    .await;
    (w, events)
}

/// Stores one HTTP event per `(seconds before now, address, path)` under `session`.
async fn record(events: &MemoryEventStore, session: SessionId, hits: &[(u64, &str, &str)]) {
    let ids = TestEnv::new(common::START, 100 + hits.len() as u64 + hits[0].0);
    let rows = hits
        .iter()
        .map(|(ago, ip, path)| {
            let at = Timestamp::from_unix_seconds((common::START - ago) as i64).unwrap();
            let mut e = Event::new(at, Dataset::Http);
            let mut conn = ConnInfo::for_test();
            conn.peer = SocketAddr::new(ip.parse().unwrap(), 50_000);
            conn.session_id = session.to_string();
            e.set_conn(&conn);
            e.url = Some(Url {
                original: Some((*path).to_owned()),
                ..Default::default()
            });
            (TransactionId::generate(&ids), e)
        })
        .collect();
    let rec = record_from_events(session, rows).unwrap();
    common::insert_events(events, &rec).await;
}

async fn three_logins_and_noise(events: &MemoryEventStore) -> [SessionId; 3] {
    let ids = TestEnv::new(common::START, 9);
    let sessions = [(); 3].map(|()| SessionId::generate(&ids));
    let [one, two, other] = sessions;
    // Three logins from one address within ten minutes, over two sessions.
    record(events, one, &[(600, IP, "/login"), (590, IP, "/login")]).await;
    record(events, two, &[(300, IP, "/login")]).await;
    // Two from another address, far apart, and a request that is not a login.
    record(
        events,
        other,
        &[
            (7_200, "45.33.32.9", "/login"),
            (3_600, "45.33.32.9", "/login"),
            (60, "45.33.32.9", "/index.html"),
        ],
    )
    .await;
    sessions
}

#[tokio::test]
async fn a_backtest_is_a_job_that_runs_the_alert_engine_over_stored_events() {
    let (w, events) = queued_world().await;
    let c = w.h.contract();
    let det = w.h.token("dee", &["detection"]);
    let ana = w.h.token("ana", &["analyst"]);
    let [one, two, other] = three_logins_and_noise(&events).await;
    // Older than the window: never read.
    let early = SessionId::generate(&TestEnv::new(common::START, 77));
    record(&events, early, &[(30 * 86_400, IP, "/login")]).await;

    let mut brute = rule(
        "login.brute",
        1,
        json!({"field": "url.original", "contains": "login"}),
    );
    brute["threshold"] = json!({"window": "10m", "by": ["source.ip"], "gte": 3});
    let r = w.h.post("/api/v1/detection/rules", &det, brute).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let bt = "/api/v1/detection/rules/login.brute/backtest";

    // Refused without the permission and without the audit log: nothing is queued.
    assert_eq!(
        w.h.post(bt, &ana, json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    w.h.audit.set_failing(true);
    let r = w.h.post(bt, &det, json!({})).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    w.h.audit.set_failing(false);
    let scheduler = BacktestScheduler::default();
    assert_eq!(scheduler.run_once(w.h.app.state()).await, Pass::default());

    let r = w.h.post(bt, &det, json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    c.check("backtestAlertRule", &r);
    assert_eq!(r.json["state"], "queued");
    assert!(r.json.get("backtest").is_none(), "{}", r.text());
    let job = format!("/api/v1/detection/jobs/{}", r.json["id"].as_str().unwrap());
    assert_eq!(w.h.get(&job, &det).await.json["state"], "queued");

    let pass = scheduler.run_once(w.h.app.state()).await;
    assert_eq!(
        pass,
        Pass {
            finished: 1,
            failed: 0
        }
    );
    let r = w.h.get(&job, &det).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getDetectionJob", &r);
    assert_eq!(r.json["state"], "succeeded", "{}", r.text());
    let found = &r.json["backtest"];
    assert_eq!(found["events_scanned"], 6, "{found}");
    assert_eq!(found["matches"], 5);
    assert_eq!(found["sessions_matched"], 3);
    let mut samples: Vec<String> = serde_json::from_value(found["samples"].clone()).unwrap();
    samples.sort();
    let mut expected = [one, two, other].map(|s| s.to_string());
    expected.sort();
    assert_eq!(samples, expected);
    // The threshold is the engine's: only the address with three hits in ten minutes.
    assert_eq!(found["firings"], 1, "{found}");
    assert_eq!(found["alerts_opened"], 1);
    assert_eq!(found["approximate"], false);
    assert_eq!(found["truncated"], false);
    assert_eq!(found["unreadable"], 0);
    let at = |ago: u64| json!(Timestamp::from_unix_seconds((common::START - ago) as i64).unwrap());
    assert_eq!(found["first_event"], at(7_200));
    assert_eq!(found["last_event"], at(60));
    assert!(found.get("absent_fields").is_none(), "{found}");
    let caveats = found["caveats"].to_string();
    assert!(caveats.contains("Stored events only"), "{caveats}");

    // Done once.
    assert_eq!(scheduler.run_once(w.h.app.state()).await, Pass::default());
}

#[tokio::test]
async fn a_backtest_says_what_it_could_not_judge_or_read() {
    let (w, events) = queued_world().await;
    let det = w.h.token("dee", &["detection"]);
    three_logins_and_noise(&events).await;
    let blind = rule(
        "needs.source",
        1,
        json!({"all": [{"field": "url.original", "contains": "login"},
                       {"field": "rshoney.source.own_tooling", "eq": false}]}),
    );
    let r = w.h.post("/api/v1/detection/rules", &det, blind).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r =
        w.h.post(
            "/api/v1/detection/rules/needs.source/backtest",
            &det,
            json!({}),
        )
        .await;
    let job = format!("/api/v1/detection/jobs/{}", r.json["id"].as_str().unwrap());
    // Only the first two events of the window are read.
    BacktestScheduler { max_events: 2 }
        .run_once(w.h.app.state())
        .await;
    let found = w.h.get(&job, &det).await.json["backtest"].clone();
    assert_eq!(found["events_scanned"], 2, "{found}");
    assert_eq!(found["truncated"], true);
    assert_eq!(found["matches"], 0);
    assert_eq!(
        found["absent_fields"],
        json!(["rshoney.source.own_tooling"])
    );
    let caveats = found["caveats"].to_string();
    assert!(caveats.contains("first 2"), "{caveats}");
    assert!(caveats.contains("could not be judged"), "{caveats}");
}

/// The replay's clock stops with the last event, and the result of a rule that fires on
/// silence says so.
#[tokio::test]
async fn a_backtest_of_an_absence_rule_says_where_it_stopped_looking() {
    let (w, events) = queued_world().await;
    let det = w.h.token("dee", &["detection"]);
    three_logins_and_noise(&events).await;
    let mut quiet = rule(
        "source.quiet",
        1,
        json!({"field": "url.original", "contains": "login"}),
    );
    quiet["absence"] = json!({"after": "6h", "by": ["source.ip"]});
    let r = w.h.post("/api/v1/detection/rules", &det, quiet).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r =
        w.h.post(
            "/api/v1/detection/rules/source.quiet/backtest",
            &det,
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let job = format!("/api/v1/detection/jobs/{}", r.json["id"].as_str().unwrap());
    BacktestScheduler::default().run_once(w.h.app.state()).await;
    let found = w.h.get(&job, &det).await.json["backtest"].clone();
    assert_eq!(found["firings"], 0, "{found}");
    let caveats = found["caveats"].to_string();
    assert!(caveats.contains("fires on silence"), "{caveats}");
}

/// A source that is down, and whose error names things a response must not.
struct Broken;

impl BacktestSource for Broken {
    fn read(
        &self,
        _from: Timestamp,
        _to: Timestamp,
        _max: u64,
        _sink: tokio::sync::mpsc::Sender<Value>,
    ) -> rsh_base::BoxFuture<'_, Result<Scan, String>> {
        Box::pin(async { Err("clickhouse://writer:hunter2@10.0.0.9 refused".to_owned()) })
    }
}

#[tokio::test]
async fn a_backtest_is_retried_then_failed_and_held_by_one_runner() {
    let w = World::new(|b| {
        b.with_port::<dyn RuleTester>(Arc::new(QueuedRuleTester::new(MemoryRuleTester::new(
            Arc::new(MemorySessionStore::default()),
        ))))
        .with_port::<dyn BacktestSource>(Arc::new(Broken))
    })
    .await;
    let det = w.h.token("dee", &["detection"]);
    let when = json!({"field": "url.original", "contains": "login"});
    let r =
        w.h.post("/api/v1/detection/rules", &det, rule("r.one", 1, when))
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r =
        w.h.post("/api/v1/detection/rules/r.one/backtest", &det, json!({}))
            .await;
    let job = format!("/api/v1/detection/jobs/{}", r.json["id"].as_str().unwrap());
    let scheduler = BacktestScheduler::default();
    let failed_once = Pass {
        finished: 0,
        failed: 1,
    };
    assert_eq!(scheduler.run_once(w.h.app.state()).await, failed_once);
    assert_eq!(w.h.get(&job, &det).await.json["state"], "queued");
    // The claim holds until its lease ends: another runner leaves the run alone.
    assert_eq!(scheduler.run_once(w.h.app.state()).await, Pass::default());
    for attempt in 2..=MAX_ATTEMPTS {
        w.h.env.advance(LEASE + Duration::from_secs(1));
        let det = w.h.token("dee", &["detection"]);
        let pass = scheduler.run_once(w.h.app.state()).await;
        let state = w.h.get(&job, &det).await.json["state"].clone();
        if attempt < MAX_ATTEMPTS {
            assert_eq!((pass, state), (failed_once, json!("queued")));
        } else {
            assert_eq!(
                pass,
                Pass {
                    finished: 1,
                    failed: 0
                }
            );
            assert_eq!(state, "failed");
        }
    }
    let det = w.h.token("dee", &["detection"]);
    let r = w.h.get(&job, &det).await;
    assert_eq!(r.json["failure"], "the stored events could not be read");
    assert!(!r.text().contains("hunter2"), "{}", r.text());
    assert_eq!(scheduler.run_once(w.h.app.state()).await, Pass::default());
}

#[tokio::test]
async fn rules_are_exported_into_the_configured_directory() {
    // The suite runs once per backend in one process: one directory each.
    let root = std::env::temp_dir().join(format!(
        "rsh-api-export-{}-{}",
        module_path!().replace("::", "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let repository = Arc::new(DirectoryRuleRepository::open(&root).unwrap());
    let w = World::new(move |b| b.with_port::<dyn RuleRepository>(repository)).await;
    let det = w.h.token("dee", &["detection"]);
    let viewer = w.h.token("vic", &["viewer"]);
    let s = w.session(Spec::http(IP, "/remote/logincheck").stage(AttackStage::Trigger));
    let r =
        w.h.post(
            "/api/v1/detection/drafts",
            &det,
            json!({"name": "login probe", "format": "sigma", "source": {"session": s},
                   "conditions": [{"field": "http.uri", "op": "contains",
                                   "value": "logincheck"}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let path = |p: &str| format!("/api/v1/detection/drafts/{id}/{p}");
    let r = post_if(&w, &path("test"), &det, &r.etag(), json!({})).await;
    assert_eq!(r.json["test"]["passed"], true, "{}", r.text());
    let r =
        w.h.get(&format!("/api/v1/detection/drafts/{id}"), &det)
            .await;
    let etag = r.etag();
    let exported = root.join(format!("sigma/{id}.yml"));

    let r = post_if(&w, &path("export"), &viewer, &etag, json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    w.h.audit.set_failing(true);
    let r = post_if(&w, &path("export"), &det, &etag, json!({})).await;
    assert_eq!(r.code(), "audit_unavailable", "{}", r.text());
    w.h.audit.set_failing(false);
    assert!(!exported.exists());

    let r = post_if(&w, &path("export"), &det, &etag, json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    w.h.contract().check("exportRuleDraft", &r);
    let receipt = &r.json["export"];
    assert_eq!(receipt["location"], format!("sigma/{id}.yml"));
    let text = std::fs::read(&exported).unwrap();
    assert!(well_formed(
        DraftFormat::Sigma,
        &String::from_utf8_lossy(&text)
    ));
    let sha = rsh_core::Sha256Digest::of(&text).to_hex();
    assert_eq!(receipt["revision"], sha);
    assert!(!r.text().contains(root.to_str().unwrap()), "{}", r.text());
    std::fs::remove_dir_all(&root).unwrap();
}

/// A back-test asked of `first` is taken up by `second`, an application on the same stores:
/// the queue, the rule and the job are all there, the events in the events store.
#[allow(dead_code)] // Called by the Docker round trip, from the store build of this module.
pub(crate) async fn a_backtest_is_shared(
    first: &common::Harness,
    second: &common::Harness,
    events: &dyn rsh_store::events::EventStore,
) {
    let det = first.token("dee", &["detection"]);
    let ids = TestEnv::new(common::START, 4_000);
    let session = SessionId::generate(&ids);
    let mut e = Event::new(
        Timestamp::from_unix_seconds(common::START as i64 - 30).unwrap(),
        Dataset::Http,
    );
    let mut conn = ConnInfo::for_test();
    conn.session_id = session.to_string();
    e.set_conn(&conn);
    e.url = Some(Url {
        original: Some("/backtest-on-the-stores".to_owned()),
        ..Default::default()
    });
    let rec = record_from_events(session, vec![(TransactionId::generate(&ids), e)]).unwrap();
    common::insert_events(events, &rec).await;
    let when = json!({"field": "url.original", "eq": "/backtest-on-the-stores"});
    let r = first
        .post(
            "/api/v1/detection/rules",
            &det,
            rule("shared.backtest", 1, when),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = first
        .post(
            "/api/v1/detection/rules/shared.backtest/backtest",
            &det,
            json!({}),
        )
        .await;
    assert_eq!(r.json["state"], "queued", "{}", r.text());
    let job = format!("/api/v1/detection/jobs/{}", r.json["id"].as_str().unwrap());
    let pass = BacktestScheduler::default()
        .run_once(second.app.state())
        .await;
    assert_eq!(
        pass,
        Pass {
            finished: 1,
            failed: 0
        }
    );
    let r = first.get(&job, &det).await;
    assert_eq!(r.json["state"], "succeeded", "{}", r.text());
    assert_eq!(r.json["backtest"]["matches"], 1, "{}", r.text());
    assert_eq!(r.json["backtest"]["samples"], json!([session.to_string()]));
}

/// `enforced` is what the engine reports running, revision for revision, and nothing less.
#[tokio::test]
async fn a_rule_is_enforced_only_while_the_engine_runs_that_revision() {
    let live = Arc::new(MemoryLiveAlertConfig::default());
    let port = live.clone();
    let h = Harness::build(relaxed(), |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
    let det = h.token("dee", &["detection"]);
    let when = json!({"field": "url.original", "contains": "login"});
    let r = h
        .post(
            "/api/v1/detection/rules",
            &det,
            rule("live.login", 1, when.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("createAlertRule", &r);
    assert_eq!(r.json["enforced"], false, "{}", r.text());

    let one = "/api/v1/detection/rules/live.login";
    let rules = h.app.port::<dyn Repository<Stored<AlertRule>>>().unwrap();
    let stored = rules.get("live.login").await.unwrap().unwrap();
    let written = stored.value.meta.updated_at;
    let loads = |loaded_at: Timestamp, revision: u64| {
        live.report(Some(LoadedAlertConfig {
            loaded_at,
            rules: [("live.login".to_owned(), revision)].into(),
            channels: BTreeMap::new(),
            refused: None,
            lists_refused: None,
        }));
    };
    loads(written, stored.revision);
    let r = h.get(one, &det).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());
    h.contract().check("getAlertRule", &r);
    let r = h.get("/api/v1/detection/rules", &det).await;
    assert_eq!(r.json["items"][0]["enforced"], true, "{}", r.text());
    h.contract().check("listAlertRules", &r);
    // Loaded before this was written, or another revision: not this rule.
    let earlier = written.checked_sub(Duration::from_secs(1)).unwrap();
    for (at, revision) in [(earlier, stored.revision), (written, stored.revision + 1)] {
        loads(at, revision);
        let r = h.get(one, &det).await;
        assert_eq!(r.json["enforced"], false, "{}", r.text());
    }
    // A change is not enforced until the engine has taken it.
    loads(written, stored.revision);
    let tag = h.get(one, &det).await.etag();
    h.env.advance(Duration::from_secs(1));
    let r = h
        .call_with(
            Method::PUT,
            one,
            Some(&det),
            Some(rule("live.login", 2, when)),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    h.contract().check("replaceAlertRule", &r);
}
