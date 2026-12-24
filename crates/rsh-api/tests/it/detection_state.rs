//! What the console says of the records the alert engines load: the `exclusive` filter of rules
//! in both forms, and `enforced` for routes, windows, suppressions and known scanners.

use super::common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{Harness, relaxed};
use http::{Method, StatusCode};
use rsh_api::modules::detection::live::{
    LiveAlertConfig, LoadedAlertConfig, MemoryLiveAlertConfig,
};
use rsh_base::{Env, TestEnv};
use rsh_core::Timestamp;
use serde_json::{Value, json};

async fn harness() -> (Harness, Arc<MemoryLiveAlertConfig>) {
    let engines = Arc::new(MemoryLiveAlertConfig::default());
    let port = engines.clone();
    let h = Harness::build(relaxed(), |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
    (h, engines)
}

fn loaded(at: Timestamp, channels: &[&str], lists_refused: Option<&str>) -> LoadedAlertConfig {
    LoadedAlertConfig {
        loaded_at: at,
        rules: BTreeMap::new(),
        channels: channels
            .iter()
            .map(|c| ((*c).to_owned(), "chat".to_owned()))
            .collect(),
        refused: None,
        lists_refused: lists_refused.map(str::to_owned),
    }
}

async fn created(h: &Harness, path: &str, token: &str, body: Value) -> String {
    let r = h.post(path, token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
    // Just written: no engine has confirmed it.
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    r.json["id"].as_str().unwrap().to_owned()
}

fn rule(id: &str, exclusive: Value) -> Value {
    let mut r = json!({"id": id, "version": 1, "enabled": true, "severity": "low",
        "title": "Login from {{source.ip}}",
        "when": {"field": "url.original", "contains": "login"},
        "dedup": {"by": ["source.ip"]}});
    if !exclusive.is_null() {
        r["exclusive"] = exclusive;
    }
    r
}

async fn ids(h: &Harness, token: &str, q: &str) -> Vec<String> {
    let path = format!("/api/v1/detection/rules?q={q}");
    let r = h.get(&path, token).await;
    assert_eq!(r.status, StatusCode::OK, "{q}: {}", r.text());
    r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_exclusive_filter_reads_both_forms() {
    let (h, _) = harness().await;
    let dee = h.token("dee", &["detection"]);
    for body in [
        rule("a.plain", json!("brute")),
        rule("b.object", json!({"group": "brute", "by": ["source.ip"]})),
        rule("c.other", json!({"group": "scan"})),
        rule("d.none", Value::Null),
    ] {
        let r = h.post("/api/v1/detection/rules", &dee, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    assert_eq!(
        ids(&h, &dee, "exclusive%3Abrute").await,
        ["a.plain", "b.object"]
    );
    assert_eq!(ids(&h, &dee, "exclusive%3Ascan").await, ["c.other"]);
    assert_eq!(
        ids(&h, &dee, "NOT%20exclusive%3Abrute").await,
        ["c.other", "d.none"]
    );
    assert_eq!(ids(&h, &dee, "exclusive_group%3Abrute").await, ["b.object"]);
    assert_eq!(
        ids(&h, &dee, "exclusive%3Abrute%20AND%20id%3Ab.object").await,
        ["b.object"]
    );
}

#[tokio::test]
async fn enforced_is_said_of_what_the_engines_confirmed_after_it_was_written() {
    let (h, engines) = harness().await;
    let dee = h.token("dee", &["detection"]);
    let now = Timestamp::now(h.env.as_ref() as &dyn Env);
    let later = now.checked_add(Duration::from_secs(5)).unwrap();
    engines.report(Some(loaded(now, &["soc-chat"], None)));

    let route = created(
        &h,
        "/api/v1/detection/routes",
        &dee,
        json!({"name": "soc-chat", "channel": "chat", "min_severity": "low"}),
    )
    .await;
    let quiet = created(
        &h,
        "/api/v1/detection/routes",
        &dee,
        json!({"name": "elsewhere", "channel": "chat", "min_severity": "low", "enabled": false}),
    )
    .await;
    let window = created(
        &h,
        "/api/v1/detection/maintenance-windows",
        &dee,
        json!({"reason": "patching", "start": "2030-01-02T00:00:00Z",
               "end": "2030-01-02T04:00:00Z", "sensor_groups": ["eu"]}),
    )
    .await;
    let suppression = created(
        &h,
        "/api/v1/suppressions",
        &dee,
        json!({"name": "noisy", "kind": "mute", "filter": "severity:low",
               "reason": "known noise", "expires_at": "2026-03-01T00:00:00Z"}),
    )
    .await;
    let off = created(
        &h,
        "/api/v1/suppressions",
        &dee,
        json!({"name": "off", "kind": "mute", "filter": "severity:low", "enabled": false,
               "reason": "parked", "expires_at": "2026-03-01T00:00:00Z"}),
    )
    .await;
    let scanner = created(
        &h,
        "/api/v1/detection/known-scanners",
        &dee,
        json!({"name": "Research", "networks": ["198.51.100.0/24"], "reason": "a survey",
               "expires_at": "2026-03-01T00:00:00Z"}),
    )
    .await;

    let enforced = |path: String| {
        let h = &h;
        let dee = &dee;
        async move {
            let r = h.get(&path, dee).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
            r.json["enforced"].as_bool().unwrap()
        }
    };
    let paths = [
        format!("/api/v1/detection/routes/{route}"),
        format!("/api/v1/detection/routes/{quiet}"),
        format!("/api/v1/detection/maintenance-windows/{window}"),
        format!("/api/v1/suppressions/{suppression}"),
        format!("/api/v1/detection/known-scanners/{scanner}"),
    ];

    // Confirmed before anything was written: nothing is known to be in force.
    engines.report(Some(loaded(
        now.checked_sub(Duration::from_secs(5)).unwrap(),
        &["soc-chat"],
        None,
    )));
    for p in &paths {
        assert!(!enforced(p.clone()).await, "{p}");
    }
    // Confirmed since: each is, and the parked suppression is not.
    engines.report(Some(loaded(later, &["soc-chat"], None)));
    for p in &paths {
        assert!(enforced(p.clone()).await, "{p}");
    }
    assert!(!enforced(format!("/api/v1/suppressions/{off}")).await);
    // The list says the same as the record.
    let list = h.get("/api/v1/suppressions?sort=name", &dee).await;
    let said: Vec<(&str, bool)> = list.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["spec"]["name"].as_str().unwrap(),
                i["enforced"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(said, [("noisy", true), ("off", false)], "{}", list.text());

    // An enabled route without a destination notifies nobody.
    engines.report(Some(loaded(later, &[], None)));
    assert!(!enforced(paths[0].clone()).await);
    assert!(
        enforced(paths[1].clone()).await,
        "a disabled route silences"
    );
    // A scanner list the engines could not read whole.
    engines.report(Some(loaded(
        later,
        &["soc-chat"],
        Some("known_scanner ksc_x: no network"),
    )));
    assert!(!enforced(paths[4].clone()).await);
    assert!(enforced(paths[3].clone()).await);
    // Nothing applies the console's records.
    engines.report(None);
    for p in &paths {
        assert!(!enforced(p.clone()).await, "{p}");
    }
    // What has expired is no longer applied.
    let env: &TestEnv = h.env.as_ref();
    env.advance(Duration::from_secs(400 * 86_400));
    let after = Timestamp::now(env as &dyn Env);
    engines.report(Some(loaded(after, &["soc-chat"], None)));
    let dee = h.token("dee", &["detection"]);
    let r = h.call(Method::GET, &paths[3], Some(&dee), None).await;
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    let r = h.call(Method::GET, &paths[4], Some(&dee), None).await;
    assert_eq!(r.json["enforced"], false, "{}", r.text());
    let r = h.call(Method::GET, &paths[2], Some(&dee), None).await;
    assert_eq!(r.json["enforced"], true, "{}", r.text());
}
