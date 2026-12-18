//! Deduplication, re-notification, auto-close and routing timelines under `TestEnv`.

mod common;

use common::*;
use rsh_alert::{AlertAction, CloseReason, DestinationSpec, EngineConfig, NotifyReason, Severity};
use serde_json::json;

const RULE: &str = r#"
  - id: t.hit
    version: 1
    severity: high
    title: "hit from {{source.ip}}"
    summary: "{{$count}} firings; sources {{$entities.source}}"
    when: { field: kind, eq: hit }
    dedup: { by: [rshoney.decoy.id] }
    renotify: [15m, 1h]
    auto_close: 2h
"#;

fn hit(src: &str) -> serde_json::Value {
    json!({"kind": "hit", "source": {"ip": src}, "rshoney": {"decoy": {"id": "dcy_1"}}})
}

#[test]
fn dedup_renotify_and_auto_close_timeline() {
    let env = env();
    let mut e = engine(pack(RULE), env.clone());

    // t0: opens, notifies siem and chat (high).
    let a = e.process(&ev(&env, hit("192.0.2.1")));
    assert_eq!(kinds(&a), vec!["opened"]);
    assert_eq!(destinations(&a[0]), vec!["chat", "siem"]);
    let first = a[0].alert().unwrap().clone();
    assert_eq!(first.notifications, 1);

    // t0+1m: same key, merged silently.
    advance(&env, 60);
    let a = e.process(&ev(&env, hit("192.0.2.2")));
    assert_eq!(kinds(&a), vec!["updated"]);
    match &a[0] {
        AlertAction::Updated {
            alert,
            renotified,
            routes,
        } => {
            assert!(!renotified);
            assert!(routes.is_empty());
            assert_eq!(alert.id, first.id);
            assert_eq!(alert.count, 2);
            assert_eq!(alert.pending_firings, 1);
            assert_eq!(alert.entities.source.len(), 2);
            assert_eq!(alert.summary, "2 firings; sources 192.0.2.1, 192.0.2.2");
            assert_eq!(alert.title, first.title, "title is fixed at opening");
        }
        other => panic!("unexpected {other:?}"),
    }

    // t0+10m: nothing due.
    advance(&env, 540);
    assert!(e.tick(env_now(&env)).is_empty());

    // t0+15m: first re-notification falls due on the tick.
    advance(&env, 300);
    let a = e.tick(env_now(&env));
    assert_eq!(kinds(&a), vec!["updated"]);
    match &a[0] {
        AlertAction::Updated {
            alert,
            renotified,
            routes,
        } => {
            assert!(renotified);
            assert_eq!(alert.notifications, 2);
            assert_eq!(alert.pending_firings, 0);
            assert!(routes.iter().all(|r| r.reason == NotifyReason::Renotified));
            assert_eq!(destinations(&a[0]), vec!["chat", "siem"]);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Nothing pending: the next tick is quiet.
    advance(&env, 60);
    assert!(e.tick(env_now(&env)).is_empty());

    // t0+30m: a new firing; the second interval (1 h from the last notification) applies.
    advance(&env, 840);
    let a = e.process(&ev(&env, hit("192.0.2.3")));
    assert!(matches!(
        a[0],
        AlertAction::Updated {
            renotified: false,
            ..
        }
    ));
    advance(&env, 40 * 60);
    assert!(
        e.tick(env_now(&env)).is_empty(),
        "t0+1h10m: 55 min since last notification"
    );
    advance(&env, 6 * 60);
    let a = e.tick(env_now(&env));
    assert!(
        matches!(
            a[0],
            AlertAction::Updated {
                renotified: true,
                ..
            }
        ),
        "t0+1h16m"
    );

    // Quiet for 2 h after the last firing (t0+30m): closes at t0+2h30m.
    advance(&env, 73 * 60);
    assert!(e.tick(env_now(&env)).is_empty(), "t0+2h29m");
    advance(&env, 60);
    let a = e.tick(env_now(&env));
    assert_eq!(kinds(&a), vec!["closed"]);
    match &a[0] {
        AlertAction::Closed { alert, routes } => {
            assert_eq!(alert.close_reason, Some(CloseReason::Quiet));
            assert_eq!(alert.count, 3);
            // Chat is not told about closures by default; the SIEM is.
            assert_eq!(
                routes
                    .iter()
                    .map(|r| r.destination.as_str())
                    .collect::<Vec<_>>(),
                vec!["siem"]
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(e.open_alerts().is_empty());

    // The same key fires again: a new alert linked to the previous one.
    advance(&env, 60);
    let a = e.process(&ev(&env, hit("192.0.2.4")));
    let again = opened(&a)[0];
    assert_ne!(again.id, first.id);
    assert_eq!(again.previous_alert.as_deref(), Some(first.id.as_str()));
}

fn env_now(env: &rsh_base::TestEnv) -> std::time::SystemTime {
    use rsh_base::Env;
    env.now()
}

#[test]
fn firing_renotifies_when_interval_elapsed() {
    let env = env();
    let mut e = engine(pack(RULE), env.clone());
    e.process(&ev(&env, hit("192.0.2.1")));
    advance(&env, 16 * 60);
    let a = e.process(&ev(&env, hit("192.0.2.1")));
    assert!(matches!(
        a[0],
        AlertAction::Updated {
            renotified: true,
            ..
        }
    ));
}

#[test]
fn renotify_never_and_auto_close_never() {
    let env = env();
    let rule = RULE
        .replace("renotify: [15m, 1h]", "renotify: never")
        .replace("auto_close: 2h", "auto_close: never");
    let mut e = engine(pack(&rule), env.clone());
    e.process(&ev(&env, hit("192.0.2.1")));
    advance(&env, 60);
    e.process(&ev(&env, hit("192.0.2.1")));
    advance(&env, 30 * 86_400);
    assert!(e.tick(env_now(&env)).is_empty());
    assert_eq!(e.open_alerts().len(), 1);
}

#[test]
fn distinct_keys_make_distinct_alerts_and_evidence_is_sampled() {
    let env = env();
    let mut e = engine(pack(RULE), env.clone());
    for i in 0..100 {
        let mut x = hit("192.0.2.1");
        x["n"] = json!(i);
        e.process(&ev(&env, x));
    }
    let mut other = hit("192.0.2.1");
    other["rshoney"]["decoy"]["id"] = json!("dcy_2");
    let a = e.process(&ev(&env, other));
    assert_eq!(kinds(&a), vec!["opened"]);
    let alerts = e.open_alerts();
    assert_eq!(alerts.len(), 2);
    let big = alerts.iter().find(|a| a.count == 100).unwrap();
    assert_eq!(big.evidence.len(), 20, "evidence capped at max_evidence");
    assert_eq!(big.event_count, 100);
    assert!(big.dedup_key.starts_with("t.hit/"));
    assert_eq!(big.dedup_values, vec!["dcy_1".to_owned()]);
}

#[test]
fn routing_floors_follow_section_6() {
    let env = env();
    let rules: String = ["informational", "low", "medium", "high", "critical"]
        .iter()
        .map(|s| {
            format!(
                "  - {{id: r.{s}, version: 1, severity: {s}, title: '{s}', when: {{field: kind, eq: {s}}}}}\n"
            )
        })
        .collect();
    let mut e = engine(pack(&rules), env.clone());
    let route = |e: &mut rsh_alert::Engine, s: &str| {
        let a = e.process(&ev(&env, json!({"kind": s})));
        destinations(&a[0])
    };
    assert!(route(&mut e, "informational").is_empty());
    assert!(route(&mut e, "low").is_empty());
    assert_eq!(route(&mut e, "medium"), vec!["siem"]);
    assert_eq!(route(&mut e, "high"), vec!["chat", "siem"]);
    assert_eq!(route(&mut e, "critical"), vec!["chat", "paging", "siem"]);
}

#[test]
fn destination_filters() {
    let env = env();
    let mut cfg = EngineConfig::default();
    cfg.destinations.push(DestinationSpec {
        name: "webhook-internal".into(),
        enabled: true,
        min_severity: Severity::Low,
        notify_on: vec![NotifyReason::Opened, NotifyReason::Updated],
        rules: None,
        exclude_rules: vec![],
        when: Some(json!({"field": "tags", "eq": "internal"})),
        rate_limit: None,
        digest: None,
    });
    cfg.destinations.push(DestinationSpec {
        name: "email-a".into(),
        enabled: true,
        min_severity: Severity::Informational,
        notify_on: vec![NotifyReason::Opened],
        rules: Some(vec!["r.a".into()]),
        exclude_rules: vec![],
        when: None,
        rate_limit: None,
        digest: None,
    });
    let rules = "  - {id: r.a, version: 1, severity: low, title: a, tags: [internal], when: {field: kind, eq: a}}\n  - {id: r.b, version: 1, severity: low, title: b, when: {field: kind, eq: b}}\n";
    let mut e = engine_cfg(pack(rules), env.clone(), cfg);
    let a = e.process(&ev(&env, json!({"kind": "a"})));
    assert_eq!(destinations(&a[0]), vec!["email-a", "webhook-internal"]);
    // Updates go to the destination that asked for them.
    let a = e.process(&ev(&env, json!({"kind": "a"})));
    assert_eq!(destinations(&a[0]), vec!["webhook-internal"]);
    let b = e.process(&ev(&env, json!({"kind": "b"})));
    assert!(destinations(&b[0]).is_empty());
}

#[test]
fn exclusive_group_keeps_the_most_severe() {
    let env = env();
    let rules = r#"
  - {id: x.high, version: 1, severity: high, exclusive: g, title: h, when: {field: k, eq: 1}}
  - {id: x.low, version: 1, severity: low, exclusive: g, title: l, when: {field: k, exists: true}}
"#;
    // Within one event: only the most severe firing of the group survives.
    let mut e = engine(pack(rules), env.clone());
    let a = e.process(&ev(&env, json!({"k": 1})));
    assert_eq!(kinds(&a), vec!["opened"]);
    assert_eq!(opened_rules(&a), vec!["x.high"]);
    let high_id = opened(&a)[0].id.clone();
    assert_eq!(e.stats().rules["x.low"].superseded, 1);
    assert_eq!(e.stats().superseded, 1);

    // Across events (`exclusive_across_events`, on by default): a later lower firing for the
    // same activity (same default deduplication values: no source IP, no decoy) is
    // superseded while the more severe alert is open.
    assert!(e.process(&ev(&env, json!({"k": 2}))).is_empty());
    assert_eq!(e.stats().rules["x.low"].superseded, 2);
    assert_eq!(e.stats().superseded, 2);
    assert_eq!(e.stats().opened, 1);

    // Another activity is not affected.
    let a = e.process(&ev(&env, json!({"k": 2, "source": {"ip": "192.0.2.9"}})));
    assert_eq!(kinds(&a), vec!["opened"]);
    assert_eq!(opened_rules(&a), vec!["x.low"]);
    assert_eq!(e.stats().superseded, 2);

    // A lower alert already open closes as superseded when the group's more severe rule
    // opens for the same activity, naming the alert that replaced it.
    let mut e = engine(pack(rules), env.clone());
    let a = e.process(&ev(&env, json!({"k": 2})));
    assert_eq!(opened_rules(&a), vec!["x.low"]);
    let low_id = opened(&a)[0].id.clone();
    let a = e.process(&ev(&env, json!({"k": 1})));
    assert_eq!(kinds(&a), vec!["opened", "closed"]);
    assert_eq!(opened_rules(&a), vec!["x.high"]);
    let high_id_2 = opened(&a)[0].id.clone();
    assert_ne!(high_id_2, high_id);
    match &a[1] {
        AlertAction::Closed { alert, .. } => {
            assert_eq!(alert.id, low_id);
            assert_eq!(alert.close_reason, Some(CloseReason::Superseded));
            assert_eq!(alert.superseded_by.as_deref(), Some(high_id_2.as_str()));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(e.alert(&low_id).is_none());
    assert_eq!(e.stats().superseded, 1, "the low firing of the same event");
    assert_eq!(e.stats().superseded_closed, 1);

    // Turned off: the group applies within one event only.
    let cfg = EngineConfig {
        exclusive_across_events: false,
        ..EngineConfig::default()
    };
    let mut e = engine_cfg(pack(rules), env.clone(), cfg);
    assert_eq!(
        opened_rules(&e.process(&ev(&env, json!({"k": 1})))),
        vec!["x.high"]
    );
    assert_eq!(
        opened_rules(&e.process(&ev(&env, json!({"k": 2})))),
        vec!["x.low"]
    );
    assert_eq!(e.stats().rules["x.low"].superseded, 1);
    assert_eq!(e.stats().superseded, 1);
    assert_eq!(e.stats().superseded_closed, 0);
}

#[test]
fn manual_close_rule_toggle_and_replacement() {
    let env = env();
    let rules = "  - {id: r.a, version: 1, severity: medium, title: a, when: {field: kind, eq: a}}\n  - {id: r.b, version: 1, severity: medium, title: b, when: {field: kind, eq: b}}\n";
    let mut e = engine(pack(rules), env.clone());
    let a = e.process(&ev(&env, json!({"kind": "a"})));
    let id = opened(&a)[0].id.clone();
    assert!(e.alert(&id).is_some());
    let closed = e.close_alert(&id).unwrap();
    assert!(
        matches!(closed, AlertAction::Closed { ref alert, .. } if alert.close_reason == Some(CloseReason::Manual))
    );
    assert!(e.alert(&id).is_none());
    assert!(e.close_alert(&id).is_none());

    assert!(e.set_rule_enabled("r.a", false));
    assert!(e.process(&ev(&env, json!({"kind": "a"}))).is_empty());
    assert!(!e.set_rule_enabled("nope", false));

    e.process(&ev(&env, json!({"kind": "b"})));
    let only_a = pack(
        "  - {id: r.a, version: 2, severity: medium, title: a2, when: {field: kind, eq: a}}\n",
    );
    let actions = e.replace_rules(only_a);
    assert_eq!(kinds(&actions), vec!["closed"]);
    assert!(
        matches!(&actions[0], AlertAction::Closed { alert, .. } if alert.close_reason == Some(CloseReason::RuleRemoved))
    );
    let a = e.process(&ev(&env, json!({"kind": "a"})));
    assert_eq!(opened(&a)[0].rule_version, 2);
}

#[test]
fn ids_are_deterministic_under_test_env() {
    let run = || {
        let env = env();
        let mut e = engine(pack(RULE), env.clone());
        let a = e.process(&ev(&env, hit("192.0.2.1")));
        serde_json::to_string(&a).unwrap()
    };
    assert_eq!(run(), run());
}

#[test]
fn engine_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<rsh_alert::Engine>();
}
