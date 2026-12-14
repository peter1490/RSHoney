//! Memory stays bounded under floods of distinct keys, and every eviction is counted.

mod common;

use common::*;
use rsh_alert::{AlertAction, CloseReason, Engine, EngineConfig, Limits, MemoryStateStore};
use serde_json::json;

fn limits() -> EngineConfig {
    EngineConfig {
        limits: Limits {
            max_groups_per_rule: 500,
            max_entries_per_group: 50,
            max_open_alerts: 300,
            max_absence_groups: 200,
            ..Limits::default()
        },
        ..EngineConfig::default()
    }
}

fn ip(i: u32) -> String {
    format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255)
}

#[test]
fn threshold_and_sequence_groups_are_capped() {
    let env = env();
    let rules = r#"
  - id: t.flood
    version: 1
    severity: low
    title: t
    when: { field: k, eq: x }
    threshold: { window: 1h, by: [source.ip], distinct: user.name, gte: 1000 }
  - id: s.flood
    version: 1
    severity: low
    title: s
    sequence:
      within: 1h
      by: [source.ip]
      steps:
        - { name: a, when: { field: k, eq: x } }
        - { name: b, when: { field: k, eq: never } }
"#;
    let mut e = engine_cfg(pack(rules), env.clone(), limits());
    let n = 20_000u32;
    for i in 0..n {
        e.process(&ev(
            &env,
            json!({"k": "x", "source": {"ip": ip(i)}, "user": {"name": format!("u{i}")}}),
        ));
    }
    let groups = e.group_counts();
    assert_eq!(groups["t.flood"], 500);
    assert_eq!(groups["s.flood"], 500);
    let st = e.stats();
    assert_eq!(st.rules["t.flood"].groups_evicted, u64::from(n) - 500);
    assert_eq!(st.rules["s.flood"].groups_evicted, u64::from(n) - 500);
}

#[test]
fn entries_per_group_are_capped_but_raised_to_the_threshold() {
    let env = env();
    let rules = r#"
  - id: t.one
    version: 1
    severity: low
    title: t
    when: { field: k, eq: x }
    threshold: { window: 1h, by: [], distinct: user.name, gte: 80 }
"#;
    let mut e = engine_cfg(pack(rules), env.clone(), limits());
    let mut fired = false;
    for i in 0..2_000 {
        let a = e.process(&ev(
            &env,
            json!({"k": "x", "user": {"name": format!("u{i}")}}),
        ));
        fired |= !opened(&a).is_empty();
    }
    // max_entries_per_group is 50 but the rule needs 80: the cap follows the threshold.
    assert!(fired);
    assert_eq!(e.stats().rules["t.one"].entries_evicted, 2_000 - 80);
}

#[test]
fn open_alerts_are_capped_with_evictions_reported() {
    let env = env();
    let rules = "  - {id: m, version: 1, severity: medium, title: t, when: {field: k, eq: x}, dedup: {by: [source.ip]}}\n";
    let mut e = engine_cfg(pack(rules), env.clone(), limits());
    let mut evicted = 0;
    for i in 0..1_000 {
        for a in e.process(&ev(&env, json!({"k": "x", "source": {"ip": ip(i)}}))) {
            if let AlertAction::Closed { alert, routes } = &a {
                assert_eq!(alert.close_reason, Some(CloseReason::Evicted));
                assert_eq!(routes.len(), 1, "the SIEM hears about the eviction");
                evicted += 1;
            }
        }
    }
    assert_eq!(e.open_alerts().len(), 300);
    assert_eq!(evicted, 700);
    assert_eq!(e.stats().open_alerts_evicted, 700);
}

#[test]
fn absence_refuses_new_groups_when_full() {
    let env = env();
    let rules = "  - {id: a, version: 1, severity: low, title: t, when: {field: k, eq: x}, absence: {after: 1h, by: [source.ip]}}\n";
    let mut e = engine_cfg(pack(rules), env.clone(), limits());
    for i in 0..1_000 {
        e.process(&ev(&env, json!({"k": "x", "source": {"ip": ip(i)}})));
    }
    assert_eq!(e.group_counts()["a"], 200);
    assert_eq!(e.stats().rules["a"].groups_refused, 800);
}

#[test]
fn first_seen_store_is_capped() {
    let env = env();
    let rules = "  - {id: f, version: 1, severity: low, title: t, when: {field: v, exists: true}, first_seen: {value: v}}\n";
    let mut e = Engine::with_config(
        pack(rules),
        Box::new(MemoryStateStore::new(100)),
        env.clone(),
        limits(),
    )
    .unwrap();
    for i in 0..1_000 {
        e.process(&ev(&env, json!({"v": format!("val{i}")})));
    }
    let s = e.state_store_stats();
    assert_eq!(s.entries, 100);
    assert_eq!(s.evicted, 900);
}

#[test]
fn hostile_huge_values_are_bounded() {
    let env = env();
    let rules = r#"
  - id: h
    version: 1
    severity: low
    title: "{{user.name}}"
    when: { field: user.name, regex: "z$" }
    threshold: { window: 1h, by: [user.name], distinct: user.name, gte: 1 }
"#;
    let mut e = engine(pack(rules), env.clone());
    let huge = format!("{}z", "a".repeat(1_000_000));
    // The regex only sees the first max_field_bytes, so the trailing z is out of reach.
    assert!(
        e.process(&ev(&env, json!({"user": {"name": huge}})))
            .is_empty()
    );
    let long = format!("{}z", "\u{202e}b".repeat(10_000));
    let a = e.process(&ev(&env, json!({"user": {"name": long}})));
    let alert = opened(&a)[0];
    assert!(alert.title.len() <= 260);
    assert!(!alert.title.contains('\u{202e}'));
    assert!(alert.dedup_values[0].len() <= 300);
    assert!(alert.entities.user.iter().all(|u| u.len() <= 300));
}
