//! Snapshot and restore: a worker restart does not lose open windows, sequences, absence
//! clocks, open alerts, mutes or suppression accounting.

mod common;

use std::sync::Arc;

use common::*;
use rsh_alert::{
    Engine, EngineSnapshot, MemoryStateStore, MuteScope, MuteSpec, SnapshotError, Timestamp,
};
use rsh_base::{Env, TestEnv};
use serde_json::json;

const RULES: &str = r#"
  - id: t.burst
    version: 1
    severity: medium
    title: burst
    when: { field: k, eq: login }
    threshold: { window: 10m, by: [source.ip], gte: 5 }
  - id: s.chain
    version: 1
    severity: high
    title: chain
    sequence:
      within: 1h
      by: [source.ip]
      steps:
        - { name: a, when: { field: k, eq: a } }
        - { name: b, when: { field: k, eq: b } }
  - id: a.silent
    version: 1
    severity: low
    title: silent
    when: { field: k, eq: hb }
    absence: { after: 1h, by: [rshoney.decoy.id] }
  - id: m.hit
    version: 1
    severity: medium
    title: hit
    when: { field: k, eq: hit }
"#;

fn restart(e: &Engine, env: Arc<TestEnv>) -> Engine {
    let json = e.snapshot().to_json().unwrap();
    let snap = EngineSnapshot::from_json(&json).unwrap();
    let mut fresh = engine(pack(RULES), env);
    let report = fresh.restore(snap).unwrap();
    assert_eq!(report.restored_rules.len(), 4, "{report:?}");
    assert!(report.dropped_rules.is_empty());
    fresh
}

#[test]
fn restore_mid_window_keeps_counting() {
    let env = env();
    let mut e = engine(pack(RULES), env.clone());
    let login = json!({"k": "login", "source": {"ip": "192.0.2.1"}});
    for _ in 0..3 {
        assert!(e.process(&ev(&env, login.clone())).is_empty());
        advance(&env, 30);
    }
    e.process(&ev(&env, json!({"k": "a", "source": {"ip": "192.0.2.1"}})));
    e.process(&ev(
        &env,
        json!({"k": "hb", "rshoney": {"decoy": {"id": "dcy_1"}}}),
    ));
    e.process(&ev(&env, json!({"k": "hit"})));

    let mut r = restart(&e, env.clone());
    assert_eq!(r.open_alerts().len(), 1);
    assert_eq!(r.group_counts()["t.burst"], 1);

    // The window continues: two more logins reach five.
    assert!(r.process(&ev(&env, login.clone())).is_empty());
    assert_eq!(opened_rules(&r.process(&ev(&env, login))), vec!["t.burst"]);
    // The sequence continues.
    advance(&env, 60);
    assert_eq!(
        opened_rules(&r.process(&ev(&env, json!({"k": "b", "source": {"ip": "192.0.2.1"}})))),
        vec!["s.chain"]
    );
    // The open alert keeps deduplicating.
    assert_eq!(
        kinds(&r.process(&ev(&env, json!({"k": "hit"})))),
        vec!["updated"]
    );
    // The absence clock survived.
    advance(&env, 3_600);
    let a = r.tick(env.now());
    assert!(opened_rules(&a).contains(&"a.silent".to_owned()));

    // Without the restore, the window would have started over.
    let mut cold = engine(pack(RULES), env.clone());
    for _ in 0..2 {
        assert!(
            cold.process(&ev(
                &env,
                json!({"k": "login", "source": {"ip": "192.0.2.1"}})
            ))
            .is_empty()
        );
    }
}

#[test]
fn restore_keeps_mutes_reports_and_runtime_toggles() {
    let env = env();
    let mut e = engine(pack(RULES), env.clone());
    e.add_mute(MuteSpec {
        id: "m".into(),
        reason: "maintenance of the feed".into(),
        created_by: None,
        scope: MuteScope::Rules(vec!["m.hit".into()]),
        when: None,
        starts_at: None,
        expires_at: Timestamp(now(&env).0 + 3_600_000),
        max_severity: None,
        silent: false,
    })
    .unwrap();
    e.process(&ev(&env, json!({"k": "hit"})));
    e.set_rule_enabled("t.burst", false);
    let mut r = restart(&e, env.clone());
    assert_eq!(r.mutes().len(), 1);
    assert_eq!(r.suppression_report("mute", "m").unwrap().count, 1);
    assert!(!r.rules().rule("t.burst").unwrap().enabled);
    assert!(
        r.process(&ev(&env, json!({"k": "hit"})))
            .iter()
            .all(|a| a.kind() == "suppressed")
    );
    assert_eq!(r.stats().rules["m.hit"].suppressed, 2);
}

#[test]
fn changed_rule_versions_start_fresh() {
    let env = env();
    let mut e = engine(pack(RULES), env.clone());
    for _ in 0..4 {
        e.process(&ev(
            &env,
            json!({"k": "login", "source": {"ip": "192.0.2.1"}}),
        ));
    }
    let snap = e.snapshot();
    let bumped = RULES.replacen(
        "id: t.burst\n    version: 1",
        "id: t.burst\n    version: 2",
        1,
    );
    let mut r = engine(pack(&bumped), env.clone());
    let report = r.restore(snap).unwrap();
    assert_eq!(report.dropped_rules, vec!["t.burst@1".to_owned()]);
    assert!(
        r.process(&ev(
            &env,
            json!({"k": "login", "source": {"ip": "192.0.2.1"}})
        ))
        .is_empty()
    );
}

#[test]
fn snapshot_format_is_checked() {
    let env = env();
    let e = engine(pack(RULES), env);
    let mut v: serde_json::Value = serde_json::from_str(&e.snapshot().to_json().unwrap()).unwrap();
    v["format"] = json!(99);
    let err = EngineSnapshot::from_json(&v.to_string()).unwrap_err();
    assert!(matches!(err, SnapshotError::Format { found: 99, .. }));
    assert!(EngineSnapshot::from_json("{").is_err());
}

#[test]
fn first_seen_memory_travels_with_the_snapshot() {
    let env = env();
    let rules = "  - {id: f, version: 1, severity: low, title: t, when: {field: v, exists: true}, first_seen: {value: v}}\n";
    let mut e = Engine::new(
        pack(rules),
        Box::new(MemoryStateStore::default()),
        env.clone(),
    );
    assert_eq!(opened(&e.process(&ev(&env, json!({"v": "x"})))).len(), 1);
    let snap = EngineSnapshot::from_json(&e.snapshot().to_json().unwrap()).unwrap();
    let mut r = Engine::new(
        pack(rules),
        Box::new(MemoryStateStore::default()),
        env.clone(),
    );
    r.restore(snap).unwrap();
    assert_eq!(r.state_store_stats().entries, 1);
    assert!(
        r.process(&ev(&env, json!({"v": "x"})))
            .iter()
            .all(|a| a.kind() != "opened"),
        "x already known"
    );
    assert_eq!(opened(&r.process(&ev(&env, json!({"v": "y"})))).len(), 1);
}

#[test]
fn tumbling_buckets_survive_a_json_round_trip() {
    // Regression: integer bucket keys inside the tagged window state broke JSON restore.
    const TUMBLING: &str = r#"
  - id: t.hourly
    version: 1
    severity: low
    title: hourly
    when: { field: k, eq: x }
    threshold: { window: 1h, type: tumbling, by: [source.ip], distinct: user.name, gte: 3 }
"#;
    let env = env();
    let mut e = engine(pack(TUMBLING), env.clone());
    for user in ["a", "b"] {
        assert!(
            e.process(&ev(
                &env,
                json!({"k": "x", "source": {"ip": "192.0.2.9"}, "user": {"name": user}})
            ))
            .is_empty()
        );
        advance(&env, 60);
    }
    let json = e.snapshot().to_json().unwrap();
    let mut r = engine(pack(TUMBLING), env.clone());
    let report = r
        .restore(EngineSnapshot::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(report.restored_rules, vec!["t.hourly@1".to_owned()]);
    // A repeated user adds nothing; a third distinct user in the same bucket fires.
    assert!(
        r.process(&ev(
            &env,
            json!({"k": "x", "source": {"ip": "192.0.2.9"}, "user": {"name": "a"}})
        ))
        .is_empty()
    );
    let a = r.process(&ev(
        &env,
        json!({"k": "x", "source": {"ip": "192.0.2.9"}, "user": {"name": "c"}}),
    ));
    assert_eq!(opened_rules(&a), vec!["t.hourly"]);
}
