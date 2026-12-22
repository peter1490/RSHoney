//! Fixed and sliding rate limits of a destination.

mod common;

use std::sync::Arc;

use common::*;
use rsh_alert::{AlertAction, Engine, EngineConfig, MemoryStateStore, RulePack};
use rsh_base::{Env, TestEnv};
use serde_json::json;

const RULE: &str = r#"
  - id: t.hit
    version: 1
    severity: high
    title: "hit from {{source.ip}}"
    when: { field: kind, eq: hit }
    dedup: { by: [source.ip] }
"#;

fn config(limit: &str) -> EngineConfig {
    EngineConfig::from_yaml(&format!(
        "auto_close: never\nrenotify: []\ndestinations:\n  - {{ name: chat, min_severity: low, \
         notify_on: [opened], rate_limit: {limit} }}\n"
    ))
    .unwrap()
}

fn limited(env: &Arc<TestEnv>, limit: &str) -> Engine {
    engine_cfg(pack(RULE), env.clone(), config(limit))
}

/// Opens a new alert at `minute` and says whether it was delivered at once.
fn hit(e: &mut Engine, env: &TestEnv, start: rsh_alert::Timestamp, minute: i64) -> bool {
    let wait = start.0 + minute * 60_000 - now(env).0;
    advance(env, u64::try_from(wait / 1000).unwrap());
    let actions = e.process(&ev(
        env,
        json!({"kind": "hit", "source": {"ip": format!("192.0.2.{minute}")}}),
    ));
    assert_eq!(kinds(&actions), ["opened"], "minute {minute}");
    !actions[0].routes().is_empty()
}

fn delivered(limit: &str) -> Vec<bool> {
    let env = env();
    let mut e = limited(&env, limit);
    let start = now(&env);
    [0, 50, 61, 62, 109, 111, 112, 122]
        .iter()
        .map(|m| hit(&mut e, &env, start, *m))
        .collect()
}

#[test]
fn a_sliding_limit_holds_in_every_period_where_a_fixed_one_does_not() {
    // Fixed: a window opens at minute 0 and the next at minute 61, so 50, 61 and 62 are three
    // deliveries in twelve minutes against a limit of two an hour.
    assert_eq!(
        delivered("{max: 2, per: 1h, overflow: drop}"),
        [true, true, true, true, false, false, false, true]
    );
    // Sliding: minute 61 takes the slot minute 0 gave back; the next comes back at minute
    // 110 (from minute 50), the one after at minute 121 (from 61).
    assert_eq!(
        delivered("{max: 2, per: 1h, overflow: drop, window: sliding}"),
        [true, true, true, false, false, true, false, true]
    );
}

#[test]
fn what_a_sliding_limit_holds_is_digested_once_per_period() {
    let env = env();
    let mut e = limited(&env, "{max: 1, per: 1h, window: sliding}");
    let start = now(&env);
    assert!(hit(&mut e, &env, start, 0));
    assert!(!hit(&mut e, &env, start, 10));
    assert!(!hit(&mut e, &env, start, 20));
    let due = |e: &mut Engine, minute: i64| {
        let wait = start.0 + minute * 60_000 - now(&env).0;
        advance(&env, u64::try_from(wait / 1000).unwrap());
        e.tick(env.now())
    };
    // A slot is free again at minute 60, but the digest waits its own period.
    assert!(due(&mut e, 60).is_empty());
    assert!(due(&mut e, 69).is_empty());
    let out = due(&mut e, 70);
    let [AlertAction::Digest { digest }] = out.as_slice() else {
        panic!("{out:?}");
    };
    assert_eq!((digest.total, digest.items.len()), (2, 2));
}

#[test]
fn the_sliding_log_survives_a_restart() {
    let env = env();
    let limit = "{max: 2, per: 1h, overflow: drop, window: sliding}";
    let mut e = limited(&env, limit);
    let start = now(&env);
    assert!(hit(&mut e, &env, start, 0));
    assert!(hit(&mut e, &env, start, 1));
    let saved = e.snapshot().to_json().unwrap();
    let mut fresh = limited(&env, limit);
    fresh
        .restore(rsh_alert::EngineSnapshot::from_json(&saved).unwrap())
        .unwrap();
    assert!(!hit(&mut fresh, &env, start, 2));
    assert!(hit(&mut fresh, &env, start, 60));
}

#[test]
fn a_sliding_limit_is_bounded() {
    for (max, ok) in [(10_000, true), (10_001, false)] {
        let built = Engine::with_config(
            RulePack::default(),
            Box::new(MemoryStateStore::default()),
            env(),
            config(&format!("{{max: {max}, per: 1h, window: sliding}}")),
        );
        assert_eq!(built.is_ok(), ok, "{max}");
    }
}
