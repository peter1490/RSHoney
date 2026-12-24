//! `Updated` actions of a flooded alert are bounded (`update_burst`, `update_interval`), and
//! what is held back is sent later, carried by the closing, or kept in the snapshot.

mod common;

use common::*;
use rsh_alert::{AlertAction, Engine, EngineConfig, EngineSnapshot, Millis, RulePack};
use rsh_base::Env;
use serde_json::{Value, json};

const RULES: &str = r#"
  - id: t.flood
    version: 1
    severity: high
    title: "flood from {{source.ip}}"
    when: { field: source.ip, exists: true }
    dedup: { by: [source.ip] }
    auto_close: 1h
"#;

fn hit(ip: &str) -> Value {
    json!({"source": {"ip": ip}})
}

fn updates(actions: &[AlertAction]) -> Vec<u64> {
    actions
        .iter()
        .filter_map(|a| match a {
            AlertAction::Updated {
                alert,
                renotified: false,
                ..
            } => Some(alert.count),
            _ => None,
        })
        .collect()
}

fn flooded(cfg: EngineConfig, n: usize) -> (std::sync::Arc<rsh_base::TestEnv>, Engine, Vec<u64>) {
    let env = env();
    let mut e = engine_cfg(pack(RULES), env.clone(), cfg);
    let mut sent = Vec::new();
    for _ in 0..n {
        sent.extend(updates(&e.process(&ev(&env, hit("203.0.113.9")))));
    }
    (env, e, sent)
}

#[test]
fn a_flood_on_one_alert_costs_a_bounded_number_of_copies() {
    let (env, mut e, sent) = flooded(EngineConfig::default(), 1_000);
    // One `opened`, the burst, and nothing more at this instant.
    assert_eq!(sent, (2..=9).collect::<Vec<u64>>());
    assert_eq!(e.stats().updated, 999);
    assert_eq!(e.stats().updates_coalesced, 999 - 8);
    // The alert itself holds everything.
    assert_eq!(e.open_alerts()[0].count, 1_000);
    // Once an interval has passed, the state that was held back goes out, once.
    advance(&env, 1);
    let t = e.tick(env.now());
    assert_eq!(updates(&t), vec![1_000]);
    advance(&env, 10);
    assert!(updates(&e.tick(env.now())).is_empty(), "nothing is owed");
}

#[test]
fn updates_slower_than_the_interval_are_all_sent() {
    let env = env();
    let mut e = engine(pack(RULES), env.clone());
    let mut sent = Vec::new();
    for _ in 0..30 {
        sent.extend(updates(&e.process(&ev(&env, hit("203.0.113.9")))));
        advance(&env, 1);
    }
    assert_eq!(sent, (2..=30).collect::<Vec<u64>>());
    assert_eq!(e.stats().updates_coalesced, 0);
}

#[test]
fn a_burst_of_zero_sends_every_update() {
    let cfg = EngineConfig {
        update_burst: 0,
        ..EngineConfig::default()
    };
    let (_, e, sent) = flooded(cfg, 100);
    assert_eq!(sent.len(), 99);
    assert_eq!(e.stats().updates_coalesced, 0);
}

#[test]
fn the_allowance_is_per_alert_and_refills_to_the_burst() {
    let env = env();
    let cfg = EngineConfig {
        update_burst: 2,
        update_interval: Millis::secs(10),
        ..EngineConfig::default()
    };
    let mut e = engine_cfg(pack(RULES), env.clone(), cfg);
    let step = |e: &mut Engine, ip: &str| updates(&e.process(&ev(&env, hit(ip)))).len();
    for ip in ["192.0.2.1", "192.0.2.2"] {
        let sent: usize = (0..10).map(|_| step(&mut e, ip)).sum();
        assert_eq!(sent, 2, "{ip}");
    }
    // A long quiet time earns no more than the burst.
    advance(&env, 600);
    let sent: usize = (0..10).map(|_| step(&mut e, "192.0.2.1")).sum();
    assert_eq!(sent, 2);
}

#[test]
fn closing_carries_what_was_held_back() {
    let (env, mut e, _) = flooded(EngineConfig::default(), 50);
    advance(&env, 3_601);
    let t = e.tick(env.now());
    let closed: Vec<u64> = t
        .iter()
        .filter_map(|a| match a {
            AlertAction::Closed { alert, .. } => Some(alert.count),
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![50]);
    assert!(updates(&t).is_empty(), "a closed alert owes nothing");
}

#[test]
fn a_snapshot_keeps_what_is_owed() {
    let (env, e, _) = flooded(EngineConfig::default(), 50);
    let text = e.snapshot().to_json().unwrap();
    let mut fresh = engine(pack(RULES), env.clone());
    fresh
        .restore(EngineSnapshot::from_json(&text).unwrap())
        .unwrap();
    advance(&env, 1);
    assert_eq!(updates(&fresh.tick(env.now())), vec![50]);
}

/// `tests/fixtures/snapshot-v1.json` was written by the previous version of the engine (no
/// held-back updates in it): three firings on one alert, one on another.
#[test]
fn a_snapshot_of_the_previous_version_is_read() {
    let env = env();
    advance(&env, 60);
    let text = include_str!("fixtures/snapshot-v1.json");
    let snap = EngineSnapshot::from_json(text).unwrap();
    let mut e = engine(RulePack::default_pack().unwrap(), env.clone());
    let report = e.restore(snap).unwrap();
    assert_eq!(report.open_alerts, 2);
    let counts: Vec<u64> = e.open_alerts().iter().map(|a| a.count).collect();
    assert_eq!(counts.iter().sum::<u64>(), 4, "{counts:?}");
    // The next firing of the older alert continues it and is reported.
    let a = e.process(&ev(
        &env,
        json!({"event": {"dataset": "rshoney.http"}, "source": {"ip": "198.51.100.9"},
               "rshoney": {"decoy": {"id": "dcy_a", "profile": "vendor-vpn@1"},
                           "attribution": {"vuln": ["CVE-2024-0001"], "stage": "trigger"},
                           "estate": {"product_run": true, "exposed_assets": 3}}}),
    ));
    assert!(opened(&a).is_empty(), "{a:?}");
    assert_eq!(updates(&a), vec![4]);
}
