//! Shared test helpers. Events use documentation address ranges and synthetic identifiers.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use rsh_alert::{Alert, AlertAction, Engine, EngineConfig, MemoryStateStore, RulePack, Timestamp};
use rsh_base::{Env, TestEnv};
use serde_json::{Value, json};

/// 2026-12-14T00:00:00Z.
pub const START: u64 = 1_797_206_400;

pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(START, 7))
}

pub fn now(env: &TestEnv) -> Timestamp {
    Timestamp::from_system(env.now())
}

pub fn ts(env: &TestEnv) -> String {
    now(env).to_rfc3339()
}

pub fn advance(env: &TestEnv, secs: u64) {
    env.advance(Duration::from_secs(secs));
}

/// `v` stamped with the environment's current time.
pub fn ev(env: &TestEnv, mut v: Value) -> Value {
    v["@timestamp"] = json!(ts(env));
    v
}

/// `v` stamped `secs_ago` seconds before the environment's current time.
pub fn ev_ago(env: &TestEnv, secs_ago: i64, mut v: Value) -> Value {
    v["@timestamp"] = json!(Timestamp(now(env).0 - secs_ago * 1000).to_rfc3339());
    v
}

pub fn pack(rules_yaml: &str) -> RulePack {
    let src = format!("format: 1\npack: test\nversion: 1\nrules:\n{rules_yaml}");
    match RulePack::from_yaml(&src) {
        Ok(p) => p,
        Err(e) => panic!("pack failed to load: {e}\n{src}"),
    }
}

pub fn engine(pack: RulePack, env: Arc<TestEnv>) -> Engine {
    Engine::new(pack, Box::new(MemoryStateStore::default()), env)
}

pub fn engine_cfg(pack: RulePack, env: Arc<TestEnv>, cfg: EngineConfig) -> Engine {
    match Engine::with_config(pack, Box::new(MemoryStateStore::default()), env, cfg) {
        Ok(e) => e,
        Err(e) => panic!("config rejected: {e}"),
    }
}

pub fn default_engine(env: Arc<TestEnv>) -> Engine {
    engine(RulePack::default_pack().expect("default pack"), env)
}

pub fn opened(actions: &[AlertAction]) -> Vec<&Alert> {
    actions
        .iter()
        .filter_map(|a| match a {
            AlertAction::Opened { alert, .. } => Some(alert),
            _ => None,
        })
        .collect()
}

pub fn opened_rules(actions: &[AlertAction]) -> Vec<String> {
    opened(actions).iter().map(|a| a.rule_id.clone()).collect()
}

pub fn kinds(actions: &[AlertAction]) -> Vec<&'static str> {
    actions.iter().map(AlertAction::kind).collect()
}

pub fn destinations(action: &AlertAction) -> Vec<String> {
    let mut d: Vec<String> = action
        .routes()
        .iter()
        .map(|r| r.destination.clone())
        .collect();
    d.sort();
    d
}
