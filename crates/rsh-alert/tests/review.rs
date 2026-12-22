//! What a worker restart, a lagging clock, hostile event times and full caps must not do.

mod common;

use std::sync::Arc;

use common::*;
use rsh_alert::calendar::CalendarSpec;
use rsh_alert::{
    AlertAction, CloseReason, ConfigDocument, Engine, EngineConfig, EngineSnapshot, Severity,
    Timestamp,
};
use rsh_base::{Env, TestEnv};
use serde_json::{Value, json};

/// A match rule of the given severity, one alert per `source.ip`.
fn rule(id: &str, severity: &str) -> String {
    format!(
        "  - id: {id}\n    version: 1\n    severity: {severity}\n    title: \"{id}\"\n    \
         when: {{ field: kind, eq: {id} }}\n    dedup: {{ by: [source.ip] }}\n"
    )
}

fn event(kind: &str, host: u32) -> Value {
    json!({"kind": kind, "source": {"ip": format!("192.0.2.{host}")}})
}

fn config(yaml: &str) -> EngineConfig {
    EngineConfig::from_yaml(yaml).unwrap()
}

fn severities() -> String {
    ["informational", "low", "high", "critical"]
        .iter()
        .map(|s| rule(s, s))
        .collect()
}

#[test]
fn a_restore_closes_the_alerts_of_rules_that_were_removed_while_it_was_down() {
    let env = env();
    let mut old = engine(pack(&rule("gone", "high")), env.clone());
    old.process(&ev(&env, event("gone", 1)));
    let saved = old.snapshot().to_json().unwrap();

    let mut new = engine(pack(&rule("other", "high")), env.clone());
    let report = new
        .restore(EngineSnapshot::from_json(&saved).unwrap())
        .unwrap();
    assert_eq!(report.open_alerts, 1);
    let actions = new.tick(env.now());
    let [AlertAction::Closed { alert, .. }] = actions.as_slice() else {
        panic!("{actions:?}");
    };
    assert_eq!(alert.close_reason, Some(CloseReason::RuleRemoved));
    assert!(new.open_alerts().is_empty());
    assert!(new.tick(env.now()).is_empty());
}

/// A document with the mute `m` (and `extra` mutes), expiring `secs` from now.
fn mutes(env: &TestEnv, version: &str, secs: i64, extra: &str) -> ConfigDocument {
    let until = Timestamp(now(env).0 + secs * 1000).to_rfc3339();
    let src = format!(
        "version: '{version}'\nrules:\n  format: 1\n  pack: test\n  version: 1\n  rules:\n{}\
         suppression_lists: []\ndestinations: []\nmaintenance: []\n\
         mutes:\n- {{id: m, reason: r, scope: global, expires_at: '{until}'}}\n{extra}",
        rule("hit", "high")
    );
    ConfigDocument::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

const THIRTY_DAYS: i64 = 30 * 86_400;

#[test]
fn a_thirty_day_mute_is_accepted_when_the_engine_clock_lags() {
    let env = env();
    let mut e = engine(pack(&rule("hit", "high")), env.clone());
    // Written by a clock 61 s ahead of this one.
    let report = e.reload(&mutes(&env, "1", THIRTY_DAYS + 61, "")).unwrap();
    assert!(report.rejected.is_empty(), "{:?}", report.rejected);
    assert_eq!(e.mutes().len(), 1);
}

#[test]
fn an_invalid_mute_is_left_out_and_reported_and_the_rest_applies() {
    let env = env();
    let mut e = engine(pack(&rule("hit", "high")), env.clone());
    let good = "- {id: ok, reason: r, scope: global, expires_at: '2026-12-15T00:00:00Z'}\n";
    // Beyond any tolerance.
    let doc = mutes(&env, "2", THIRTY_DAYS + 301, good);
    let issues = e.check_config(&doc).unwrap_err();
    assert_eq!(issues.issues().len(), 1);
    let report = e.reload(&doc).unwrap();
    assert_eq!(report.rejected.len(), 1);
    assert_eq!(report.rejected[0].location, "mutes[0].expires_at");
    assert_eq!(e.active_version(), Some("2"));
    let ids: Vec<String> = e.mutes().into_iter().map(|m| m.id).collect();
    assert_eq!(ids, ["ok"]);
}

#[test]
fn retired_suppression_reports_stay_within_their_cap() {
    let env = env();
    let mut e = engine_cfg(
        pack(&rule("hit", "high")),
        env.clone(),
        config("limits: {max_suppression_reports: 10}\n"),
    );
    for i in 0..40 {
        let doc = mutes(&env, &i.to_string(), 3600, "");
        let mut doc = doc;
        doc.mutes[0].id = format!("m{i}");
        e.reload(&doc).unwrap();
        e.process(&ev(&env, event("hit", 1)));
        advance(&env, 1);
    }
    assert_eq!(e.suppression_reports().len(), 10);
    // Forty mutes and the two lists of the first pack, which the first reload retired.
    assert_eq!(e.stats().suppression_reports_dropped, 32);
    // The one in force and the latest retired ones are those kept.
    assert!(
        e.suppression_report("mute", "m39")
            .is_some_and(|r| r.active)
    );
    assert!(e.suppression_report("mute", "m31").is_some());
    assert!(e.suppression_report("mute", "m29").is_none());
}

#[test]
fn an_event_time_outside_the_calendar_leaves_the_snapshot_readable() {
    let env = env();
    let mut e = engine(pack(&rule("hit", "high")), env.clone());
    for (host, time) in [
        (1, "0000-01-01T00:00:00+10:00"),
        (2, "9999-12-31T23:59:59-10:00"),
    ] {
        let mut v = event("hit", host);
        v["@timestamp"] = json!(time);
        e.process(&v);
    }
    assert_eq!(e.open_alerts().len(), 2);
    let saved = e.snapshot().to_json().unwrap();
    EngineSnapshot::from_json(&saved).unwrap();
}

#[test]
fn a_placeholder_zone_is_no_time_zone() {
    for zone in ["Etc/Unknown", "etc/unknown", "Factory"] {
        let spec: CalendarSpec =
            serde_yaml_ng::from_str(&format!("{{at: '02:00', duration: 1h, time_zone: {zone}}}"))
                .unwrap();
        let src = format!(
            "maintenance:\n- {{id: w, reason: r, decoys: [d], start: '2026-12-14T00:00:00Z', \
             end: '2027-12-14T00:00:00Z', calendar: {}}}\n",
            serde_json::to_string(&spec).unwrap()
        );
        let built = Engine::with_config(
            pack("  []\n"),
            Box::new(rsh_alert::MemoryStateStore::default()),
            env(),
            config(&src),
        );
        assert!(built.is_err(), "{zone}");
    }
}

/// Holds everything for an hourly digest listing `max_items` alerts.
fn digesting(env: &Arc<TestEnv>, max_items: usize) -> Engine {
    let yaml = format!(
        "destinations: [{{name: siem, min_severity: informational, \
         digest: {{every: 1h, max_items: {max_items}}}}}]\n"
    );
    engine_cfg(pack(&severities()), env.clone(), config(&yaml))
}

#[test]
fn a_full_digest_lists_the_most_severe_and_every_critical() {
    let env = env();
    let mut e = digesting(&env, 2);
    let mut host = 0;
    for (kind, n) in [
        ("informational", 3),
        ("low", 1),
        ("high", 1),
        ("critical", 4),
    ] {
        for _ in 0..n {
            host += 1;
            e.process(&ev(&env, event(kind, host)));
        }
    }
    advance(&env, 3600);
    let actions = e.tick(env.now());
    let digest = actions
        .iter()
        .find_map(|a| match a {
            AlertAction::Digest { digest } => Some(digest),
            _ => None,
        })
        .expect("a digest");
    let listed: Vec<Severity> = digest.items.iter().map(|i| i.alert.severity).collect();
    assert_eq!(listed, [Severity::Critical; 4]);
    assert_eq!((digest.total, digest.omitted), (9, 5));
    assert_eq!(e.stats().digest_alerts_omitted, 5);
}

#[test]
fn a_rate_limit_lets_critical_alerts_through_unless_told_otherwise() {
    for (extra, delivered) in [("", 3), (", exempt_min_severity: null", 1)] {
        let env = env();
        let yaml = format!(
            "destinations: [{{name: siem, min_severity: informational, \
             rate_limit: {{max: 1, per: 1h, overflow: drop{extra}}}}}]\n"
        );
        let mut e = engine_cfg(pack(&severities()), env.clone(), config(&yaml));
        for host in 1..=3 {
            e.process(&ev(&env, event("critical", host)));
        }
        let d = e.destination_stats()["siem"].clone();
        assert_eq!(
            (d.delivered, d.dropped),
            (delivered, 3 - delivered),
            "{extra}"
        );
        assert_eq!(e.stats().notifications_dropped, 3 - delivered);
    }
}

fn open(e: &Engine) -> Vec<String> {
    let mut out: Vec<String> = e.open_alerts().iter().map(|a| a.rule_id.clone()).collect();
    out.sort();
    out
}

#[test]
fn a_full_table_of_open_alerts_gives_up_the_least_severe_first() {
    let env = env();
    let cfg = "auto_close: never\nlimits: {max_open_alerts: 2}\n";
    let mut e = engine_cfg(pack(&severities()), env.clone(), config(cfg));
    let hit = |e: &mut Engine, kind: &str, host: u32| {
        advance(&env, 1);
        e.process(&ev(&env, event(kind, host)))
    };
    hit(&mut e, "high", 1);
    hit(&mut e, "low", 2);
    hit(&mut e, "low", 3);
    // The older low one went, not the older high one.
    assert_eq!(open(&e), ["high", "low"]);
    assert!(
        e.open_alerts()
            .iter()
            .any(|a| a.entities.source.contains("192.0.2.3"))
    );

    hit(&mut e, "critical", 4);
    assert_eq!(open(&e), ["critical", "high"]);
    // Everything open is more severe: the newcomer is announced and closed at once.
    let actions = hit(&mut e, "informational", 5);
    assert_eq!(kinds(&actions), ["opened", "closed"]);
    assert_eq!(
        actions[1].alert().unwrap().close_reason,
        Some(CloseReason::Evicted)
    );
    assert_eq!(open(&e), ["critical", "high"]);
    assert_eq!(e.stats().open_alerts_evicted, 3);

    // The order survives a restart. The more severe alert is made the older one here, so
    // that use order alone would evict it.
    let mut old = engine_cfg(pack(&severities()), env.clone(), config(cfg));
    hit(&mut old, "critical", 6);
    hit(&mut old, "high", 7);
    let saved = old.snapshot().to_json().unwrap();
    let mut fresh = engine_cfg(pack(&severities()), env.clone(), config(cfg));
    fresh
        .restore(EngineSnapshot::from_json(&saved).unwrap())
        .unwrap();
    hit(&mut fresh, "critical", 8);
    assert_eq!(open(&fresh), ["critical", "critical"]);
}

#[test]
fn rule_groups_dropped_for_room_are_counted() {
    let env = env();
    let threshold = "  - id: t\n    version: 1\n    severity: low\n    title: t\n    \
                     when: { field: kind, eq: t }\n    \
                     threshold: { gte: 3, window: 10m, by: [source.ip] }\n";
    let mut e = engine_cfg(
        pack(threshold),
        env.clone(),
        config("limits: {max_groups_per_rule: 2}\n"),
    );
    for host in 1..=5 {
        e.process(&ev(&env, event("t", host)));
    }
    assert_eq!(e.stats().groups_dropped, 3);
}

#[test]
fn absence_keys_refused_for_room_are_counted() {
    let env = env();
    let absence = "  - id: a\n    version: 1\n    severity: low\n    title: a\n    \
                   when: { field: kind, eq: a }\n    \
                   absence: { after: 10m, by: [source.ip] }\n";
    let mut e = engine_cfg(
        pack(absence),
        env.clone(),
        config("limits: {max_absence_groups: 2}\n"),
    );
    for host in 1..=5 {
        e.process(&ev(&env, event("a", host)));
    }
    assert_eq!(e.stats().groups_dropped, 3);
}
