//! Suppression: noise lists, mutes, maintenance windows, and the accounting of what they hid.

mod common;

use common::*;
use rsh_alert::{
    AlertAction, EngineConfig, MaintenanceSpec, Millis, MuteScope, MuteSpec, Severity, Timestamp,
};
use rsh_base::Env;
use serde_json::{Value, json};

fn exploit_from(class: &str) -> Value {
    json!({"event": {"dataset": "rshoney.http"}, "source": {"ip": "192.0.2.50",
           "as": {"organization": {"name": "Example Research"}}},
           "rshoney": {"decoy": {"id": "dcy_fw", "exposure": "external_unattributed"},
                       "attribution": {"vuln": ["CVE-2023-1111"], "stage": "check", "source_class": class},
                       "estate": {"product_run": true}}})
}

fn suppressed(actions: &[AlertAction]) -> Vec<(String, Vec<String>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            AlertAction::Suppressed { firing } => Some((
                firing.rule_id.clone(),
                firing
                    .by
                    .iter()
                    .map(|b| format!("{}:{}", b.kind, b.id))
                    .collect(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn known_scanner_is_collapsed_to_informational() {
    let env = env();
    let mut e = default_engine(env.clone());
    let a = e.process(&ev(&env, exploit_from("research_scanner")));
    assert_eq!(opened_rules(&a), vec!["info.research-scanner"]);
    assert_eq!(
        suppressed(&a),
        vec![(
            "med.known-exploit-product-run".to_owned(),
            vec!["known_scanner:known-scanners".to_owned()]
        )]
    );
    let rep = e
        .suppression_report("known_scanner", "known-scanners")
        .unwrap();
    assert_eq!(rep.count, 1);
    assert_eq!(rep.by_rule["med.known-exploit-product-run"], 1);
    assert_eq!(rep.by_severity[&Severity::Medium], 1);
    assert_eq!(rep.samples.len(), 1);
    assert_eq!(
        rep.samples[0].title,
        "Known exploit CVE-2023-1111 against a product we run"
    );
    assert_eq!(
        e.stats().rules["med.known-exploit-product-run"].suppressed,
        1
    );
}

#[test]
fn own_tooling_is_suppressed_and_counted() {
    let env = env();
    let mut e = default_engine(env.clone());
    let a = e.process(&ev(&env, exploit_from("own_tooling")));
    assert!(opened(&a).is_empty());
    assert_eq!(suppressed(&a).len(), 1);
    assert_eq!(
        e.suppression_report("own_tooling", "own-tooling")
            .unwrap()
            .count,
        1
    );
}

#[test]
fn lists_never_hide_critical() {
    let env = env();
    let mut e = default_engine(env.clone());
    let trip = json!({"event": {"dataset": "rshoney.honeytoken"}, "source": {"ip": "192.0.2.50"},
        "rshoney": {"attribution": {"source_class": "research_scanner"},
                    "honeytoken": {"id": "tok_1", "action": "tripped", "observed_on": "production"}}});
    let a = e.process(&ev(&env, trip));
    assert!(opened_rules(&a).contains(&"crit.honeytoken-production-use".to_owned()));
}

fn mute(id: &str, scope: MuteScope, expires_in_s: i64, env: &rsh_base::TestEnv) -> MuteSpec {
    MuteSpec {
        id: id.into(),
        reason: "noisy partner scan, ticket SOC-1".into(),
        created_by: Some("analyst".into()),
        scope,
        when: None,
        starts_at: None,
        expires_at: Timestamp(now(env).0 + expires_in_s * 1000),
        max_severity: None,
        silent: false,
    }
}

#[test]
fn a_silent_mute_keeps_the_alert_and_notifies_nobody() {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut m = mute("quiet", MuteScope::Global, 3600, &env);
    m.silent = true;
    e.add_mute(m).unwrap();
    let a = e.process(&ev(&env, exploit_from("unknown")));
    let opened: Vec<_> = a
        .iter()
        .filter_map(|x| match x {
            AlertAction::Opened { alert, routes } => Some((alert.silenced, routes.len())),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![(true, 0)]);
    assert!(suppressed(&a).is_empty());
    assert_eq!(e.open_alerts().len(), 1);
}

#[test]
fn an_alert_notifies_again_once_its_silent_mute_ran_out() {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut m = mute("quiet", MuteScope::Global, 60, &env);
    m.silent = true;
    e.add_mute(m).unwrap();
    e.process(&ev(&env, exploit_from("unknown")));
    env.advance(std::time::Duration::from_secs(3600));
    let a = e.process(&ev(&env, exploit_from("unknown")));
    let notified = a.iter().any(|x| {
        matches!(x, AlertAction::Updated { alert, routes, renotified: true }
            if !alert.silenced && !routes.is_empty())
    });
    assert!(notified, "{a:?}");
}

#[test]
fn mutes_require_reason_and_bounded_expiry() {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut m = mute("m1", MuteScope::Global, 3600, &env);
    m.reason = "  ".into();
    assert!(e.add_mute(m).unwrap_err().to_string().contains("reason"));
    let m = mute("m2", MuteScope::Global, -1, &env);
    assert!(e.add_mute(m).unwrap_err().to_string().contains("future"));
    let m = mute("m3", MuteScope::Global, 31 * 86_400, &env);
    assert!(e.add_mute(m).unwrap_err().to_string().contains("at most"));
    let m = mute("m4", MuteScope::Rules(vec![]), 3600, &env);
    assert!(e.add_mute(m).is_err());
    let m = mute("m5", MuteScope::Global, 3600, &env);
    assert!(e.add_mute(m.clone()).is_ok());
    assert!(e.add_mute(m).unwrap_err().to_string().contains("duplicate"));
}

#[test]
fn per_rule_mute_with_condition_hides_and_reports_then_expires() {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut m = mute(
        "mute-partner",
        MuteScope::Rules(vec!["low.known-exploit-product-not-run".into()]),
        3600,
        &env,
    );
    m.when = Some(json!({"field": "source.ip", "cidr": "198.51.100.0/24"}));
    e.add_mute(m).unwrap();
    let x = |ip: &str| json!({"source": {"ip": ip}, "rshoney": {"attribution": {"vuln": ["CVE-2020-1"]}}});

    let a = e.process(&ev(&env, x("198.51.100.4")));
    assert!(opened(&a).is_empty());
    assert_eq!(suppressed(&a)[0].1, vec!["mute:mute-partner"]);
    let a = e.process(&ev(&env, x("198.51.100.5")));
    assert_eq!(suppressed(&a).len(), 1);
    // Outside the condition: not hidden.
    let a = e.process(&ev(&env, x("203.0.113.5")));
    assert_eq!(opened_rules(&a), vec!["low.known-exploit-product-not-run"]);

    let rep = e.suppression_report("mute", "mute-partner").unwrap();
    assert!(rep.active);
    assert_eq!(rep.count, 2);
    assert_eq!(rep.samples.len(), 2);
    assert!(rep.samples.iter().all(|s| {
        s.entities
            .source
            .iter()
            .all(|ip| ip.starts_with("198.51.100."))
    }));

    // Expiry: the mute stops hiding, its report stays queryable.
    advance(&env, 3_601);
    e.tick(env.now());
    assert!(e.mutes().is_empty());
    let rep = e.suppression_report("mute", "mute-partner").unwrap();
    assert!(!rep.active);
    assert_eq!(rep.count, 2);
    let a = e.process(&ev(&env, x("198.51.100.6")));
    assert!(suppressed(&a).is_empty());
}

#[test]
fn global_mute_with_severity_cap() {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut m = mute("quiet-low", MuteScope::Global, 600, &env);
    m.max_severity = Some(Severity::Low);
    e.add_mute(m).unwrap();
    let low = json!({"source": {"ip": "192.0.2.1"}, "rshoney": {"attribution": {"vuln": ["CVE-2020-1"]}}});
    assert!(opened(&e.process(&ev(&env, low))).is_empty());
    let internal = json!({"event": {"dataset": "rshoney.smb"}, "source": {"ip": "10.0.0.9"},
                          "rshoney": {"decoy": {"id": "dcy_i", "exposure": "internal"}}});
    assert_eq!(opened(&e.process(&ev(&env, internal))).len(), 1);
    assert!(e.remove_mute("quiet-low"));
    assert!(!e.remove_mute("quiet-low"));
}

#[test]
fn maintenance_window_by_decoy_and_sensor_group() {
    let env = env();
    let start = now(&env);
    let cfg = EngineConfig {
        maintenance: vec![MaintenanceSpec {
            id: "patch-night".into(),
            reason: "re-imaging store file servers".into(),
            decoys: vec!["dcy_fs1".into()],
            sensors: vec![],
            sensor_groups: vec!["stores-north".into()],
            when: None,
            start,
            end: start.plus(Millis::hours(2)),
            repeat_every: Some(Millis::days(1)),
            until: Some(start.plus(Millis::days(3))),
            max_severity: None,
            calendar: None,
        }],
        ..EngineConfig::default()
    };
    let mut e = engine_cfg(
        rsh_alert::RulePack::default_pack().unwrap(),
        env.clone(),
        cfg,
    );
    let touch = |decoy: &str, group: &str| {
        json!({"event": {"dataset": "rshoney.smb"}, "source": {"ip": "10.0.0.9"},
               "rshoney": {"decoy": {"id": decoy, "exposure": "internal"}, "sensor": {"id": "sns_1", "group": group}}})
    };
    // During the window: hidden even though critical.
    let a = e.process(&ev(&env, touch("dcy_fs1", "stores-south")));
    assert_eq!(suppressed(&a)[0].1, vec!["maintenance:patch-night"]);
    let a = e.process(&ev(&env, touch("dcy_fs9", "stores-north")));
    assert_eq!(suppressed(&a).len(), 1);
    let a = e.process(&ev(&env, touch("dcy_fs9", "stores-south")));
    assert_eq!(opened(&a).len(), 1, "out of scope");
    // After the window: alerts again; next day's occurrence hides again.
    advance(&env, 3 * 3_600);
    let a = e.process(&ev(&env, touch("dcy_fs1", "stores-south")));
    assert_eq!(opened(&a).len(), 1);
    advance(&env, 22 * 3_600);
    let a = e.process(&ev(&env, touch("dcy_fs1", "stores-south")));
    assert_eq!(suppressed(&a).len(), 1);
    let rep = e.suppression_report("maintenance", "patch-night").unwrap();
    assert_eq!(rep.count, 3);
    assert_eq!(rep.by_severity[&Severity::Critical], 3);
}

#[test]
fn maintenance_validation() {
    let env = env();
    let mut e = default_engine(env.clone());
    let t = now(&env);
    let base = MaintenanceSpec {
        id: "w".into(),
        reason: "r".into(),
        decoys: vec![],
        sensors: vec![],
        sensor_groups: vec![],
        when: None,
        start: t,
        end: t.plus(Millis::hours(1)),
        repeat_every: None,
        until: None,
        max_severity: None,
        calendar: None,
    };
    assert!(e.add_maintenance(base.clone()).is_err(), "needs a scope");
    let scoped = MaintenanceSpec {
        decoys: vec!["d".into()],
        ..base.clone()
    };
    assert!(
        e.add_maintenance(MaintenanceSpec {
            end: t,
            ..scoped.clone()
        })
        .is_err()
    );
    assert!(
        e.add_maintenance(MaintenanceSpec {
            repeat_every: Some(Millis::days(1)),
            ..scoped.clone()
        })
        .is_err(),
        "repeat needs until"
    );
    assert!(
        e.add_maintenance(MaintenanceSpec {
            reason: String::new(),
            ..scoped.clone()
        })
        .is_err()
    );
    assert!(e.add_maintenance(scoped).is_ok());
    assert_eq!(e.maintenance_windows().len(), 1);
    assert!(e.remove_maintenance("w"));
}

#[test]
fn config_with_invalid_suppression_is_rejected_with_location() {
    let env = env();
    let mut cfg = EngineConfig::default();
    cfg.suppression_lists[0].when = json!({"field": "x", "equals": 1});
    let err = rsh_alert::Engine::with_config(
        rsh_alert::RulePack::default(),
        Box::new(rsh_alert::MemoryStateStore::default()),
        env,
        cfg,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("suppression_lists[0].when.equals"),
        "{err}"
    );
}
