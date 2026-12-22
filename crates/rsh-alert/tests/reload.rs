//! Replacing the configuration from a versioned document: what changes, what survives, and
//! that a bad document changes nothing.

mod common;

use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_alert::{AlertAction, CloseReason, ConfigDocument, Engine, EngineSnapshot, LoadError};
use rsh_base::{Env, TestEnv};
use serde_json::{Value, json};

/// A match rule and a threshold rule (three in ten minutes).
const HIT: &str = r#"    - id: t.hit
      version: 1
      severity: high
      title: "hit"
      when: { field: kind, eq: hit }
      dedup: { by: [rshoney.decoy.id] }
      renotify: [15m]
      auto_close: 2d
"#;

fn burst(version: u32) -> String {
    format!(
        "    - id: t.burst\n      version: {version}\n      severity: medium\n      title: burst\n      \
         when: {{ field: kind, eq: probe }}\n      threshold: {{ gte: 3, window: 10m, by: [source.ip] }}\n"
    )
}

const EXTRA: &str = r#"    - id: t.extra
      version: 1
      severity: low
      title: "extra"
      when: { field: kind, eq: extra }
"#;

/// A document; `rest` supplies `destinations`, `mutes` and `maintenance`.
fn document(version: &str, rules: &[&str], rest: &str) -> ConfigDocument {
    let rules = if rules.is_empty() {
        "  rules: []\n".to_owned()
    } else {
        format!("  rules:\n{}", rules.concat())
    };
    let src = format!(
        "version: '{version}'\nrules:\n  format: 1\n  pack: console\n  version: 1\n{rules}\
         suppression_lists: []\n{rest}"
    );
    ConfigDocument::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

const SIEM: &str = "destinations: [{name: siem, min_severity: low}]\nmutes: []\nmaintenance: []\n";

fn hit(decoy: &str) -> Value {
    json!({"kind": "hit", "rshoney": {"decoy": {"id": decoy}}})
}

fn probe() -> Value {
    json!({"kind": "probe", "source": {"ip": "192.0.2.9"}})
}

fn loaded(env: &Arc<TestEnv>, doc: &ConfigDocument) -> Engine {
    let mut e = engine(pack(HIT), env.clone());
    e.reload(doc).unwrap();
    e
}

#[test]
fn open_alerts_and_rule_state_survive_and_the_new_configuration_applies() {
    let env = env();
    let burst = burst(1);
    let mut e = loaded(&env, &document("1", &[HIT, &burst], SIEM));
    assert_eq!(e.active_version(), Some("1"));
    let first = e.process(&ev(&env, hit("dcy_1")));
    assert_eq!(destinations(&first[0]), ["siem"]);
    let id = first[0].alert().unwrap().id.clone();
    // Two of the three probes the threshold needs.
    for _ in 0..2 {
        assert!(e.process(&ev(&env, probe())).is_empty());
    }

    let chat = "destinations: [{name: chat, min_severity: low}]\nmutes: []\nmaintenance: []\n";
    let report = e
        .reload(&document("2", &[HIT, &burst, EXTRA], chat))
        .unwrap();
    assert_eq!(
        (report.version.as_str(), report.previous.as_deref()),
        ("2", Some("1"))
    );
    assert_eq!(
        (
            report.rules_kept,
            report.rules_started,
            report.rules_removed
        ),
        (2, 1, 0)
    );
    assert!(report.actions.is_empty(), "{:?}", report.actions);
    assert_eq!(e.active_version(), Some("2"));
    assert_eq!(e.config().destinations.len(), 1);
    assert_eq!(e.alert(&id).map(|a| a.count), Some(1));

    // The window kept its two probes, and the new route is used.
    let third = e.process(&ev(&env, probe()));
    assert_eq!(opened_rules(&third), ["t.burst"]);
    assert_eq!(destinations(&third[0]), ["chat"]);
    let again = e.process(&ev(&env, hit("dcy_1")));
    assert_eq!(kinds(&again), ["updated"]);
    assert_eq!(again[0].alert().unwrap().id, id);
    advance(&env, 16 * 60);
    let due = e.tick(env.now());
    assert!(
        due.iter()
            .any(|a| destinations(a) == ["chat"] && a.alert().is_some_and(|x| x.id == id)),
        "{due:?}"
    );
}

#[test]
fn a_new_version_of_a_rule_starts_again_and_a_removed_rule_closes_its_alerts() {
    let env = env();
    let v1 = burst(1);
    let mut e = loaded(&env, &document("1", &[HIT, &v1], SIEM));
    e.process(&ev(&env, hit("dcy_1")));
    for _ in 0..2 {
        e.process(&ev(&env, probe()));
    }
    let v2 = burst(2);
    let report = e.reload(&document("2", &[&v2], SIEM)).unwrap();
    assert_eq!(
        (
            report.rules_kept,
            report.rules_started,
            report.rules_removed
        ),
        (0, 1, 1)
    );
    let [AlertAction::Closed { alert, routes }] = report.actions.as_slice() else {
        panic!("{:?}", report.actions);
    };
    assert_eq!(alert.rule_id, "t.hit");
    assert_eq!(alert.close_reason, Some(CloseReason::RuleRemoved));
    assert_eq!(routes.len(), 1);
    assert!(e.open_alerts().is_empty());
    // The new version of the threshold forgot the two probes.
    assert!(e.process(&ev(&env, probe())).is_empty());
}

#[test]
fn a_bad_document_is_refused_as_a_whole() {
    let env = env();
    let mut e = loaded(&env, &document("7", &[HIT], SIEM));
    let bad_rule = "    - id: t.bad\n      version: 1\n      severity: enormous\n      title: x\n";
    let rest = "destinations: [{name: a, min_severity: low}, {name: a, min_severity: low}]\n\
                mutes: [{id: m, reason: '', scope: global, expires_at: '2026-12-15T00:00:00Z'}]\n\
                maintenance: [{id: w, reason: r, start: '2026-12-14T00:00:00Z', end: '2026-12-15T00:00:00Z'}]\n";
    let doc = document("8", &[EXTRA, bad_rule], rest);
    let check = e.check_config(&doc).unwrap_err();
    let err = e.reload(&doc).unwrap_err();
    assert_eq!(check, err);
    let places: Vec<&str> = err.issues().iter().map(|i| i.location.as_str()).collect();
    for expected in [
        "rules.",
        "mutes[0].reason",
        "maintenance[0]",
        "destinations[1].name",
    ] {
        assert!(
            places.iter().any(|p| p.starts_with(expected)),
            "{expected}: {places:?}"
        );
    }
    // Nothing changed.
    assert_eq!(e.active_version(), Some("7"));
    assert_eq!(e.rules().rules.len(), 1);
    assert!(e.mutes().is_empty() && e.maintenance_windows().is_empty());
    let actions = e.process(&ev(&env, hit("dcy_1")));
    assert_eq!(destinations(&actions[0]), ["siem"]);

    let unnamed = document("", &[HIT], SIEM);
    assert!(e.reload(&unnamed).is_err());
    assert_eq!(e.active_version(), Some("7"));
}

#[test]
fn checking_a_document_changes_nothing_and_every_section_is_required() {
    let env = env();
    let e = engine(pack(HIT), env.clone());
    e.check_config(&document("1", &[EXTRA], SIEM)).unwrap();
    assert_eq!(e.active_version(), None);
    assert_eq!(e.rules().rules[0].id, "t.hit");
    let whole = "version: 3\nrules: {format: 1, pack: p, version: 1, rules: []}\n\
                 destinations: []\nsuppression_lists: []\nmutes: []\nmaintenance: []\n";
    assert_eq!(ConfigDocument::parse(whole).unwrap().version, "3");
    for section in [
        "rules",
        "destinations",
        "suppression_lists",
        "mutes",
        "maintenance",
    ] {
        let without: String = whole
            .lines()
            .filter(|l| !l.starts_with(&format!("{section}:")))
            .map(|l| format!("{l}\n"))
            .collect();
        let err = ConfigDocument::parse(&without).unwrap_err().to_string();
        assert!(err.contains(section), "{section}: {err}");
    }
    let big = " ".repeat(rsh_alert::MAX_DOCUMENT_BYTES + 1);
    assert!(matches!(
        ConfigDocument::parse(&big),
        Err(LoadError::TooLarge { .. })
    ));
}

#[test]
fn mutes_and_windows_are_the_documents_and_their_accounting_stays() {
    let env = env();
    let muted = "destinations: []\n\
        mutes: [{id: m, reason: noise, scope: global, expires_at: '2026-12-15T00:00:00Z'},\n\
                {id: old, reason: done, scope: global, expires_at: '2026-12-01T00:00:00Z'}]\n\
        maintenance: [{id: past, reason: r, decoys: [d], start: '2026-12-01T00:00:00Z', end: '2026-12-02T00:00:00Z'}]\n";
    let mut e = engine(pack(HIT), env.clone());
    let report = e.reload(&document("1", &[HIT], muted)).unwrap();
    assert_eq!(report.skipped, ["mute old", "maintenance past"]);
    assert_eq!(kinds(&e.process(&ev(&env, hit("dcy_1")))), ["suppressed"]);
    // A mute added at run time is replaced too.
    let mut added = e.mutes()[0].clone();
    added.id = "added".into();
    e.add_mute(added).unwrap();

    // The same mute again keeps its count; without it, the alert opens.
    e.reload(&document("2", &[HIT], muted)).unwrap();
    assert_eq!(e.mutes().len(), 1);
    assert_eq!(e.suppression_report("mute", "m").unwrap().count, 1);
    assert!(e.suppression_report("mute", "m").unwrap().active);
    e.reload(&document("3", &[HIT], SIEM)).unwrap();
    let report = e.suppression_report("mute", "m").unwrap();
    assert_eq!((report.count, report.active), (1, false));
    assert_eq!(opened_rules(&e.process(&ev(&env, hit("dcy_1")))), ["t.hit"]);
}

#[test]
fn what_is_held_for_a_removed_destination_is_handed_back() {
    let env = env();
    let digest = "destinations: [{name: mail, min_severity: low, digest: {every: 1h}}]\n\
                  mutes: []\nmaintenance: []\n";
    let mut e = loaded(&env, &document("1", &[HIT], digest));
    let actions = e.process(&ev(&env, hit("dcy_1")));
    assert!(actions[0].routes().is_empty());
    assert_eq!(e.held_notifications()["mail"], 1);
    let report = e.reload(&document("2", &[HIT], SIEM)).unwrap();
    let [AlertAction::Digest { digest }] = report.actions.as_slice() else {
        panic!("{:?}", report.actions);
    };
    assert_eq!((digest.destination.as_str(), digest.total), ("mail", 1));
    assert!(e.held_notifications().is_empty());
}

#[test]
fn after_a_restart_the_document_stays_authoritative() {
    let env = env();
    let burst = burst(1);
    let muted = "destinations: []\nmaintenance: []\n\
        mutes: [{id: m, reason: noise, scope: {rules: [t.hit]}, expires_at: '2026-12-15T00:00:00Z'}]\n";
    let mut e = loaded(&env, &document("1", &[HIT, &burst], muted));
    e.process(&ev(&env, hit("dcy_1")));
    for _ in 0..2 {
        e.process(&ev(&env, probe()));
    }
    let saved = e.snapshot();
    assert_eq!(saved.config_version.as_deref(), Some("1"));
    let saved = EngineSnapshot::from_json(&saved.to_json().unwrap()).unwrap();

    // Meanwhile the console removed the mute. A new worker loads the document, then the
    // snapshot.
    let current = document("2", &[HIT, &burst], SIEM);
    let mut fresh = loaded(&env, &current);
    let report = fresh.restore(saved).unwrap();
    assert!(report.dropped_rules.is_empty(), "{report:?}");
    assert_eq!(fresh.active_version(), Some("2"));
    assert!(fresh.mutes().is_empty());
    assert!(!fresh.suppression_report("mute", "m").unwrap().active);
    assert_eq!(fresh.suppression_report("mute", "m").unwrap().count, 1);
    assert_eq!(
        opened_rules(&fresh.process(&ev(&env, probe()))),
        ["t.burst"]
    );
    assert_eq!(
        opened_rules(&fresh.process(&ev(&env, hit("dcy_1")))),
        ["t.hit"]
    );
}

#[test]
fn the_document_made_from_a_configuration_loads() {
    let env = env();
    let config = rsh_alert::EngineConfig::default();
    let rules =
        rsh_alert::rule::yaml_to_json(rsh_alert::RulePack::default_pack_source(), 1 << 22).unwrap();
    let doc = ConfigDocument::from_config("first", rules, &config);
    let text = serde_json::to_string(&doc).unwrap();
    assert_eq!(ConfigDocument::parse(&text).unwrap(), doc);
    let mut e = default_engine(env);
    let report = e.reload(&doc).unwrap();
    assert_eq!(report.rules_started, 0);
    assert_eq!(report.rules_kept, e.rules().rules.len());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn arbitrary_documents_never_panic(
        text in "\\PC{0,300}",
        rules in prop_oneof![
            Just(json!(null)), Just(json!([])), Just(json!({"rules": 3})),
            Just(json!({"format": 1, "pack": "p", "version": 1, "rules": [{"id": 1}]})),
        ],
        version in "\\PC{0,200}",
    ) {
        let _ = ConfigDocument::parse(&text);
        let mut e = engine(pack(HIT), env());
        let doc = ConfigDocument::from_config(version, rules, e.config());
        let before = e.rules().rules.len();
        if e.reload(&doc).is_err() {
            prop_assert_eq!(e.rules().rules.len(), before);
            prop_assert_eq!(e.active_version(), None);
        }
    }
}
