//! Consistency rules given as data.

use rsh_core::Timestamp;
use rsh_core::persona::{
    ConsistencyRules, FindingCode, FindingSeverity, Persona, RulesError, check_rules,
};

const FW: &str = include_str!("fixtures/illustrative-persona-fw-edge-02.yaml");
const RULES: &str = include_str!("fixtures/illustrative-consistency-rules.yaml");

fn now() -> Timestamp {
    Timestamp::parse("2026-12-14T09:00:00Z").unwrap()
}

/// The fixture with `from` replaced by `to`.
fn persona(from: &str, to: &str) -> Persona {
    assert!(FW.contains(from), "{from}");
    Persona::from_yaml_str(&FW.replace(from, to)).expect("persona")
}

fn broken(p: &Persona, rules: &ConsistencyRules) -> Vec<(String, String)> {
    check_rules(p, rules, now())
        .into_iter()
        .map(|f| {
            assert_eq!(f.code, FindingCode::RuleViolated);
            (f.message.split('`').nth(1).unwrap().to_owned(), f.path)
        })
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

#[test]
fn a_consistent_persona_breaks_no_rule() {
    let rules = ConsistencyRules::from_yaml_str(RULES).unwrap();
    assert_eq!(rules.rules.len(), 5);
    let p = persona("persona: fw-edge-02", "persona: fw-edge-02");
    assert_eq!(broken(&p, &rules), []);
}

#[test]
fn each_contradiction_names_its_rule_and_fact() {
    let rules = ConsistencyRules::from_yaml_str(RULES).unwrap();
    for (from, to, expected) in [
        (
            "build: \"1396\"",
            "build: \"1517\"",
            vec![("build-of-7.2.4", "os.build")],
        ),
        (
            "release_date: 2023-01-26T00:00:00Z",
            "release_date: 2021-01-26T00:00:00Z",
            vec![("release-of-7.2", "os.release_date")],
        ),
        (
            "installed: 2023-04-17T09:02:44Z",
            "installed: 2022-12-01T00:00:00Z",
            vec![("release-of-7.2", "patch.installed")],
        ),
        (
            "serial: FGT60FTK00000000",
            "serial: FGT100F000000000",
            vec![("serial-follows-model", "facts.appliance.serial")],
        ),
        (
            "role: user",
            "role: guest",
            vec![("administrator-is-local", "accounts.*.role")],
        ),
    ] {
        assert_eq!(broken(&persona(from, to), &rules), pairs(&expected), "{to}");
    }
    // Another version: the build rule no longer applies.
    let other = persona("version: \"7.2.4\"", "version: \"7.2.5\"");
    assert_eq!(broken(&other, &rules), []);
}

#[test]
fn severity_and_messages_follow_the_rule_and_hide_secrets() {
    let rules = ConsistencyRules::from_yaml_str(
        "rules:\n  - id: weak\n    severity: warning\n    message: too long\n    require:\n      - { path: accounts.0.password, like: '????' }\n  - id: build\n    require:\n      - { path: os.build, equals: '1' }\n",
    )
    .unwrap();
    let findings = check_rules(&persona("fortios", "fortios"), &rules, now());
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].severity, FindingSeverity::Warning);
    assert_eq!(
        findings[0].message,
        "rule `weak`: too long; accounts.0.password is (not shown)"
    );
    assert_eq!(findings[1].severity, FindingSeverity::Error);
    assert_eq!(findings[1].message, "rule `build`: os.build is \"1396\"");
}

#[test]
fn a_missing_fact_fails_a_requirement_and_keeps_a_rule_off() {
    let rules = ConsistencyRules::from_yaml_str(
        "rules:\n  - id: needs\n    require:\n      - { path: facts.nothing.here, like: '*' }\n  - id: off\n    when:\n      - { path: facts.nothing, equals: 1 }\n    require:\n      - { path: os.build, equals: '0' }\n",
    )
    .unwrap();
    assert_eq!(
        broken(&persona("fortios", "fortios"), &rules),
        pairs(&[("needs", "facts.nothing.here")])
    );
}

#[test]
fn derived_values_can_be_named() {
    let rules = ConsistencyRules::from_yaml_str(
        "rules:\n  - id: name\n    require:\n      - { path: host.fqdn, like: 'fw-edge-02.*' }\n",
    )
    .unwrap();
    let p = persona("  fqdn: fw-edge-02.corp.northwind.example\n", "");
    assert_eq!(p.host.fqdn, None);
    assert_eq!(broken(&p, &rules), []);
}

#[test]
fn rules_that_cannot_be_applied_are_refused() {
    for (text, what) in [
        ("rules: [{id: a, require: []}]", "nothing is required"),
        (
            "rules: [{id: '', require: [{path: a, exists: true}]}]",
            "identifier",
        ),
        (
            "rules: [{id: a, require: [{path: a, exists: true}]}, {id: a, require: [{path: a, exists: true}]}]",
            "twice",
        ),
        ("rules: [{id: a, require: [{path: a}]}]", "no test"),
        (
            "rules: [{id: a, require: [{path: a, not_after: yesterday}]}]",
            "not a time",
        ),
        (
            "rules: [{id: a, require: [{path: a, version_at_least: x}]}]",
            "not a version",
        ),
    ] {
        match ConsistencyRules::from_yaml_str(text) {
            Err(RulesError::Invalid { message, .. }) => {
                assert!(message.contains(what), "{text}: {message}");
            }
            other => panic!("{text}: {other:?}"),
        }
    }
    match ConsistencyRules::from_yaml_str("rules: [{id: a, require: [], wen: []}]") {
        Err(RulesError::Parse { path, message }) => {
            assert!(path.starts_with("rules"), "{path}: {message}");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        ConsistencyRules::from_yaml_str(&" ".repeat((1 << 20) + 1)),
        Err(RulesError::TooLarge(_))
    ));
}
