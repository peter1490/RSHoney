//! Every rule of the default pack (docs/05 §6) with a positive and a negative synthetic event.

mod common;

use common::*;
use rsh_alert::{RuleKind, RulePack, Severity};
use rsh_base::TestEnv;
use serde_json::{Value, json};

/// Feeds `events` (each stamped `gap` seconds apart) to a fresh default engine and returns
/// (rules opened, times `rule` fired).
fn run(rule: &str, events: &[Value], gap: u64) -> (Vec<String>, u64) {
    let env = env();
    let mut e = default_engine(env.clone());
    let mut opened = Vec::new();
    for (i, x) in events.iter().enumerate() {
        if i > 0 {
            advance(&env, gap);
        }
        opened.extend(opened_rules(&e.process(&ev(&env, x.clone()))));
    }
    let fired = e.stats().rules.get(rule).map_or(0, |r| r.fired);
    (opened, fired)
}

fn positive(rule: &str, events: &[Value], gap: u64) {
    let (opened, fired) = run(rule, events, gap);
    assert!(
        opened.iter().any(|r| r == rule),
        "{rule} should open an alert; opened {opened:?}"
    );
    assert!(fired >= 1);
}

fn negative(rule: &str, events: &[Value], gap: u64) {
    let (opened, fired) = run(rule, events, gap);
    assert!(
        !opened.iter().any(|r| r == rule),
        "{rule} must not open; opened {opened:?}"
    );
    assert_eq!(fired, 0, "{rule} must not fire");
}

fn internal_smb() -> Value {
    json!({
        "event": {"dataset": "rshoney.smb"},
        "source": {"ip": "10.20.30.40"},
        "user": {"name": "STORE12\\cashier"},
        "rshoney": {"decoy": {"id": "dcy_fs1", "persona": "fs-store-12", "exposure": "internal"},
                    "session": {"id": "ses_1"}}
    })
}

fn exploit(vuln: &str, stage: &str, estate: Value) -> Value {
    json!({
        "event": {"dataset": "rshoney.http"},
        "source": {"ip": "203.0.113.57"},
        "rshoney": {
            "decoy": {"id": "dcy_fw", "profile": "fortinet-fortigate@7.2.4", "exposure": "external_unattributed"},
            "attribution": {"vuln": [vuln], "stage": stage, "source_class": "exploit_sprayer"},
            "estate": estate
        }
    })
}

fn cred(src: &str, user: &str, directory_match: bool) -> Value {
    json!({
        "event": {"dataset": "rshoney.credential"},
        "source": {"ip": src},
        "user": {"name": user},
        "rshoney": {"decoy": {"id": "dcy_owa", "exposure": "external_unattributed"},
                    "credential": {"service": "http", "result": "rejected", "directory_match": directory_match}}
    })
}

#[test]
fn pack_has_one_rule_per_bullet_of_section_6() {
    let p = RulePack::default_pack().unwrap();
    let count = |s: Severity| p.rules.iter().filter(|r| r.severity == s).count();
    // docs/05 §6: 5 critical, 4 high, 3 medium, 2 low, 2 informational bullets. One rule more
    // at medium: an exploit whose exposure is unknown (neither the Medium nor the Low row).
    assert_eq!(count(Severity::Critical), 5);
    assert_eq!(count(Severity::High), 4);
    assert_eq!(count(Severity::Medium), 4);
    assert_eq!(count(Severity::Low), 2);
    assert_eq!(count(Severity::Informational), 2);
    assert!(
        p.rules
            .iter()
            .all(|r| r.enabled && !r.references.is_empty())
    );
    assert!(
        p.rules
            .iter()
            .any(|r| matches!(r.kind, RuleKind::Threshold(_)))
    );
    assert!(
        p.rules
            .iter()
            .any(|r| matches!(r.kind, RuleKind::Sequence(_)))
    );
    assert!(
        p.rules
            .iter()
            .any(|r| matches!(r.kind, RuleKind::FirstSeen(_)))
    );
}

#[test]
fn crit_internal_decoy_interaction() {
    let r = "crit.internal-decoy-interaction";
    positive(r, &[internal_smb()], 1);
    let mut declared = internal_smb();
    declared["rshoney"]["source"] = json!({"declared_scanner": true});
    negative(r, &[declared], 1);
    let mut own = internal_smb();
    own["rshoney"]["attribution"] = json!({"source_class": "own_tooling"});
    negative(r, &[own], 1);
    let mut external = internal_smb();
    external["rshoney"]["decoy"]["exposure"] = json!("external_unattributed");
    negative(r, &[external], 1);
}

#[test]
fn internal_alert_is_critical_and_pages() {
    let env = env();
    let mut e = default_engine(env.clone());
    let actions = e.process(&ev(&env, internal_smb()));
    let a = opened(&actions)[0];
    assert_eq!(a.severity, Severity::Critical);
    assert_eq!(a.title, "Internal decoy dcy_fs1 touched by 10.20.30.40");
    assert!(a.entities.user.contains("STORE12\\cashier"));
    assert!(a.entities.session.contains("ses_1"));
    assert_eq!(destinations(&actions[0]), vec!["chat", "paging", "siem"]);
}

#[test]
fn crit_honeytoken_production_use() {
    let r = "crit.honeytoken-production-use";
    let trip = |on: &str| {
        json!({"event": {"dataset": "rshoney.honeytoken"}, "source": {"ip": "192.0.2.10"},
               "rshoney": {"honeytoken": {"id": "tok_1", "kind": "credential", "action": "tripped",
                                          "observed_on": on, "observed_system": "vpn-gw-01",
                                          "planted_decoy": "dcy_fs1"}}})
    };
    positive(r, &[trip("production")], 1);
    negative(r, &[trip("decoy")], 1);
}

#[test]
fn crit_credential_confirmed_valid() {
    let r = "crit.credential-confirmed-valid";
    let c = |v: bool| {
        let mut x = cred("198.51.100.7", "jdoe", true);
        x["rshoney"]["credential"]["confirmed_valid"] = json!(v);
        x
    };
    positive(r, &[c(true)], 1);
    negative(r, &[c(false)], 1);
}

#[test]
fn crit_novel_exploit_confirmed() {
    let r = "crit.novel-exploit-confirmed";
    let t = |s: &str| json!({"event": {"dataset": "rshoney.triage"}, "rshoney": {"triage": {"id": "tri_1", "status": s}}});
    positive(r, &[t("confirmed")], 1);
    negative(r, &[t("dismissed")], 1);
}

#[test]
fn crit_containment_breach() {
    let r = "crit.containment-breach";
    let c = |b: bool| {
        json!({"event": {"dataset": "rshoney.containment"},
                             "rshoney": {"decoy": {"id": "dcy_wp"}, "containment": {"breach": b, "detail": "egress allowed"}}})
    };
    positive(r, &[c(true)], 1);
    negative(r, &[c(false)], 1);
}

#[test]
fn high_targeted_branded_decoy() {
    let r = "high.targeted-branded-decoy";
    let t = |exposure: &str| {
        json!({"event": {"dataset": "rshoney.http"}, "source": {"ip": "198.51.100.99"},
        "rshoney": {"decoy": {"id": "dcy_brand", "exposure": exposure}, "attribution": {"source_class": "targeted"}}})
    };
    positive(r, &[t("external_branded")], 1);
    negative(r, &[t("external_unattributed")], 1);
}

#[test]
fn high_execution_then_manual() {
    let r = "high.execution-then-manual";
    let step = |actor: &str, stage: &str| {
        json!({"event": {"dataset": "rshoney.http"}, "source": {"ip": "203.0.113.9"},
        "rshoney": {"decoy": {"id": "dcy_wp"}, "session": {"id": "ses_x"}, "actor": {"id": actor},
                    "attribution": {"stage": stage, "vuln": ["CVE-2024-0001"]}}})
    };
    positive(
        r,
        &[step("act_1", "execution"), step("act_1", "interactive")],
        600,
    );
    // Command by a hands-on operator also counts as manual activity.
    let mut cmd = step("act_1", "execution");
    cmd["event"]["dataset"] = json!("rshoney.command");
    cmd["rshoney"]["attribution"] = json!({"source_class": "hands_on_operator"});
    positive(r, &[step("act_1", "execution"), cmd], 60);
    // Wrong order, different actors, too far apart.
    negative(
        r,
        &[step("act_1", "interactive"), step("act_1", "execution")],
        600,
    );
    negative(
        r,
        &[step("act_1", "execution"), step("act_2", "interactive")],
        600,
    );
    negative(
        r,
        &[step("act_1", "execution"), step("act_1", "interactive")],
        86_401,
    );
}

#[test]
fn high_new_malware_family() {
    let r = "high.new-malware-family";
    let a = |fam: Option<&str>| {
        let mut x = json!({"event": {"dataset": "rshoney.file"}, "source": {"ip": "203.0.113.2"},
                           "rshoney": {"decoy": {"id": "dcy_wp"}, "artifact": {"id": "art_1"}}});
        if let Some(f) = fam {
            x["rshoney"]["artifact"]["family"] = json!(f);
        }
        x
    };
    positive(r, &[a(Some("mirai"))], 1);
    negative(r, &[a(None)], 1);
    let (_, fired) = run(
        r,
        &[a(Some("mirai")), a(Some("mirai")), a(Some("gafgyt"))],
        10,
    );
    assert_eq!(fired, 2, "the same family is not new twice");
}

#[test]
fn high_exploit_exposed_assets_supersedes_medium() {
    let r = "high.exploit-exposed-assets";
    let estate = json!({"product_run": true, "exposed_assets": 3});
    positive(
        r,
        &[exploit("CVE-2024-21762", "trigger", estate.clone())],
        1,
    );
    let (opened, _) = run(
        r,
        &[exploit("CVE-2024-21762", "trigger", estate.clone())],
        1,
    );
    assert_eq!(
        opened,
        vec![r.to_owned()],
        "medium is superseded within the exploit group"
    );
    negative(r, &[exploit("CVE-2024-21762", "check", estate)], 1);
    negative(
        r,
        &[exploit(
            "CVE-2024-21762",
            "trigger",
            json!({"product_run": true, "exposed_assets": 0}),
        )],
        1,
    );
}

#[test]
fn med_known_exploit_product_run() {
    let r = "med.known-exploit-product-run";
    positive(
        r,
        &[exploit(
            "CVE-2023-1111",
            "check",
            json!({"product_run": true}),
        )],
        1,
    );
    negative(
        r,
        &[exploit(
            "CVE-2023-1111",
            "check",
            json!({"product_run": false}),
        )],
        1,
    );
}

#[test]
fn med_credential_real_usernames() {
    let r = "med.credential-real-usernames";
    positive(r, &[cred("198.51.100.7", "jdoe", true)], 1);
    negative(r, &[cred("198.51.100.7", "admin", false)], 1);
}

#[test]
fn med_novel_candidate() {
    let r = "med.novel-candidate";
    let t = |s: &str| {
        json!({"event": {"dataset": "rshoney.triage"}, "source": {"ip": "203.0.113.70"},
                             "rshoney": {"novelty": 0.93, "triage": {"id": "tri_9", "status": s}}})
    };
    positive(r, &[t("candidate")], 1);
    negative(r, &[t("dismissed")], 1);
}

#[test]
fn low_known_exploit_product_not_run() {
    let r = "low.known-exploit-product-not-run";
    positive(
        r,
        &[exploit(
            "CVE-2022-2222",
            "trigger",
            json!({"product_run": false}),
        )],
        1,
    );
    // An unknown exposure is not "not run": it has its own rule.
    negative(r, &[exploit("CVE-2022-2222", "trigger", json!({}))], 1);
    negative(
        r,
        &[exploit(
            "CVE-2022-2222",
            "trigger",
            json!({"product_run": true}),
        )],
        1,
    );
}

#[test]
fn med_known_exploit_exposure_unknown() {
    let r = "med.known-exploit-exposure-unknown";
    positive(r, &[exploit("CVE-2022-2222", "trigger", json!({}))], 1);
    // An estate block without an answer about the product is still no answer.
    positive(
        r,
        &[exploit(
            "CVE-2022-2222",
            "check",
            json!({"correlation": "unknown"}),
        )],
        1,
    );
    for known in [json!({"product_run": true}), json!({"product_run": false})] {
        negative(r, &[exploit("CVE-2022-2222", "trigger", known)], 1);
    }
    // Medium, not low: nothing lowers the severity for want of an answer, and the title says
    // that nothing is known.
    let env: std::sync::Arc<TestEnv> = env();
    let mut e = default_engine(env.clone());
    let a = e.process(&ev(&env, exploit("CVE-2022-2222", "trigger", json!({}))));
    assert_eq!(opened(&a)[0].severity, Severity::Medium);
    assert!(
        opened(&a)[0]
            .title
            .contains("whether we run the product is unknown"),
        "{}",
        opened(&a)[0].title
    );
    assert_eq!(destinations(&a[0]), vec!["siem"]);
}

#[test]
fn low_bruteforce_generic() {
    let r = "low.bruteforce-generic";
    let burst: Vec<Value> = (0..10)
        .map(|i| cred("203.0.113.66", &format!("u{i}"), false))
        .collect();
    positive(r, &burst, 30);
    negative(r, &burst[..9], 30);
    // Ten attempts spread over 30 minutes never put ten in one 10-minute window.
    negative(r, &burst, 180);
    let real: Vec<Value> = (0..10)
        .map(|i| cred("203.0.113.66", &format!("u{i}"), true))
        .collect();
    negative(r, &real, 30);
}

#[test]
fn info_commodity_scanning() {
    let r = "info.commodity-scanning";
    let s = |ds: &str| {
        json!({"event": {"dataset": ds}, "source": {"ip": "192.0.2.200"},
                              "rshoney": {"decoy": {"id": "dcy_a"}, "attribution": {"source_class": "commodity_bot", "stage": "check"}}})
    };
    positive(r, &[s("rshoney.http")], 1);
    negative(r, &[s("rshoney.credential")], 1);
    let mut with_vuln = s("rshoney.http");
    with_vuln["rshoney"]["attribution"]["vuln"] = json!(["CVE-2021-44228"]);
    negative(r, &[with_vuln], 1);
}

#[test]
fn info_research_scanner() {
    let r = "info.research-scanner";
    let s = |class: &str| {
        json!({"event": {"dataset": "rshoney.http"},
        "source": {"ip": "192.0.2.201", "as": {"organization": {"name": "Example Research"}}},
        "rshoney": {"decoy": {"id": "dcy_a"}, "attribution": {"source_class": class}}})
    };
    positive(r, &[s("research_scanner")], 1);
    negative(r, &[s("commodity_bot")], 1);
    let mut flagged = s("commodity_bot");
    flagged["rshoney"]["source"] = json!({"known_scanner": true});
    positive(r, &[flagged], 1);
}

#[test]
fn informational_and_low_reach_no_destination() {
    let env: std::sync::Arc<TestEnv> = env();
    let mut e = default_engine(env.clone());
    let a = e.process(&ev(
        &env,
        exploit("CVE-2022-2222", "trigger", json!({"product_run": false})),
    ));
    assert_eq!(opened(&a)[0].severity, Severity::Low);
    assert!(
        a[0].routes().is_empty(),
        "the SIEM receives medium and above only"
    );
    let a = e.process(&ev(
        &env,
        exploit("CVE-2023-1111", "check", json!({"product_run": true})),
    ));
    assert_eq!(destinations(&a[0]), vec!["siem"]);
}
