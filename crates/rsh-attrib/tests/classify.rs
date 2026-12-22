//! Source classification over synthetic sessions.

use rsh_attrib::*;

fn approx(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn config() -> ClassifierConfig {
    ClassifierConfig {
        own_tooling: SourceList {
            cidrs: vec!["192.0.2.0/28".into(), "2001:db8:5::/48".into()],
            asns: vec![64_500],
            rdns_suffixes: vec!["scan.own.example".into()],
            user_agents: vec![],
        },
        research_scanners: SourceList {
            cidrs: vec!["198.51.100.0/24".into()],
            asns: vec![64_511],
            rdns_suffixes: vec![".research.example.net.".into()],
            user_agents: vec!["IllustrativeResearchBot".into()],
        },
        ..ClassifierConfig::default()
    }
}

fn classifier() -> Classifier {
    Classifier::new(config()).unwrap()
}

fn from(ip: &str) -> SessionFeatures {
    SessionFeatures {
        source_ip: Some(ip.parse().unwrap()),
        ..Default::default()
    }
}

fn features(c: &Classification) -> Vec<&str> {
    c.deciding.iter().map(|d| d.feature.as_str()).collect()
}

#[test]
fn own_tooling_by_network_asn_and_confirmed_rdns() {
    let c = classifier();
    let r = c.classify(&from("192.0.2.9"));
    assert_eq!(r.class, SourceClass::OwnTooling);
    assert_eq!(r.confidence, 1.0);
    assert_eq!(r.deciding[0].value, "192.0.2.9 in 192.0.2.0/28");
    assert_eq!(
        c.classify(&from("2001:db8:5:1::7")).class,
        SourceClass::OwnTooling
    );
    assert_eq!(c.classify(&from("192.0.2.16")).class, SourceClass::Unknown);

    let mut f = from("203.0.113.1");
    f.asn = Some(64_500);
    assert_eq!(c.classify(&f).class, SourceClass::OwnTooling);
    assert_eq!(c.classify(&f).deciding[0].value, "AS64500");

    // Own tooling decides even when it behaves like an attacker (it is our red team).
    let mut f = from("203.0.113.1");
    f.reverse_dns = Some("node3.SCAN.own.example.".into());
    f.reverse_dns_confirmed = true;
    f.interactive_commands = 40;
    f.furthest_stage = Some(Stage::Interactive);
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::OwnTooling);
    assert_eq!(features(&r), vec!["reverse_dns"]);
}

#[test]
fn unconfirmed_reverse_dns_is_ignored_and_noted() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.reverse_dns = Some("x.scan.own.example".into());
    let r = c.classify(&f);
    assert_ne!(r.class, SourceClass::OwnTooling);
    assert!(
        r.notes[0].contains("not forward-confirmed"),
        "{:?}",
        r.notes
    );
    // A look-alike suffix never matches.
    f.reverse_dns = Some("evilscan.own.example".into());
    f.reverse_dns_confirmed = true;
    assert_ne!(c.classify(&f).class, SourceClass::OwnTooling);
}

#[test]
fn research_scanner_by_list() {
    let c = classifier();
    let mut f = from("198.51.100.77");
    f.request_count = 3;
    f.furthest_stage = Some(Stage::Check);
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::ResearchScanner);
    assert!(approx(r.confidence, 0.95));
    let mut f = from("203.0.113.1");
    f.reverse_dns = Some("crawler-1.research.example.net".into());
    f.reverse_dns_confirmed = true;
    assert_eq!(c.classify(&f).class, SourceClass::ResearchScanner);
    let mut f = from("203.0.113.1");
    f.asn = Some(64_511);
    assert_eq!(c.classify(&f).class, SourceClass::ResearchScanner);
}

#[test]
fn research_membership_contradicted_by_behaviour() {
    let c = classifier();
    let mut f = from("198.51.100.77");
    f.distinct_exploits = 1;
    f.distinct_targets = 30;
    f.furthest_stage = Some(Stage::PayloadDelivery);
    f.automatic_follow_up = true;
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::ExploitSprayer);
    assert!(
        r.notes.iter().any(|n| n.contains("behaviour contradicts")),
        "{:?}",
        r.notes
    );
    // Interactive commands and organisation names contradict it too.
    let mut f = from("198.51.100.77");
    f.interactive_commands = 5;
    assert_eq!(c.classify(&f).class, SourceClass::HandsOnOperator);
    let mut f = from("198.51.100.77");
    f.org_specific_names = 1;
    assert_eq!(c.classify(&f).class, SourceClass::Targeted);
}

#[test]
fn a_user_agent_alone_never_makes_a_research_scanner() {
    let c = classifier();
    let ua = "Mozilla/5.0 (compatible; illustrativeresearchbot/2.1)";
    for stage in [None, Some(Stage::Check), Some(Stage::Trigger)] {
        // Anyone can send it: from an unknown address, or with an unverified reverse name.
        let mut f = from("203.0.113.1");
        f.user_agents = vec![ua.into()];
        f.reverse_dns = Some("crawler-1.research.example.net".into());
        f.furthest_stage = stage;
        let r = c.classify(&f);
        assert_ne!(r.class, SourceClass::ResearchScanner, "{stage:?}");
        assert!(r.notes.iter().any(|n| n.contains("not counted")), "{r:?}");
    }
    // With the scanner's own address it is recorded next to the fact that decides.
    let mut f = from("198.51.100.77");
    f.user_agents = vec![ua.into()];
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::ResearchScanner);
    assert_eq!(features(&r), vec!["source_ip", "user_agent"]);
}

#[test]
fn commodity_bot() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.request_count = 500;
    f.distinct_targets = 40;
    f.distinct_behaviours = 1;
    f.timing_cv = Some(0.1);
    f.known_tool = Some("illustrative-scanner".into());
    f.furthest_stage = Some(Stage::Check);
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::CommodityBot);
    // Bot 1.1, runner-up sprayer 0.35 (many targets, regular timing).
    assert!(approx(r.scores[0].score, 1.1));
    assert_eq!(r.scores[1].class, SourceClass::ExploitSprayer);
    assert!(approx(r.scores[1].score, 0.35));
    assert!(approx(r.confidence, 1.0 - 0.5 * (0.35 / 1.1)));
    assert_eq!(r.deciding.len(), 6);
    assert!(r.deciding.windows(2).all(|w| w[0].weight >= w[1].weight));
}

#[test]
fn exploit_sprayer() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.request_count = 60;
    f.distinct_targets = 50;
    f.distinct_exploits = 1;
    f.distinct_behaviours = 1;
    f.timing_cv = Some(0.2);
    f.automatic_follow_up = true;
    f.furthest_stage = Some(Stage::Trigger);
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::ExploitSprayer);
    assert!(approx(r.scores[0].score, 1.05));
    assert!(features(&r).contains(&"automatic_follow_up"));
}

#[test]
fn hands_on_operator() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.request_count = 30;
    f.distinct_targets = 1;
    f.interactive_commands = 12;
    f.timing_cv = Some(2.5);
    f.adaptation_events = 3;
    f.furthest_stage = Some(Stage::Interactive);
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::HandsOnOperator);
    assert!(approx(r.scores[0].score, 1.1));
    assert_eq!(
        features(&r),
        vec![
            "interactive_commands",
            "adaptation_events",
            "timing_cv",
            "furthest_stage"
        ]
    );
}

#[test]
fn targeted() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.distinct_targets = 2;
    f.org_specific_names = 2;
    f.branded_decoy_share = Some(1.0);
    f.interactive_commands = 1;
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::Targeted);
    assert!(approx(r.scores[0].score, 0.95));
    // Branded decoys alone are not enough.
    let mut f = from("203.0.113.1");
    f.distinct_targets = 2;
    f.branded_decoy_share = Some(1.0);
    assert_eq!(c.classify(&f).class, SourceClass::Unknown);
}

#[test]
fn ties_go_to_the_more_severe_class() {
    let c = classifier();
    let mut f = from("203.0.113.1");
    f.interactive_commands = 3; // hands-on 0.5
    f.distinct_exploits = 1; // sprayer 0.25
    f.furthest_stage = Some(Stage::Trigger); // sprayer 0.25
    let r = c.classify(&f);
    assert_eq!(r.class, SourceClass::HandsOnOperator);
    assert!(approx(r.confidence, 0.25), "a tie halves the confidence");
}

#[test]
fn nothing_decides() {
    let c = classifier();
    let r = c.classify(&SessionFeatures::default());
    assert_eq!(r.class, SourceClass::Unknown);
    assert_eq!(r.confidence, 0.0);
    assert!(r.deciding.is_empty());
    assert!(r.notes[0].contains("minimum score"));
}

#[test]
fn configuration_errors_and_serde() {
    let mut cfg = config();
    cfg.research_scanners.cidrs.push("nope".into());
    let e = Classifier::new(cfg).unwrap_err();
    assert_eq!(e, "research_scanners.cidrs[1]: invalid address in `nope`");
    let mut cfg = config();
    cfg.own_tooling.cidrs = vec!["192.0.2.0/40".into()];
    assert!(Classifier::new(cfg).unwrap_err().contains("too long"));

    let cfg: ClassifierConfig =
        serde_json::from_str(r#"{"own_tooling":{"cidrs":["192.0.2.0/24"]},"min_score":0.5}"#)
            .unwrap();
    assert_eq!(cfg.min_score, 0.5);
    assert_eq!(cfg.many_targets, 10);
    assert!(serde_json::from_str::<ClassifierConfig>(r#"{"min_scor":0.5}"#).is_err());
    let r = Classifier::new(cfg).unwrap().classify(&from("192.0.2.1"));
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(j["class"], "own_tooling");
}
