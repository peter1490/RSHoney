//! Each evidence kind creates the link it should, and not the one it should not.

mod common;

use common::*;
use rsh_cluster::*;

#[test]
fn honeytoken_reuse_joins_across_everything_else() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0)
            .with(EvidenceKind::HoneytokenIssued, "AKIA-HONEY-0001")
            .with(EvidenceKind::TlsClient, "t13d-aaaa")
            .with_ip("203.0.113.5".parse().unwrap())
            .with(EvidenceKind::AutonomousSystem, "AS64500"),
    );
    let r = ingest(
        &mut c,
        obs("b", 3600)
            .with(EvidenceKind::HoneytokenUsed, "AKIA-HONEY-0001")
            .with(EvidenceKind::TlsClient, "t13d-bbbb")
            .with_ip("198.51.100.7".parse().unwrap())
            .with(EvidenceKind::AutonomousSystem, "AS64511"),
    );
    assert!(same(&c, "a", "b"));
    let link = c.link(&src("a"), &src("b")).unwrap();
    assert!(link.stored && link.transitive, "{link:?}");
    assert!(link.strength >= 0.95, "{}", link.strength);
    assert_eq!(link.classes.len(), 1);
    assert_eq!(link.classes[0].class, EvidenceClass::Honeytoken);
    let est = r
        .changes
        .iter()
        .find_map(|e| match &e.change {
            Change::LinkEstablished {
                classes,
                transitive,
                ..
            } => Some((classes.clone(), *transitive)),
            _ => None,
        })
        .unwrap();
    assert_eq!(est, (vec![EvidenceClass::Honeytoken], true));
    // The evidence pair is recorded with both events.
    let rec = c.link_record(&src("a"), &src("b")).unwrap();
    let contrib = rec.contributions.values().next().unwrap();
    assert_eq!(contrib.a.event.as_str(), "ses_a_0");
    assert_eq!(contrib.b.event.as_str(), "ses_b_3600");
    assert_eq!(rec.first_seen, at(3600));
    assert!(matches!(
        contrib.detail,
        ContributionDetail::Honeytoken {
            relation: TokenRelation::IssuedToAUsedByB,
            ..
        }
    ));
}

#[test]
fn honeytoken_issued_to_two_sources_links_nobody() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::HoneytokenIssued, "tok-page"),
    );
    ingest(
        &mut c,
        obs("b", 1).with(EvidenceKind::HoneytokenIssued, "tok-page"),
    );
    assert!(!same(&c, "a", "b"));
    assert!(c.link(&src("a"), &src("b")).is_none());
}

#[test]
fn honeytoken_co_use_links_users() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::HoneytokenUsed, "tok-leak"),
    );
    ingest(
        &mut c,
        obs("b", 1).with(EvidenceKind::HoneytokenUsed, "tok-leak"),
    );
    assert!(same(&c, "a", "b"));
    let l = c.link(&src("a"), &src("b")).unwrap();
    assert!((l.strength - 0.85).abs() < 0.01, "{}", l.strength);
}

#[test]
fn honeytoken_used_by_hundreds_is_discounted() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("issuer", 0).with(EvidenceKind::HoneytokenIssued, "tok-public"),
    );
    for i in 0..300 {
        ingest(
            &mut c,
            obs(&format!("u{i}"), 10 + i).with(EvidenceKind::HoneytokenUsed, "tok-public"),
        );
    }
    c.settle(None);
    assert_eq!(largest(&c), 1, "a publicly leaked token identifies nobody");
    check_invariants(&c);
}

#[test]
fn shared_payload_hash_links_and_public_exploit_links_nobody() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::PayloadHash, "AB12CD34"),
    );
    ingest(
        &mut c,
        obs("b", 1).with(EvidenceKind::PayloadHash, "ab12cd34 "),
    );
    assert!(same(&c, "a", "b"), "canonicalised hashes match");
    // A public exploit script used by 600 unrelated sources.
    for i in 0..600 {
        ingest(
            &mut c,
            obs(&format!("p{i}"), 100 + i).with(EvidenceKind::PayloadHash, "public-poc-sha"),
        );
    }
    c.settle(None);
    assert!(same(&c, "a", "b"));
    for i in 0..600 {
        assert_eq!(size_of(&c, &format!("p{i}")), 1);
    }
    let l = c.link(&src("p1"), &src("p2")).unwrap();
    assert_eq!(l.strength, 0.0);
    assert_eq!(l.contributions[0].population, 600);
    check_invariants(&c);
}

#[test]
fn webshell_secret_and_callback_link() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(
            EvidenceKind::WebshellSecret,
            Value::bytes(vec![0xde, 0xad, 0xbe, 0xef]),
        ),
    );
    ingest(
        &mut c,
        obs("b", 1).with(
            EvidenceKind::WebshellSecret,
            Value::bytes(vec![0xde, 0xad, 0xbe, 0xef]),
        ),
    );
    ingest(
        &mut c,
        obs("x", 0).with(EvidenceKind::CallbackDomain, "C2.Example.NET."),
    );
    ingest(
        &mut c,
        obs("y", 1).with(EvidenceKind::CallbackDomain, "c2.example.net"),
    );
    ingest(
        &mut c,
        obs("p", 0).with(EvidenceKind::CallbackAddress, "192.0.2.10:4444"),
    );
    ingest(
        &mut c,
        obs("q", 1).with(EvidenceKind::CallbackAddress, "[::ffff:192.0.2.10]:4444"),
    );
    assert!(same(&c, "a", "b"));
    assert!(same(&c, "x", "y"));
    assert!(same(&c, "p", "q"));
    assert!(!same(&c, "a", "x"));
}

#[test]
fn dropped_file_name_alone_is_not_enough() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::DroppedFileName, "/tmp/.x/kdevtmpfsi"),
    );
    ingest(
        &mut c,
        obs("b", 1).with(EvidenceKind::DroppedFileName, "/var/tmp/kdevtmpfsi"),
    );
    assert!(!same(&c, "a", "b"));
    let e = c.explain_pair(&src("a"), &src("b"));
    assert_eq!(e.verdict, PairVerdict::BelowJoinThreshold);
    assert!(e.direct.unwrap().stored);
}

#[test]
fn one_rare_fingerprint_never_joins_two_kinds_do() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::TlsClient, "t13d-rare-1"),
    );
    ingest(
        &mut c,
        obs("b", 1).with(EvidenceKind::TlsClient, "t13d-rare-1"),
    );
    assert!(!same(&c, "a", "b"));
    let l = c.link(&src("a"), &src("b")).unwrap();
    assert!(l.strength <= 0.3 + 1e-9 && !l.eligible);
    // A second, independent kind makes the combination meaningful.
    ingest(
        &mut c,
        obs("a", 2).with(EvidenceKind::SshClient, "SSH-2.0-rare"),
    );
    ingest(
        &mut c,
        obs("b", 3).with(EvidenceKind::SshClient, "SSH-2.0-rare"),
    );
    assert!(same(&c, "a", "b"));
    let l = c.link(&src("a"), &src("b")).unwrap();
    assert!(l.eligible && !l.transitive && l.strength > 0.8, "{l:?}");
}

#[test]
fn two_values_of_one_fingerprint_kind_are_not_a_combination() {
    let mut c = engine();
    for s in ["a", "b"] {
        ingest(
            &mut c,
            obs(s, 0)
                .with(EvidenceKind::TlsClient, "ja3-rare-1")
                .with(EvidenceKind::TlsClient, "ja4-rare-1"),
        );
    }
    assert!(!same(&c, "a", "b"));
}

#[test]
fn public_tool_fingerprint_across_a_thousand_sources_links_nobody() {
    let mut c = engine();
    for i in 0..1000 {
        ingest(
            &mut c,
            obs(&format!("s{i:04}"), i)
                .with(
                    EvidenceKind::TlsClient,
                    "t13d1516h2_8daaf6152771_e5627efa2ab1",
                )
                .with(
                    EvidenceKind::HttpHeaderOrder,
                    "Host,User-Agent,Accept,Accept-Encoding",
                )
                .with(EvidenceKind::ToolIdentity, "nuclei"),
        );
    }
    c.settle(None);
    assert_eq!(largest(&c), 1);
    let stats = c.stats();
    assert!(stats.links <= 1000 * 128 / 2, "{}", stats.links);
    c.maintain();
    assert_eq!(c.stats().links, 0, "links without weight are pruned");
    let e = c.explain_pair(&src("s0001"), &src("s0002"));
    assert!(matches!(
        e.verdict,
        PairVerdict::BelowJoinThreshold | PairVerdict::NotSufficientAlone
    ));
    check_invariants(&c);
}

#[test]
fn externally_common_fingerprints_contribute_nothing() {
    let mut c = engine();
    for s in ["a", "b"] {
        ingest(
            &mut c,
            obs(s, 0)
                .with_fingerprint(EvidenceKind::TlsClient, "chrome-ja4", Some(0.3))
                .with_fingerprint(EvidenceKind::Http2Client, "chrome-h2", Some(0.25)),
        );
    }
    assert!(!same(&c, "a", "b"));
    assert!(
        c.link(&src("a"), &src("b"))
            .is_none_or(|l| l.strength == 0.0)
    );
}

fn seq(n: usize, tag: &str) -> Vec<String> {
    (0..n).map(|i| format!("GET /{tag}/step{i}")).collect()
}

#[test]
fn similar_behaviour_links_dissimilar_does_not() {
    let mut c = engine();
    let timing = vec![900, 1100, 950, 1000, 1050, 980, 1020, 990, 1010, 1000, 970];
    ingest(
        &mut c,
        obs("a", 0).with_behaviour(seq(12, "x"), timing.clone()),
    );
    ingest(
        &mut c,
        obs("b", 1).with_behaviour(seq(12, "x"), timing.clone()),
    );
    ingest(&mut c, obs("z", 2).with_behaviour(seq(12, "other"), timing));
    assert!(same(&c, "a", "b"));
    assert!(!same(&c, "a", "z"));
    let l = c.link(&src("a"), &src("b")).unwrap();
    assert_eq!(l.classes[0].class, EvidenceClass::Behaviour);
    assert!(l.strength > 0.6);
    assert!(c.link(&src("a"), &src("z")).is_none());
}

#[test]
fn common_behaviour_is_discounted() {
    let mut c = engine();
    for i in 0..300 {
        ingest(
            &mut c,
            obs(&format!("bot{i}"), i).with_behaviour(seq(10, "wp-scan"), vec![]),
        );
    }
    c.settle(None);
    assert_eq!(largest(&c), 1);
}

#[test]
fn infrastructure_alone_never_joins() {
    let mut c = engine();
    for s in ["a", "b"] {
        ingest(
            &mut c,
            obs(s, 0)
                .with(EvidenceKind::Address, "203.0.113.9")
                .with(EvidenceKind::Network, "203.0.113.0/24")
                .with(EvidenceKind::AutonomousSystem, "64500")
                .with(EvidenceKind::HostingClass, "hosting"),
        );
    }
    assert!(!same(&c, "a", "b"));
    let e = c.explain_pair(&src("a"), &src("b"));
    let d = e.direct.unwrap();
    assert!(
        !d.stored && !d.eligible && d.strength <= 0.3 + 1e-9,
        "{d:?}"
    );
    // Configuration cannot make it otherwise.
    let mut cfg = ClusterConfig::default();
    cfg.infrastructure.class_cap = 0.7;
    assert!(cfg.validate().is_err());
}

#[test]
fn infrastructure_amplifies_other_evidence() {
    let mut c = engine();
    // One rare fingerprint (capped at 0.3) plus the same address (0.3): two classes, 0.51.
    for s in ["a", "b"] {
        ingest(
            &mut c,
            obs(s, 0)
                .with(EvidenceKind::TlsClient, "t13d-custom")
                .with(EvidenceKind::Address, "203.0.113.9"),
        );
    }
    assert!(same(&c, "a", "b"));
    // The same fingerprint plus only the same /24 stays below the threshold.
    for s in ["x", "y"] {
        ingest(
            &mut c,
            obs(s, 0)
                .with(EvidenceKind::SshClient, "SSH-2.0-custom")
                .with(EvidenceKind::Network, "198.51.100.0/24"),
        );
    }
    assert!(!same(&c, "x", "y"));
}

#[test]
fn empty_values_never_link() {
    let mut c = engine();
    for s in ["a", "b", "c"] {
        let r = ingest(
            &mut c,
            obs(s, 0)
                .with(EvidenceKind::PayloadHash, "")
                .with(EvidenceKind::CallbackDomain, "  ...")
                .with(EvidenceKind::HoneytokenUsed, ""),
        );
        assert_eq!(r.accepted_items, 0);
        assert_eq!(r.dropped_items, 3);
    }
    assert_eq!(largest(&c), 1);
    assert_eq!(c.stats().counters.items_dropped_empty, 9);
}

#[test]
fn invalid_utf8_values_link_and_display_safely() {
    let mut c = engine();
    let v = Value::bytes(vec![0xff, 0xfe, 0x00, 0x41]);
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::PayloadHash, v.clone()),
    );
    ingest(&mut c, obs("b", 0).with(EvidenceKind::PayloadHash, v));
    assert!(same(&c, "a", "b"));
    let l = c.link(&src("a"), &src("b")).unwrap();
    assert!(l.contributions[0].value.starts_with("0x"));
}
