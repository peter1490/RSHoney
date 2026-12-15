//! Guard-rail matrix: for every rejection reason, a candidate that triggers it and a minimal
//! variation that does not; protected ranges for IPv4 and IPv6; allow-list precedence; expiry at
//! the boundary; caps; aggregation.

mod common;

use common::*;
use rsh_base::TestEnv;
use rsh_publish::compiler::CapScope;
use rsh_publish::indicator::{EvidenceRef, ExploitStage, HashAlgorithm, InvalidValue, SourceClass};
use rsh_publish::net::{Cidr, EMPTY_INPUT_DIGESTS, ProtectedCategory};
use rsh_publish::policy::{AggregationPolicy, PolicyError};
use rsh_publish::{
    AllowCategory, AllowEntry, AllowMatcher, CompileReport, FeedCompiler, FeedPolicy,
    IndicatorCandidate, IndicatorKind, RejectionReason, Timestamp,
};

fn compile(policy: FeedPolicy, cands: &[IndicatorCandidate]) -> CompileReport {
    FeedCompiler::new(policy).unwrap().compile_at(cands, now())
}

fn accepted(policy: FeedPolicy, c: IndicatorCandidate) {
    let r = compile(policy, &[c]);
    assert!(
        r.rejected.is_empty(),
        "unexpected rejection: {:?}",
        r.rejected
    );
    assert_eq!(r.feed.entries.len(), 1);
}

fn rejected(policy: FeedPolicy, c: IndicatorCandidate) -> RejectionReason {
    let r = compile(policy, &[c]);
    assert!(r.feed.entries.is_empty(), "unexpectedly published");
    assert_eq!(r.rejected.len(), 1);
    r.rejected[0].reason.clone()
}

fn allow(category: AllowCategory, matcher: AllowMatcher) -> AllowEntry {
    AllowEntry {
        category,
        matcher,
        note: "test".into(),
    }
}

// ---------------------------------------------------------------------------------------------
// input_limit

#[test]
fn input_limit() {
    let mut p = blocking();
    p.limits.max_candidates = 2;
    let cands = vec![
        cand(addr("198.18.0.1")),
        cand(addr("198.18.0.2")),
        cand(addr("198.18.0.3")),
    ];
    let r = compile(p.clone(), &cands);
    assert_eq!(r.feed.entries.len(), 2);
    assert_eq!(
        r.rejection_of(2),
        Some(&RejectionReason::InputLimit { max: 2 })
    );
    p.limits.max_candidates = 3;
    let r = compile(p, &cands);
    assert_eq!(r.feed.entries.len(), 3);
    assert!(r.rejected.is_empty());
}

// ---------------------------------------------------------------------------------------------
// invalid_value

#[test]
fn invalid_values() {
    let cases = [
        (url("not a url"), "url"),
        (url("ftp://evil.zz/x"), "scheme"),
        (url("http://user:pw@evil.zz/"), "credentials"),
        (url("http://evil.zz/x?a=1 b"), "ok"),
        (domain("-bad-.zz"), "domain"),
        (domain("evil"), "short"),
        (domain("evil.zz"), "ok"),
        (hash(HashAlgorithm::Sha256, "abc"), "hash"),
        (
            hash(HashAlgorithm::Sha256, &SHA256_A.replace('9', "g")),
            "hash",
        ),
        (hash(HashAlgorithm::Sha256, &SHA256_A.to_uppercase()), "ok"),
        (fp("ja3 x", "abc"), "fp"),
        (fp("ja3", "with space"), "fp"),
        (fp("JA3", "abc"), "ok"),
    ];
    for (value, expect) in cases {
        let c = cand(value.clone());
        if expect == "ok" {
            accepted(indicator_set(), c);
            continue;
        }
        let reason = rejected(indicator_set(), c);
        let RejectionReason::InvalidValue { error } = &reason else {
            panic!("{value:?}: {reason:?}");
        };
        match expect {
            "credentials" => assert_eq!(error, &InvalidValue::UrlCredentials),
            "short" => assert!(matches!(error, InvalidValue::DomainTooShort { .. })),
            "hash" => assert_eq!(error, &InvalidValue::Hash(HashAlgorithm::Sha256)),
            "fp" => assert!(matches!(error, InvalidValue::Fingerprint(_))),
            "url" | "scheme" => assert!(matches!(error, InvalidValue::Url(_))),
            "domain" => assert!(matches!(error, InvalidValue::Domain(_))),
            other => unreachable!("{other}"),
        }
    }
}

#[test]
fn invalid_confidence_and_long_url() {
    let mut c = cand(addr("198.18.0.1"));
    c.confidence = 101;
    assert_eq!(
        rejected(blocking(), c),
        RejectionReason::InvalidValue {
            error: InvalidValue::Confidence(101)
        }
    );
    let mut c = cand(addr("198.18.0.1"));
    c.confidence = 100;
    accepted(blocking(), c);

    let mut p = indicator_set();
    p.limits.max_url_len = 40;
    let long = format!("http://evil.zz/{}", "a".repeat(40));
    assert!(matches!(
        rejected(p.clone(), cand(url(&long))),
        RejectionReason::InvalidValue {
            error: InvalidValue::UrlTooLong { max: 40 }
        }
    ));
    accepted(p, cand(url("http://evil.zz/short")));
}

// ---------------------------------------------------------------------------------------------
// protected

#[test]
fn protected_ipv4_ranges() {
    use ProtectedCategory::*;
    let cases = [
        ("0.1.2.3", Reserved),
        ("10.20.30.40", Private),
        ("100.64.0.1", CarrierGradeNat),
        ("100.127.255.254", CarrierGradeNat),
        ("127.0.0.1", Loopback),
        ("169.254.169.254", LinkLocal),
        ("172.16.0.1", Private),
        ("172.31.255.255", Private),
        ("192.0.0.8", Reserved),
        ("192.0.2.1", Documentation),
        ("192.168.1.1", Private),
        ("198.51.100.7", Documentation),
        ("203.0.113.9", Documentation),
        ("224.0.0.251", Multicast),
        ("239.255.255.250", Multicast),
        ("240.0.0.1", Reserved),
        ("255.255.255.255", Reserved),
    ];
    for (a, category) in cases {
        let mut c = cand(addr(a));
        // Even the strongest evidence does not override a protected range.
        c.confidence = 100;
        c.evidence = vec![ev("sess-x", Some(ExploitStage::Interactive), true)];
        match rejected(blocking(), c) {
            RejectionReason::Protected { category: got, .. } => {
                assert_eq!(got, category, "{a}")
            }
            other => panic!("{a}: {other:?}"),
        }
    }
    // Neighbours just outside the ranges are publishable.
    for a in [
        "1.0.0.1",
        "11.0.0.1",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.255.255",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.18.0.1",
        "223.255.255.255",
    ] {
        accepted(blocking(), cand(addr(a)));
    }
}

#[test]
fn protected_ipv6_ranges() {
    use ProtectedCategory::*;
    let cases = [
        ("::", Reserved),
        ("::1", Loopback),
        ("64:ff9b::808:808", Reserved),
        ("64:ff9b:1::1", Reserved),
        ("100::1", Reserved),
        ("2001:db8::1", Documentation),
        ("3fff::1", Documentation),
        ("fc00::1", Private),
        ("fd12:3456::1", Private),
        ("fe80::1", LinkLocal),
        ("febf::1", LinkLocal),
        ("fec0::1", Reserved),
        ("ff02::1", Multicast),
        // IPv4-mapped addresses are canonicalised to IPv4 first.
        ("::ffff:10.0.0.1", Private),
        ("::ffff:127.0.0.1", Loopback),
    ];
    for (a, category) in cases {
        match rejected(blocking(), cand(addr(a))) {
            RejectionReason::Protected { category: got, .. } => {
                assert_eq!(got, category, "{a}")
            }
            other => panic!("{a}: {other:?}"),
        }
    }
    for a in [
        "2001:2::1",
        "2a00:1450::1",
        "2001:db9::1",
        "fbff::1",
        "::ffff:198.18.0.1",
    ] {
        accepted(blocking(), cand(addr(a)));
    }
}

#[test]
fn protected_networks_overlap() {
    // A network that contains a protected range, or sits inside one, is refused.
    let mut p = blocking();
    p.min_prefix_v4 = 8;
    p.min_prefix_v6 = 16;
    for n in [
        "192.0.2.0/25",
        "172.0.0.0/8",
        "10.1.0.0/16",
        "fe80::/64",
        "2001:d00::/24",
    ] {
        assert!(
            matches!(
                rejected(p.clone(), cand(net(n))),
                RejectionReason::Protected { .. }
            ),
            "{n}"
        );
    }
    accepted(p.clone(), cand(net("198.18.1.0/24")));
    accepted(p, cand(net("2001:2::/48")));
}

#[test]
fn operator_ranges_and_domains() {
    let mut p = indicator_set();
    p.own_ranges = vec![
        Cidr::parse("198.18.5.0/24").unwrap(),
        Cidr::parse("2001:2:0:5::/64").unwrap(),
    ];
    p.own_domains = vec!["vpn.ourco.zz".into()];
    for v in [
        addr("198.18.5.5"),
        addr("2001:2:0:5::99"),
        url("https://198.18.5.1/login"),
        url("https://[2001:2:0:5::1]/"),
        domain("vpn.ourco.zz"),
        domain("a.b.vpn.ourco.zz"),
        // A parent of a protected name: blocking it would block the name.
        domain("ourco.zz"),
        url("https://VPN.OURCO.ZZ./x"),
    ] {
        match rejected(p.clone(), cand(v.clone())) {
            RejectionReason::Protected { category, .. } => {
                assert_eq!(category, ProtectedCategory::Operator, "{v:?}")
            }
            other => panic!("{v:?}: {other:?}"),
        }
    }
    for v in [
        addr("198.18.6.5"),
        domain("ourco2.zz"),
        domain("mail.ourco.zz"),
        url("https://evil.zz/vpn.ourco.zz"),
    ] {
        accepted(p.clone(), cand(v));
    }
}

#[test]
fn protected_builtin_names_and_digests() {
    // A single label never reaches the protection check: it is not a publishable domain.
    assert!(matches!(
        rejected(indicator_set(), cand(domain("localhost"))),
        RejectionReason::InvalidValue { .. }
    ));
    for v in [
        domain("printer.local"),
        domain("db.internal"),
        domain("example.com"),
        domain("www.example.org"),
        domain("x.test"),
        domain("in-addr.arpa"),
        url("http://localhost:8080/"),
        url("http://LOCALHOST./"),
        url("http://printer.local./"),
        url("http://127.0.0.1/a"),
        url("http://[::1]/a"),
        url("http://169.254.169.254/latest/meta-data/"),
        hash(HashAlgorithm::Md5, EMPTY_INPUT_DIGESTS[0]),
    ] {
        assert!(
            matches!(
                rejected(indicator_set(), cand(v.clone())),
                RejectionReason::Protected { .. }
            ),
            "{v:?}"
        );
    }
    for d in EMPTY_INPUT_DIGESTS {
        let alg = match d.len() {
            32 => HashAlgorithm::Md5,
            40 => HashAlgorithm::Sha1,
            64 => HashAlgorithm::Sha256,
            _ => HashAlgorithm::Sha512,
        };
        assert!(matches!(
            rejected(indicator_set(), cand(hash(alg, &d.to_uppercase()))),
            RejectionReason::Protected { .. }
        ));
    }
    accepted(indicator_set(), cand(domain("examples.zz")));
    accepted(indicator_set(), cand(hash(HashAlgorithm::Md5, MD5_A)));
}

// ---------------------------------------------------------------------------------------------
// allow_listed and precedence

#[test]
fn allow_list_every_matcher() {
    let mut p = indicator_set();
    p.allow_list = vec![
        allow(
            AllowCategory::ResearchScanner,
            AllowMatcher::Network {
                value: Cidr::parse("198.18.7.0/24").unwrap(),
            },
        ),
        allow(
            AllowCategory::ContentDelivery,
            AllowMatcher::Domain {
                value: "CDN.zz".into(),
            },
        ),
        allow(
            AllowCategory::Operator,
            AllowMatcher::Hash {
                algorithm: HashAlgorithm::Sha1,
                value: SHA1_A.to_uppercase(),
            },
        ),
        allow(
            AllowCategory::SharedEgress,
            AllowMatcher::Fingerprint {
                method: "JA4".into(),
                value: "t13d_common".into(),
            },
        ),
    ];
    let cases = [
        (addr("198.18.7.1"), AllowCategory::ResearchScanner),
        (net("198.18.7.128/25"), AllowCategory::ResearchScanner),
        (net("198.18.6.0/23"), AllowCategory::ResearchScanner),
        (url("http://198.18.7.9/x"), AllowCategory::ResearchScanner),
        (domain("cdn.zz"), AllowCategory::ContentDelivery),
        (domain("img.cdn.zz"), AllowCategory::ContentDelivery),
        (
            url("https://a.img.cdn.zz/p"),
            AllowCategory::ContentDelivery,
        ),
        (hash(HashAlgorithm::Sha1, SHA1_A), AllowCategory::Operator),
        (fp("ja4", "t13d_common"), AllowCategory::SharedEgress),
    ];
    for (v, category) in cases {
        let mut c = cand(v.clone());
        c.confidence = 100;
        c.source_class = SourceClass::Targeted;
        c.evidence = vec![ev("sess-x", Some(ExploitStage::Interactive), true)];
        match rejected(p.clone(), c) {
            RejectionReason::AllowListed { category: got, .. } => {
                assert_eq!(got, category, "{v:?}")
            }
            other => panic!("{v:?}: {other:?}"),
        }
    }
    for v in [
        addr("198.18.8.1"),
        domain("cdn2.zz"),
        hash(HashAlgorithm::Sha256, SHA256_A),
        fp("ja3", "t13d_common"),
        fp("ja4", "t13d_other"),
    ] {
        accepted(p.clone(), cand(v));
    }
}

#[test]
fn allow_list_covers_parent_domains() {
    let mut p = indicator_set();
    p.allow_list = vec![allow(
        AllowCategory::ContentDelivery,
        AllowMatcher::Domain {
            value: "static.cdn.zz".into(),
        },
    )];
    // Publishing the parent would block the allow-listed name too.
    assert!(matches!(
        rejected(p.clone(), cand(domain("cdn.zz"))),
        RejectionReason::AllowListed { .. }
    ));
    accepted(p, cand(domain("other.cdn.zz")));
}

#[test]
fn protected_wins_over_allow_list() {
    let mut p = blocking();
    p.allow_list = vec![allow(
        AllowCategory::Operator,
        AllowMatcher::Network {
            value: Cidr::parse("10.0.0.0/8").unwrap(),
        },
    )];
    assert!(matches!(
        rejected(p, cand(addr("10.1.1.1"))),
        RejectionReason::Protected {
            category: ProtectedCategory::Private,
            ..
        }
    ));
}

#[test]
fn allow_list_wins_over_every_later_check() {
    // An allow-listed value that would also fail later checks is reported as allow-listed.
    let mut p = blocking();
    p.allow_list = vec![allow(
        AllowCategory::ResearchScanner,
        AllowMatcher::Network {
            value: Cidr::parse("198.18.7.0/24").unwrap(),
        },
    )];
    let mut c = cand(addr("198.18.7.1"));
    c.expires = None;
    c.evidence.clear();
    assert!(matches!(
        rejected(p, c),
        RejectionReason::AllowListed { .. }
    ));
}

// ---------------------------------------------------------------------------------------------
// kind, justification, evidence, class, confidence

#[test]
fn kind_not_accepted() {
    assert_eq!(
        rejected(blocking(), cand(domain("evil.zz"))),
        RejectionReason::KindNotAccepted {
            kind: IndicatorKind::Domain
        }
    );
    accepted(indicator_set(), cand(domain("evil.zz")));
}

#[test]
fn no_justification() {
    let mut c = cand(addr("198.18.0.1"));
    c.evidence.clear();
    assert_eq!(rejected(blocking(), c), RejectionReason::NoJustification);
    let mut c = cand(fp("ja3", "x"));
    c.evidence.clear();
    assert_eq!(
        rejected(indicator_set(), c),
        RejectionReason::NoJustification
    );
}

#[test]
fn invalid_evidence() {
    let mut c = cand(addr("198.18.0.1"));
    c.evidence[0].session_id = "bad id\n".into();
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidEvidence { .. }
    ));
    let mut c = cand(addr("198.18.0.1"));
    c.evidence[0].session_id = "x".repeat(129);
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidEvidence { .. }
    ));
    // Future observation: tolerated up to the clock-skew allowance, inclusive.
    let mut c = cand(addr("198.18.0.1"));
    c.evidence[0].observed_at = ts(301);
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidEvidence { .. }
    ));
    let mut c = cand(addr("198.18.0.1"));
    c.evidence[0].observed_at = ts(300);
    c.evidence[0].session_id = "x".repeat(128);
    accepted(blocking(), c);
}

#[test]
fn source_class_excluded() {
    let mut c = cand(addr("198.18.0.1"));
    c.source_class = SourceClass::OwnTooling;
    for p in [blocking(), indicator_set()] {
        assert_eq!(
            rejected(p, c.clone()),
            RejectionReason::SourceClassExcluded {
                class: SourceClass::OwnTooling
            }
        );
    }
    // Research scanners never reach a blocking feed, but may be shared as intelligence.
    c.source_class = SourceClass::ResearchScanner;
    assert!(matches!(
        rejected(blocking(), c.clone()),
        RejectionReason::SourceClassExcluded { .. }
    ));
    accepted(indicator_set(), c.clone());
    // Operator-configured exclusions.
    let mut p = blocking();
    p.excluded_source_classes.insert(SourceClass::CommodityBot);
    c.source_class = SourceClass::CommodityBot;
    assert!(matches!(
        rejected(p.clone(), c.clone()),
        RejectionReason::SourceClassExcluded { .. }
    ));
    c.source_class = SourceClass::Unknown;
    accepted(p, c);
}

#[test]
fn below_confidence_boundary() {
    let mut p = blocking();
    p.min_confidence = 50;
    let mut c = cand(addr("198.18.0.1"));
    c.confidence = 49;
    assert_eq!(
        rejected(p.clone(), c.clone()),
        RejectionReason::BelowConfidence {
            confidence: 49,
            minimum: 50
        }
    );
    c.confidence = 50;
    accepted(p, c);
}

// ---------------------------------------------------------------------------------------------
// times and expiry

#[test]
fn invalid_times() {
    let mut c = cand(addr("198.18.0.1"));
    c.first_seen = ts(-10);
    c.last_seen = ts(-20);
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidTimes { .. }
    ));
    let mut c = cand(addr("198.18.0.1"));
    c.last_seen = ts(301);
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidTimes { .. }
    ));
    // Expiry not after first sighting (first sighting in the future within the skew).
    let mut c = cand(addr("198.18.0.1"));
    c.first_seen = ts(200);
    c.last_seen = ts(200);
    c.expires = Some(ts(100));
    assert!(matches!(
        rejected(blocking(), c),
        RejectionReason::InvalidTimes { .. }
    ));
    let mut c = cand(addr("198.18.0.1"));
    c.first_seen = ts(-20);
    c.last_seen = ts(-20);
    accepted(blocking(), c);
}

#[test]
fn missing_expiry() {
    let mut c = cand(addr("198.18.0.1"));
    c.expires = None;
    assert_eq!(rejected(blocking(), c), RejectionReason::MissingExpiry);
    let mut c = cand(hash(HashAlgorithm::Sha256, SHA256_A));
    c.expires = None;
    assert_eq!(rejected(indicator_set(), c), RejectionReason::MissingExpiry);
}

#[test]
fn expiry_boundary_against_env_now() {
    let env = TestEnv::new(T0 as u64, 7);
    let compiler = FeedCompiler::new(blocking()).unwrap();
    let mut at_now = cand(addr("198.18.0.1"));
    at_now.expires = Some(ts(0));
    let mut before = cand(addr("198.18.0.2"));
    before.expires = Some(ts_ms(-1));
    let mut after = cand(addr("198.18.0.3"));
    after.expires = Some(ts_ms(1));
    let r = compiler.compile(&[at_now, before, after.clone()], &env);
    assert_eq!(r.feed.generated_at, now());
    assert_eq!(
        r.rejection_of(0),
        Some(&RejectionReason::Expired { expires: ts(0) })
    );
    assert_eq!(
        r.rejection_of(1),
        Some(&RejectionReason::Expired { expires: ts_ms(-1) })
    );
    assert_eq!(r.feed.entries.len(), 1);
    assert_eq!(r.feed.entries[0].expires, ts_ms(1));

    // The same feed compiled two milliseconds later drops the last entry.
    env.advance(std::time::Duration::from_millis(2));
    let r = compiler.compile(&[after], &env);
    assert!(r.feed.entries.is_empty());
    assert!(matches!(
        r.rejection_of(0),
        Some(RejectionReason::Expired { .. })
    ));
}

#[test]
fn expiry_clamped_to_max_ttl() {
    let p = blocking();
    let ttl = p.max_ttl_secs as i64;
    let mut c = cand(addr("198.18.0.1"));
    c.expires = Some(ts(ttl * 10));
    let r = compile(p, &[c]);
    assert_eq!(r.feed.entries[0].expires, ts(ttl));
    assert!(r.warnings.iter().any(|w| w.detail.contains("shortened")));
    // Expiry is mandatory and bounded even at the extreme.
    let mut c = cand(addr("198.18.0.1"));
    c.expires = Some(Timestamp::MAX);
    let r = compile(blocking(), &[c]);
    assert_eq!(r.feed.entries[0].expires, ts(ttl));
}

// ---------------------------------------------------------------------------------------------
// network breadth

#[test]
fn network_too_broad() {
    assert_eq!(
        rejected(blocking(), cand(net("198.18.0.0/23"))),
        RejectionReason::NetworkTooBroad {
            prefix: 23,
            minimum: 24
        }
    );
    accepted(blocking(), cand(net("198.18.0.0/24")));
    assert_eq!(
        rejected(blocking(), cand(net("2001:2::/47"))),
        RejectionReason::NetworkTooBroad {
            prefix: 47,
            minimum: 48
        }
    );
    accepted(blocking(), cand(net("2001:2::/48")));
    // A host network is an address.
    let r = compile(blocking(), &[cand(net("198.18.0.9/32"))]);
    assert_eq!(r.feed.entries[0].indicator, addr("198.18.0.9"));
}

// ---------------------------------------------------------------------------------------------
// blocking evidence

#[test]
fn blocking_needs_exploit_stage_or_honey_credential() {
    // A single probe never reaches a blocking feed; neither do many probes.
    let mut probe = cand(addr("198.18.0.1"));
    probe.evidence = vec![ev("sess-p", Some(ExploitStage::Check), false)];
    assert_eq!(
        rejected(blocking(), probe.clone()),
        RejectionReason::InsufficientEvidence {
            max_stage: Some(ExploitStage::Check),
            honey_credential: false
        }
    );
    probe.evidence = (0..20)
        .map(|i| ev(&format!("sess-p{i}"), Some(ExploitStage::Check), false))
        .collect();
    probe.confidence = 100;
    assert!(matches!(
        rejected(blocking(), probe.clone()),
        RejectionReason::InsufficientEvidence { .. }
    ));
    let mut none = cand(addr("198.18.0.1"));
    none.evidence = vec![ev("sess-n", None, false)];
    assert!(matches!(
        rejected(blocking(), none),
        RejectionReason::InsufficientEvidence {
            max_stage: None,
            ..
        }
    ));
    // Probes are fine in an indicator set.
    accepted(indicator_set(), probe.clone());

    // Positive: the minimum stage is reached.
    let mut trig = cand(addr("198.18.0.1"));
    trig.evidence = vec![
        ev("sess-a", Some(ExploitStage::Check), false),
        ev("sess-b", Some(ExploitStage::Trigger), false),
    ];
    accepted(blocking(), trig.clone());
    // A stricter policy moves the bar.
    let mut strict = blocking();
    strict.min_blocking_stage = ExploitStage::Execution;
    assert!(matches!(
        rejected(strict.clone(), trig),
        RejectionReason::InsufficientEvidence { .. }
    ));

    // Honey credential: qualifies unless the policy says otherwise.
    let mut honey = cand(addr("198.18.0.1"));
    honey.evidence = vec![ev("sess-h", None, true)];
    accepted(blocking(), honey.clone());
    accepted(strict.clone(), honey.clone());
    strict.honey_credential_qualifies = false;
    assert_eq!(
        rejected(strict, honey),
        RejectionReason::InsufficientEvidence {
            max_stage: None,
            honey_credential: true
        }
    );
}

#[test]
fn blocking_policy_cannot_lower_bar_to_probes() {
    let mut p = blocking();
    p.min_blocking_stage = ExploitStage::Check;
    assert_eq!(FeedCompiler::new(p).err(), Some(PolicyError::ProbeStage));
    let mut p = blocking();
    p.max_ttl_secs = 0;
    assert_eq!(FeedCompiler::new(p).err(), Some(PolicyError::Ttl));
    let mut p = blocking();
    p.feed_id = "Bad Id".into();
    assert_eq!(FeedCompiler::new(p).err(), Some(PolicyError::FeedId));
    let mut p = blocking();
    p.own_domains = vec!["bad domain".into()];
    assert!(matches!(
        FeedCompiler::new(p).err(),
        Some(PolicyError::Domain(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// caps

#[test]
fn per_kind_and_feed_caps_follow_priority() {
    let mut p = indicator_set();
    p.max_entries_per_kind.insert(IndicatorKind::Address, 2);
    let mut low = cand(addr("198.18.0.1"));
    low.confidence = 40;
    let mut high = cand(addr("198.18.0.2"));
    high.confidence = 90;
    let mut mid = cand(addr("198.18.0.3"));
    mid.confidence = 60;
    let r = compile(p.clone(), &[low.clone(), high.clone(), mid.clone()]);
    let kept: Vec<_> = r.feed.entries.iter().map(|e| e.key()).collect();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|k| !k.contains("198.18.0.1")), "{kept:?}");
    assert_eq!(
        r.rejection_of(0),
        Some(&RejectionReason::CapExceeded {
            cap: CapScope::Kind(IndicatorKind::Address),
            limit: 2
        })
    );
    // Without the per-kind cap, all three are kept.
    p.max_entries_per_kind.clear();
    assert_eq!(
        compile(p.clone(), &[low.clone(), high, mid])
            .feed
            .entries
            .len(),
        3
    );

    // Feed cap: ties broken by stage, then honey credential, then sessions, then recency, then
    // canonical value.
    p.max_entries = Some(1);
    let mut a = cand(addr("198.18.0.1"));
    a.evidence = vec![ev("s1", Some(ExploitStage::Trigger), false)];
    let mut b = cand(addr("198.18.0.2"));
    b.evidence = vec![ev("s1", Some(ExploitStage::Execution), false)];
    assert_eq!(
        compile(p.clone(), &[a.clone(), b.clone()]).feed.entries[0].indicator,
        addr("198.18.0.2")
    );
    b.evidence = vec![ev("s1", Some(ExploitStage::Trigger), false)];
    a.evidence = vec![ev("s1", Some(ExploitStage::Trigger), true)];
    assert_eq!(
        compile(p.clone(), &[b.clone(), a.clone()]).feed.entries[0].indicator,
        addr("198.18.0.1")
    );
    a.evidence = vec![ev("s1", Some(ExploitStage::Trigger), false)];
    b.evidence = vec![
        ev("s1", Some(ExploitStage::Trigger), false),
        ev("s2", Some(ExploitStage::Trigger), false),
    ];
    assert_eq!(
        compile(p.clone(), &[a.clone(), b.clone()]).feed.entries[0].indicator,
        addr("198.18.0.2")
    );
    b.evidence = a.evidence.clone();
    a.last_seen = ts(-1);
    assert_eq!(
        compile(p.clone(), &[b.clone(), a.clone()]).feed.entries[0].indicator,
        addr("198.18.0.1")
    );
    a.last_seen = b.last_seen;
    // Full tie: lowest canonical value, whatever the input order.
    let r1 = compile(p.clone(), &[b.clone(), a.clone()]);
    let r2 = compile(p, &[a, b]);
    assert_eq!(r1.feed.entries[0].indicator, addr("198.18.0.1"));
    assert_eq!(r1.feed.to_json(), r2.feed.to_json());
    assert_eq!(r1.rejection_counts().get("cap_exceeded"), Some(&1));
}

// ---------------------------------------------------------------------------------------------
// merging and aggregation

#[test]
fn duplicates_merge_by_canonical_key() {
    let mut a = cand(addr("198.18.0.1"));
    a.confidence = 60;
    a.tags.insert("first".into());
    let mut b = cand(addr("::ffff:198.18.0.1"));
    b.confidence = 90;
    b.first_seen = ts(-7200);
    b.tags.insert("second".into());
    b.tags.insert("bad tag\n".into());
    b.evidence = vec![EvidenceRef {
        vulns: vec!["cve-2024-1".into(), "not valid!".into()],
        ..ev("sess-b", Some(ExploitStage::Trigger), false)
    }];
    let r = compile(blocking(), &[a, b]);
    assert_eq!(r.feed.entries.len(), 1);
    let e = &r.feed.entries[0];
    assert_eq!(e.confidence, 90);
    assert_eq!(e.first_seen, ts(-7200));
    assert_eq!(e.max_stage, Some(ExploitStage::Execution));
    assert_eq!(e.session_count, 2);
    assert_eq!(
        e.tags.iter().cloned().collect::<Vec<_>>(),
        vec!["first", "second"]
    );
    assert_eq!(
        e.vulns.iter().cloned().collect::<Vec<_>>(),
        vec!["CVE-2024-1"]
    );
    assert!(r.warnings.iter().any(|w| w.detail.contains("tag")));
}

#[test]
fn session_references_are_bounded() {
    let mut p = blocking();
    p.limits.max_session_refs = 3;
    let mut c = cand(addr("198.18.0.1"));
    c.evidence = (0..10)
        .map(|i| EvidenceRef {
            observed_at: ts(-100 + i),
            ..ev(&format!("sess-{i:02}"), Some(ExploitStage::Trigger), false)
        })
        .collect();
    let r = compile(p, &[c]);
    let e = &r.feed.entries[0];
    assert_eq!(e.session_count, 10);
    // The most recent three, sorted.
    assert_eq!(e.sessions, vec!["sess-07", "sess-08", "sess-09"]);
}

fn aggregating(min: usize) -> FeedPolicy {
    let mut p = blocking();
    p.aggregation = Some(AggregationPolicy {
        ipv4_prefix: 24,
        ipv6_prefix: 64,
        min_addresses: min,
    });
    p
}

#[test]
fn aggregation_when_policy_allows() {
    let mut cands: Vec<_> = (1..=3)
        .map(|i| cand(addr(&format!("198.18.9.{i}"))))
        .collect();
    cands[1].confidence = 55;
    cands.push(cand(addr("198.18.10.1")));
    cands.push(cand(addr("2001:2::1")));
    cands.push(cand(addr("2001:2::2")));
    // Without an aggregation policy nothing is merged.
    assert_eq!(compile(blocking(), &cands).feed.entries.len(), 6);

    let r = compile(aggregating(3), &cands);
    let keys: Vec<_> = r.feed.entries.iter().map(|e| e.key()).collect();
    assert_eq!(r.feed.entries.len(), 4, "{keys:?}");
    let agg = r
        .feed
        .entries
        .iter()
        .find(|e| e.indicator == net("198.18.9.0/24"))
        .unwrap();
    assert_eq!(agg.aggregated_addresses, 3);
    assert_eq!(
        agg.confidence, 55,
        "an aggregate carries the weakest member"
    );
    assert_eq!(r.aggregations.len(), 1);
    assert_eq!(r.aggregations[0].members.len(), 3);

    let r = compile(aggregating(2), &cands);
    assert!(
        r.feed
            .entries
            .iter()
            .any(|e| e.indicator == net("2001:2::/64"))
    );
}

#[test]
fn aggregation_never_crosses_protected_or_allow_listed_ranges() {
    let cands: Vec<_> = (1..=4)
        .map(|i| cand(addr(&format!("198.18.11.{i}"))))
        .collect();
    // An operator range inside the would-be aggregate.
    let mut p = aggregating(2);
    p.own_ranges = vec![Cidr::parse("198.18.11.128/25").unwrap()];
    let r = compile(p, &cands);
    assert_eq!(r.feed.entries.len(), 4);
    assert!(r.aggregations.is_empty());
    // An allow-listed host inside the would-be aggregate.
    let mut p = aggregating(2);
    p.allow_list = vec![allow(
        AllowCategory::SharedEgress,
        AllowMatcher::Network {
            value: Cidr::parse("198.18.11.200").unwrap(),
        },
    )];
    let r = compile(p, &cands);
    assert_eq!(r.feed.entries.len(), 4);
    assert!(r.aggregations.is_empty());
}

#[test]
fn rejection_reasons_have_stable_codes() {
    let r = compile(
        blocking(),
        &[
            cand(addr("10.0.0.1")),
            cand(domain("evil.zz")),
            IndicatorCandidate {
                expires: None,
                ..cand(addr("198.18.0.1"))
            },
        ],
    );
    let counts = r.rejection_counts();
    assert_eq!(counts.get("protected"), Some(&1));
    assert_eq!(counts.get("kind_not_accepted"), Some(&1));
    assert_eq!(counts.get("missing_expiry"), Some(&1));
    // Rejections serialise with a tagged reason for the audit trail.
    let json = serde_json::to_value(&r.rejected[0]).unwrap();
    assert_eq!(json["reason"]["reason"], "protected");
    assert_eq!(json["key"], "address:10.0.0.1");
}
