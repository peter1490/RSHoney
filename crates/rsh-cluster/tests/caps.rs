//! Explicit caps hold under a hostile flood, and legitimate links survive it.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rsh_cluster::*;

const SPRAY_KINDS: [EvidenceKind; 8] = [
    EvidenceKind::HoneytokenUsed,
    EvidenceKind::PayloadHash,
    EvidenceKind::CallbackDomain,
    EvidenceKind::DroppedFileName,
    EvidenceKind::TlsClient,
    EvidenceKind::SshClient,
    EvidenceKind::ToolIdentity,
    EvidenceKind::Address,
];

#[test]
fn one_source_spraying_unique_values_stays_bounded() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_indexed_values = 2_000;
    let mut c = engine_with(cfg);
    let start = Instant::now();
    for i in 0..400u64 {
        let mut o = obs("spray", i);
        for (j, k) in SPRAY_KINDS.iter().cycle().take(50).enumerate() {
            o = o.with(*k, format!("v{i}-{j}"));
        }
        ingest(&mut c, o);
    }
    let s = c.stats();
    assert!(c.evidence_count(&src("spray")) <= 512);
    assert!(s.indexed_values <= 2_000, "{}", s.indexed_values);
    assert!(s.index_evictions > 0);
    assert!(s.counters.evidence_evicted > 0);
    assert_eq!(s.counters.items_accepted, 20_000);
    // A legitimate pair still links, and nothing links to the sprayer.
    ingest(
        &mut c,
        obs("a", 1_000).with(EvidenceKind::HoneytokenIssued, "tok-real"),
    );
    ingest(
        &mut c,
        obs("b", 1_001).with(EvidenceKind::HoneytokenUsed, "tok-real"),
    );
    assert!(same(&c, "a", "b"));
    assert!(!same(&c, "a", "spray"));
    assert!(start.elapsed() < Duration::from_secs(120), "bounded work");
    check_invariants(&c);
}

#[test]
fn a_crowd_sharing_everything_cannot_build_a_giant_actor() {
    let mut cfg = ClusterConfig::default();
    cfg.clustering.max_sources_before_review = 100;
    let mut c = engine_with(cfg);
    let start = Instant::now();
    let n = 800u64;
    for i in 0..n {
        let o = obs(&format!("bot{i}"), i)
            .with(EvidenceKind::HoneytokenUsed, "tok-leaked")
            .with(EvidenceKind::PayloadHash, "public-poc")
            .with(EvidenceKind::CallbackDomain, "sinkhole.example")
            .with_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 250) as u8)));
        let o = fp_pair(o, "botnet");
        ingest(&mut c, o);
    }
    c.settle(None);
    let s = c.stats();
    assert!(largest(&c) <= 100, "largest {}", largest(&c));
    let links_cap = 128 * n as usize / 2;
    assert!(s.links <= links_cap, "{} links", s.links);
    for i in (0..n).step_by(97) {
        assert!(c.neighbours(&src(&format!("bot{i}"))).len() <= 128);
    }
    // Every value is now so common that the crowd shares no usable evidence.
    c.maintain();
    c.settle(None);
    assert_eq!(largest(&c), 1, "nothing distinguishes the crowd");
    assert!(start.elapsed() < Duration::from_secs(180), "bounded work");
    check_invariants(&c);
}

#[test]
fn observation_and_value_size_caps() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_value_len = 1_024;
    let mut c = engine_with(cfg);
    let mut o = obs("big", 0);
    for i in 0..1_000 {
        o = o.with(EvidenceKind::PayloadHash, format!("p{i}"));
    }
    let r = ingest(&mut c, o);
    assert_eq!(r.accepted_items, 256);
    assert_eq!(r.dropped_items, 744);
    assert_eq!(c.stats().counters.items_dropped_over_cap, 744);
    let r = ingest(
        &mut c,
        obs("big", 1).with(EvidenceKind::PayloadHash, "x".repeat(1_025)),
    );
    assert_eq!(r.accepted_items, 0);
    assert_eq!(c.stats().counters.items_dropped_too_long, 1);
    let r = ingest(
        &mut c,
        obs("big", 2).with(EvidenceKind::PayloadHash, vec![0u8; 1_024]),
    );
    assert_eq!(
        r.accepted_items, 1,
        "binary values up to the limit are kept"
    );
    // Activity strings are capped too.
    let a = Activity {
        vulns: (0..1_000).map(|i| format!("CVE-2026-{i}")).collect(),
        tools: vec!["t".repeat(100_000)],
        ..Activity::default()
    };
    ingest(&mut c, obs("big", 3).with_activity(a));
    assert!(c.stats().counters.strings_truncated > 0);
    let v = &c.campaigns()[0];
    assert!(v.vulns.len() <= 256);
    assert!(v.tools.iter().all(|t| t.len() <= 256));
}

#[test]
fn links_per_source_keep_the_strongest() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_links_per_source = 4;
    let mut c = engine_with(cfg);
    // The hub shares one dropped file name (weak) with 10 sources...
    for i in 0..10 {
        ingest(
            &mut c,
            obs("hub", i).with(EvidenceKind::DroppedFileName, format!("f{i}.sh")),
        );
        ingest(
            &mut c,
            obs(&format!("w{i}"), i).with(EvidenceKind::DroppedFileName, format!("f{i}.sh")),
        );
    }
    assert_eq!(c.neighbours(&src("hub")).len(), 4);
    // ...then a private payload with one more: the strong link displaces a weak one.
    ingest(
        &mut c,
        obs("hub", 20).with(EvidenceKind::PayloadHash, "private"),
    );
    ingest(
        &mut c,
        obs("strong", 21).with(EvidenceKind::PayloadHash, "private"),
    );
    let n = c.neighbours(&src("hub"));
    assert_eq!(n.len(), 4);
    assert!(n.contains(&src("strong")));
    assert!(same(&c, "hub", "strong"));
    assert!(c.stats().counters.links_evicted > 0);
}

#[test]
fn review_limit_holds_until_raised() {
    let mut cfg = ClusterConfig::default();
    cfg.clustering.max_sources_before_review = 5;
    let mut c = engine_with(cfg);
    let mut events = Vec::new();
    for i in 0..12 {
        events.extend(
            ingest(
                &mut c,
                obs(&format!("r{i}"), i).with(EvidenceKind::WebshellSecret, "k-1"),
            )
            .changes,
        );
    }
    assert!(largest(&c) <= 5);
    assert!(kinds(&events).contains(&"actor_review_required"));
    let big = actor(&c, "r0");
    c.apply(AnalystOp::new(
        "alice",
        "verified",
        AnalystAction::RaiseReviewLimit {
            actor: big.clone(),
            limit: 50,
        },
    ))
    .unwrap();
    c.settle(None);
    assert_eq!(largest(&c), 12);
    assert_eq!(actor(&c, "r11"), big);
}

#[test]
fn large_regions_are_deferred_to_settle() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_component_sources = 5;
    let mut c = engine_with(cfg);
    let mut deferred = false;
    for i in 0..10 {
        let r = ingest(
            &mut c,
            obs(&format!("d{i}"), i).with(EvidenceKind::CallbackAddress, "203.0.113.9:443"),
        );
        deferred |= r.deferred;
    }
    assert!(deferred);
    assert!(c.stats().counters.regions_deferred > 0);
    assert!(largest(&c) < 10);
    let r = c.settle(None);
    assert_eq!(r.remaining, 0);
    assert_eq!(largest(&c), 10);
    check_invariants(&c);
}

#[test]
fn source_capacity_refuses_new_sources_only() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_sources = 10;
    let mut c = engine_with(cfg);
    for i in 0..10 {
        ingest(
            &mut c,
            obs(&format!("s{i}"), i).with(EvidenceKind::PayloadHash, "p"),
        );
    }
    assert_eq!(
        c.ingest(obs("s10", 11).with(EvidenceKind::PayloadHash, "p"))
            .unwrap_err(),
        IngestError::SourceCapacity(10)
    );
    assert!(
        c.ingest(obs("s3", 12).with(EvidenceKind::PayloadHash, "q"))
            .is_ok()
    );
    assert_eq!(c.stats().counters.sources_refused, 1);
    assert_eq!(c.stats().sources, 10);
}

#[test]
fn maintain_evicts_old_weak_evidence_but_keeps_strong() {
    let env = env();
    let mut c = Clusterer::new(
        ClusterConfig::default(),
        env.clone() as Arc<dyn rsh_base::Env>,
    )
    .unwrap();
    ingest(
        &mut c,
        fp_pair(obs("a", 0), "old").with(EvidenceKind::PayloadHash, "keep"),
    );
    let before = c.evidence_count(&src("a"));
    env.advance(Duration::from_secs(31 * 86_400));
    let r = c.maintain();
    assert_eq!(r.evidence_evicted, 2);
    assert_eq!(c.evidence_count(&src("a")), before - 2);
    // Evicted weak evidence no longer creates links; strong evidence still does.
    ingest(&mut c, fp_pair(obs("b", 31 * 86_400), "old"));
    assert!(!same(&c, "a", "b"));
    ingest(
        &mut c,
        obs("c", 31 * 86_400).with(EvidenceKind::PayloadHash, "keep"),
    );
    assert!(same(&c, "a", "c"));
}

#[test]
fn behaviour_sketches_count_toward_the_evidence_cap() {
    // Regression (property case `cc 166c42be…`): sketches were held on top of a full
    // evidence map, so one source could hold `max_evidence_per_source` values plus
    // `max_sketches_per_source` sketches. They now share the one cap, and the existing rule
    // chooses what to forget: the least recently seen weak value (behaviour is weak).
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_evidence_per_source = 4;
    let mut c = engine_with(cfg);
    let a = src("a");
    ingest(
        &mut c,
        obs("a", 0)
            .with(EvidenceKind::HoneytokenIssued, "tok-1")
            .with(EvidenceKind::HoneytokenIssued, "tok-2")
            .with(EvidenceKind::HoneytokenIssued, "tok-3"),
    );
    assert_eq!(c.evidence_count(&a), 3);
    let sessions = [
        ["ls", "id", "uname -a", "wget x"],
        ["cd /tmp", "curl y", "chmod +x y", "./y"],
        ["cat /etc/passwd", "w", "last", "history -c"],
    ];
    for (i, seq) in (0u64..).zip(sessions) {
        let r = ingest(
            &mut c,
            obs("a", 10 + i).with_behaviour(seq, vec![200, 300, 250]),
        );
        assert_eq!(r.accepted_items, 1, "session {i}");
        assert_eq!(c.evidence_count(&a), 4, "session {i}");
    }
    let n = c.stats().counters;
    assert_eq!(
        n.evidence_evicted, 2,
        "each new sketch replaced the older one"
    );
    assert_eq!(n.evidence_refused, 0);
    assert_eq!(
        n.sketches_evicted, 0,
        "the sketch cap (8) was never reached"
    );
    // The other direction: a new value evicts the held sketch, never a honeytoken.
    ingest(
        &mut c,
        obs("a", 20).with(EvidenceKind::HoneytokenIssued, "tok-4"),
    );
    assert_eq!(c.evidence_count(&a), 4);
    assert_eq!(c.stats().counters.evidence_evicted, 3);
    for i in 1..=4u64 {
        let user = format!("user{i}");
        ingest(
            &mut c,
            obs(&user, 30 + i).with(EvidenceKind::HoneytokenUsed, format!("tok-{i}")),
        );
        assert!(same(&c, "a", &user), "tok-{i} is still held");
    }
    check_invariants(&c);
}

#[test]
fn a_source_holding_only_strong_shared_values_refuses_a_sketch() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_evidence_per_source = 2;
    let mut c = engine_with(cfg);
    for (s, t) in [("b", 0), ("a", 1)] {
        ingest(
            &mut c,
            obs(s, t)
                .with(EvidenceKind::HoneytokenIssued, "tok-1")
                .with(EvidenceKind::HoneytokenIssued, "tok-2"),
        );
    }
    let r = ingest(
        &mut c,
        obs("a", 2).with_behaviour(["ls", "id", "uname -a", "wget x"], vec![200, 300, 250]),
    );
    assert_eq!((r.accepted_items, r.dropped_items), (0, 1));
    assert_eq!(c.evidence_count(&src("a")), 2);
    let n = c.stats().counters;
    assert_eq!((n.evidence_evicted, n.evidence_refused), (0, 1));
    check_invariants(&c);
}

#[test]
fn bounded_index_falls_back_to_the_frequency_sketch() {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_indexed_values = 300;
    let mut c = engine_with(cfg);
    // A public fingerprint seen by 250 sources, then a flood of unique values evicts it.
    for i in 0..250 {
        ingest(&mut c, fp_pair(obs(&format!("pub{i}"), i), "public"));
    }
    for i in 0..400 {
        ingest(
            &mut c,
            obs("noise", 300 + i).with(EvidenceKind::PayloadHash, format!("n{i}")),
        );
    }
    assert!(c.stats().index_evictions > 0);
    // The sketch still knows the fingerprint is common: newcomers do not link through it.
    ingest(&mut c, fp_pair(obs("late1", 1_000), "public"));
    ingest(&mut c, fp_pair(obs("late2", 1_001), "public"));
    assert!(!same(&c, "late1", "late2"));
    assert!(c.stats().indexed_values <= 300);
}
