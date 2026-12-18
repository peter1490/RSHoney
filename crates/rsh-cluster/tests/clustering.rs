//! Clustering: anti-chaining, cohesion, identifier stability, lineage, determinism and
//! order-insensitivity.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_cluster::*;

/// s_i and s_{i+1} share a rare TLS and a rare SSH fingerprint (a moderate link of about
/// 0.84); s_i and s_{i+2} share nothing.
fn chain(c: &mut Clusterer, n: usize, prefix: &str) {
    for i in 0..n {
        let mut o = obs(&format!("{prefix}{i:02}"), i as u64);
        if i > 0 {
            o = fp_pair(o, &format!("{prefix}-link{}", i - 1));
        }
        if i + 1 < n {
            o = fp_pair(o, &format!("{prefix}-link{i}"));
        }
        ingest(c, o);
    }
}

#[test]
fn long_chain_of_moderate_links_is_not_one_actor() {
    let mut c = engine();
    chain(&mut c, 20, "c");
    c.settle(None);
    // Every consecutive pair is linked and eligible...
    for i in 0..19 {
        let l = c
            .link(&src(&format!("c{i:02}")), &src(&format!("c{:02}", i + 1)))
            .unwrap();
        assert!(l.eligible && !l.transitive, "{l:?}");
    }
    // ...but no actor is more than a pair.
    assert!(largest(&c) <= 2, "{:?}", c.partition());
    let e = c.explain_pair(&src("c00"), &src("c19"));
    assert_ne!(e.verdict, PairVerdict::SameActor);
    check_invariants(&c);
}

#[test]
fn clique_of_moderate_links_is_one_actor() {
    let mut c = engine();
    for i in 0..8 {
        ingest(&mut c, fp_pair(obs(&format!("k{i}"), i), "clique"));
    }
    c.settle(None);
    assert_eq!(size_of(&c, "k0"), 8);
    let x = c.explain_actor(&actor(&c, "k0")).unwrap();
    assert_eq!(x.cohesion.linked_pair_fraction, 1.0);
    assert!(x.cohesion.average_linkage > 0.8);
    assert_eq!(x.evidence_tree.len(), 7);
}

#[test]
fn clique_with_a_chain_tail_keeps_the_tail_out() {
    let mut c = engine();
    for i in 0..5 {
        let mut o = fp_pair(obs(&format!("k{i}"), i), "core");
        if i == 4 {
            o = fp_pair(o, "tail-0");
        }
        ingest(&mut c, o);
    }
    // t0 linked only to k4, t1 only to t0, ...
    for i in 0..4 {
        let mut o = fp_pair(obs(&format!("t{i}"), 10 + i), &format!("tail-{i}"));
        o = fp_pair(o, &format!("tail-{}", i + 1));
        ingest(&mut c, o);
    }
    c.settle(None);
    assert_eq!(size_of(&c, "k0"), 5);
    assert!(!same(&c, "k4", "t0"));
    assert!(largest(&c) == 5);
}

#[test]
fn actor_keeps_its_identifier_as_it_grows() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a0", 0).with(EvidenceKind::PayloadHash, "p-grow"),
    );
    let id = actor(&c, "a0");
    for i in 1..10 {
        let r = ingest(
            &mut c,
            obs(&format!("a{i}"), i).with(EvidenceKind::PayloadHash, "p-grow"),
        );
        assert_eq!(actor(&c, &format!("a{i}")), id);
        assert!(r.changes.iter().any(|e| matches!(&e.change, Change::SourceJoined { actor, previous: None, .. } if *actor == id)));
    }
    assert_eq!(size_of(&c, "a0"), 10);
}

#[test]
fn merges_record_lineage_and_keep_the_older_identifier() {
    let mut c = engine();
    ingest(&mut c, obs("x1", 0).with(EvidenceKind::PayloadHash, "p-x"));
    ingest(&mut c, obs("x2", 1).with(EvidenceKind::PayloadHash, "p-x"));
    ingest(&mut c, obs("y1", 2).with(EvidenceKind::PayloadHash, "p-y"));
    ingest(&mut c, obs("y2", 3).with(EvidenceKind::PayloadHash, "p-y"));
    let (x, y) = (actor(&c, "x1"), actor(&c, "y1"));
    assert_ne!(x, y);
    ingest(
        &mut c,
        obs("x1", 4).with(EvidenceKind::HoneytokenIssued, "tok-xy"),
    );
    let r = ingest(
        &mut c,
        obs("y1", 5).with(EvidenceKind::HoneytokenUsed, "tok-xy"),
    );
    assert!(same(&c, "x2", "y2"));
    assert_eq!(actor(&c, "y2"), x);
    let merged = r
        .changes
        .iter()
        .find_map(|e| match &e.change {
            Change::ActorsMerged {
                survivor,
                absorbed,
                size,
                cause,
            } => Some((survivor.clone(), absorbed.clone(), *size, cause.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(merged, (x.clone(), vec![y.clone()], 4, Cause::Evidence));
    let yr = c.actor(&y).unwrap();
    assert_eq!(yr.merged_into, Some(x.clone()));
    assert!(!yr.is_live());
    assert!(c.actor(&x).unwrap().absorbed.contains(&y));
    assert!(
        c.lineage(&y)
            .iter()
            .any(|l| matches!(&l.kind, LineageKind::Merged { survivor, .. } if *survivor == x))
    );
}

#[test]
fn population_drift_splits_with_lineage() {
    let mut c = engine();
    ingest(&mut c, fp_pair(obs("a", 0), "drift"));
    ingest(&mut c, fp_pair(obs("b", 1), "drift"));
    ingest(&mut c, fp_pair(obs("c", 2), "drift"));
    assert_eq!(size_of(&c, "a"), 3);
    let id = actor(&c, "a");
    // The "rare" fingerprints turn out to be a public tool's.
    let mut events = Vec::new();
    for i in 0..300 {
        events.extend(ingest(&mut c, fp_pair(obs(&format!("bg{i}"), 10 + i), "drift")).changes);
    }
    events.extend(c.settle(None).changes);
    assert_eq!(largest(&c), 1);
    assert_eq!(
        actor(&c, "a"),
        id,
        "the piece with the first source keeps the identifier"
    );
    let split = events
        .iter()
        .any(|e| matches!(&e.change, Change::ActorSplit { parent, .. } if *parent == id));
    assert!(split, "{:?}", kinds(&events));
    let b = actor(&c, "b");
    assert_eq!(c.actor(&b).unwrap().split_from, Some(id));
    check_invariants(&c);
}

fn scenario() -> Vec<Observation> {
    let mut v = Vec::new();
    for i in 0..6 {
        v.push(
            fp_pair(obs(&format!("k{i}"), i), "det").with(EvidenceKind::Network, "203.0.113.0/24"),
        );
    }
    v.push(obs("h0", 10).with(EvidenceKind::HoneytokenIssued, "tok-det"));
    v.push(
        obs("h1", 11)
            .with(EvidenceKind::HoneytokenUsed, "tok-det")
            .with(EvidenceKind::PayloadHash, "pp"),
    );
    v.push(obs("k0", 12).with(EvidenceKind::PayloadHash, "pp"));
    v.push(obs("z", 13).with(EvidenceKind::TlsClient, "t13d-det"));
    v
}

#[test]
fn same_input_same_output() {
    let run = || {
        let mut c = engine();
        let mut events = Vec::new();
        for o in scenario() {
            events.extend(ingest(&mut c, o).changes);
        }
        events.extend(c.settle(None).changes);
        (serde_json::to_string(&events).unwrap(), c.partition())
    };
    assert_eq!(run(), run());
}

// ----------------------------------------------------------------------------------------
// Order-insensitivity
// ----------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Gen {
    source: u8,
    items: Vec<(u8, u8)>,
}

fn to_obs(g: &Gen, t: u64) -> Observation {
    let kinds = [
        EvidenceKind::TlsClient,
        EvidenceKind::SshClient,
        EvidenceKind::PayloadHash,
        EvidenceKind::Network,
        EvidenceKind::HoneytokenIssued,
        EvidenceKind::HoneytokenUsed,
        EvidenceKind::DroppedFileName,
        EvidenceKind::Http2Client,
    ];
    let mut o = obs(&format!("s{:02}", g.source), t);
    for (k, v) in &g.items {
        let kind = kinds[usize::from(*k) % kinds.len()];
        o = o.with(kind, format!("v{}", v % 6));
    }
    o
}

fn gen_strategy() -> impl Strategy<Value = Vec<Gen>> {
    prop::collection::vec(
        (0u8..14, prop::collection::vec((0u8..8, 0u8..6), 1..4))
            .prop_map(|(source, items)| Gen { source, items }),
        1..28,
    )
}

fn run_in_order(gens: &[Gen], order: &[usize]) -> Vec<Vec<SourceId>> {
    let mut c = engine();
    for (t, &i) in order.iter().enumerate() {
        ingest(&mut c, to_obs(&gens[i], t as u64));
    }
    c.settle(None);
    check_invariants(&c);
    c.partition()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, .. ProptestConfig::default() })]

    #[test]
    fn permuting_the_input_yields_the_same_partition(gens in gen_strategy(), seed in any::<u64>()) {
        let n = gens.len();
        let forward: Vec<usize> = (0..n).collect();
        let reverse: Vec<usize> = (0..n).rev().collect();
        // A seeded shuffle (Fisher–Yates with SplitMix64).
        let mut shuffled = forward.clone();
        let mut state = seed;
        for i in (1..n).rev() {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            shuffled.swap(i, (z % (i as u64 + 1)) as usize);
        }
        let a = run_in_order(&gens, &forward);
        prop_assert_eq!(&a, &run_in_order(&gens, &reverse));
        prop_assert_eq!(&a, &run_in_order(&gens, &shuffled));
    }
}
