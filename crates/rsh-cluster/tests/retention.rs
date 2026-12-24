//! Expiry corrects populations, a restore trims to the configured caps, and seeded
//! populations weigh on links. Every source and value here is invented.

mod common;

use common::*;
use rsh_cluster::*;

const DAY: u64 = 86_400;

fn population(c: &Clusterer, kind: EvidenceKind, value: &str) -> u32 {
    let digest = Clusterer::new(ClusterConfig::default(), env())
        .map(|mut probe| {
            probe.seed_populations(&[PopulationSeed {
                kind,
                value: SeedValue::Value(value.into()),
                sources: 1,
            }]);
            probe.populations(1)[0].value.clone()
        })
        .unwrap();
    c.populations(1)
        .into_iter()
        .find(|p| p.kind == kind && p.value == digest)
        .map_or(0, |p| p.sources)
}

fn ua(o: Observation) -> Observation {
    o.with(EvidenceKind::HttpHeaderOrder, "host,user-agent,x-odd")
}

#[test]
fn expiry_takes_sources_out_of_populations() {
    let env = env();
    let mut cfg = ClusterConfig::default();
    cfg.limits.source_ttl_secs = 30 * DAY;
    let mut c = Clusterer::new(cfg, env.clone()).unwrap();
    // Many early sources carry the value, then two later ones.
    for i in 0..30 {
        ingest(&mut c, ua(obs(&format!("old{i}"), 0)));
    }
    env.advance(std::time::Duration::from_secs(40 * DAY));
    ingest(&mut c, ua(obs("new1", 40 * DAY)));
    ingest(&mut c, ua(obs("new2", 40 * DAY)));
    c.settle(None);
    let kind = EvidenceKind::HttpHeaderOrder;
    assert_eq!(population(&c, kind, "host,user-agent,x-odd"), 32);
    let report = c.expire();
    assert_eq!(report.sources_expired, 30);
    c.settle(None);
    assert_eq!(population(&c, kind, "host,user-agent,x-odd"), 2);
    // Forgetting the rest empties the value.
    env.advance(std::time::Duration::from_secs(40 * DAY));
    c.expire();
    assert_eq!(population(&c, kind, "host,user-agent,x-odd"), 0);
}

/// Forty sources, each with several values, all tied by two fingerprints.
fn populated(cfg: ClusterConfig) -> Clusterer {
    let mut c = engine_with(cfg);
    for i in 0..40u64 {
        let mut o = fp_pair(obs(&format!("s{i:02}"), i), "crowd");
        for v in 0..6 {
            o = o.with(EvidenceKind::PayloadHash, format!("hash-{i}-{v}"));
        }
        o = o.with_activity(Activity {
            vulns: vec![format!("CVE-2026-{:04}", i % 5)],
            ..Activity::default()
        });
        ingest(&mut c, o);
    }
    c.settle(None);
    c
}

#[test]
fn a_restore_trims_to_the_configured_caps() {
    let big = ClusterConfig::default();
    let c = populated(big.clone());
    let snapshot = c.snapshot();
    // Under the same caps nothing changes.
    let same = Clusterer::restore(big.clone(), env(), snapshot.clone()).unwrap();
    assert_eq!(
        same.snapshot().to_bytes().unwrap().len(),
        snapshot.to_bytes().unwrap().len()
    );
    assert_eq!(same.stats(), c.stats());

    let mut small = big;
    small.limits.max_evidence_per_source = 4;
    small.limits.max_sources = 25;
    small.limits.max_links_per_source = 3;
    small.limits.max_indexed_values = 60;
    small.limits.max_retired_actors = 2;
    small.limits.max_lineage_records = 5;
    small.campaign.max_campaigns = 3;
    small.campaign.max_participants = 4;
    let mut r = Clusterer::restore(small, env(), snapshot).unwrap();
    let s = r.stats();
    assert_eq!(s.sources, 25, "{s:?}");
    assert!(s.indexed_values <= 60, "{s:?}");
    assert!(s.campaigns <= 3, "{s:?}");
    assert!(s.retired_actors <= 2, "{s:?}");
    for source in r.sources().cloned().collect::<Vec<_>>() {
        assert!(r.evidence_count(&source) <= 4, "{source}");
        assert!(r.neighbours(&source).len() <= 3, "{source}");
    }
    // The longest unseen went: s00 to s14.
    assert!(r.actor_of(&src("s00")).is_none());
    assert!(r.actor_of(&src("s39")).is_some());
    for v in r.campaigns() {
        assert!(v.actors.iter().map(|a| a.sources.len()).sum::<usize>() <= 4);
    }
    // What changed in actors is reported by the next settle, and the state holds together.
    let report = r.settle(None);
    assert!(!report.changes.is_empty());
    check_invariants(&r);
    let again = Clusterer::restore(r.config().clone(), env(), r.snapshot()).unwrap();
    check_invariants(&again);
}

fn crowd(c: &mut Clusterer) {
    for s in ["a", "b"] {
        ingest(c, fp_pair(obs(s, 0), "popular"));
    }
    c.settle(None);
}

#[test]
fn what_many_forgotten_sources_shared_links_those_left() {
    let env = env();
    let mut cfg = ClusterConfig::default();
    cfg.limits.source_ttl_secs = 30 * DAY;
    let mut c = Clusterer::new(cfg, env.clone()).unwrap();
    // While sixty sources carry the pair of fingerprints, sharing it says little.
    for i in 0..200 {
        ingest(&mut c, fp_pair(obs(&format!("old{i:03}"), 0), "popular"));
    }
    env.advance(std::time::Duration::from_secs(40 * DAY));
    ingest(&mut c, fp_pair(obs("new1", 40 * DAY), "popular"));
    ingest(&mut c, fp_pair(obs("new2", 40 * DAY), "popular"));
    c.settle(None);
    assert!(!same(&c, "new1", "new2"), "common value");
    assert_eq!(c.expire().sources_expired, 200);
    let report = c.settle(None);
    assert!(same(&c, "new1", "new2"), "{report:?}");
    check_invariants(&c);
}

#[test]
fn a_seeded_population_keeps_a_common_value_from_linking() {
    let mut c = engine();
    crowd(&mut c);
    assert!(same(&c, "a", "b"), "rare, the pair links");

    let seeds: Vec<PopulationSeed> = serde_json::from_str(
        r#"[{"kind": "tls_client", "value": "t13d-popular", "sources": 5000},
            {"kind": "ssh_client", "value": "SSH-2.0-popular", "sources": 5000},
            {"kind": "behaviour", "value": "cannot be given by value", "sources": 1}]"#,
    )
    .unwrap();
    let mut seeded = engine();
    let report = seeded.seed_populations(&seeds);
    assert_eq!((report.applied, report.refused), (2, 1));
    crowd(&mut seeded);
    assert!(!same(&seeded, "a", "b"));

    // Seeding what is already linked takes the link's weight away at the next settle.
    c.seed_populations(&seeds);
    c.settle(None);
    assert!(!same(&c, "a", "b"));
    // Taking the seeds away restores it.
    let none: Vec<PopulationSeed> = seeds
        .iter()
        .map(|s| PopulationSeed {
            sources: 0,
            ..s.clone()
        })
        .collect();
    c.seed_populations(&none);
    c.settle(None);
    assert!(same(&c, "a", "b"));
}

#[test]
fn populations_move_to_another_deployment_and_through_the_journal() {
    let mut old = engine();
    for i in 0..50 {
        ingest(&mut old, fp_pair(obs(&format!("s{i}"), 0), "popular"));
    }
    old.settle(None);
    let exported = old.populations(20);
    assert_eq!(exported.len(), 2, "{exported:?}");
    let text = serde_json::to_string(&exported).unwrap();
    assert!(!text.contains("popular"), "digests only: {text}");

    let store = MemoryStore::new();
    let mut new = engine();
    new.execute_journaled(
        &store,
        Command::Seed {
            seeds: serde_json::from_str(&text).unwrap(),
        },
    )
    .unwrap();
    crowd(&mut new);
    assert!(!same(&new, "a", "b"));
    // Recovered from the journal alone, the seeds are in force.
    let mut recovered = Clusterer::recover(ClusterConfig::default(), env(), &store).unwrap();
    assert_eq!(recovered.populations(20), exported);
    crowd(&mut recovered);
    assert!(!same(&recovered, "a", "b"));
    // And from a snapshot: what was exported, plus the two sources seen here since.
    let restored = Clusterer::restore(ClusterConfig::default(), env(), new.snapshot()).unwrap();
    assert_eq!(restored.populations(20), new.populations(20));
    assert_eq!(restored.populations(20)[0].sources, exported[0].sources + 2);
}
