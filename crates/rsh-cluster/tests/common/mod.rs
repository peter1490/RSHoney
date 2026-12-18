//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::sync::Arc;

use rsh_base::TestEnv;
use rsh_cluster::*;

/// 2026-01-01T00:00:00Z.
pub const T0: u64 = 1_767_225_600;

pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(T0, 7))
}

pub fn engine() -> Clusterer {
    Clusterer::new(ClusterConfig::default(), env()).unwrap()
}

pub fn engine_with(cfg: ClusterConfig) -> Clusterer {
    Clusterer::new(cfg, env()).unwrap()
}

pub fn src(s: &str) -> SourceId {
    SourceId::new(s).unwrap()
}

pub fn at(secs: u64) -> Timestamp {
    Timestamp::from_secs(T0 + secs)
}

pub fn obs(s: &str, secs: u64) -> Observation {
    let mut o = Observation::new(src(s), at(secs));
    o.event = EventRef::new(format!("ses_{s}_{secs}")).unwrap();
    o
}

pub fn same(c: &Clusterer, a: &str, b: &str) -> bool {
    let (x, y) = (c.actor_of(&src(a)), c.actor_of(&src(b)));
    x.is_some() && x == y
}

pub fn actor(c: &Clusterer, s: &str) -> ActorId {
    c.actor_of(&src(s)).cloned().unwrap()
}

pub fn size_of(c: &Clusterer, s: &str) -> usize {
    c.actor(&actor(c, s)).map(|r| r.members.len()).unwrap_or(0)
}

pub fn largest(c: &Clusterer) -> usize {
    c.partition().iter().map(Vec::len).max().unwrap_or(0)
}

pub fn ingest(c: &mut Clusterer, o: Observation) -> IngestReport {
    c.ingest(o).unwrap()
}

/// Two rare fingerprint kinds shared: a moderate, stand-alone link (about 0.84).
pub fn fp_pair(o: Observation, tag: &str) -> Observation {
    o.with(EvidenceKind::TlsClient, format!("t13d-{tag}"))
        .with(EvidenceKind::SshClient, format!("SSH-2.0-{tag}"))
}

pub fn kinds(changes: &[ChangeEvent]) -> Vec<&'static str> {
    changes.iter().map(|c| c.change.kind()).collect()
}

/// Every source has exactly one live actor, which lists it; live actors are disjoint.
pub fn check_invariants(c: &Clusterer) {
    let mut seen = std::collections::BTreeSet::new();
    for a in c.actors() {
        assert!(!a.members.is_empty(), "empty live actor {}", a.id);
        for m in &a.members {
            assert!(seen.insert(m.clone()), "{m} in two actors");
            assert_eq!(c.actor_of(m), Some(&a.id));
        }
    }
    for s in c.sources() {
        assert!(seen.contains(s), "{s} has no actor");
    }
}
