//! `Engine::observe_scored`, `Engine::restore_with_state`, and the constructors over markers
//! compiled beforehand. All inputs are synthetic shapes.

mod common;

use common::*;
use rsh_novelty::{Engine, EngineConfig, MemoryState, NoveltyState, UpdateKind};

const PROBE: &[u8] = b"GET /cgi-bin/x?f=../../../../etc/passwd%00 HTTP/1.1\r\nHost: d\r\n\r\n";

#[test]
fn observe_scored_reports_the_request_score_and_the_same_updates() {
    let ctx = Ctx::new("example-app", "198.51.100.7").pre_auth().edge();
    let mut a = engine();
    let mut b = engine();
    let o = http("o1", 1_000, PROBE, &ctx);
    let (_, assessed) = a.assess(&o);
    let updates = a.observe(&o);
    let observed = b.observe_scored(&o).expect("not a duplicate");
    assert_eq!(observed.updates, updates);
    assert_eq!(observed.score.total, assessed.total);
    assert!(observed.template.starts_with("t1-"));
    assert!(observed.family.starts_with("f1-"));
    let placed = updates.iter().any(|u| {
        matches!(
            u.kind,
            UpdateKind::Created { .. } | UpdateKind::Observed { .. }
        )
    });
    assert_eq!(observed.candidate.is_some(), placed);
    assert_eq!(b.snapshot(), a.snapshot());
    // A duplicate id is ignored.
    assert!(b.observe_scored(&o).is_none());
    assert_eq!(b.stats().counters.duplicates, 1);
}

#[test]
fn restore_with_state_matches_restore() {
    let ctx = Ctx::new("example-app", "198.51.100.8").pre_auth();
    let mut e = engine();
    for i in 0..20u64 {
        e.observe(&http(&format!("p{i}"), 1_000 + i, PROBE, &ctx));
    }
    let snap = e.snapshot();
    let mut a = Engine::restore(EngineConfig::default(), &markers(), snap.clone()).unwrap();
    let mut b = Engine::restore_with_state(EngineConfig::default(), &markers(), snap, |st| {
        Ok(Box::new(MemoryState::restore(st)?) as Box<dyn NoveltyState>)
    })
    .unwrap();
    let next = http("p-next", 5_000, PROBE, &ctx);
    assert_eq!(a.observe_scored(&next), b.observe_scored(&next));
    assert_eq!(a.snapshot(), b.snapshot());
}

#[test]
fn engines_over_one_compilation_match_engines_that_compile() {
    let ctx = Ctx::new("example-app", "198.51.100.9").pre_auth();
    let compiled = markers().compile().unwrap();
    let state =
        || Box::new(MemoryState::new(EngineConfig::default().state)) as Box<dyn NoveltyState>;
    let mut a = engine();
    let mut b = Engine::with_compiled(EngineConfig::default(), compiled.clone(), state()).unwrap();
    for i in 0..10u64 {
        let o = http(&format!("c{i}"), 1_000 + i, PROBE, &ctx);
        assert_eq!(a.observe_scored(&o), b.observe_scored(&o));
    }
    let snap = b.snapshot();
    let mut c = Engine::restore_compiled(EngineConfig::default(), compiled, snap.clone(), |st| {
        Ok(Box::new(MemoryState::restore(st)?) as Box<dyn NoveltyState>)
    })
    .unwrap();
    let mut d = Engine::restore(EngineConfig::default(), &markers(), snap).unwrap();
    let next = http("c-next", 5_000, PROBE, &ctx);
    assert_eq!(c.observe_scored(&next), d.observe_scored(&next));
    assert_eq!(c.snapshot(), d.snapshot());
    // A bad configuration is still refused.
    let mut bad = EngineConfig::default();
    bad.queue.cluster_similarity = 2.0;
    assert!(Engine::with_compiled(bad, markers().compile().unwrap(), state()).is_err());
}
