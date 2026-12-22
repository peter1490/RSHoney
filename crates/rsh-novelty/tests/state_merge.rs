//! Merging baseline snapshots is idempotent, and suppressions are capped. All inputs are
//! synthetic shapes.

mod common;

use common::*;
use rsh_novelty::state::StateSnapshot;
use rsh_novelty::{
    Baseline, BaselineLimits, CandidateState, EngineConfig, MemoryState, Millis, NoveltyError,
    NoveltyState, StateLimits, Suppression, SuppressionRequest, SuppressionScope, UpdateKind,
    Verdict, VerdictLabel,
};

fn delta(source: &str, requests: u64) -> StateSnapshot {
    let ctx = Ctx::new("example-app", source).pre_auth();
    let mut e = engine();
    for i in 0..requests {
        let raw = get(&format!("/p{}?x={i}", i % 3));
        e.observe(&http(&format!("{source}-{i}"), 1_000 + i, &raw, &ctx));
    }
    e.snapshot().state
}

fn region(lane: &str, seq: u64, d: &StateSnapshot) -> Baseline {
    let mut b = Baseline::new(StateLimits::default(), BaselineLimits::default());
    b.merge_delta(lane, seq, d, Millis(seq)).unwrap();
    b
}

fn reload(b: &Baseline) -> Baseline {
    Baseline::from_json(&b.to_json().unwrap(), BaselineLimits::default()).unwrap()
}

#[test]
fn merging_a_snapshot_again_changes_nothing() {
    let (one, two) = (delta("198.51.100.1", 6), delta("198.51.100.2", 4));
    let a = region("a/lane-0", 1, &one);
    let b = region("b/lane-0", 1, &two);
    let mut all = Baseline::new(StateLimits::default(), BaselineLimits::default());
    all.merge_baseline(&a, Millis(10)).unwrap();
    all.merge_baseline(&b, Millis(10)).unwrap();
    let merged = all.snapshot();
    assert_eq!(merged.merges, 2);
    assert_eq!(merged.contributors.len(), 2);

    // Again, from the object, from its saved form, and after this baseline was reloaded.
    for again in [&a, &reload(&b)] {
        assert_eq!(
            all.merge_baseline(again, Millis(99)).unwrap(),
            Default::default()
        );
    }
    assert_eq!(all.snapshot(), merged);
    let mut reloaded = reload(&all);
    reloaded.merge_baseline(&a, Millis(99)).unwrap();
    reloaded.merge_baseline(&all, Millis(99)).unwrap();
    assert_eq!(reloaded.snapshot(), merged);
}

#[test]
fn a_baseline_that_would_count_twice_is_refused() {
    let (one, two) = (delta("198.51.100.1", 6), delta("198.51.100.2", 4));
    let mut a = region("a/lane-0", 1, &one);
    let mut all = Baseline::new(StateLimits::default(), BaselineLimits::default());
    all.merge_baseline(&a, Millis(10)).unwrap();
    let before = all.snapshot();
    // A newer snapshot of the same region.
    a.merge_delta("a/lane-0", 2, &two, Millis(20)).unwrap();
    let error = all.merge_baseline(&a, Millis(30)).unwrap_err();
    assert!(error.to_string().contains("a/lane-0"), "{error}");
    assert_eq!(all.snapshot(), before);
    // A lane that reported to both sides.
    let mut other = region("c/lane-0", 1, &two);
    other.merge_delta("a/lane-0", 1, &one, Millis(5)).unwrap();
    assert!(all.merge_baseline(&other, Millis(30)).is_err());
    assert_eq!(all.snapshot(), before);
}

#[test]
fn a_baseline_without_contributors_is_recognised_when_unchanged() {
    let plain = Baseline::from_state(
        MemoryState::restore(delta("198.51.100.3", 5)).unwrap(),
        BaselineLimits::default(),
    );
    let mut all = region("a/lane-0", 1, &delta("198.51.100.1", 2));
    all.merge_baseline(&plain, Millis(10)).unwrap();
    let merged = all.snapshot();
    all.merge_baseline(&reload(&plain), Millis(11)).unwrap();
    assert_eq!(all.snapshot(), merged);
    // Two baselines that both include it may not be combined.
    let mut other = region("b/lane-0", 1, &delta("198.51.100.2", 2));
    other.merge_baseline(&plain, Millis(12)).unwrap();
    assert!(all.merge_baseline(&other, Millis(13)).is_err());
    assert_eq!(all.snapshot(), merged);
    assert_eq!(all.state().snapshot(), merged.state);
}

fn suppression(id: &str, template: &str) -> Suppression {
    Suppression {
        id: id.into(),
        label: "scanner X".into(),
        template: Some(template.into()),
        family: None,
        product: None,
        resolve_as: CandidateState::BrokenScanner,
        factor: 0.0,
        created_at: Millis(5_000),
        created_by: None,
    }
}

#[test]
fn suppressions_are_capped() {
    let mut e = engine_with(EngineConfig {
        max_suppressions: 2,
        ..EngineConfig::default()
    });
    let ctx = Ctx::new("example-app", "203.0.113.1").pre_auth().edge();
    let probe = get("/x?f=../../../../etc/passwd%00");
    let candidate = e
        .observe(&http("o1", 1_000, &probe, &ctx))
        .into_iter()
        .find(|u| matches!(u.kind, UpdateKind::Created { .. }))
        .expect("a candidate")
        .candidate;
    e.add_suppression(suppression("s1", "t1-a")).unwrap();
    e.add_suppression(suppression("s2", "t1-b")).unwrap();
    assert!(matches!(
        e.add_suppression(suppression("s3", "t1-c")),
        Err(NoveltyError::SuppressionLimit(2))
    ));
    // Replacing one is not a new one.
    e.add_suppression(suppression("s2", "t1-d")).unwrap();
    assert_eq!(e.suppressions().count(), 2);

    // A verdict that would need a third is refused as a whole.
    let verdict = Verdict {
        id: "v1".into(),
        candidate: candidate.clone(),
        analyst: "analyst-1".into(),
        at: Millis(2_000),
        label: VerdictLabel::BrokenScanner { tool: None },
        note: None,
        suppress: Some(SuppressionRequest {
            label: "scanner X".into(),
            scope: SuppressionScope::Template,
            product_only: false,
            factor: 0.1,
        }),
    };
    let before = e.snapshot();
    assert!(matches!(
        e.apply_verdict(verdict.clone()),
        Err(NoveltyError::SuppressionLimit(2))
    ));
    assert_eq!(e.snapshot(), before);
    e.remove_suppression("s1", Millis(6_000));
    e.apply_verdict(verdict).unwrap();
    assert_eq!(e.suppressions().count(), 2);
    assert_eq!(
        e.candidate(&candidate).unwrap().state,
        CandidateState::BrokenScanner
    );
}
