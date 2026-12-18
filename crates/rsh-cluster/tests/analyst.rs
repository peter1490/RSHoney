//! Analyst control: constraints override automatic decisions, survive re-clustering, and
//! undo restores the prior state exactly.

mod common;

use common::*;
use rsh_cluster::*;

/// Live actors with their identifiers and members.
fn state(c: &Clusterer) -> Vec<(ActorId, Vec<SourceId>)> {
    c.actors()
        .into_iter()
        .map(|a| (a.id.clone(), a.members.iter().cloned().collect()))
        .collect()
}

fn op(action: AnalystAction) -> AnalystOp {
    AnalystOp::new("alice", "reviewed the evidence", action)
}

fn honeytoken_pair(c: &mut Clusterer, a: &str, b: &str, tok: &str) {
    ingest(c, obs(a, 0).with(EvidenceKind::HoneytokenIssued, tok));
    ingest(c, obs(b, 1).with(EvidenceKind::HoneytokenUsed, tok));
}

#[test]
fn pin_apart_overrides_honeytoken_and_survives_reclustering() {
    let mut c = engine();
    honeytoken_pair(&mut c, "a", "b", "tok-1");
    assert!(same(&c, "a", "b"));
    let before = state(&c);
    let out = c
        .apply(op(AnalystAction::PinApart {
            a: src("a"),
            b: src("b"),
        }))
        .unwrap();
    assert_eq!(out.changes[0].change.kind(), "analyst_operation");
    assert!(!same(&c, "a", "b"));
    // More near-certain evidence and a full re-clustering do not undo the analyst.
    honeytoken_pair(&mut c, "a", "b", "tok-2");
    ingest(
        &mut c,
        obs("a", 5).with(EvidenceKind::PayloadHash, "shared"),
    );
    ingest(
        &mut c,
        obs("b", 6).with(EvidenceKind::PayloadHash, "shared"),
    );
    c.recluster_all();
    assert!(!same(&c, "a", "b"));
    let e = c.explain_pair(&src("a"), &src("b"));
    assert_eq!(e.verdict, PairVerdict::KeptApart { op: out.op.clone() });
    assert!(e.text.contains("alice"));
    // Undo: back together under the original identifier.
    c.undo(&out.op, "bob", "pin was a mistake").unwrap();
    assert!(same(&c, "a", "b"));
    assert_eq!(state(&c), before);
}

#[test]
fn pin_together_joins_unrelated_sources_and_undo_is_exact() {
    let mut c = engine();
    ingest(&mut c, obs("a", 0).with(EvidenceKind::PayloadHash, "pa"));
    ingest(&mut c, obs("a2", 0).with(EvidenceKind::PayloadHash, "pa"));
    ingest(&mut c, obs("b", 1).with(EvidenceKind::PayloadHash, "pb"));
    let before = state(&c);
    let out = c
        .apply(op(AnalystAction::PinTogether {
            a: src("a"),
            b: src("b"),
        }))
        .unwrap();
    assert!(same(&c, "a", "b"));
    assert!(same(&c, "a2", "b"));
    c.recluster_all();
    assert!(same(&c, "a", "b"), "constraints survive re-clustering");
    let e = c.explain_pair(&src("a"), &src("b"));
    assert_eq!(e.verdict, PairVerdict::SameActor);
    assert!(
        e.path
            .iter()
            .any(|s| matches!(s.via, StepVia::Analyst { .. }))
    );
    c.undo(&out.op, "alice", "undo").unwrap();
    assert_eq!(state(&c), before);
    let log = c.op_log();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].author, "alice");
    assert_eq!(log[0].reason, "reviewed the evidence");
    assert_eq!(log[0].at, at(0));
    assert!(log[0].undone.is_some());
    assert!(matches!(log[1].action, AnalystAction::Undo { .. }));
    assert!(c.undo(&out.op, "alice", "again").is_err());
}

#[test]
fn reject_link_ignores_current_evidence_but_not_new_evidence() {
    let mut c = engine();
    ingest(&mut c, obs("a", 0).with(EvidenceKind::PayloadHash, "p1"));
    ingest(&mut c, obs("b", 1).with(EvidenceKind::PayloadHash, "p1"));
    assert!(same(&c, "a", "b"));
    let out = c
        .apply(op(AnalystAction::RejectLink {
            a: src("a"),
            b: src("b"),
        }))
        .unwrap();
    assert!(!same(&c, "a", "b"));
    assert_eq!(
        c.explain_pair(&src("a"), &src("b")).verdict,
        PairVerdict::Rejected
    );
    c.recluster_all();
    assert!(!same(&c, "a", "b"));
    let view = c.link(&src("a"), &src("b")).unwrap();
    assert!(view.contributions.iter().all(|x| x.rejected));
    assert_eq!(view.analyst_ops, vec![out.op.clone()]);
    // New evidence counts.
    ingest(
        &mut c,
        obs("a", 2).with(EvidenceKind::CallbackDomain, "c2.example"),
    );
    ingest(
        &mut c,
        obs("b", 3).with(EvidenceKind::CallbackDomain, "c2.example"),
    );
    assert!(same(&c, "a", "b"));
}

#[test]
fn confirmed_link_holds_against_population_drift() {
    let mut c = engine();
    ingest(&mut c, fp_pair(obs("a", 0), "conf"));
    ingest(&mut c, fp_pair(obs("b", 1), "conf"));
    assert!(same(&c, "a", "b"));
    c.apply(op(AnalystAction::ConfirmLink {
        a: src("a"),
        b: src("b"),
    }))
    .unwrap();
    for i in 0..300 {
        ingest(&mut c, fp_pair(obs(&format!("bg{i}"), 10 + i), "conf"));
    }
    c.settle(None);
    assert!(same(&c, "a", "b"));
    assert_eq!(
        size_of(&c, "a"),
        2,
        "the confirmed pair does not absorb the background"
    );
    // Confirming needs a link.
    ingest(
        &mut c,
        obs("lone", 400).with(EvidenceKind::PayloadHash, "unrelated"),
    );
    assert!(matches!(
        c.apply(op(AnalystAction::ConfirmLink {
            a: src("a"),
            b: src("lone")
        })),
        Err(OpError::NoSuchLink(..))
    ));
}

#[test]
fn merge_and_undo_restore_identifiers_exactly() {
    let mut c = engine();
    ingest(&mut c, obs("x1", 0).with(EvidenceKind::PayloadHash, "px"));
    ingest(&mut c, obs("x2", 0).with(EvidenceKind::PayloadHash, "px"));
    ingest(&mut c, obs("y1", 1).with(EvidenceKind::PayloadHash, "py"));
    let (x, y) = (actor(&c, "x1"), actor(&c, "y1"));
    let before = state(&c);
    // The first actor named survives, even though it is younger and smaller.
    let out = c
        .apply(op(AnalystAction::Merge {
            actors: vec![y.clone(), x.clone()],
        }))
        .unwrap();
    assert_eq!(actor(&c, "x1"), y);
    assert_eq!(c.actor(&x).unwrap().merged_into, Some(y.clone()));
    assert!(out.changes.iter().any(|e| matches!(&e.change, Change::ActorsMerged { survivor, cause: Cause::Analyst { .. }, .. } if *survivor == y)));
    c.recluster_all();
    assert!(same(&c, "x1", "y1"));
    let u = c.undo(&out.op, "alice", "wrong merge").unwrap();
    assert_eq!(state(&c), before);
    assert!(
        u.changes
            .iter()
            .any(|e| matches!(&e.change, Change::ActorRevived { actor, .. } if *actor == x))
    );
    assert!(c.actor(&x).unwrap().is_live());
    assert!(c.lineage(&x).len() >= 3, "created, merged, revived");
}

#[test]
fn split_survives_reclustering_and_undo_is_exact() {
    let mut c = engine();
    for i in 0..4 {
        ingest(&mut c, fp_pair(obs(&format!("k{i}"), i), "split"));
    }
    let id = actor(&c, "k0");
    let before = state(&c);
    let out = c
        .apply(op(AnalystAction::Split {
            actor: id.clone(),
            sources: vec![src("k3")],
            name: None,
        }))
        .unwrap();
    assert_eq!(size_of(&c, "k0"), 3);
    assert_eq!(actor(&c, "k0"), id);
    let new = actor(&c, "k3");
    assert_ne!(new, id);
    assert_eq!(c.actor(&new).unwrap().split_from, Some(id.clone()));
    ingest(&mut c, fp_pair(obs("k3", 50), "split"));
    c.recluster_all();
    assert!(!same(&c, "k0", "k3"));
    c.undo(&out.op, "alice", "undo split").unwrap();
    assert_eq!(state(&c), before);
}

#[test]
fn contradictory_constraints_are_refused() {
    let mut c = engine();
    for s in ["a", "b", "c"] {
        ingest(
            &mut c,
            obs(s, 0).with(EvidenceKind::TlsClient, format!("t-{s}")),
        );
    }
    let apart = c
        .apply(op(AnalystAction::PinApart {
            a: src("a"),
            b: src("b"),
        }))
        .unwrap();
    c.apply(op(AnalystAction::PinTogether {
        a: src("b"),
        b: src("c"),
    }))
    .unwrap();
    // a–c would put a and b together through c.
    assert_eq!(
        c.apply(op(AnalystAction::PinTogether {
            a: src("a"),
            b: src("c")
        })),
        Err(OpError::Conflict(apart.op.clone()))
    );
    assert!(matches!(
        c.apply(op(AnalystAction::PinApart {
            a: src("b"),
            b: src("c")
        })),
        Err(OpError::Conflict(_))
    ));
    let bc = actor(&c, "b");
    assert!(matches!(
        c.apply(op(AnalystAction::Split {
            actor: bc.clone(),
            sources: vec![src("c")],
            name: None,
        })),
        Err(OpError::Conflict(_))
    ));
    let a = actor(&c, "a");
    assert!(matches!(
        c.apply(op(AnalystAction::Merge {
            actors: vec![a, bc]
        })),
        Err(OpError::Conflict(_))
    ));
    assert!(matches!(
        c.apply(op(AnalystAction::PinTogether {
            a: src("a"),
            b: src("nobody")
        })),
        Err(OpError::UnknownSource(_))
    ));
    assert!(matches!(
        c.apply(op(AnalystAction::PinTogether {
            a: src("a"),
            b: src("a")
        })),
        Err(OpError::Invalid(_))
    ));
    check_invariants(&c);
}

#[test]
fn names_notes_and_review_limits_are_reversible() {
    let mut cfg = ClusterConfig::default();
    cfg.clustering.max_sources_before_review = 3;
    let mut c = engine_with(cfg);
    for i in 0..6 {
        ingest(
            &mut c,
            obs(&format!("h{i}"), i).with(EvidenceKind::HoneytokenUsed, "tok-shared"),
        );
    }
    assert!(largest(&c) <= 3);
    let big = c
        .actors()
        .into_iter()
        .find(|a| a.members.len() == 3)
        .unwrap()
        .id
        .clone();
    assert!(c.actor(&big).unwrap().review_required);
    let name = c
        .apply(op(AnalystAction::Name {
            actor: big.clone(),
            name: Some("APT-Example".into()),
        }))
        .unwrap();
    let note = c
        .apply(op(AnalystAction::Annotate {
            actor: big.clone(),
            note: "seen in case 42".into(),
        }))
        .unwrap();
    assert_eq!(c.actor(&big).unwrap().name.as_deref(), Some("APT-Example"));
    assert_eq!(c.actor(&big).unwrap().notes.len(), 1);
    let raise = c
        .apply(op(AnalystAction::RaiseReviewLimit {
            actor: big.clone(),
            limit: 10,
        }))
        .unwrap();
    c.settle(None);
    assert_eq!(largest(&c), 6);
    assert_eq!(c.actor(&big).unwrap().members.len(), 6);
    c.undo(&raise.op, "alice", "undo").unwrap();
    assert!(largest(&c) <= 3);
    c.undo(&note.op, "alice", "undo").unwrap();
    c.undo(&name.op, "alice", "undo").unwrap();
    assert!(c.actor(&big).unwrap().name.is_none());
    assert!(c.actor(&big).unwrap().notes.is_empty());
    let x = c.explain_actor(&big).unwrap();
    assert!(x.text.contains("review"), "{}", x.text);
}

#[test]
fn explanations_are_structured_and_readable() {
    let mut c = engine();
    ingest(
        &mut c,
        obs("a", 0).with(EvidenceKind::HoneytokenIssued, "tok-e"),
    );
    ingest(
        &mut c,
        obs("b", 1)
            .with(EvidenceKind::HoneytokenUsed, "tok-e")
            .with(EvidenceKind::PayloadHash, "pe"),
    );
    ingest(&mut c, obs("c", 2).with(EvidenceKind::PayloadHash, "pe"));
    ingest(
        &mut c,
        obs("d", 3).with(EvidenceKind::TlsClient, "t13d-solo"),
    );
    ingest(
        &mut c,
        obs("e", 4).with(EvidenceKind::TlsClient, "t13d-solo"),
    );
    // a and c are joined through b: honeytoken then payload.
    let e = c.explain_pair(&src("a"), &src("c"));
    assert_eq!(e.verdict, PairVerdict::SameActor);
    assert_eq!(e.path.len(), 2);
    assert_eq!(e.path[0].from, src("a"));
    assert_eq!(e.path[1].to, src("c"));
    assert!(
        e.text.contains("honeytoken") && e.text.contains("payload hash"),
        "{}",
        e.text
    );
    let json = serde_json::to_value(&e).unwrap();
    assert_eq!(json["verdict"]["verdict"], "same_actor");
    assert_eq!(json["path"][0]["via"], "link");
    // A single fingerprint kind: strong enough? No: below the threshold.
    let e = c.explain_pair(&src("d"), &src("e"));
    assert_eq!(e.verdict, PairVerdict::BelowJoinThreshold);
    assert!(e.text.contains("TLS client fingerprint"), "{}", e.text);
    let e = c.explain_pair(&src("a"), &src("d"));
    assert_eq!(e.verdict, PairVerdict::NoSharedEvidence);
    let x = c.explain_actor(&actor(&c, "a")).unwrap();
    assert_eq!(x.sources.len(), 3);
    assert_eq!(x.evidence_tree.len(), 2);
    assert!(x.text.contains("3 sources"), "{}", x.text);
    assert!(x.cohesion.weakest_member.is_some());
}

#[test]
fn chain_pair_reports_insufficient_cohesion() {
    let mut c = engine();
    ingest(&mut c, fp_pair(obs("a", 0), "ab"));
    ingest(&mut c, fp_pair(fp_pair(obs("b", 1), "ab"), "bc"));
    ingest(&mut c, fp_pair(obs("c", 2), "bc"));
    assert!(same(&c, "a", "b") ^ same(&c, "b", "c"));
    let (x, y) = if same(&c, "a", "b") {
        ("b", "c")
    } else {
        ("a", "b")
    };
    assert_eq!(
        c.explain_pair(&src(x), &src(y)).verdict,
        PairVerdict::InsufficientCohesion
    );
}
