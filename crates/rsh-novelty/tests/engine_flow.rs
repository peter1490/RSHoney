//! Engine behaviour: grouping, triage states, re-raise, feedback, suppression, follow-ups,
//! snapshot/restore, memory caps, replay. All inputs are synthetic shapes.

mod common;

use common::*;
use rsh_novelty::{
    CandidateState, CandidateUpdate, Engine, EngineConfig, LabelledObservation, Millis,
    NoveltyError, Signal, Suppression, SuppressionRequest, SuppressionScope, UpdateKind, Verdict,
    VerdictLabel, replay,
};

fn created(ups: &[CandidateUpdate]) -> Option<String> {
    ups.iter()
        .find(|u| matches!(u.kind, UpdateKind::Created { .. }))
        .map(|u| u.candidate.clone())
}

fn verdict(id: &str, cand: &str, at: u64, label: VerdictLabel) -> Verdict {
    Verdict {
        id: id.into(),
        candidate: cand.into(),
        analyst: "analyst-1".into(),
        at: Millis(at),
        label,
        note: None,
        suppress: None,
    }
}

fn op_ctx(src: &str) -> Ctx {
    Ctx::new("vendor-vpn", src).pre_auth().edge()
}

/// Plants one candidate from an operator-like request and returns its id.
fn plant(e: &mut Engine, id: &str, at: u64, src: &str, token: &str) -> String {
    let ups = e.observe(&http(id, at, &operator_request(token, 7), &op_ctx(src)));
    created(&ups).expect("candidate created")
}

/// Lower-case letters encoding `i` (path segments that stay literal in templates).
fn letters(mut i: usize) -> String {
    let mut s = String::new();
    loop {
        s.push((b'a' + (i % 26) as u8) as char);
        i /= 26;
        if i == 0 {
            break;
        }
    }
    s
}

#[test]
fn repeats_group_into_one_candidate() {
    let mut e = engine();
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let u2 = e.observe(&http(
        "o2",
        2_000,
        &operator_request("qq77ww88", 7),
        &op_ctx("203.0.113.2"),
    ));
    let u3 = e.observe(&http(
        "o3",
        3_000,
        &operator_request("zz00yy11kk", 7),
        &op_ctx("198.51.100.9"),
    ));
    assert!(created(&u2).is_none() && created(&u3).is_none());
    assert!(
        u3.iter()
            .any(|u| matches!(u.kind, UpdateKind::Observed { count: 3, .. }))
    );
    let c = e.candidate(&id).unwrap();
    assert_eq!(c.count, 3);
    assert_eq!(c.sources.estimate(), 3);
    assert_eq!(c.sample_sources.len(), 3);
    assert_eq!((c.first_seen, c.last_seen), (Millis(1_000), Millis(3_000)));
    assert_eq!(e.candidates().count(), 1);
    // Breakdown sums to the total and evidence spans are inside the example.
    let sum: f64 = c.score.terms.iter().map(|t| t.points).sum();
    assert!((sum - c.score.total).abs() < 1e-9);
    for ev in &c.score.evidence {
        assert!(ev.span.end <= c.best.obs.raw.len() && ev.span.start <= ev.span.end);
    }
}

#[test]
fn a_different_payload_family_is_a_separate_cluster() {
    let mut e = engine();
    let a = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let ups = e.observe(&http(
        "o2",
        2_000,
        &operator_request("abc123xyz9", 99),
        &op_ctx("203.0.113.1"),
    ));
    let b = created(&ups).expect("second cluster");
    let (ca, cb) = (e.candidate(&a).unwrap(), e.candidate(&b).unwrap());
    assert_eq!(ca.template, cb.template);
    assert_ne!(ca.cluster, cb.cluster);
}

#[test]
fn duplicate_observation_ids_are_ignored() {
    let mut e = engine();
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let again = e.observe(&http(
        "o1",
        1_000,
        &operator_request("abc123xyz9", 7),
        &op_ctx("203.0.113.1"),
    ));
    assert!(again.is_empty());
    assert_eq!(e.candidate(&id).unwrap().count, 1);
    assert_eq!(e.stats().counters.duplicates, 1);
}

#[test]
fn triage_states_and_errors() {
    let mut e = engine();
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let ups = e
        .apply_verdict(verdict("v1", &id, 2_000, VerdictLabel::Triaging))
        .unwrap();
    assert!(ups.iter().any(|u| matches!(
        u.kind,
        UpdateKind::StateChanged {
            from: CandidateState::New,
            to: CandidateState::Triaging,
            ..
        }
    )));
    assert!(matches!(
        e.apply_verdict(verdict("v1", &id, 2_001, VerdictLabel::Dismissed)),
        Err(NoveltyError::DuplicateVerdict(_))
    ));
    assert!(matches!(
        e.apply_verdict(verdict("v2", "c1-nope-0", 2_001, VerdictLabel::Dismissed)),
        Err(NoveltyError::UnknownCandidate(_))
    ));
    e.apply_verdict(verdict("v3", &id, 3_000, VerdictLabel::ConfirmedNew))
        .unwrap();
    assert!(matches!(
        e.apply_verdict(verdict(
            "v4",
            &id,
            3_001,
            VerdictLabel::BrokenScanner { tool: None }
        )),
        Err(NoveltyError::InvalidTransition { .. })
    ));
    assert_eq!(
        e.candidate(&id).unwrap().state,
        CandidateState::ConfirmedNew
    );
    assert_eq!(
        e.ranked().len(),
        1,
        "confirmed candidates stay in the queue"
    );
    e.apply_verdict(verdict("v5", &id, 4_000, VerdictLabel::Dismissed))
        .unwrap();
    assert!(e.ranked().is_empty());
    assert_eq!(e.ranked_all().len(), 1);
    assert_eq!(e.candidate(&id).unwrap().verdicts, vec!["v1", "v3", "v5"]);
}

#[test]
fn dismissed_candidate_is_reraised_only_on_material_change() {
    let mut e = engine();
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    e.apply_verdict(verdict("v1", &id, 2_000, VerdictLabel::Dismissed))
        .unwrap();
    // The same behaviour again: stays dismissed.
    let ups = e.observe(&http(
        "o2",
        3_000,
        &operator_request("abc999xyz9", 7),
        &op_ctx("203.0.113.1"),
    ));
    assert!(
        !ups.iter()
            .any(|u| matches!(u.kind, UpdateKind::ReRaised { .. }))
    );
    assert_eq!(e.candidate(&id).unwrap().state, CandidateState::Dismissed);
    // Seen on another product: re-raised.
    let other = Ctx::new("vendor-gateway", "203.0.113.1").pre_auth().edge();
    let ups = e.observe(&http(
        "o3",
        4_000,
        &operator_request("abc888xyz9", 7),
        &other,
    ));
    let reasons = ups
        .iter()
        .find_map(|u| match &u.kind {
            UpdateKind::ReRaised { reasons } => Some(reasons.clone()),
            _ => None,
        })
        .expect("re-raised");
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("new product vendor-gateway")),
        "{reasons:?}"
    );
    assert_eq!(e.candidate(&id).unwrap().state, CandidateState::New);
    // Dismissed again, then a new trait (a duplicated Content-Length) re-raises it.
    e.apply_verdict(verdict("v2", &id, 5_000, VerdictLabel::Dismissed))
        .unwrap();
    let mut raw = operator_request("abc777xyz9", 7);
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    raw.splice(pos..pos, b"\r\nContent-Length: 300".iter().copied());
    let ups = e.observe(&http("o4", 6_000, &raw, &op_ctx("203.0.113.1")));
    let reasons = ups
        .iter()
        .find_map(|u| match &u.kind {
            UpdateKind::ReRaised { reasons } => Some(reasons.clone()),
            _ => None,
        })
        .expect("re-raised on a new trait");
    assert!(
        reasons.iter().any(|r| r.starts_with("new trait")),
        "{reasons:?}"
    );
    assert_eq!(e.candidate(&id).unwrap().reraised, 2);
}

#[test]
fn verdict_priors_change_ranking_and_revert_exactly() {
    let mut e = engine();
    let a = plant(&mut e, "a1", 1_000, "203.0.113.1", "abc123xyz9");
    // C: another template with the same trait, on a surface that scores a little lower.
    let mut raw = operator_request("abc123xyz9", 11);
    let at = raw.windows(7).position(|w| w == b"/portal").unwrap();
    raw.splice(at..at + 7, b"/gate".iter().copied());
    let ups = e.observe(&http(
        "c1",
        1_500,
        &raw,
        &Ctx::new("vendor-vpn", "203.0.113.2").pre_auth(),
    ));
    let c = created(&ups).expect("C created");
    e.tick(Millis(2_000));
    let before: Vec<(String, f64)> = e
        .ranked()
        .iter()
        .map(|x| (x.id.clone(), x.score.total))
        .collect();
    assert_eq!(before[0].0, a, "A first before feedback");
    let c_before = e.candidate(&c).unwrap().score.clone();

    // Dismissing A lowers the shared trait's prior: C's score drops.
    e.apply_verdict(verdict("v1", &a, 3_000, VerdictLabel::Dismissed))
        .unwrap();
    let c_mid = e.candidate(&c).unwrap().score.total;
    assert!(c_mid < c_before.total, "{c_mid} vs {}", c_before.total);
    // Confirming C raises its template prior: C now leads.
    e.apply_verdict(verdict("v2", &c, 3_500, VerdictLabel::ConfirmedNew))
        .unwrap();
    assert_eq!(e.ranked()[0].id, c);
    assert!(
        e.candidate(&c)
            .unwrap()
            .score
            .terms
            .iter()
            .any(|t| t.signal == Signal::TemplatePrior)
    );

    // Reverting both restores priors, states and scores exactly.
    e.revert_verdict("v2", Millis(4_000)).unwrap();
    e.revert_verdict("v1", Millis(4_001)).unwrap();
    assert!(e.feedback().template_steps.is_empty());
    assert!(e.feedback().feature_steps.is_empty());
    assert_eq!(e.candidate(&a).unwrap().state, CandidateState::New);
    assert_eq!(e.candidate(&c).unwrap().state, CandidateState::New);
    let after: Vec<(String, f64)> = e
        .ranked()
        .iter()
        .map(|x| (x.id.clone(), x.score.total))
        .collect();
    assert_eq!(after, before);
    assert_eq!(e.candidate(&c).unwrap().score, c_before);
    assert!(matches!(
        e.revert_verdict("v1", Millis(5_000)),
        Err(NoveltyError::UnknownVerdict(_))
    ));
    assert_eq!(e.feedback().log.len(), 2);
}

#[test]
fn suppression_from_a_verdict_covers_the_family_until_reverted() {
    let mut e = engine();
    let ctx = op_ctx("198.51.100.20");
    let probe = |pad: &str| get(&format!("/api/run?host=127.0.0.1;id&pad={pad}"));
    let ups = e.observe(&http("p1", 1_000, &probe("zzzz"), &ctx));
    let id = created(&ups).expect("probe queued");
    let mut v = verdict(
        "v1",
        &id,
        2_000,
        VerdictLabel::BrokenScanner {
            tool: Some("scanner X".into()),
        },
    );
    v.suppress = Some(SuppressionRequest {
        label: "scanner X".into(),
        scope: SuppressionScope::Family,
        product_only: false,
        factor: 0.1,
    });
    e.apply_verdict(v).unwrap();
    assert_eq!(e.suppressions().count(), 1);
    // A length variant: another template, same family.
    let variant = http(
        "p2",
        3_000,
        &probe("zzzzzzzzzzzzzzzzzzzzzzzz"),
        &op_ctx("198.51.100.21"),
    );
    let (an, sc) = e.assess(&variant);
    assert_ne!(an.template.id, e.candidate(&id).unwrap().template);
    assert!(
        sc.terms.iter().any(|t| t.signal == Signal::Suppression),
        "{}",
        sc.explanation
    );
    let ups = e.observe(&variant);
    assert!(
        created(&ups).is_none(),
        "suppressed variant does not create a candidate"
    );
    assert!(e.stats().counters.suppressed >= 1);
    // Reverting the verdict removes the suppression and restores the state.
    e.revert_verdict("v1", Millis(4_000)).unwrap();
    assert_eq!(e.suppressions().count(), 0);
    assert_eq!(e.candidate(&id).unwrap().state, CandidateState::New);
    let ups = e.observe(&http(
        "p3",
        5_000,
        &probe("yyyyyyyyyyyyyyyyyyyyyyyy"),
        &op_ctx("198.51.100.22"),
    ));
    assert!(
        created(&ups).is_some(),
        "the variant is queued again: {ups:?}"
    );
}

#[test]
fn imported_suppression_auto_closes_and_reopens() {
    let mut e = engine();
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let template = e.candidate(&id).unwrap().template.clone();
    let s = Suppression {
        id: "sup-import-1".into(),
        label: "research scanner Y".into(),
        template: Some(template),
        family: None,
        product: None,
        resolve_as: CandidateState::BrokenScanner,
        factor: 0.0,
        created_at: Millis(2_000),
        created_by: None,
    };
    let ups = e.add_suppression(s).unwrap();
    assert!(ups.iter().any(|u| matches!(&u.kind, UpdateKind::Suppressed { suppression } if suppression == "sup-import-1")));
    let c = e.candidate(&id).unwrap();
    assert_eq!(c.state, CandidateState::BrokenScanner);
    assert!(
        c.score.total < 1.0,
        "factor 0 silences: {}",
        c.score.explanation
    );
    let ups = e.remove_suppression("sup-import-1", Millis(3_000));
    assert!(ups.iter().any(|u| matches!(
        u.kind,
        UpdateKind::StateChanged {
            to: CandidateState::New,
            ..
        }
    )));
    assert!(e.candidate(&id).unwrap().score.total > 60.0);
    let bad = Suppression {
        id: "x".into(),
        label: "x".into(),
        template: None,
        family: None,
        product: None,
        resolve_as: CandidateState::Dismissed,
        factor: 0.5,
        created_at: Millis(0),
        created_by: None,
    };
    assert!(e.add_suppression(bad).is_err());
}

fn dropper() -> Vec<u8> {
    b"POST /cgi/handler HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ncmd=echo+x+%3E+%2Fvar%2Fwww%2Fq7zk.jsp".to_vec()
}

#[test]
fn payload_echo_attaches_to_the_candidate_and_feeds_the_lab_request() {
    let mut e = engine();
    let ctx = op_ctx("203.0.113.50");
    let ups = e.observe(&http("d1", 10_000, &dropper(), &ctx));
    let id = created(&ups).expect("dropper queued");
    let before = e.candidate(&id).unwrap().score.total;
    let ups = e.observe(&http("d2", 14_000, &get("/q7zk.jsp"), &ctx));
    assert!(ups.iter().any(|u| u.candidate == id && matches!(&u.kind, UpdateKind::FollowUp { later_observation, .. } if later_observation == "d2")), "{ups:?}");
    let c = e.candidate(&id).unwrap();
    assert!(c.score.total > before);
    assert!(c.score.terms.iter().any(|t| t.signal == Signal::FollowUp));
    let req = e.replay_request(&id).unwrap();
    assert_eq!(req.raw, dropper());
    assert_eq!(req.follow_ups.len(), 1);
    assert_eq!(req.follow_ups[0].delay_ms, 4_000);
    assert!(req.follow_ups[0].raw.starts_with(b"GET /q7zk.jsp"));
    assert!(req.pre_auth);
    assert_eq!(req.versions.iter().next().map(String::as_str), Some("1.0"));
    // The request is data: it serialises.
    let json = serde_json::to_string(&req).unwrap();
    assert!(json.contains("\"follow_ups\""));
}

#[test]
fn a_follow_up_promotes_a_below_threshold_seed() {
    let mut e = engine();
    // Same dropper on an authenticated surface: below the queue threshold, kept as a seed.
    let ctx = Ctx::new("vendor-cms", "203.0.113.51");
    let ups = e.observe(&http("d1", 10_000, &dropper(), &ctx));
    assert!(created(&ups).is_none());
    assert_eq!(e.stats().seeds, 1);
    let ups = e.observe(&http("d2", 13_000, &get("/q7zk.jsp"), &ctx));
    let id = created(&ups).expect("seed promoted: {ups:?}");
    let c = e.candidate(&id).unwrap();
    assert_eq!(c.best.obs.id, "d1");
    assert!(
        c.follow_ups
            .iter()
            .any(|f| f.kind.name() == "payload_echo" && f.later_obs == "d2")
    );
    assert_eq!(e.stats().counters.seeds_promoted, 1);
    // The promoted seed is gone; the later request is itself kept as a seed.
    assert_eq!(e.stats().seeds, 1);
}

#[test]
fn tick_expires_closed_candidates_and_seeds() {
    let mut cfg = EngineConfig::default();
    cfg.queue.closed_ttl_ms = 60_000;
    let mut e = engine_with(cfg);
    let id = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let ctx = Ctx::new("vendor-cms", "203.0.113.51").route(rsh_novelty::RouteMatch::Exact);
    e.observe(&http("d1", 1_000, &dropper(), &ctx));
    assert_eq!(e.stats().seeds, 1);
    e.apply_verdict(verdict("v1", &id, 2_000, VerdictLabel::Dismissed))
        .unwrap();
    assert!(
        e.tick(Millis(30_000))
            .iter()
            .all(|u| !matches!(u.kind, UpdateKind::Expired))
    );
    let ups = e.tick(Millis(1_000 + 60_001 + 6 * 3_600_000));
    assert!(
        ups.iter()
            .any(|u| u.candidate == id && matches!(u.kind, UpdateKind::Expired))
    );
    assert!(e.candidate(&id).is_none());
    assert_eq!(e.stats().seeds, 0);
    assert_eq!(e.stats().windows, 0);
}

/// A mixed stream: walkers, a sprayer, an operator with a follow-up.
fn stream(offset: u64, n_sources: u32) -> Vec<rsh_novelty::Observation> {
    let mut v = Vec::new();
    let mut t = 1_000_000 + offset;
    for s in 0..n_sources {
        let src = format!("10.9.{}.{}", s / 200, s % 200);
        for i in 0..20usize {
            let path = if i == 7 {
                "/ping?host=127.0.0.1;id".to_string()
            } else {
                format!("/app/{}/x", letters(i))
            };
            v.push(http(
                &format!("w{offset}-{s}-{i}"),
                t,
                &get(&path),
                &op_ctx(&src),
            ));
            t += 37;
        }
    }
    v.push(http(
        &format!("op{offset}-1"),
        t,
        &operator_request("abc123xyz9", 7),
        &op_ctx("203.0.113.9"),
    ));
    v.push(http(
        &format!("op{offset}-2"),
        t + 1,
        &dropper(),
        &op_ctx("203.0.113.9"),
    ));
    v.push(http(
        &format!("op{offset}-3"),
        t + 4_001,
        &get("/q7zk.jsp"),
        &op_ctx("203.0.113.9"),
    ));
    v
}

#[test]
fn snapshot_restore_continues_identically() {
    let mut a = engine();
    for o in stream(0, 30) {
        a.observe(&o);
    }
    let id = a.ranked()[0].id.clone();
    a.apply_verdict(verdict("v1", &id, 2_000_000, VerdictLabel::Triaging))
        .unwrap();
    let snap = a.snapshot();
    let json = serde_json::to_string(&snap).unwrap();
    let back: rsh_novelty::EngineSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(back, snap);
    let mut b = Engine::restore(EngineConfig::default(), &markers(), back).unwrap();
    for o in stream(10_000_000, 25) {
        assert_eq!(a.observe(&o), b.observe(&o));
    }
    assert_eq!(a.tick(Millis(20_000_000)), b.tick(Millis(20_000_000)));
    let ra: Vec<_> = a
        .ranked_all()
        .iter()
        .map(|c| (c.id.clone(), c.score.total, c.count))
        .collect();
    let rb: Vec<_> = b
        .ranked_all()
        .iter()
        .map(|c| (c.id.clone(), c.score.total, c.count))
        .collect();
    assert_eq!(ra, rb);
    assert_eq!(a.snapshot(), b.snapshot());
    // Incompatible snapshots are refused.
    let mut bad = a.snapshot();
    bad.template_version += 1;
    assert!(matches!(
        Engine::restore(EngineConfig::default(), &markers(), bad),
        Err(NoveltyError::Snapshot(_))
    ));
}

#[test]
fn the_engine_is_deterministic() {
    let run = || {
        let mut e = engine();
        let mut all = Vec::new();
        for o in stream(0, 20) {
            all.extend(e.observe(&o));
        }
        all.extend(e.tick(Millis(5_000_000)));
        (all, serde_json::to_string(&e.snapshot()).unwrap())
    };
    assert_eq!(run(), run());
}

#[test]
fn unique_template_flood_respects_caps_and_keeps_what_matters() {
    let mut cfg = EngineConfig::default();
    cfg.state.max_templates = 500;
    cfg.state.max_sources = 300;
    cfg.state.max_routes = 200;
    cfg.queue.max_candidates = 20;
    cfg.follow_up.max_windows = 100;
    cfg.max_seeds = 50;
    let mut e = engine_with(cfg);
    let op = plant(&mut e, "o1", 1_000, "203.0.113.1", "abc123xyz9");
    let op_template = e.candidate(&op).unwrap().template.clone();
    // A rare request from a quiet source, below the threshold.
    let rare = http(
        "r1",
        1_500,
        &get("/quiet/endpoint?mode=probe"),
        &Ctx::new("vendor-vpn", "192.0.2.5"),
    );
    let rare_template = e.analyse(&rare).template.id;
    e.observe(&rare);
    // Flood: 20,000 unique templates from one source, plus 200 spread over other sources.
    for i in 0..20_000usize {
        let src = if i % 100 == 0 {
            format!("10.{}.{}.1", (i / 100) % 50, (i / 5_000) % 20)
        } else {
            "198.51.100.66".into()
        };
        let o = http(
            &format!("f{i}"),
            2_000 + i as u64,
            &get(&format!("/flood/{}/x", letters(i))),
            &Ctx::new("vendor-vpn", &src),
        );
        e.observe(&o);
    }
    let st = e.stats();
    assert!(st.state.templates <= 500, "{st:?}");
    assert!(st.state.sources <= 300, "{st:?}");
    assert!(st.state.routes <= 200, "{st:?}");
    assert!(
        st.candidates <= 20 && st.windows <= 100 && st.seeds <= 50,
        "{st:?}"
    );
    assert!(st.state.template_evictions > 0);
    // The candidate's template is protected; the rare template survived the flood.
    assert!(e.state().template("vendor-vpn", &op_template).in_table);
    let rv = e.state().template("vendor-vpn", &rare_template);
    assert!(rv.in_table && rv.count == 1, "{rv:?}");
    assert_eq!(e.ranked()[0].id, op);
}

#[test]
fn replay_reports_found_and_lost_labels() {
    let labelled: Vec<LabelledObservation> = stream(0, 20)
        .into_iter()
        .map(|o| {
            let label = if o.id.starts_with("op") {
                Some("operator".to_string())
            } else {
                Some("scanner".to_string())
            };
            LabelledObservation { obs: o, label }
        })
        .collect();
    let base = replay(labelled.clone(), &EngineConfig::default(), &markers()).unwrap();
    let op = &base.labels["operator"];
    assert!(op.found && op.best_rank == Some(1), "{base:?}");
    assert_eq!(op.observations, 3);
    assert_eq!(base.observations, labelled.len() as u64);
    let mut strict = EngineConfig::default();
    strict.scoring.queue_threshold = 99.0;
    let proposed = replay(labelled, &strict, &markers()).unwrap();
    let diff = base.compare(&proposed);
    assert_eq!(diff.lost, vec!["operator".to_string()]);
    assert!(diff.candidates_after < diff.candidates_before);
    // Reports are data.
    let json = serde_json::to_string(&base).unwrap();
    let back: rsh_novelty::Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back, base);
}

#[test]
fn engine_config_round_trips_and_validates() {
    let cfg = EngineConfig::default();
    let json = serde_json::to_string_pretty(&cfg).unwrap();
    let back: EngineConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    let partial: EngineConfig = serde_json::from_str(r#"{"rescore_epsilon": 2.0}"#).unwrap();
    assert_eq!(partial.rescore_epsilon, 2.0);
    assert!(serde_json::from_str::<EngineConfig>(r#"{"nope": 1}"#).is_err());
    let mut bad = EngineConfig::default();
    bad.queue.cluster_similarity = 2.0;
    assert!(Engine::new(bad, &markers()).is_err());
}

/// `fixtures/snapshot-v1.json` was written before candidate identifiers were derived from the
/// payload: what it holds keeps its identifiers, its verdict can still be taken back, and the
/// candidate goes on collecting.
#[test]
fn a_snapshot_of_the_previous_version_is_read() {
    let snapshot: rsh_novelty::EngineSnapshot =
        serde_json::from_str(include_str!("fixtures/snapshot-v1.json")).unwrap();
    let mut cfg = EngineConfig::default();
    cfg.state.cms_width = 64;
    cfg.state.cms_depth = 2;
    let mut engine = Engine::restore(cfg, &markers(), snapshot).unwrap();
    let old = "c1-6812bca02aae5ecc-0";
    let held = engine.candidate(old).unwrap();
    assert_eq!(
        (held.state, held.count),
        (CandidateState::ConfirmedNew, 2),
        "{held:?}"
    );
    assert_eq!(
        engine.candidate("c1-6812bca02aae5ecc-1").unwrap().state,
        CandidateState::New
    );
    assert_eq!(engine.verdict("v1").unwrap().reverted_at, None);
    engine.revert_verdict("v1", Millis(6_000)).unwrap();
    assert_eq!(
        engine.verdict("v1").unwrap().reverted_at,
        Some(Millis(6_000))
    );
    assert_eq!(engine.candidate(old).unwrap().state, CandidateState::New);
    // The same request again joins the restored candidate.
    let ctx = Ctx::new("example-app", "203.0.113.1").pre_auth();
    let again = operator_request("abc123xyz9", 1);
    let ups = engine.observe(&http("again", 7_000, &again, &ctx));
    assert_eq!(created(&ups), None, "{ups:?}");
    assert_eq!(engine.candidate(old).unwrap().count, 3);
}
