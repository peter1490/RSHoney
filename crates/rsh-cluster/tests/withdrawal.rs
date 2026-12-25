//! Activity leaves a campaign when the evidence that tied it there is withdrawn, and goes
//! back when the evidence does. Every source and tool here is invented.

mod common;

use common::*;
use rsh_cluster::*;

const HOUR: u64 = 3600;

fn act(o: Observation, vuln: &str, tool: Option<&str>) -> Observation {
    o.with_activity(Activity {
        vulns: vec![vuln.into()],
        tools: tool.map(String::from).into_iter().collect(),
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

fn sources(c: &Clusterer, id: &CampaignId) -> Vec<String> {
    let mut out: Vec<String> = c
        .campaign(id)
        .map(|v| {
            v.actors
                .iter()
                .flat_map(|a| a.sources.iter().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn ids(c: &Clusterer) -> Vec<CampaignId> {
    c.campaigns().into_iter().map(|v| v.id).collect()
}

fn membership(c: &Clusterer) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = ids(c).iter().map(|id| sources(c, id)).collect();
    out.sort();
    out
}

/// s1 and s2 share fingerprints (one actor); s2 then probes for s1's flaw, and joins s1's
/// campaign because it is the same actor.
fn joined_by_actor(c: &mut Clusterer) -> CampaignId {
    ingest(c, act(fp_pair(obs("s1", 0), "one"), "CVE-2026-0001", None));
    ingest(c, fp_pair(obs("s2", HOUR), "one"));
    ingest(c, act(obs("s2", 2 * HOUR), "CVE-2026-0001", None));
    assert!(same(c, "s1", "s2"));
    assert_eq!(membership(c), [["s1", "s2"]]);
    ids(c)[0].clone()
}

fn reject(c: &mut Clusterer) -> OpId {
    c.apply(AnalystOp::new(
        "analyst",
        "not the same hands",
        AnalystAction::RejectLink {
            a: src("s1"),
            b: src("s2"),
        },
    ))
    .unwrap()
    .op
}

#[test]
fn activity_leaves_with_the_actor_link_and_returns_with_it() {
    let mut c = engine();
    let first = joined_by_actor(&mut c);
    // Nothing withdrawn: a tick changes no membership.
    c.settle(None);
    c.tick();
    assert_eq!(membership(&c), [["s1", "s2"]]);

    let op = reject(&mut c);
    assert!(!same(&c, "s1", "s2"));
    c.settle(None);
    let events = c.tick();
    let split: Vec<&ChangeEvent> = events
        .iter()
        .filter(|e| e.change.kind() == "campaign_split")
        .collect();
    assert_eq!(split.len(), 1, "{events:?}");
    let Change::CampaignSplit {
        campaign,
        split_off,
        cause: Cause::Settle,
    } = &split[0].change
    else {
        panic!("{events:?}");
    };
    assert_eq!(campaign, &first);
    assert_eq!(split_off.len(), 1);
    let departed = split_off[0].clone();
    assert_eq!(sources(&c, &first), ["s1"]);
    assert_eq!(sources(&c, &departed), ["s2"]);
    let v = c.campaign(&departed).unwrap();
    assert_eq!(v.vulns, ["CVE-2026-0001"]);
    // A second tick changes nothing.
    assert!(!kinds(&c.tick()).contains(&"campaign_split"));

    // Its next activity stays with what left.
    ingest(&mut c, act(obs("s2", 3 * HOUR), "CVE-2026-0001", None));
    assert_eq!(sources(&c, &departed), ["s2"]);
    assert_eq!(sources(&c, &first), ["s1"]);

    // The rejection is taken back: the activity goes back, its identifier resolving.
    c.undo(&op, "analyst", "wrong").unwrap();
    assert!(same(&c, "s1", "s2"));
    c.settle(None);
    let events = c.tick();
    assert!(kinds(&events).contains(&"campaign_ended"), "{events:?}");
    assert_eq!(membership(&c), [["s1", "s2"]]);
    assert_eq!(c.resolve_campaign(&departed), Some(first));
}

#[test]
fn activity_leaves_when_the_tool_turns_out_to_be_common() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_tool_sources = 4;
    let mut c = engine_with(cfg);
    let tool = |s: &str, t: u64, v: &str| {
        act(obs(s, t), v, Some("odd-kit")).with(EvidenceKind::ToolIdentity, "odd-kit")
    };
    ingest(&mut c, tool("s1", 0, "CVE-2026-0002"));
    ingest(&mut c, tool("s2", HOUR, "CVE-2026-0002"));
    assert_eq!(membership(&c), [["s1", "s2"]]);
    // The tool shows up everywhere else: it says nothing about who is who.
    for i in 0..6 {
        ingest(
            &mut c,
            obs(&format!("x{i}"), 2 * HOUR).with(EvidenceKind::ToolIdentity, "odd-kit"),
        );
    }
    c.settle(None);
    c.tick();
    assert_eq!(membership(&c), [["s1"], ["s2"]]);
}

#[test]
fn shared_artifacts_and_campaigns_an_analyst_shaped_stay() {
    // Tied by a payload: rejecting the actor link leaves the tie.
    let mut c = engine();
    let payload = |o: Observation| o.with(EvidenceKind::PayloadHash, "feed");
    ingest(
        &mut c,
        act(payload(fp_pair(obs("s1", 0), "two")), "CVE-2026-0003", None),
    );
    ingest(
        &mut c,
        act(
            payload(fp_pair(obs("s2", HOUR), "two")),
            "CVE-2026-0003",
            None,
        ),
    );
    reject(&mut c);
    c.settle(None);
    c.tick();
    assert_eq!(membership(&c), [["s1", "s2"]]);

    // An analyst merged the campaigns: what was held together stays, tied or not.
    let mut c = engine();
    ingest(&mut c, act(obs("s1", 0), "CVE-2026-0004", None));
    ingest(&mut c, act(obs("s2", HOUR), "CVE-2026-0005", None));
    let campaigns = ids(&c);
    c.apply(AnalystOp::new(
        "analyst",
        "one operation",
        AnalystAction::MergeCampaigns { campaigns },
    ))
    .unwrap();
    c.settle(None);
    c.tick();
    assert_eq!(membership(&c), [["s1", "s2"]]);
}

#[test]
fn a_campaign_with_a_forgotten_source_is_left_as_it_is() {
    let env = env();
    let mut cfg = ClusterConfig::default();
    cfg.limits.source_ttl_secs = 10 * 24 * HOUR;
    let mut c = Clusterer::new(cfg, env.clone()).unwrap();
    joined_by_actor(&mut c);
    env.advance(std::time::Duration::from_secs(20 * 24 * HOUR));
    ingest(&mut c, fp_pair(obs("s2", 20 * 24 * HOUR), "one"));
    assert_eq!(c.expire().sources_expired, 1);
    c.settle(None);
    c.tick();
    // s1 is gone; s2's tie to it cannot be judged.
    assert_eq!(ids(&c).len(), 1);
}

/// The campaign changes of one quiet pass: `settle` then `tick`, no input.
fn quiet_pass(c: &mut Clusterer) -> Vec<ChangeEvent> {
    let mut events = c.settle(None).changes;
    events.extend(c.tick());
    events
        .into_iter()
        .filter(|e| e.change.kind().starts_with("campaign"))
        .collect()
}

/// Lets the engine settle, then asserts that further passes without input change nothing.
fn assert_quiet(c: &mut Clusterer) {
    quiet_pass(c);
    quiet_pass(c);
    let before = (ids(c), membership(c));
    for pass in 0..5 {
        let events = quiet_pass(c);
        assert!(events.is_empty(), "pass {pass}: {events:?}");
    }
    assert_eq!((ids(c), membership(c)), before);
}

/// An activity of a source that names a tool, as evidence too.
fn with_tool(o: Observation, tool: &str) -> Observation {
    act(o, "CVE-2026-0006", Some(tool)).with(EvidenceKind::ToolIdentity, tool)
}

#[test]
fn a_departed_source_that_used_a_tool_stays_departed() {
    let mut c = engine();
    ingest(
        &mut c,
        act(fp_pair(obs("s1", 0), "one"), "CVE-2026-0006", None),
    );
    ingest(&mut c, fp_pair(obs("s2", HOUR), "one"));
    ingest(&mut c, with_tool(obs("s2", 2 * HOUR), "odd-kit"));
    assert_eq!(membership(&c), [["s1", "s2"]]);
    let first = ids(&c)[0].clone();
    reject(&mut c);
    assert_quiet(&mut c);
    assert_eq!(membership(&c), [["s1"], ["s2"]]);
    assert_eq!(ids(&c).len(), 2);
    // The campaign that was left keeps nothing that only the departed source brought.
    assert_eq!(c.campaign(&first).unwrap().tools, Vec::<String>::new());
}

#[test]
fn a_tool_of_the_departed_group_does_not_call_it_back() {
    // No analyst: the actors change as evidence arrives.
    let mut c = engine();
    let act_on = |o: Observation| act(o, "CVE-2026-0007", None);
    ingest(&mut c, act_on(fp_pair(obs("s2", 600), "f0")));
    ingest(&mut c, act_on(fp_pair(obs("s4", 1200), "f0")));
    ingest(&mut c, act_on(fp_pair(obs("s4", 1800), "f2")));
    ingest(
        &mut c,
        act(
            fp_pair(obs("s0", 2400), "f2"),
            "CVE-2026-0007",
            Some("kit0"),
        )
        .with(EvidenceKind::ToolIdentity, "kit0"),
    );
    assert_quiet(&mut c);
}

#[test]
fn only_those_tied_again_go_back() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_tool_sources = 4;
    let mut c = engine_with(cfg);
    ingest(
        &mut c,
        act(fp_pair(obs("s1", 0), "one"), "CVE-2026-0006", None),
    );
    ingest(
        &mut c,
        with_tool(fp_pair(obs("s2", HOUR), "one"), "odd-kit"),
    );
    ingest(&mut c, with_tool(obs("s3", 2 * HOUR), "odd-kit"));
    assert_eq!(membership(&c), [["s1", "s2", "s3"]]);
    let first = ids(&c)[0].clone();
    // s2 and s3 are tied to each other by the tool, and leave together.
    let op = reject(&mut c);
    assert_quiet(&mut c);
    assert_eq!(membership(&c), [vec!["s1"], vec!["s2", "s3"]]);
    let departed = ids(&c).into_iter().find(|id| *id != first).unwrap();
    // The tool turns out to be common, and the rejection is taken back: s2 is tied to s1
    // again, s3 is tied to nobody.
    for i in 0..6 {
        ingest(
            &mut c,
            obs(&format!("x{i}"), 3 * HOUR).with(EvidenceKind::ToolIdentity, "odd-kit"),
        );
    }
    c.undo(&op, "analyst", "wrong").unwrap();
    assert_quiet(&mut c);
    assert_eq!(sources(&c, &first), ["s1", "s2"]);
    // What stayed away keeps its campaign and its identifier.
    assert_eq!(sources(&c, &departed), ["s3"]);
    assert_eq!(ids(&c).len(), 2);
}

use proptest::prelude::*;

#[derive(Clone, Debug)]
enum Step {
    /// An activity of a source on a flaw, perhaps with a tool, a payload and fingerprints.
    Act(u8, u8, Option<u8>, Option<u8>, Option<u8>),
    Reject(u8, u8),
    Undo(usize),
    Pass,
    /// Other sources showing a tool, which makes it common.
    Noise(u8),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => (
            0u8..6,
            0u8..2,
            proptest::option::of(0u8..2),
            proptest::option::of(0u8..4),
            proptest::option::of(0u8..3),
        )
            .prop_map(|(s, v, t, a, f)| Step::Act(s, v, t, a, f)),
        2 => (0u8..6, 0u8..6).prop_map(|(a, b)| Step::Reject(a, b)),
        1 => (0usize..4).prop_map(Step::Undo),
        3 => Just(Step::Pass),
        1 => (0u8..2).prop_map(Step::Noise),
    ]
}

proptest! {
    /// Whatever came in, and whatever was withdrawn or taken back, passes without input
    /// come to rest.
    #[test]
    fn a_quiet_engine_changes_no_campaign(
        steps in proptest::collection::vec(step(), 1..40),
        cap in prop_oneof![1 => Just(1u32), 2 => Just(2u32), 1 => Just(3u32), 2 => Just(1000u32)],
        widespread_payloads in proptest::bool::ANY,
    ) {
        let mut cfg = ClusterConfig::default();
        cfg.campaign.max_tool_sources = 4;
        cfg.campaign.max_participants = cap;
        if widespread_payloads {
            cfg.artifact.payload_hash.discount.full_until = 1;
            cfg.artifact.payload_hash.discount.zero_at = 2;
        }
        let mut c = engine_with(cfg);
        let mut t = 0u64;
        let mut done: Vec<OpId> = Vec::new();
        let mut noise = 0u32;
        for s in &steps {
            t += 600;
            match s {
                Step::Act(s, v, tool, artifact, fp) => {
                    let mut o = obs(&format!("s{s}"), t);
                    if let Some(f) = fp {
                        o = fp_pair(o, &format!("f{f}"));
                    }
                    if let Some(a) = artifact {
                        o = o.with(EvidenceKind::PayloadHash, format!("h{a}"));
                    }
                    let kit = tool.map(|x| format!("kit{x}"));
                    if let Some(kit) = &kit {
                        o = o.with(EvidenceKind::ToolIdentity, kit.as_str());
                    }
                    ingest(&mut c, act(o, &format!("CVE-2026-000{v}"), kit.as_deref()));
                }
                Step::Reject(a, b) if a != b => {
                    let op = AnalystOp::new(
                        "analyst",
                        "no",
                        AnalystAction::RejectLink {
                            a: src(&format!("s{a}")),
                            b: src(&format!("s{b}")),
                        },
                    );
                    if let Ok(o) = c.apply(op) {
                        done.push(o.op);
                    }
                }
                Step::Reject(..) => {}
                Step::Undo(i) => {
                    if let Some(id) = done.get(*i) {
                        let _ = c.undo(id, "analyst", "back");
                    }
                }
                Step::Pass => {
                    quiet_pass(&mut c);
                }
                Step::Noise(x) => {
                    for _ in 0..5 {
                        noise += 1;
                        let o = obs(&format!("x{noise}"), t)
                            .with(EvidenceKind::ToolIdentity, format!("kit{x}"));
                        ingest(&mut c, o);
                    }
                }
            }
        }
        // At a small cap merges can follow one another, a pass each: a merge gives the
        // survivor themes that make the next pair eligible. Each removes a campaign, so
        // there are no more such passes than campaigns.
        let warm_up = if cap == 1000 { 2 } else { c.campaigns().len() + 2 };
        for _ in 0..warm_up {
            quiet_pass(&mut c);
        }
        for pass in 0..4 {
            let events = quiet_pass(&mut c);
            prop_assert!(events.is_empty(), "pass {}: {:?}", pass, events);
        }
    }
}

/// A source that the participant cap turns away leaves its tool on the campaign's record.
/// No participant contributed it, so it must not tie campaigns: a merge judged by it would
/// be undone at once, again at every pass.
#[test]
fn a_turned_away_sources_tool_does_not_merge_campaigns() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_participants = 3;
    // A payload so widespread that sharing it says nothing about who is who.
    cfg.artifact.payload_hash.discount.full_until = 1;
    cfg.artifact.payload_hash.discount.zero_at = 2;
    let mut c = engine_with(cfg);
    let payload = |o: Observation| o.with(EvidenceKind::PayloadHash, "drop");
    for (i, s) in ["a0", "a1", "a2"].into_iter().enumerate() {
        let o = payload(obs(s, i as u64 + 1));
        ingest(&mut c, act(o, "CVE-2026-0008", None));
    }
    // One source more than are kept, with a tool.
    let late = payload(obs("late", 10)).with(EvidenceKind::ToolIdentity, "kit0");
    ingest(&mut c, act(late, "CVE-2026-0008", Some("kit0")));
    // Another campaign, on another flaw, by one source with that tool.
    let x0 = fp_pair(obs("x0", 11), "duo").with(EvidenceKind::ToolIdentity, "kit0");
    ingest(&mut c, act(x0, "CVE-2026-0009", Some("kit0")));
    // The crowd tries that flaw too, and one of it turns out to be the actor of x0.
    ingest(&mut c, act(payload(obs("a2", 12)), "CVE-2026-0009", None));
    let duo = payload(fp_pair(obs("a1", 13), "duo"));
    ingest(&mut c, act(duo, "CVE-2026-0008", None));
    quiet_pass(&mut c);
    assert!(same(&c, "a1", "x0"), "{:?}", c.partition());
    assert_quiet(&mut c);
    // One kind of evidence (the actor) is not enough for a merge.
    assert_eq!(ids(&c).len(), 2);
}
