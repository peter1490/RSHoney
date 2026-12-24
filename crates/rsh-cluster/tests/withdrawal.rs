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
