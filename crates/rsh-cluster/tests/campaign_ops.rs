//! Taking campaign merges apart, when the evidence behind them is withdrawn and when an
//! analyst says so. Every source and tool here is invented.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use proptest::prelude::*;
use rsh_cluster::*;
use serde_json::Value;

const HOUR: u64 = 3600;

fn act(s: &str, secs: u64, vuln: &str, tool: Option<&str>) -> Observation {
    obs(s, secs).with_activity(Activity {
        products: vec![format!("product-{s}")],
        vulns: vec![vuln.into()],
        tools: tool.map(String::from).into_iter().collect(),
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

fn apply(c: &mut Clusterer, action: AnalystAction) -> OpOutcome {
    c.apply(AnalystOp::new("analyst", "because", action))
        .unwrap()
}

fn ids(c: &Clusterer) -> Vec<CampaignId> {
    c.campaigns().into_iter().map(|v| v.id).collect()
}

fn sources(c: &Clusterer, id: &CampaignId) -> Vec<String> {
    let mut out: Vec<String> = c
        .campaign(id)
        .unwrap()
        .actors
        .iter()
        .flat_map(|a| a.sources.iter().map(|s| s.to_string()))
        .collect();
    out.sort();
    out
}

/// What a campaign says, apart from how actors divide its sources.
fn said(c: &Clusterer, id: &CampaignId) -> impl PartialEq + std::fmt::Debug + use<> {
    let v = c.campaign(id).unwrap();
    (
        (v.id, v.start, v.last_seen, v.themes, v.products),
        (v.vulns, v.tools, v.merged_from, sources(c, id)),
    )
}

/// Two campaigns about one flaw that share a tool but no hands.
fn two_campaigns(c: &mut Clusterer) -> (CampaignId, CampaignId) {
    ingest(c, act("s1", 0, "CVE-2026-0001", Some("kit")));
    ingest(c, act("s2", HOUR, "CVE-2026-0001", None));
    ingest(c, act("s2", 2 * HOUR, "CVE-2026-0001", Some("kit")));
    let got = ids(c);
    assert_eq!(got.len(), 2);
    (got[0].clone(), got[1].clone())
}

/// Puts the two sources into one actor, so that the campaigns merge at the next tick.
fn merge_by_evidence(c: &mut Clusterer) -> OpId {
    let op = apply(
        c,
        AnalystAction::PinTogether {
            a: src("s1"),
            b: src("s2"),
        },
    )
    .op;
    let events = c.tick();
    assert!(kinds(&events).contains(&"campaign_ended"), "{events:?}");
    op
}

#[test]
fn an_automatic_merge_is_undone_when_the_actors_are_split_again() {
    let mut c = engine();
    let (a, b) = two_campaigns(&mut c);
    let before = (said(&c, &a), said(&c, &b));
    let pin = merge_by_evidence(&mut c);
    assert_eq!(ids(&c), std::slice::from_ref(&a));
    assert_eq!(c.resolve_campaign(&b), Some(a.clone()));
    assert_eq!(
        c.campaign(&a).unwrap().merged_from,
        std::slice::from_ref(&b)
    );

    let out = c.undo(&pin, "analyst", "wrong").unwrap();
    let split = out
        .changes
        .iter()
        .find_map(|e| match &e.change {
            Change::CampaignSplit {
                campaign,
                split_off,
                cause,
            } => Some((campaign.clone(), split_off.clone(), cause.clone())),
            _ => None,
        })
        .expect("campaign_split");
    assert_eq!(split.0, a);
    assert_eq!(split.1, std::slice::from_ref(&b));
    assert!(matches!(split.2, Cause::Undo { .. }));
    assert_eq!(c.resolve_campaign(&b), Some(b.clone()));
    assert_eq!((said(&c, &a), said(&c, &b)), before);
    // It stays apart.
    c.tick();
    assert_eq!((said(&c, &a), said(&c, &b)), before);
}

#[test]
fn what_arrived_after_the_merge_stays_with_its_part() {
    let mut c = engine();
    let (a, b) = two_campaigns(&mut c);
    let pin = merge_by_evidence(&mut c);
    ingest(&mut c, act("s2", 3 * HOUR, "CVE-2026-0001", Some("kit")));
    ingest(&mut c, act("s3", 4 * HOUR, "CVE-2026-0001", Some("kit")));
    c.undo(&pin, "analyst", "wrong").unwrap();
    assert_eq!(ids(&c), [a.clone(), b.clone()]);
    assert_eq!(sources(&c, &a), ["s1", "s3"]);
    assert_eq!(sources(&c, &b), ["s2"]);
    assert_eq!(c.campaign(&b).unwrap().last_seen, at(3 * HOUR));
}

#[test]
fn a_tool_that_turns_out_to_be_common_no_longer_holds_campaigns_together() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_tool_sources = 3;
    let mut c = engine_with(cfg);
    let (a, b) = two_campaigns(&mut c);
    merge_by_evidence(&mut c);
    assert!(
        c.tick().is_empty(),
        "the merge stands while the tool is rare"
    );
    for i in 0..5 {
        ingest(
            &mut c,
            obs(&format!("crowd{i}"), 3 * HOUR).with(EvidenceKind::ToolIdentity, "kit"),
        );
    }
    let events = c.tick();
    assert!(kinds(&events).contains(&"campaign_split"), "{events:?}");
    assert_eq!(ids(&c), [a, b]);
}

#[test]
fn an_analyst_merge_holds_and_its_undo_restores_both() {
    let mut c = engine();
    // One source in two campaigns, and another source in a third.
    ingest(&mut c, act("s1", 0, "CVE-2026-0001", None));
    ingest(&mut c, act("s1", HOUR, "CVE-2026-0002", None));
    ingest(&mut c, act("s9", 2 * HOUR, "CVE-2026-0003", None));
    let [a, b, d] = <[CampaignId; 3]>::try_from(ids(&c)).unwrap();
    let before = (said(&c, &a), said(&c, &b), said(&c, &d));

    let first = apply(
        &mut c,
        AnalystAction::MergeCampaigns {
            campaigns: vec![a.clone(), b.clone()],
        },
    );
    assert_eq!(c.op(&first.op).unwrap().action.name(), "merge_campaigns");
    // Merge the result again, so that one merge lies inside another.
    let second = apply(
        &mut c,
        AnalystAction::MergeCampaigns {
            campaigns: vec![d.clone(), a.clone()],
        },
    );
    assert_eq!(ids(&c), std::slice::from_ref(&d));
    assert_eq!(c.campaign(&b).unwrap().id, d);
    // Nothing ties them, and they stay together all the same.
    c.tick();
    assert_eq!(ids(&c), std::slice::from_ref(&d));

    // Undoing the inner merge takes only its campaign out.
    c.undo(&first.op, "analyst", "no").unwrap();
    assert_eq!(c.resolve_campaign(&b), Some(b.clone()));
    assert_eq!(c.resolve_campaign(&a), Some(d.clone()));
    assert_eq!(sources(&c, &b), ["s1"]);
    assert_eq!(said(&c, &b), before.1);
    c.undo(&second.op, "analyst", "no").unwrap();
    assert_eq!((said(&c, &a), said(&c, &b), said(&c, &d)), before);
}

/// One campaign of two sources tied by a tool.
fn one_campaign(c: &mut Clusterer) -> CampaignId {
    ingest(c, act("s1", 0, "CVE-2026-0001", Some("kit")));
    ingest(c, act("s2", HOUR, "CVE-2026-0001", Some("kit")));
    let got = ids(c);
    assert_eq!(got.len(), 1);
    got[0].clone()
}

#[test]
fn an_analyst_split_holds_against_the_evidence_and_can_be_undone() {
    let mut c = engine();
    let a = one_campaign(&mut c);
    let before = said(&c, &a);
    let split = apply(
        &mut c,
        AnalystAction::SplitCampaign {
            campaign: a.clone(),
            sources: vec![src("s2")],
        },
    );
    let Effect::CampaignSplit { new_campaign, .. } = c.op(&split.op).unwrap().effect.clone() else {
        panic!("not a split");
    };
    assert_eq!(ids(&c), [a.clone(), new_campaign.clone()]);
    assert_eq!(sources(&c, &a), ["s1"]);
    assert_eq!(sources(&c, &new_campaign), ["s2"]);
    assert_eq!(
        c.campaign(&new_campaign).unwrap().products,
        ["product-s2".to_string()]
    );
    assert_eq!(c.campaign(&a).unwrap().products, ["product-s1".to_string()]);

    // Even one actor with one tool may not bring them back together.
    apply(
        &mut c,
        AnalystAction::PinTogether {
            a: src("s1"),
            b: src("s2"),
        },
    );
    c.tick();
    ingest(&mut c, act("s2", 2 * HOUR, "CVE-2026-0001", Some("kit")));
    ingest(&mut c, act("s1", 3 * HOUR, "CVE-2026-0001", Some("kit")));
    assert_eq!(sources(&c, &a), ["s1"]);
    assert_eq!(sources(&c, &new_campaign), ["s2"]);
    let refused = c.apply(AnalystOp::new(
        "analyst",
        "r",
        AnalystAction::MergeCampaigns {
            campaigns: vec![a.clone(), new_campaign.clone()],
        },
    ));
    assert_eq!(refused.unwrap_err(), OpError::Conflict(split.op.clone()));

    c.undo(&split.op, "analyst", "no").unwrap();
    assert_eq!(ids(&c), std::slice::from_ref(&a));
    assert_eq!(c.resolve_campaign(&new_campaign), Some(a.clone()));
    assert_eq!(sources(&c, &a), ["s1", "s2"]);
    assert_eq!(c.campaign(&a).unwrap().start, at(0));
    assert_eq!(c.campaign(&a).unwrap().last_seen, at(3 * HOUR));
    assert_ne!(said(&c, &a), before, "later activity is kept");
}

#[test]
fn malformed_campaign_operations_change_nothing() {
    let mut c = engine();
    let a = one_campaign(&mut c);
    let unknown = CampaignId::new("cmp_999999").unwrap();
    let split = |sources: Vec<SourceId>| AnalystAction::SplitCampaign {
        campaign: a.clone(),
        sources,
    };
    let before = c.snapshot();
    for action in [
        split(vec![]),
        split(vec![src("s1"), src("s2")]),
        split(vec![src("s7")]),
        AnalystAction::MergeCampaigns {
            campaigns: vec![a.clone(), a.clone()],
        },
        AnalystAction::MergeCampaigns {
            campaigns: vec![a.clone(), unknown.clone()],
        },
        AnalystAction::SplitCampaign {
            campaign: unknown,
            sources: vec![src("s1")],
        },
    ] {
        let got = c.apply(AnalystOp::new("analyst", "r", action.clone()));
        assert!(got.is_err(), "{action:?}");
    }
    assert_eq!(c.campaigns(), {
        let restored = Clusterer::restore(ClusterConfig::default(), env(), before.clone()).unwrap();
        restored.campaigns()
    });
    assert!(c.op_log().is_empty());
}

#[test]
fn strands_and_campaign_operations_survive_a_snapshot_and_a_journal() {
    let store = MemoryStore::default();
    let mut c = engine();
    let run = |c: &mut Clusterer, command: Command| {
        c.execute_journaled(&store, command).unwrap();
    };
    for (s, secs, tool) in [
        ("s1", 0, Some("kit")),
        ("s2", HOUR, None),
        ("s2", 2 * HOUR, Some("kit")),
    ] {
        let observation = act(s, secs, "CVE-2026-0001", tool);
        run(&mut c, Command::Ingest { observation });
    }
    let got = ids(&c);
    c.checkpoint(&store).unwrap();
    run(
        &mut c,
        Command::Apply {
            op: AnalystOp::new(
                "analyst",
                "r",
                AnalystAction::MergeCampaigns {
                    campaigns: got.clone(),
                },
            ),
            at: at(3 * HOUR),
        },
    );
    let merged = c.snapshot();
    let restored = Clusterer::restore(
        ClusterConfig::default(),
        env(),
        Snapshot::from_bytes(&merged.to_bytes().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(restored.snapshot(), merged);
    let mut recovered = Clusterer::recover(ClusterConfig::default(), env(), &store).unwrap();
    assert_eq!(recovered.campaigns(), c.campaigns());
    let op = recovered.op_log()[0].id.clone();
    recovered.undo(&op, "analyst", "no").unwrap();
    assert_eq!(ids(&recovered), got);
}

/// The campaign state inside a snapshot.
fn state(c: &Clusterer) -> Value {
    fn find(v: &Value) -> Option<Value> {
        let map = v.as_object()?;
        match map.get("campaigns") {
            Some(c) if c.get("records").is_some() => Some(c.clone()),
            _ => map.values().find_map(find),
        }
    }
    let bytes = c.snapshot().to_bytes().unwrap();
    find(&serde_json::from_slice(&bytes).unwrap()).expect("campaigns in the snapshot")
}

fn events_by_source(participants: &Value, into: &mut BTreeMap<String, u64>) {
    for (s, p) in participants.as_object().into_iter().flatten() {
        *into.entry(s.clone()).or_default() += p["events"].as_u64().unwrap();
    }
}

/// No activity is lost or counted twice, however campaigns are merged and taken apart.
fn consistent(c: &Clusterer, sent: &BTreeMap<String, u64>) {
    let st = state(c);
    let records = st["records"].as_object().unwrap();
    let mut held = BTreeMap::new();
    for (id, r) in records {
        assert!(
            !r["participants"].as_object().unwrap().is_empty(),
            "{id} is empty"
        );
        events_by_source(&r["participants"], &mut held);
        let strands = r["strands"].as_object().unwrap();
        if !strands.is_empty() {
            let (mut own, mut parts) = (BTreeMap::new(), BTreeMap::new());
            events_by_source(&r["participants"], &mut own);
            for p in strands.values() {
                events_by_source(p, &mut parts);
            }
            assert_eq!(own, parts, "{id}");
        }
    }
    assert_eq!(&held, sent);
    for (old, _) in st["merged"].as_object().unwrap() {
        let resolved = c.resolve_campaign(&CampaignId::new(old.as_str()).unwrap());
        assert!(
            resolved.is_some_and(|r| records.contains_key(r.as_str())),
            "{old} resolves to nothing"
        );
    }
    let indexed: BTreeSet<String> = st["by_theme"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|e| e[1].as_array().unwrap())
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    for id in &indexed {
        assert!(records.contains_key(id), "{id} is indexed but gone");
    }
}

#[derive(Clone, Debug)]
enum Step {
    Act(u8, u8, bool),
    Pin(u8, u8, bool),
    Merge(u8, u8),
    Split(u8, u8),
    Undo(u8),
    Tick,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        5 => (0u8..4, 0u8..2, any::<bool>()).prop_map(|(s, v, t)| Step::Act(s, v, t)),
        2 => (0u8..4, 0u8..4, any::<bool>()).prop_map(|(a, b, t)| Step::Pin(a, b, t)),
        2 => (any::<u8>(), any::<u8>()).prop_map(|(a, b)| Step::Merge(a, b)),
        2 => (any::<u8>(), any::<u8>()).prop_map(|(c, s)| Step::Split(c, s)),
        2 => any::<u8>().prop_map(Step::Undo),
        1 => Just(Step::Tick),
    ];
    prop::collection::vec(step, 1..40)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn random_merges_splits_and_undos_keep_every_activity(steps in steps()) {
        let mut cfg = ClusterConfig::default();
        // One campaign per activity, so that events can be counted.
        cfg.campaign.max_campaigns_per_activity = 1;
        // A small sketch: every step serialises a snapshot.
        cfg.sketch.width = 1024;
        let mut c = engine_with(cfg);
        let mut sent: BTreeMap<String, u64> = BTreeMap::new();
        for (n, step) in steps.into_iter().enumerate() {
            let pick = |i: u8, c: &Clusterer| {
                let all = ids(c);
                (!all.is_empty()).then(|| all[usize::from(i) % all.len()].clone())
            };
            let action = match step {
                Step::Act(s, v, tool) => {
                    let s = format!("s{s}");
                    let vuln = format!("CVE-2026-000{v}");
                    ingest(&mut c, act(&s, n as u64 * 60, &vuln, tool.then_some("kit")));
                    *sent.entry(s).or_default() += 1;
                    None
                }
                Step::Pin(a, b, together) => {
                    let (a, b) = (src(&format!("s{a}")), src(&format!("s{b}")));
                    Some(if together {
                        AnalystAction::PinTogether { a, b }
                    } else {
                        AnalystAction::PinApart { a, b }
                    })
                }
                Step::Merge(a, b) => pick(a, &c).zip(pick(b, &c)).map(|(a, b)| {
                    AnalystAction::MergeCampaigns { campaigns: vec![a, b] }
                }),
                Step::Split(i, s) => pick(i, &c).map(|campaign| {
                    let all = sources(&c, &campaign);
                    let one = src(&all[usize::from(s) % all.len()]);
                    AnalystAction::SplitCampaign { campaign, sources: vec![one] }
                }),
                Step::Undo(i) => {
                    let log = c.op_log();
                    if let Some(op) = log.get(usize::from(i) % log.len().max(1)) {
                        let op = op.id.clone();
                        let _ = c.undo(&op, "analyst", "r");
                    }
                    None
                }
                Step::Tick => {
                    c.tick();
                    None
                }
            };
            if let Some(action) = action {
                let _ = c.apply(AnalystOp::new("analyst", "r", action));
            }
            consistent(&c, &sent);
        }
        let snapshot = c.snapshot();
        let restored = Clusterer::restore(c.config().clone(), env(), snapshot.clone()).unwrap();
        prop_assert_eq!(restored.snapshot(), snapshot);
    }
}
