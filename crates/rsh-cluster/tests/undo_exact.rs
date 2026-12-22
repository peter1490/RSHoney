//! Undoing every campaign operation gives back the campaigns there were: last first exactly,
//! in any other order with the same sources together (identifiers may differ).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use proptest::prelude::*;
use rsh_cluster::*;

fn act(source: &str, secs: u64) -> Observation {
    obs(source, secs).with_activity(Activity {
        products: vec![format!("product-{source}")],
        vulns: vec!["CVE-2026-0001".into()],
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

/// Sources and products of each campaign.
type View = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;

fn view(c: &Clusterer) -> View {
    c.campaigns()
        .into_iter()
        .map(|v| {
            let sources = v
                .actors
                .iter()
                .flat_map(|a| a.sources.iter().map(ToString::to_string))
                .collect();
            let products = v.products.iter().cloned().collect();
            (v.id.to_string(), (sources, products))
        })
        .collect()
}

fn groups(v: &View) -> BTreeSet<BTreeSet<String>> {
    v.values().map(|x| x.0.clone()).collect()
}

#[derive(Clone, Debug)]
enum Op {
    Merge(u8, u8, Option<u8>),
    /// The campaign, and which of its sources (one bit each).
    Split(u8, u8),
    Act(u8),
    Tick,
}

#[derive(Clone, Copy)]
enum Order<'a> {
    LastFirst,
    Keys(&'a [u32]),
}

/// Runs `ops`, undoes every operation that was accepted, ticks, and compares with the start.
fn run(ops: &[Op], order: Order<'_>, activity: bool) -> Result<(), String> {
    let mut cfg = ClusterConfig::default();
    cfg.sketch.width = 1024;
    let mut c = engine_with(cfg);
    for i in 0..5u64 {
        ingest(&mut c, act(&format!("s{i}"), i * 60));
    }
    let start = view(&c);
    let mut done = Vec::new();
    let mut log = String::new();
    for (n, op) in ops.iter().enumerate() {
        let all: Vec<CampaignId> = c.campaigns().into_iter().map(|v| v.id).collect();
        let pick = |i: u8| all[usize::from(i) % all.len()].clone();
        let action = match op {
            Op::Merge(a, b, third) => AnalystAction::MergeCampaigns {
                campaigns: [Some(*a), Some(*b), *third]
                    .into_iter()
                    .flatten()
                    .map(pick)
                    .collect(),
            },
            Op::Split(i, mask) => {
                let campaign = pick(*i);
                let v = view(&c);
                let sources = v[&campaign.to_string()]
                    .0
                    .iter()
                    .enumerate()
                    .filter(|(n, _)| mask & (1 << (n % 8)) != 0)
                    .map(|(_, s)| src(s))
                    .collect();
                AnalystAction::SplitCampaign { campaign, sources }
            }
            Op::Act(s) => {
                if activity {
                    ingest(&mut c, act(&format!("s{}", s % 5), 600 + n as u64 * 60));
                }
                continue;
            }
            Op::Tick => {
                c.tick();
                continue;
            }
        };
        let text = format!("{action:?}");
        // Refused operations (one campaign, kept apart, nothing left) change nothing.
        if let Ok(outcome) = c.apply(AnalystOp::new("ana", "r", action)) {
            log.push_str(&format!("\n{:?} {text}: {:?}", outcome.op, view(&c)));
            done.push(outcome.op);
        }
    }
    let mut left: Vec<(u32, OpId)> = done
        .into_iter()
        .enumerate()
        .map(|(i, op)| match order {
            Order::LastFirst => (u32::MAX - i as u32, op),
            Order::Keys(keys) => (keys[i % keys.len()], op),
        })
        .collect();
    left.sort_by_key(|x| x.0);
    while !left.is_empty() {
        let before = left.len();
        left.retain(|(_, op)| {
            let undone = c.undo(op, "ana", "r");
            log.push_str(&format!("\nundo {op:?}: {:?}", view(&c)));
            undone.is_err()
        });
        if left.len() == before {
            return Err(format!("cannot undo {left:?}{log}"));
        }
    }
    c.tick();
    let end = view(&c);
    if let Some((id, _)) = end.iter().find(|(_, v)| v.0.is_empty()) {
        return Err(format!("campaign {id} has no sources{log}"));
    }
    let ok = match order {
        Order::LastFirst => end == start,
        Order::Keys(_) => end == start || groups(&end) == groups(&start),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{log}\nstart {start:?}\nend   {end:?}"))
    }
}

fn id(n: u32) -> CampaignId {
    CampaignId::new(format!("cmp_{n:06}")).unwrap()
}

/// Five sources in campaigns `cmp_000001` to `cmp_000005`.
fn five() -> Clusterer {
    let mut c = engine();
    for i in 0..5u64 {
        ingest(&mut c, act(&format!("s{i}"), i * 60));
    }
    c
}

fn apply(c: &mut Clusterer, action: AnalystAction) -> OpId {
    c.apply(AnalystOp::new("ana", "r", action)).unwrap().op
}

fn merge(c: &mut Clusterer, ids: &[u32]) -> OpId {
    let campaigns = ids.iter().copied().map(id).collect();
    apply(c, AnalystAction::MergeCampaigns { campaigns })
}

fn split(c: &mut Clusterer, campaign: u32, sources: &[&str]) -> OpId {
    let campaign = id(campaign);
    let sources = sources.iter().map(|s| src(s)).collect();
    apply(c, AnalystAction::SplitCampaign { campaign, sources })
}

/// A split of a split, undone oldest first: the second knew its sources only as members of the
/// campaign the first had made, and they must still part.
#[test]
fn nested_splits_undone_oldest_first_part_the_sources_again() {
    let mut c = five();
    let start = groups(&view(&c));
    let ops = [
        merge(&mut c, &[1, 2, 3, 4]),
        split(&mut c, 1, &["s1", "s2", "s3"]),
        split(&mut c, 6, &["s1", "s2"]),
    ];
    for op in &ops {
        c.undo(op, "ana", "r").unwrap();
    }
    c.tick();
    assert_eq!(groups(&view(&c)), start);
}

/// Undoing one split can empty the campaign another was made from, so that both sides of that
/// other split are the same campaign by the time it is undone. No campaign may be left without
/// sources.
#[test]
fn undoing_a_split_whose_two_sides_became_one_leaves_no_empty_campaign() {
    let mut c = five();
    merge(&mut c, &[5, 2]);
    let older = split(&mut c, 5, &["s4"]);
    merge(&mut c, &[1, 6]);
    let newer = split(&mut c, 1, &["s0"]);
    let last = merge(&mut c, &[7, 5]);
    // Empties cmp_000001, whose identifier then names cmp_000007.
    c.undo(&older, "ana", "r").unwrap();
    c.undo(&last, "ana", "r").unwrap();
    c.undo(&newer, "ana", "r").unwrap();
    c.tick();
    for (id, (sources, _)) in view(&c) {
        assert!(!sources.is_empty(), "{id}");
    }
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    let op = prop_oneof![
        4 => (any::<u8>(), any::<u8>(), proptest::option::of(any::<u8>()))
            .prop_map(|(a, b, c)| Op::Merge(a, b, c)),
        3 => (any::<u8>(), any::<u8>()).prop_map(|(a, b)| Op::Split(a, b)),
        2 => any::<u8>().prop_map(Op::Act),
        1 => Just(Op::Tick),
    ];
    prop::collection::vec(op, 1..12)
}

/// `PROPTEST_CASES` raises or lowers the number of cases.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn last_first(ops in ops()) {
        let r = run(&ops, Order::LastFirst, false);
        prop_assert!(r.is_ok(), "{}", r.unwrap_err());
    }

    #[test]
    fn last_first_with_activity_between(ops in ops()) {
        let r = run(&ops, Order::LastFirst, true);
        prop_assert!(r.is_ok(), "{}", r.unwrap_err());
    }

    #[test]
    fn any_order(ops in ops(), keys in prop::collection::vec(any::<u32>(), 12)) {
        let r = run(&ops, Order::Keys(&keys), false);
        prop_assert!(r.is_ok(), "{}", r.unwrap_err());
    }
}
