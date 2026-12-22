//! An analyst's merge holds at the next tick, also after a split has taken every source of the
//! surviving campaign's own.

mod common;

use common::*;
use rsh_cluster::*;

fn act(source: &str, secs: u64) -> Observation {
    obs(source, secs).with_activity(Activity {
        products: vec![format!("product-{source}")],
        vulns: vec!["CVE-2026-0001".into()],
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

fn members(c: &Clusterer) -> Vec<(String, Vec<String>)> {
    c.campaigns()
        .into_iter()
        .map(|v| {
            let sources = v
                .actors
                .iter()
                .flat_map(|a| a.sources.iter().map(ToString::to_string))
                .collect();
            (v.id.to_string(), sources)
        })
        .collect()
}

fn merge(a: &CampaignId, b: &CampaignId) -> AnalystOp {
    AnalystOp::new(
        "ana",
        "same operation",
        AnalystAction::MergeCampaigns {
            campaigns: vec![a.clone(), b.clone()],
        },
    )
}

/// Merges A with B, optionally splits A's own source off, merges A with C, then ticks.
fn check(split: bool) {
    let mut c = engine();
    for (i, s) in ["a", "b", "c"].into_iter().enumerate() {
        ingest(&mut c, act(s, i as u64 * 60));
    }
    let ids: Vec<CampaignId> = c.campaigns().into_iter().map(|v| v.id).collect();
    c.apply(merge(&ids[0], &ids[1])).unwrap();
    if split {
        c.apply(AnalystOp::new(
            "ana",
            "not the same",
            AnalystAction::SplitCampaign {
                campaign: ids[0].clone(),
                sources: vec![src("a")],
            },
        ))
        .unwrap();
    }
    c.apply(merge(&ids[0], &ids[2])).unwrap();
    let before = members(&c);
    let changes = c.tick();
    assert_eq!(members(&c), before, "{changes:?}");
}

#[test]
fn a_merge_holds_at_the_next_tick() {
    check(false);
}

#[test]
fn a_merge_holds_after_the_survivor_lost_its_own_sources() {
    check(true);
}
