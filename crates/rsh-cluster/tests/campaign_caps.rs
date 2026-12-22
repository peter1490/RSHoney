//! The campaign caps hold through merges and their undoing, and what they refuse is counted.

mod common;

use common::*;
use rsh_cluster::*;

fn act(source: &str, secs: u64, tool: &str) -> Observation {
    obs(source, secs).with_activity(Activity {
        products: vec![format!("product-{source}")],
        vulns: vec!["CVE-2026-0001".into()],
        tools: vec![tool.into()],
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

fn sources(c: &Clusterer, id: &CampaignId) -> usize {
    c.campaign(id)
        .unwrap()
        .actors
        .iter()
        .map(|a| a.sources.len())
        .sum()
}

fn dropped(c: &Clusterer, id: &CampaignId) -> u64 {
    c.campaign(id).unwrap().participants_dropped
}

#[test]
fn a_merged_campaign_stays_within_the_participant_cap_when_one_part_leaves() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_participants = 10;
    let mut c = engine_with(cfg);
    for g in 0..6u64 {
        for i in 0..10u64 {
            let source = format!("g{g}s{i}");
            ingest(&mut c, act(&source, g * 1000 + i, &format!("kit{g}")));
        }
    }
    let ids: Vec<CampaignId> = c.campaigns().into_iter().map(|v| v.id).collect();
    assert_eq!(ids.len(), 6);
    let merges: Vec<OpId> = ids[1..]
        .iter()
        .map(|other| {
            let campaigns = vec![ids[0].clone(), other.clone()];
            let op = AnalystOp::new("ana", "r", AnalystAction::MergeCampaigns { campaigns });
            c.apply(op).unwrap().op
        })
        .collect();
    assert_eq!(sources(&c, &ids[0]), 10);
    assert_eq!(dropped(&c, &ids[0]), 50);
    assert_eq!(c.stats().counters.campaign_participants_dropped, 50);

    // Taking one part out must not let the others back in past the cap.
    c.undo(&merges[4], "ana", "r").unwrap();
    assert_eq!(sources(&c, &ids[0]), 10);
    assert_eq!(dropped(&c, &ids[0]), 40);
    assert_eq!(sources(&c, &ids[5]), 10, "the part that left is whole");

    // What the cap kept out is not lost: each campaign comes back with its own sources.
    for op in merges[..4].iter().rev() {
        c.undo(op, "ana", "r").unwrap();
        assert!(sources(&c, &ids[0]) <= 10);
    }
    for id in &ids {
        assert_eq!(sources(&c, id), 10, "{id}");
        assert_eq!(dropped(&c, id), 0, "{id}");
    }
}

#[test]
fn a_source_turned_away_and_a_value_refused_are_counted() {
    let mut cfg = ClusterConfig::default();
    cfg.campaign.max_participants = 2;
    cfg.campaign.max_participant_entries = 1;
    cfg.campaign.max_campaigns = 2;
    let mut c = engine_with(cfg);
    assert_eq!(c.stats().counters, Counters::default());
    for i in 0..3u64 {
        ingest(&mut c, act("s1", i, &format!("tool-{i}")));
    }
    let k = c.stats().counters;
    assert_eq!(k.campaign_facts_dropped, 2);
    assert_eq!(k.campaign_participants_dropped, 0);
    ingest(&mut c, act("s2", 10, "tool-0"));
    ingest(&mut c, act("s3", 11, "tool-0"));
    assert_eq!(c.stats().counters.campaign_participants_dropped, 1);
    for i in 0..3u64 {
        let mut o = act(&format!("t{i}"), 100 + i, "other");
        o.activity.as_mut().unwrap().vulns = vec![format!("CVE-2026-100{i}")];
        ingest(&mut c, o);
    }
    assert_eq!(c.stats().counters.campaigns_evicted, 2);
}
