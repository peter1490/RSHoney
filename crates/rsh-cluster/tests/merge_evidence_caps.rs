//! Evidence that no longer fits a participant's record is not evidence withdrawn: campaigns
//! merged on it stay merged.

mod common;

use common::*;
use rsh_cluster::*;

const HOUR: u64 = 3600;

fn act(source: &str, secs: u64, tool: Option<&str>) -> Observation {
    obs(source, secs).with_activity(Activity {
        products: vec![format!("product-{source}")],
        vulns: vec!["CVE-2026-0001".into()],
        tools: tool.map(String::from).into_iter().collect(),
        stage: Some(Stage::Check),
        ..Activity::default()
    })
}

fn payload(n: u64) -> String {
    format!("{n:064x}")
}

/// `s1` uses a rare tool and `payloads` payloads; `s2`, in a campaign of its own, then uses the
/// last of them and the same tool.
fn two_campaigns(payloads: u64, apart: bool) -> Clusterer {
    let mut c = engine();
    ingest(&mut c, act("s1", 0, Some("kit")));
    for i in 0..payloads {
        ingest(
            &mut c,
            act("s1", 60 + i * 60, None).with(EvidenceKind::PayloadHash, payload(i)),
        );
    }
    ingest(&mut c, act("s2", HOUR, None));
    if apart {
        c.apply(AnalystOp::new(
            "ana",
            "two people",
            AnalystAction::PinApart {
                a: src("s1"),
                b: src("s2"),
            },
        ))
        .unwrap();
    }
    ingest(
        &mut c,
        act("s2", HOUR + 60, None).with(EvidenceKind::PayloadHash, payload(payloads - 1)),
    );
    ingest(&mut c, act("s2", HOUR + 120, Some("kit")));
    c
}

fn stays_merged(c: &mut Clusterer) {
    for tick in 0..3 {
        c.tick();
        assert_eq!(c.campaigns().len(), 1, "after tick {tick}");
    }
}

#[test]
fn a_merge_on_a_payload_that_fits_stays() {
    stays_merged(&mut two_campaigns(16, true));
}

#[test]
fn a_merge_on_a_payload_beyond_the_participant_cap_stays() {
    stays_merged(&mut two_campaigns(17, true));
    stays_merged(&mut two_campaigns(17, false));
}

/// A snapshot written before participants kept what they contributed says nothing about it:
/// that is no reason to take a merge apart.
#[test]
fn campaigns_from_a_snapshot_without_contributions_stay_merged() {
    let c = two_campaigns(3, true);
    assert_eq!(c.campaigns().len(), 2, "not merged before the first tick");
    let mut json: serde_json::Value =
        serde_json::from_slice(&c.snapshot().to_bytes().unwrap()).unwrap();
    assert!(strip(&mut json) > 0, "nothing to strip");
    let old = Snapshot::from_bytes(&serde_json::to_vec(&json).unwrap()).unwrap();
    let mut c = Clusterer::restore(ClusterConfig::default(), env(), old).unwrap();
    stays_merged(&mut c);
}

/// Removes every participant's `facts`; returns how many there were.
fn strip(v: &mut serde_json::Value) -> usize {
    match v {
        serde_json::Value::Object(map) => {
            usize::from(map.remove("facts").is_some()) + map.values_mut().map(strip).sum::<usize>()
        }
        serde_json::Value::Array(list) => list.iter_mut().map(strip).sum(),
        _ => 0,
    }
}
