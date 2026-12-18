//! Session snapshots: a restored session continues exactly as the original would.

mod common;

use common::*;
use rsh_attrib::*;

const CHAIN: &str = "illustrative-examplegate-upload-chain";

fn upload(ts: u64) -> Observation {
    at(
        with_body(
            http("POST", b"/eg-api/upload"),
            b"--b\r\nContent-Disposition: form-data; name=f; filename=x.php\r\n\r\n<?php echo 1; ?>",
        ),
        ts,
    )
}

fn invoke(ts: u64) -> Observation {
    at(http("GET", b"/eg-uploads/x.php?c=id"), ts)
}

#[test]
fn restored_session_completes_a_sequence_like_the_original() {
    let a = fixture_attributor();
    let mut original = a.new_session();
    a.attribute_in_session(&upload(1_000), &mut original);
    a.attribute_in_session(&at(http("GET", b"/unrelated"), 2_000), &mut original);

    let snap = a.snapshot_session(&original);
    assert_eq!(snap.version, SESSION_SNAPSHOT_VERSION);
    assert_eq!(snap.observations, 2);
    assert!(
        snap.sequences
            .iter()
            .any(|s| s.rule == format!("signature:{CHAIN}"))
    );
    // Through JSON, as a checkpoint would store it.
    let text = serde_json::to_string(&snap).unwrap();
    let back: SessionSnapshot = serde_json::from_str(&text).unwrap();
    assert_eq!(back, snap);

    let mut restored = a.restore_session(&back).unwrap();
    let r1 = a.attribute_in_session(&invoke(3_000), &mut original);
    let r2 = a.attribute_in_session(&invoke(3_000), &mut restored);
    assert_eq!(r1, r2);
    assert!(r1.contributions.iter().any(|c| c.id == CHAIN));
    assert_eq!(original.stages(), restored.stages());
    assert_eq!(original.observations(), restored.observations());
    assert_eq!(a.snapshot_session(&original), a.snapshot_session(&restored));
}

#[test]
fn tool_hits_survive_and_unknown_rules_are_dropped() {
    let a = fixture_attributor();
    let mut s = a.new_session();
    let mut o = http("GET", b"/");
    if let Some(h) = o.http.as_mut() {
        h.headers.push(HttpHeader::new(
            "User-Agent",
            b"IllustrativeScanner/1.0".to_vec(),
        ));
    }
    a.attribute_in_session(&at(o, 10), &mut s);
    let mut snap = a.snapshot_session(&s);
    snap.sequences.push(SequenceSnapshot {
        rule: "signature:no-such-rule".into(),
        steps: vec![vec![HitSnapshot { index: 0, ts_ms: 0 }]],
        last_ts_ms: 0,
    });
    snap.tool_hits.push(ToolHitSnapshot {
        tool: "no-such-tool".into(),
        indicator: "x".into(),
        hit: HitSnapshot { index: 0, ts_ms: 0 },
    });
    let r = a.restore_session(&snap).unwrap();
    let again = a.snapshot_session(&r);
    assert_eq!(again.tool_hits, a.snapshot_session(&s).tool_hits);
    assert!(
        again
            .sequences
            .iter()
            .all(|q| q.rule != "signature:no-such-rule")
    );
}

#[test]
fn restore_reapplies_limits_and_rejects_other_versions() {
    let a = fixture_attributor();
    let mut snap = SessionSnapshot {
        version: SESSION_SNAPSHOT_VERSION,
        observations: 1_000_000,
        timestamps: (0..10_000).collect(),
        ..SessionSnapshot::default()
    };
    snap.sequences.push(SequenceSnapshot {
        rule: format!("signature:{CHAIN}"),
        steps: vec![
            (0..1000)
                .map(|i| HitSnapshot { index: i, ts_ms: i })
                .collect(),
            Vec::new(),
        ],
        last_ts_ms: 5,
    });
    let st = a.restore_session(&snap).unwrap();
    let out = a.snapshot_session(&st);
    let limits = Limits::default();
    assert_eq!(out.timestamps.len(), limits.max_session_timestamps);
    assert_eq!(out.timestamps.last(), Some(&9_999));
    let steps = &out.sequences.first().unwrap().steps;
    assert_eq!(steps[0].len(), limits.max_hits_per_step);
    // A step count that does not match the rule is dropped.
    snap.sequences[0].steps.push(Vec::new());
    let st = a.restore_session(&snap).unwrap();
    assert!(a.snapshot_session(&st).sequences.is_empty());

    snap.version = 99;
    assert!(a.restore_session(&snap).is_err());
}

#[test]
fn state_of_another_attributor_keeps_only_history() {
    let a = fixture_attributor();
    let b = fixture_attributor();
    let mut s = a.new_session();
    a.attribute_in_session(&upload(1_000), &mut s);
    let snap = b.snapshot_session(&s);
    assert!(snap.sequences.is_empty());
    assert_eq!(snap.observations, 1);
}
