//! A checkpoint written by the version before this one is still read.
//!
//! `fixtures/checkpoints/base-v1.ckpt.zz` (zlib) was encoded by that version from a pipeline
//! with the credentials, novelty, cluster and alert stages: decoys touched from three
//! sources, a honeytoken trip, a password tried from two, an exploit-shaped miss, two hours
//! passed, and an alert on an internal decoy left open.

use rsh_core::Dataset;
use rsh_workers::records::{AlertAction, DerivedRecord};
use rsh_workers::state::{Checkpoint, MemoryStateBackend, StateBackend};
use serde_json::json;
use std::time::Duration;

use crate::stage_alert_support as sa;
use crate::stage_attribute_support as attr;
use crate::stage_cluster_support as sc;
use crate::support;

/// The decoy of the run that wrote the checkpoint.
const DECOY: &str = "dcy_01m9s8qrs0ehq95x8bm1nkangw";
/// The alert it left open.
const OPEN_ALERT: &str = "alr_n10ym6jfx947hcpgd6ntntxxfc";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_of_the_previous_version_is_read_and_carried_on() {
    let bytes = miniz_oxide::inflate::decompress_to_vec_zlib(include_bytes!(
        "../fixtures/checkpoints/base-v1.ckpt.zz"
    ))
    .unwrap();
    let checkpoint = Checkpoint::decode(&bytes).unwrap();
    let stages: Vec<&str> = checkpoint.stages.iter().map(|s| s.stage.as_str()).collect();
    for stage in ["credentials", "novelty", "cluster", "alert"] {
        assert!(stages.contains(&stage), "{stages:?}");
    }
    let state = MemoryStateBackend::new();
    state.commit(&checkpoint).await.unwrap();

    let env = support::test_env(4242);
    env.advance(Duration::from_secs(7300));
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .services(attr::services())
        .stage_config("cluster", sc::config(json!({})))
        .stage_config(
            "novelty",
            json!({
                "markers_file": attr::fixture("novelty", "illustrative-markers.yaml"),
                "profiles": { "fortinet-fortigate": { "edge_device": true, "pre_auth": true } },
            }),
        )
        .state(state.clone())
        .start()
        .await
        .unwrap();
    let sid = support::session_id(&env);
    for i in 0..3 {
        let ev = sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            DECOY,
            7310 + i,
            500 + u64::try_from(i).unwrap(),
        ));
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(3600));
    h.tick().await.unwrap();
    h.settle().await.unwrap();
    h.checkpoint().await.unwrap();

    // Every stage took its state: none dropped it.
    for stage in ["credentials", "novelty", "cluster", "alert"] {
        let dropped = h
            .metrics()
            .map_or(0, |m| m.stage_custom.get(&[stage, "restore_dropped"]));
        assert_eq!(dropped, 0, "{stage}");
    }
    // The alert that was open is the one that goes on: the two firings of before and the
    // three of now, and nothing opened a second time.
    let records = h.derived();
    let internal: Vec<_> = sa::of_rule(&records, "crit.internal-decoy")
        .into_iter()
        .map(|(_, a)| (a.action, a.count, a.alert_id))
        .collect();
    assert_eq!(
        internal,
        [(AlertAction::Renotified, 5, Some(OPEN_ALERT.to_owned()))]
    );
    // The clusterer knows the actors of before: the source joins one.
    assert!(
        records.iter().any(|(_, r)| matches!(
            r,
            DerivedRecord::Finding(f) if f.stage == "cluster" && f.kind == "source_joined"
        )),
        "{records:?}"
    );
}
