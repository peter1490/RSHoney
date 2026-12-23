#![allow(clippy::unwrap_used, clippy::expect_used)]

use rsh_attrib::{AttributorConfig, Library, TemplateIndex};

use super::*;

fn config(trackers: usize) -> StateConfig {
    StateConfig {
        max_feature_trackers: trackers,
        ..StateConfig::default()
    }
}

fn attributor() -> Attributor {
    Attributor::new(
        Library::default(),
        TemplateIndex::default(),
        AttributorConfig::default(),
    )
    .unwrap()
}

/// One more observation for `key`.
fn seen(lane: &mut LaneState, key: &str) {
    let t = lane.tracker(key);
    t.observations = t.observations.saturating_add(1);
}

fn held(lane: &LaneState, key: &str) -> Option<u64> {
    lane.trackers.get(key).map(|t| t.observations)
}

fn session(lane: &mut LaneState, a: &Attributor, sid: &str, at: i64) {
    let t = lane.take_session(sid, a);
    lane.put_session(sid, t, at);
    seen(lane, sid);
}

fn source(lane: &mut LaneState, ip: &str, at: i64) {
    let t = lane.take_source(ip);
    lane.put_source(ip, t, at);
    seen(lane, &source_tracker_key(ip));
}

#[test]
fn trackers_are_restored_as_they_were() {
    let a = attributor();
    let mut lane = LaneState::new(config(8));
    lane.advance(1_000);
    session(&mut lane, &a, "s1", 1_000);
    seen(&mut lane, "s1");
    source(&mut lane, "198.18.0.1", 1_000);
    let bytes = lane.snapshot(Some(&a)).unwrap();

    let mut other = LaneState::new(config(8));
    assert_eq!(other.restore(&bytes, Some(&a)).unwrap(), 0);
    assert_eq!(held(&other, "s1"), Some(2));
    assert_eq!(held(&other, "source:198.18.0.1"), Some(1));
    assert_eq!(other.trackers, lane.trackers);
    assert_eq!(other.take_tracker_evictions(), 0);
}

#[test]
fn a_restore_applies_the_configured_tracker_cap() {
    let mut lane = LaneState::new(config(4));
    for k in ["a", "b", "c", "d"] {
        seen(&mut lane, k);
    }
    seen(&mut lane, "a");
    // Some were evicted before the snapshot: not to be counted again.
    seen(&mut lane, "e");
    assert_eq!(lane.take_tracker_evictions(), 1);
    let bytes = lane.snapshot(None).unwrap();

    let mut smaller = LaneState::new(config(2));
    smaller.restore(&bytes, None).unwrap();
    assert_eq!(smaller.take_tracker_evictions(), 0);
    seen(&mut smaller, "f");
    assert_eq!(smaller.trackers.len(), 2);
    assert_eq!(held(&smaller, "e"), Some(1), "the latest used stays");
    assert_eq!(held(&smaller, "f"), Some(1));
    assert_eq!(smaller.take_tracker_evictions(), 3);

    let mut larger = LaneState::new(config(6));
    larger.restore(&bytes, None).unwrap();
    seen(&mut larger, "f");
    seen(&mut larger, "g");
    assert_eq!(larger.trackers.len(), 6, "a raised cap takes effect");
    assert_eq!(larger.take_tracker_evictions(), 0);
}

#[test]
fn a_tracker_goes_with_its_session_or_source() {
    let a = attributor();
    let mut cfg = config(64);
    cfg.max_sessions = 2;
    cfg.max_sources = 2;
    cfg.session_idle_secs = 10;
    cfg.source_idle_secs = 20;
    let mut lane = LaneState::new(cfg.clone());
    for (n, at) in [(1, 1_000), (2, 2_000), (3, 3_000)] {
        lane.advance(at);
        session(&mut lane, &a, &format!("s{n}"), at);
        source(&mut lane, &format!("198.18.0.{n}"), at);
    }
    // Over the caps: the least recently active went, its tracker with it.
    assert_eq!(held(&lane, "s1"), None);
    assert_eq!(held(&lane, "source:198.18.0.1"), None);
    assert_eq!(lane.trackers.len(), 4);
    lane.advance(14_000);
    assert_eq!(held(&lane, "s2"), None);
    assert_eq!(held(&lane, "s3"), None);
    assert_eq!(lane.trackers.len(), 2);
    lane.advance(30_000);
    assert!(lane.trackers.is_empty());

    // Entries a restore cannot take back leave no tracker behind.
    let mut lane = LaneState::new(cfg.clone());
    for (n, at) in [(1, 1_000), (2, 2_000)] {
        session(&mut lane, &a, &format!("s{n}"), at);
        source(&mut lane, &format!("198.18.0.{n}"), at);
    }
    let bytes = lane.snapshot(Some(&a)).unwrap();
    cfg.max_sessions = 1;
    cfg.max_sources = 1;
    let mut small = LaneState::new(cfg);
    assert_eq!(small.restore(&bytes, Some(&a)).unwrap(), 2);
    assert_eq!(held(&small, "s2"), Some(1));
    assert_eq!(held(&small, "s1"), None);
    assert_eq!(held(&small, "source:198.18.0.1"), None);
    assert_eq!(small.trackers.len(), 2);
}

#[test]
fn a_snapshot_without_trackers_or_damaged_is_handled() {
    let mut lane = LaneState::new(config(4));
    lane.advance(5);
    let bytes = lane.snapshot(None).unwrap();
    let mut other = LaneState::new(config(4));
    other.restore(&bytes, None).unwrap();
    assert!(other.trackers.is_empty());
    assert!(other.restore(b"{\"version\":", None).is_err());
}
