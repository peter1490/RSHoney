//! Miss records made from real farm events (`tests/fixtures/misses/`): which events are
//! misses, what a shape joins, and one count per event whatever is published twice.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use rsh_base::{Env, TestEnv};
use rsh_core::{Event, Sha256Digest, Timestamp};
use rsh_store::state::api_records;
use rsh_store::state::misses::{
    MISS_COLLECTION, MISS_TALLY_COLLECTION, MissBasis, MissSighting, MissTally,
};
use rsh_workers::harness::Harness;
use rsh_workers::misses::sighting;
use rsh_workers::records::{Derived, DerivedRecord};
use rsh_workers::sinks::DerivedStore;
use rsh_workers::sinks::store::{DerivedSinkStats, StoreBackends, StoreSinkSettings, StoreSinks};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../fixtures/misses/illustrative-farm-events.jsonl");
/// The lines of the fixture that are misses (from 0).
const MISSED: [usize; 12] = [0, 1, 2, 3, 4, 6, 7, 9, 10, 12, 14, 16];

fn events() -> Vec<Event> {
    FIXTURE
        .lines()
        .map(|l| serde_json::from_str(l).expect("a farm event"))
        .collect()
}

/// The sighting of the fixture's line `i`.
fn made(events: &[Event], i: usize) -> MissSighting {
    sighting("key", &events[i]).unwrap_or_else(|| panic!("line {i} is a miss"))
}

#[test]
fn only_what_the_farm_calls_a_miss_is_one() {
    let events = events();
    assert_eq!(events.len(), 17);
    let missed: Vec<usize> = (0..events.len())
        .filter(|&i| sighting("key", &events[i]).is_some())
        .collect();
    assert_eq!(missed, MISSED);

    // The same request without the member that says so, never answered, or answered by the
    // connection policy (which carries neither a basis this reads nor a miss) is none.
    let mut unanswered = events[0].clone();
    let response = unanswered.rshoney.response.as_mut().unwrap();
    response.extra.insert("answered".into(), json!(false));
    assert!(sighting("key", &unanswered).is_none());
    let mut other = events[0].clone();
    let response = other.rshoney.response.as_mut().unwrap();
    response.extra.insert("basis".into(), json!("policy"));
    assert!(sighting("key", &other).is_none());
    let mut silent = events[0].clone();
    silent
        .rshoney
        .response
        .as_mut()
        .unwrap()
        .extra
        .remove("miss");
    assert!(sighting("key", &silent).is_none());
}

#[test]
fn a_record_keeps_what_replay_needs_and_no_secret() {
    let events = events();
    for i in MISSED {
        let s = made(&events, i);
        assert_eq!(s.profile.to_string(), "illustrative-gateway@4.2.1", "{i}");
        assert_eq!(s.request.protocol, "http");
        assert!(
            s.decoy.is_some() && s.session.is_some() && s.source.is_some(),
            "{i}"
        );
        let twin = i == 14;
        let want = if twin {
            MissBasis::Twin
        } else {
            MissBasis::Degraded
        };
        assert_eq!(s.basis, want, "{i}");
        // Cut (7) or rebuilt from HTTP/2 (16): no bytes a replay could send again.
        assert_eq!(s.request.request_sha256.is_some(), i != 7 && i != 16, "{i}");
        assert_eq!(
            s.request.access.as_deref(),
            [3, 4, 6].contains(&i).then_some("credential"),
            "{i}"
        );
        let kept = serde_json::to_string(&s.request).unwrap();
        for secret in ["Atk-Query-7", "correct-horse"] {
            assert!(!kept.contains(secret), "{i}: {kept}");
        }
    }
    assert_eq!(
        made(&events, 6).request.target.as_deref(),
        Some("/api/nope?user=[redacted]&password=[redacted]")
    );
    assert_eq!(made(&events, 0).request.excerpt, "GET /api/nope HTTP/1.1");
    // The digest is the farm's.
    let farm = events[0].rshoney.capture.as_ref().unwrap().extra["request_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        made(&events, 0).request.request_sha256,
        farm.parse::<Sha256Digest>().ok()
    );
}

#[test]
fn a_shape_joins_values_and_separates_requests() {
    let events = events();
    let shape = |i| made(&events, i).shape;
    // A cookie changes nothing; neither does a body, nor who answered.
    assert_eq!(shape(0), shape(3));
    assert_eq!(shape(0), shape(14));
    assert_eq!(shape(4), shape(7));
    // Query values and their order change nothing; the names do.
    assert_eq!(shape(1), shape(2));
    assert_ne!(shape(0), shape(1));
    assert_ne!(shape(1), shape(6));
    // Method and HTTP version.
    assert_ne!(shape(0), shape(4));
    assert_ne!(shape(0), shape(16));
    // Numbers in the path.
    assert_eq!(shape(9), shape(10));
    assert_ne!(shape(9), shape(12));
}

/// The miss records and their counters.
async fn recorded(backends: &StoreBackends) -> Vec<(Value, MissTally)> {
    let state = backends.state.as_ref();
    let records = api_records(state, MISS_COLLECTION, 1_000).await.unwrap();
    let tallies = api_records(state, MISS_TALLY_COLLECTION, 1_000)
        .await
        .unwrap();
    records
        .into_iter()
        .map(|r| {
            let t = tallies.iter().find(|t| t.key == r.key).expect("a tally");
            (r.value, serde_json::from_value(t.value.clone()).unwrap())
        })
        .collect()
}

fn settings() -> StoreSinkSettings {
    let mut s = StoreSinkSettings::default();
    s.ingest.linger_ms = 5;
    s.ingest.max_attempts = 2;
    s.ingest.retry_base_ms = 5;
    s.ingest.retry_max_ms = 20;
    s.events_policy.retry_max_ms = 100;
    s.derived_policy.retry_max_ms = 100;
    s
}

async fn started(
    env: &Arc<TestEnv>,
    backends: &StoreBackends,
    s: &StoreSinkSettings,
) -> (Harness, StoreSinks) {
    let sinks = StoreSinks::build(backends, env.clone() as Arc<dyn Env>, s).unwrap();
    let h = Harness::builder()
        .env(env.clone())
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    (h, sinks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_become_one_record_per_shape_counted_once() {
    let env = support::test_env(31);
    let backends = StoreBackends::memory(env.clone());
    let events = events();

    // Two workers over the same stores, each given every event, one of them twice.
    let (mut one, one_sinks) = started(&env, &backends, &settings()).await;
    let (mut two, two_sinks) = started(&env, &backends, &settings()).await;
    for ev in &events {
        one.send_event(ev, "farm-1").await.unwrap();
        two.send_event(ev, "farm-1").await.unwrap();
    }
    for ev in &events {
        one.send_event(ev, "farm-1").await.unwrap();
    }
    one.settle().await.unwrap();
    two.settle().await.unwrap();
    one.finish().await.unwrap();
    two.finish().await.unwrap();

    let records = recorded(&backends).await;
    let shapes: std::collections::BTreeSet<[u8; 32]> =
        MISSED.iter().map(|&i| made(&events, i).shape).collect();
    assert_eq!(records.len(), shapes.len());
    assert_eq!(
        records.iter().map(|(_, t)| t.count).sum::<u64>(),
        MISSED.len() as u64,
        "each event once"
    );
    for (record, tally) in &records {
        assert_eq!(record["status"], "open");
        assert_eq!(record["profile"], "illustrative-gateway@4.2.1");
        assert!(tally.first_seen <= tally.last_seen);
        assert!(!tally.decoys.is_empty() && !tally.sessions.is_empty());
    }
    // The numbered paths are one record, seen twice.
    let numbered = records
        .iter()
        .find(|(r, _)| {
            r["request"]["target"]
                .as_str()
                .is_some_and(|t| t.starts_with("/users/"))
        })
        .expect("numbered paths");
    assert_eq!(numbered.1.count, 2);
    let text = serde_json::to_string(&records.iter().map(|(r, _)| r).collect::<Vec<_>>()).unwrap();
    assert!(!text.contains("Atk-Query-7") && !text.contains("correct-horse"));

    // What was done is counted for the operator.
    let (a, b) = (one_sinks.derived.stats(), two_sinks.derived.stats());
    let both = |x: fn(&DerivedSinkStats) -> &AtomicU64| x(&a).load(Relaxed) + x(&b).load(Relaxed);
    assert_eq!(both(|s| &s.misses_counted), MISSED.len() as u64);
    assert_eq!(both(|s| &s.misses_created), records.len() as u64);
    assert!(both(|s| &s.misses_duplicate) >= MISSED.len() as u64);
    assert_eq!(both(|s| &s.misses_failed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_over_the_limit_is_counted_and_stops_nothing() {
    let env = support::test_env(32);
    let backends = StoreBackends::memory(env.clone());
    let mut s = settings();
    s.mapping.misses.limits.max_open_per_profile = 2;
    let events = events();
    let (mut h, sinks) = started(&env, &backends, &s).await;
    for ev in &events {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    h.finish().await.unwrap();

    let records = recorded(&backends).await;
    // Two shapes and one record that says what was left out.
    assert_eq!(records.len(), 3, "{records:?}");
    let (over, tally) = records
        .iter()
        .find(|(r, _)| r["reason"] == "left_out_profile_limit")
        .expect("an overflow record");
    assert!(over["request"].get("request_sha256").is_none());
    let stats = sinks.derived.stats();
    assert_eq!(stats.misses_left_out_profile.load(Relaxed), tally.count);
    assert_eq!(
        records.iter().map(|(_, t)| t.count).sum::<u64>(),
        MISSED.len() as u64
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn counting_can_be_switched_off() {
    let env = support::test_env(33);
    let backends = StoreBackends::memory(env.clone());
    let mut s = settings();
    s.mapping.misses.enabled = false;
    let (mut h, _sinks) = started(&env, &backends, &s).await;
    for ev in &events() {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    assert!(recorded(&backends).await.is_empty());
}

#[test]
fn the_settings_are_read_and_checked() {
    let s: StoreSinkSettings = serde_json::from_value(json!({
        "mapping": {"misses": {"limits": {"max_open_per_profile": 7}}}
    }))
    .unwrap();
    assert!(s.mapping.misses.enabled);
    assert_eq!(s.mapping.misses.limits.max_open_per_profile, 7);
    assert_eq!(s.mapping.misses.limits.max_new_per_source_per_hour, 30);
    assert!(s.validate().is_ok());
    let mut bad = StoreSinkSettings::default();
    bad.mapping.misses.limits.max_records = 0;
    assert!(bad.validate().is_err());
}

/// The workers take the old marks away themselves, at a checkpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_removes_the_old_marks() {
    let env = support::test_env(35);
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let miss = made(&events(), MISSED[0]);
    let marks = format!(
        "miss_seen.d{}",
        miss.at.unix_millis().div_euclid(86_400_000)
    );
    let state = backends.state.clone();
    let left = async || api_records(state.as_ref(), &marks, 10).await.unwrap().len();
    let record = Derived::published("m/1", DerivedRecord::Miss(Box::new(miss.clone())));
    sinks.derived.write(&[record]).await.unwrap();
    assert_eq!(left().await, 1);
    // A week after the event, its mark is older than what redelivery needs.
    let now = Timestamp::now(env.as_ref()).unix_millis();
    let ahead = (miss.at.unix_millis() + 7 * 86_400_000 - now).max(0);
    env.advance(Duration::from_millis(u64::try_from(ahead).unwrap()));
    sinks.derived.flush().await.unwrap();
    for _ in 0..500 {
        if left().await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the mark is still there");
}
