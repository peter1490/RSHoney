//! Sessions, visits, late, out-of-order and duplicate events, under `TestEnv`.

use crate::support;

use std::sync::atomic::Ordering;
use std::time::{Duration, UNIX_EPOCH};

use rsh_core::Dataset;
use rsh_core::event::{ConnectionDetail, ConnectionPhase};
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::records::{CloseReason, DerivedRecord, SessionSummary, VisitSummary};

fn sessions(h: &Harness, sid: &str) -> Vec<(SessionSummary, String)> {
    let mut v: Vec<(SessionSummary, String)> = h
        .derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == sid => {
                Some((s.summary, s.phase.as_str().to_owned()))
            }
            _ => None,
        })
        .collect();
    v.sort_by_key(|(s, _)| s.version);
    v
}

fn visits(h: &Harness) -> Vec<VisitSummary> {
    h.derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Visit(v) => Some(v),
            _ => None,
        })
        .collect()
}

fn conn(
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
    phase: ConnectionPhase,
) -> rsh_core::Event {
    let mut ev = support::readdress(
        support::sample(Dataset::Connection),
        sid,
        ip,
        decoy,
        secs,
        n,
    );
    ev.rshoney.connection = Some(ConnectionDetail {
        phase: Some(phase),
        ..ev.rshoney.connection.clone().unwrap_or_default()
    });
    ev
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inactivity_closes_sessions_and_late_events_update_them() {
    let env = support::test_env(41);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    for i in 0..3u64 {
        let ev = support::readdress(
            support::sample(Dataset::Http),
            &sid,
            "192.0.2.1",
            &decoy,
            i as i64 * 5,
            i,
        );
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let s = sessions(&h, &sid);
    assert_eq!(s.first().map(|x| x.1.as_str()), Some("opened"));
    assert!(s.iter().all(|(x, _)| !x.closed));

    // Two hours later, a tick closes it for inactivity.
    env.advance(Duration::from_secs(7200));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let s = sessions(&h, &sid);
    let (last, phase) = s.last().unwrap();
    assert_eq!(phase, "closed");
    assert_eq!(last.close_reason, Some(CloseReason::Inactivity));
    assert_eq!(last.counts.events, 3);
    assert_eq!(last.duration_ms, 10_000);

    // A late event of the closed session updates its (closed) summary.
    let late = support::readdress(
        support::sample(Dataset::Http),
        &sid,
        "192.0.2.1",
        &decoy,
        12,
        99,
    );
    h.send_event(&late, "farm-1").await.unwrap();
    h.settle().await.unwrap();
    // The update is rate-limited; the next tick flushes it.
    env.advance(Duration::from_secs(10));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let s = sessions(&h, &sid);
    let (last, phase) = s.last().unwrap();
    assert_eq!(phase, "updated");
    assert!(last.closed);
    assert_eq!(last.counts.late_events, 1);
    assert_eq!(last.counts.events, 4);
    let stored = h.stored_events();
    let late_stored = stored
        .iter()
        .find(|(_, e)| e.event.id.as_deref() == Some(&format!("{:032x}", 99)))
        .unwrap();
    assert_eq!(
        late_stored.1.rshoney.extra["pipeline"]["session"]["late"],
        true
    );
    assert!(h.metrics().unwrap().late_events.load(Ordering::Relaxed) >= 1);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_connections_close_the_session_after_grace() {
    let env = support::test_env(42);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    h.send_event(
        &conn(&sid, "192.0.2.2", &decoy, 0, 1, ConnectionPhase::Open),
        "farm-1",
    )
    .await
    .unwrap();
    let http = support::readdress(
        support::sample(Dataset::Http),
        &sid,
        "192.0.2.2",
        &decoy,
        1,
        2,
    );
    h.send_event(&http, "farm-1").await.unwrap();
    h.send_event(
        &conn(&sid, "192.0.2.2", &decoy, 2, 3, ConnectionPhase::Close),
        "farm-1",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    assert!(sessions(&h, &sid).iter().all(|(s, _)| !s.closed));
    // Past the grace period (60 s) but well before the inactivity timeout (900 s); the lane
    // clock is `now − 60 s` on a tick.
    env.advance(Duration::from_secs(130));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let s = sessions(&h, &sid);
    let (last, _) = s.last().unwrap();
    assert!(last.closed);
    assert_eq!(last.close_reason, Some(CloseReason::ConnectionsClosed));
    assert_eq!(last.counts.connections_opened, 1);
    assert_eq!(last.counts.connections_closed, 1);
    assert!(last.protocols.iter().any(|p| p == "http"));
    h.finish().await.unwrap();
}

/// The seam the dev demo hit: the farm reports the session's sealed recording manifest on the
/// connection close (`rshoney.capture.manifest_sha256`); the session summary and the row the
/// API serves (`capture_sha256`) must carry it, or no recording can be downloaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_recording_digest_of_the_close_reaches_the_session_row() {
    let env = support::test_env(47);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let digest = "AB".repeat(32);
    h.send_event(
        &conn(&sid, "192.0.2.7", &decoy, 0, 1, ConnectionPhase::Open),
        "farm-1",
    )
    .await
    .unwrap();
    let mut close = conn(&sid, "192.0.2.7", &decoy, 1, 2, ConnectionPhase::Close);
    close
        .rshoney
        .capture
        .get_or_insert_with(Default::default)
        .extra
        .insert("manifest_sha256".into(), serde_json::json!(digest));
    h.send_event(&close, "farm-1").await.unwrap();
    // A malformed digest on a later event of the same session changes nothing.
    let mut odd = conn(&sid, "192.0.2.7", &decoy, 1, 3, ConnectionPhase::Close);
    odd.rshoney
        .capture
        .get_or_insert_with(Default::default)
        .extra
        .insert(
            "manifest_sha256".into(),
            serde_json::json!("../../etc/passwd"),
        );
    h.send_event(&odd, "farm-1").await.unwrap();
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(130));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let record = h
        .derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == sid => Some(s),
            _ => None,
        })
        .max_by_key(|s| s.summary.version)
        .unwrap();
    assert!(record.summary.closed);
    assert_eq!(
        record.summary.capture_sha256.as_deref(),
        Some(digest.to_ascii_lowercase().as_str())
    );
    let row = rsh_workers::sinks::store::rows::session_row(&record).unwrap();
    assert_eq!(row.capture_sha256, Some(digest.to_ascii_lowercase()));

    // A session whose close reports nothing keeps no digest.
    let other = support::session_id(&env);
    h.send_event(
        &conn(&other, "192.0.2.8", &decoy, 200, 4, ConnectionPhase::Close),
        "farm-1",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    let s = sessions(&h, &other);
    assert!(s.iter().all(|(x, _)| x.capture_sha256.is_none()));
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visits_group_sessions_across_decoys() {
    let env = support::test_env(43);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let (d1, d2) = (support::decoy_id(&env), support::decoy_id(&env));
    let (a, b, c) = (
        support::session_id(&env),
        support::session_id(&env),
        support::session_id(&env),
    );
    let ip = "198.51.100.200";
    h.send_event(
        &support::readdress(support::sample(Dataset::Http), &a, ip, &d1, 0, 1),
        "farm-1",
    )
    .await
    .unwrap();
    h.send_event(
        &support::readdress(support::sample(Dataset::Ssh), &b, ip, &d2, 100, 2),
        "farm-2",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    let v = visits(&h);
    let latest = v.iter().max_by_key(|x| x.version).unwrap();
    assert_eq!(latest.session_count, 2);
    assert_eq!(latest.decoy_count, 2);
    assert!(latest.decoys.contains(&d1) && latest.decoys.contains(&d2));
    let first_visit = latest.visit_id.clone();

    // After the visit gap (30 min), a new session starts a new visit; the old one closes.
    env.advance(Duration::from_secs(3 * 3600));
    h.send_event(
        &support::readdress(
            support::sample(Dataset::Http),
            &c,
            ip,
            &d1,
            100 + 3 * 3600,
            3,
        ),
        "farm-1",
    )
    .await
    .unwrap();
    h.settle().await.unwrap();
    let v = visits(&h);
    let closed = v
        .iter()
        .filter(|x| x.visit_id == first_visit && x.closed)
        .count();
    assert_eq!(closed, 1);
    let ids: std::collections::BTreeSet<_> = v.iter().map(|x| x.visit_id.clone()).collect();
    assert_eq!(ids.len(), 2);
    let stored = h.stored_events();
    for (_, e) in &stored {
        assert!(
            e.rshoney.extra["pipeline"]["visit_id"]
                .as_str()
                .unwrap()
                .starts_with("vis_")
        );
    }
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_order_and_duplicate_events() {
    let env = support::test_env(44);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let later = support::readdress(
        support::sample(Dataset::Http),
        &sid,
        "192.0.2.3",
        &decoy,
        10,
        1,
    );
    let earlier = support::readdress(
        support::sample(Dataset::Http),
        &sid,
        "192.0.2.3",
        &decoy,
        5,
        2,
    );
    let bytes = serde_json::to_vec(&later).unwrap();
    h.send_raw(bytes.clone(), "farm-1").await.unwrap();
    h.send_event(&earlier, "farm-1").await.unwrap();
    // Exact duplicate (a producer retry).
    h.send_raw(bytes, "farm-1").await.unwrap();
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(30));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let stored = h.stored_events();
    assert_eq!(stored.len(), 2, "the duplicate is not stored twice");
    let s = sessions(&h, &sid);
    let (last, _) = s.last().unwrap();
    assert_eq!(last.counts.events, 2);
    assert_eq!(last.counts.out_of_order, 1);
    assert_eq!(last.first_seen, support::at(5));
    let ooo = stored
        .iter()
        .find(|(_, e)| e.timestamp == support::at(5))
        .unwrap();
    assert_eq!(
        ooo.1.rshoney.extra["pipeline"]["session"]["out_of_order"],
        true
    );
    assert_eq!(h.metrics().unwrap().duplicates.load(Ordering::Relaxed), 1);
    let log = h.finish().await.unwrap();
    assert_eq!(
        log.dead_letters().len(),
        0,
        "duplicates are acknowledged, not dead-lettered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn producer_sequence_gaps_and_redelivered_sequences() {
    let env = support::test_env(45);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let mk = |seq: u64, n: u64| {
        let mut e = support::readdress(
            support::sample(Dataset::Http),
            &sid,
            "192.0.2.4",
            &decoy,
            n as i64,
            n,
        );
        e.event.sequence = Some(seq);
        e
    };
    for (seq, n) in [(1, 1), (2, 2), (4, 3), (3, 4)] {
        h.send_event(&mk(seq, n), "farm-9").await.unwrap();
    }
    // Sequence 2 again with other content: the producer reused a number.
    let mut reused = mk(2, 5);
    reused.url.as_mut().unwrap().path = Some("/other".into());
    h.send_event(&reused, "farm-9").await.unwrap();
    h.settle().await.unwrap();
    let stored = h.stored_events();
    let flags_of = |n: u64| {
        stored
            .iter()
            .find(|(_, e)| e.event.id.as_deref() == Some(&format!("{n:032x}")))
            .map(|(_, e)| e.rshoney.extra["pipeline"]["flags"].to_string())
            .unwrap_or_default()
    };
    assert!(flags_of(3).contains("producer_gap"), "{}", flags_of(3));
    assert!(
        flags_of(4).contains("out_of_order_arrival"),
        "{}",
        flags_of(4)
    );
    assert!(
        flags_of(5).contains("producer_sequence_reused"),
        "{}",
        flags_of(5)
    );
    let m = h.metrics().unwrap();
    assert_eq!(m.producer_gaps.get(&["farm-9"]), 1);
    assert_eq!(m.producer_gaps_filled.get(&["farm-9"]), 1);
    h.finish().await.unwrap();
}

/// A farm that kept events for more than ingest's `clock_past_secs` during an outage: the bus
/// stamps them now, and the pipeline runs on that same clock. They are flagged, count from
/// their ingest time, and their sessions still close, both by inactivity and when the client
/// closed its connections. A session with events on both sides of the bound closes too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_of_events_buffered_for_over_a_week_still_close() {
    const DAY: u64 = 86_400;
    // The farm's events are from around the test start; "now" is 8 days later.
    let env = support::test_env(48);
    env.advance(Duration::from_secs(8 * DAY));
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let (idle, closed, straddling) = (
        support::session_id(&env),
        support::session_id(&env),
        support::session_id(&env),
    );
    let http = |sid: &str, secs: i64, n: u64| {
        support::readdress(
            support::sample(Dataset::Http),
            sid,
            "192.0.2.9",
            &decoy,
            secs,
            n,
        )
    };
    for ev in [
        http(&idle, 0, 1),
        http(&idle, 5, 2),
        conn(&closed, "192.0.2.10", &decoy, 0, 3, ConnectionPhase::Open),
        conn(&closed, "192.0.2.10", &decoy, 4, 4, ConnectionPhase::Close),
        // 7 days and 1 hour old, then 6 days and 23 hours old.
        http(&straddling, i64::try_from(DAY).unwrap() - 3600, 5),
        http(&straddling, i64::try_from(DAY).unwrap() + 3600, 6),
    ] {
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    let flagged = |n: u64| {
        h.stored_events()
            .iter()
            .find(|(_, e)| e.event.id.as_deref() == Some(&format!("{n:032x}")))
            .map(|(_, e)| e.rshoney.extra["pipeline"]["flags"].to_string())
            .unwrap()
            .contains("clock_past")
    };
    assert!(flagged(1) && flagged(3) && flagged(5), "over the bound");
    assert!(!flagged(6), "inside the bound");

    // Twenty minutes of silence.
    env.advance(Duration::from_secs(1200));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    for (sid, events) in [(&idle, 2), (&closed, 2), (&straddling, 2)] {
        let (last, _) = sessions(&h, sid).pop().unwrap();
        assert!(last.closed, "{sid}: {last:?}");
        assert_eq!(last.counts.events, events, "{sid}");
    }
    let reason = |sid: &str| sessions(&h, sid).pop().unwrap().0.close_reason;
    assert_eq!(reason(&idle), Some(CloseReason::Inactivity));
    assert_eq!(reason(&closed), Some(CloseReason::ConnectionsClosed));
    h.finish().await.unwrap();
}

/// A late event of a session whose visit closed stays with that visit, although another visit
/// of the same source is open and near it in event time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_event_keeps_the_visit_that_closed() {
    let env = support::test_env(58);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let [a, b] = [(); 2].map(|()| support::session_id(&env));
    let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(TEST_START_UNIX_SECS + secs);
    let ip = "198.51.100.201";
    let http = |sid: &str, secs: i64, n: u64| {
        support::readdress(support::sample(Dataset::Http), sid, ip, &decoy, secs, n)
    };
    // A; then B, old in event time but 2000 s later on the bus: A's visit closes, B opens
    // another; then more of A.
    for (sid, event_secs, bus_secs, n) in [(&a, 0, 0, 1), (&b, 100, 2000, 2), (&a, 50, 2010, 3)] {
        h.send_event_at(&http(sid, event_secs, n), "farm-1", at(bus_secs))
            .await
            .unwrap();
        h.settle().await.unwrap();
    }
    let all = visits(&h);
    let of = |sid: &str| -> std::collections::BTreeSet<String> {
        all.iter()
            .filter(|v| v.sessions.iter().any(|s| s == sid))
            .map(|v| v.visit_id.clone())
            .collect()
    };
    assert_eq!((of(&a).len(), of(&b).len()), (1, 1), "{all:#?}");
    assert!(of(&a).is_disjoint(&of(&b)), "{all:#?}");
    for (_, e) in h.stored_events() {
        let sid = e
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .unwrap();
        let visit = e.rshoney.extra["pipeline"]["visit_id"].as_str().unwrap();
        assert!(of(&sid).contains(visit), "{sid}: {visit}");
    }
    assert_eq!(h.stored_events().len(), 3);
    h.finish().await.unwrap();
}
