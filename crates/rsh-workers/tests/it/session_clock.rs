//! Sessions and visits close by when their messages reach the bus, not by their event times:
//! a farm cut off for hours or days, workers that stopped, mixed producers in one lane, a
//! crash with unacknowledged messages, replays.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    Consumer, ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind,
    StreamSpec, Telemetry, Topology,
};
use rsh_core::{Dataset, Event};
use rsh_workers::WorkerError;
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::pipeline::{PipelineBuilder, PipelineConfig};
use rsh_workers::records::{CloseReason, DerivedRecord, SessionSummary, VisitSummary};
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::{BusSource, Fetched, MessageSource};
use rsh_workers::state::{MemoryStateBackend, StateBackend};
use serde_json::{Value, json};

/// The bus time `secs` after the start of the test.
fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(TEST_START_UNIX_SECS + secs)
}

/// An event of session `sid` that happened `secs` after the start of the test.
fn http(sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    support::readdress(support::sample(Dataset::Http), sid, ip, decoy, secs, n)
}

fn summaries(h: &Harness, sid: &str) -> Vec<SessionSummary> {
    let mut v: Vec<SessionSummary> = h
        .derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.session_id == sid => Some(s.summary),
            _ => None,
        })
        .collect();
    v.sort_by_key(|s| s.version);
    v
}

/// What a store that keeps the highest version holds, after checking that the session closed
/// exactly once, by inactivity, with `events` events and none of them late.
fn closed_once(h: &Harness, sid: &str, events: u64) -> SessionSummary {
    let all = summaries(h, sid);
    let closed: Vec<&SessionSummary> = all.iter().filter(|s| s.closed).collect();
    assert_eq!(closed.len(), 1, "{sid}: {all:#?}");
    let last = all.last().unwrap().clone();
    assert!(last.closed, "{sid}: {last:?}");
    assert_eq!(last.close_reason, Some(CloseReason::Inactivity), "{last:?}");
    assert_eq!(
        (last.counts.events, last.counts.late_events),
        (events, 0),
        "{last:?}"
    );
    last
}

fn visits(h: &Harness) -> Vec<VisitSummary> {
    let mut latest = std::collections::BTreeMap::<String, VisitSummary>::new();
    for (_, d) in h.derived() {
        if let DerivedRecord::Visit(v) = d
            && latest
                .get(&v.visit_id)
                .is_none_or(|old| old.version < v.version)
        {
            latest.insert(v.visit_id.clone(), v);
        }
    }
    latest.into_values().collect()
}

async fn one_lane(env: std::sync::Arc<rsh_base::TestEnv>) -> Harness {
    Harness::builder()
        .env(env)
        .configure(|c| c.lanes = 1)
        .start()
        .await
        .unwrap()
}

/// A farm cut off for `off` seconds sends its backlog beside a live farm and one that is ten
/// minutes behind, with a tick after every message; all three use one source address.
async fn cut_off(seed: u64, off: u64) {
    let env = support::test_env(seed);
    env.advance(Duration::from_secs(off));
    let mut h = one_lane(env.clone()).await;
    let decoy = support::decoy_id(&env);
    let [late, live, behind] = [(); 3].map(|()| support::session_id(&env));
    let start = i64::try_from(off).unwrap();
    for i in 0..6u64 {
        let k = i64::try_from(i).unwrap();
        for (farm, sid, secs, n) in [
            ("farm-1", &late, k * 10, i),
            ("farm-2", &live, start + k, 100 + i),
            ("farm-3", &behind, start - 600 + k, 200 + i),
        ] {
            h.send_event_at(&http(sid, "192.0.2.1", &decoy, secs, n), farm, at(off + i))
                .await
                .unwrap();
        }
        env.advance(Duration::from_secs(1));
        h.settle().await.unwrap();
        h.tick().await.unwrap();
    }
    h.checkpoint().await.unwrap();
    for sid in [&late, &live, &behind] {
        let v = summaries(&h, sid);
        assert!(v.iter().all(|s| !s.closed), "closed while arriving: {v:?}");
    }
    // Silence: each closes, once, with everything in it.
    env.advance(Duration::from_secs(2000));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let s = closed_once(&h, &late, 6);
    closed_once(&h, &live, 6);
    closed_once(&h, &behind, 6);
    // Event times stay event times.
    assert_eq!(s.first_seen.to_system_time(), at(0));
    assert_eq!(s.last_seen.to_system_time(), at(50));
    // The old events are a visit of their own; what is near in event time shares one.
    let mut grouped: Vec<Vec<String>> = visits(&h)
        .into_iter()
        .map(|v| {
            assert!(v.closed, "{v:?}");
            let mut s = v.sessions;
            s.sort();
            s
        })
        .collect();
    grouped.sort();
    let mut expected = vec![vec![late.clone()], vec![live.clone(), behind.clone()]];
    expected[1].sort();
    expected.sort();
    assert_eq!(grouped, expected);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_farm_cut_off_for_an_hour_closes_each_session_once() {
    cut_off(911, 3700).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_farm_cut_off_for_two_days_closes_each_session_once() {
    cut_off(912, 2 * 86_400).await;
}

/// The workers stop for an hour with an open session; the stream holds its remaining events
/// and, half an hour of event time later, those of another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_workers_backlog_closes_each_session_once() {
    let env = support::test_env(913);
    let mut h = one_lane(env.clone()).await;
    let decoy = support::decoy_id(&env);
    let [sid, other] = [(); 2].map(|()| support::session_id(&env));
    h.send_event_at(&http(&sid, "192.0.2.1", &decoy, 0, 1), "farm-1", at(0))
        .await
        .unwrap();
    h.settle().await.unwrap();
    h.checkpoint().await.unwrap();
    let state = h.state_backend().clone();
    let (e, d, p) = (
        h.event_store().clone(),
        h.derived_store().clone(),
        h.publisher().clone(),
    );
    h.kill().await;
    env.advance(Duration::from_secs(3600));
    let mut h = Harness::builder()
        .env(env.clone())
        .configure(|c| c.lanes = 1)
        .state(state)
        .sinks(e, d, p)
        .start()
        .await
        .unwrap();
    // Ticks before the backlog is read, and while it is: the wall clock is an hour ahead.
    h.running().unwrap().tick().await.unwrap();
    for i in 1..=3u64 {
        let secs = i * 300;
        let ev = http(
            &sid,
            "192.0.2.1",
            &decoy,
            i64::try_from(secs).unwrap(),
            10 + i,
        );
        h.send_event_at(&ev, "farm-1", at(secs)).await.unwrap();
        h.running().unwrap().tick().await.unwrap();
    }
    for i in 0..3u64 {
        let ev = http(
            &other,
            "192.0.2.2",
            &decoy,
            1900 + i64::try_from(i).unwrap(),
            20 + i,
        );
        h.send_event_at(&ev, "farm-1", at(1900 + i)).await.unwrap();
    }
    h.settle().await.unwrap();
    h.tick().await.unwrap();
    // Past the wait for redeliveries, the idle source closes what the wall clock says.
    env.advance(Duration::from_secs(31));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    closed_once(&h, &sid, 4);
    closed_once(&h, &other, 3);
    h.finish().await.unwrap();
}

/// After a crash the bus delivers the unacknowledged messages only once their acknowledgement
/// wait is over: until then an idle source must not close the sessions they belong to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_waits_for_redeliveries_before_closing_by_the_clock() {
    let env = support::test_env(914);
    let mut h = one_lane(env.clone()).await;
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    h.send_event_at(&http(&sid, "192.0.2.1", &decoy, 0, 1), "farm-1", at(0))
        .await
        .unwrap();
    h.settle().await.unwrap();
    h.checkpoint().await.unwrap();
    let state = h.state_backend().clone();
    let (e, d, p) = (
        h.event_store().clone(),
        h.derived_store().clone(),
        h.publisher().clone(),
    );
    h.kill().await;
    env.advance(Duration::from_secs(3600));
    let mut h = Harness::builder()
        .env(env.clone())
        .configure(|c| c.lanes = 1)
        .state(state)
        .sinks(e, d, p)
        .start()
        .await
        .unwrap();
    for _ in 0..3 {
        env.advance(Duration::from_secs(5));
        h.tick().await.unwrap();
    }
    h.checkpoint().await.unwrap();
    let v = summaries(&h, &sid);
    assert!(v.iter().all(|s| !s.closed), "{v:?}");
    // The redelivery, then the end of the wait.
    h.send_event_at(&http(&sid, "192.0.2.1", &decoy, 5, 2), "farm-1", at(5))
        .await
        .unwrap();
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(30));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    closed_once(&h, &sid, 2);
    h.finish().await.unwrap();
}

/// More sessions are closed than are remembered as closed, and then each gets more events:
/// the reopened summaries are newer than the stored ones, so nothing is lost to them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_reopened_after_it_was_forgotten_replaces_the_stored_summary() {
    let env = support::test_env(915);
    let mut h = Harness::builder()
        .env(env.clone())
        .configure(|c| c.lanes = 1)
        .stage_config("sessionise", json!({"recent_closed_per_lane": 2}))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sids: Vec<String> = (0..5).map(|_| support::session_id(&env)).collect();
    let mut n = 0;
    // `events` events of `sid` from a farm two hours behind, stored by the bus from `bus` on.
    let mut batch = |sid: &str, events: u64, bus: u64| {
        let mut batch = Vec::new();
        for i in 0..events {
            n += 1;
            let secs = i64::try_from(bus + i).unwrap() - 7200;
            batch.push((http(sid, "192.0.2.1", &decoy, secs, n), at(bus + i)));
        }
        batch
    };
    for sid in &sids {
        for (ev, when) in batch(sid, 5, 0) {
            h.send_event_at(&ev, "farm-1", when).await.unwrap();
        }
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(1000));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let first: Vec<SessionSummary> = sids.iter().map(|s| closed_once(&h, s, 5)).collect();
    for sid in &sids {
        for (ev, when) in batch(sid, 2, 1100) {
            h.send_event_at(&ev, "farm-1", when).await.unwrap();
        }
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(2000));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    for (sid, old) in sids.iter().zip(&first) {
        let newest = summaries(&h, sid).pop().unwrap();
        assert!(newest.version > old.version, "{sid}: {newest:?} {old:?}");
        // Remembered: the whole session. Forgotten: its later life, never fewer versions.
        assert!(
            newest.counts.events == 7 || newest.counts.events == 2,
            "{newest:?}"
        );
    }
    h.finish().await.unwrap();
}

/// The same stamped input, ticked at the same points, gives the same records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_gives_the_same_sessions_and_visits() {
    async fn once() -> Vec<String> {
        let env = support::test_env(916);
        let mut h = Harness::builder()
            .env(env.clone())
            .configure(|c| c.lanes = 2)
            .start()
            .await
            .unwrap();
        let decoy = support::decoy_id(&env);
        let sids: Vec<String> = (0..6).map(|_| support::session_id(&env)).collect();
        for i in 0..48u64 {
            let s = usize::try_from(i % 6).unwrap();
            let lag = [0, 7200, 600][s % 3];
            let secs = i64::try_from(i * 40).unwrap() - lag;
            let ip = format!("192.0.2.{}", s % 3 + 1);
            let ev = http(&sids[s], &ip, &decoy, secs, i);
            h.send_event_at(&ev, "farm-1", at(i * 40)).await.unwrap();
            h.settle().await.unwrap();
            if i % 5 == 4 {
                h.tick().await.unwrap();
            }
        }
        env.advance(Duration::from_secs(10_000));
        h.tick().await.unwrap();
        h.checkpoint().await.unwrap();
        let mut out: Vec<String> = h
            .derived()
            .into_iter()
            .filter_map(|(_, d)| match d {
                DerivedRecord::Session(s) => Some(serde_json::to_string(&s).unwrap()),
                DerivedRecord::Visit(v) => Some(serde_json::to_string(&v).unwrap()),
                _ => None,
            })
            .collect();
        out.sort();
        h.finish().await.unwrap();
        out
    }
    let first = once().await;
    assert!(first.len() > 12, "{first:?}");
    assert_eq!(first, once().await);
}

/// Nothing more arrives: the ticks close the sessions of a quiet lane all the same, whatever
/// their event times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_lane_still_closes_its_sessions() {
    let env = support::test_env(917);
    let mut h = Harness::builder().env(env.clone()).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let sids: Vec<String> = (0..8).map(|_| support::session_id(&env)).collect();
    for (i, sid) in sids.iter().enumerate() {
        let n = u64::try_from(i).unwrap();
        let ev = http(sid, "192.0.2.1", &decoy, -3600, n);
        h.send_event_at(&ev, "farm-1", at(0)).await.unwrap();
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(600));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    for sid in &sids {
        assert!(summaries(&h, sid).iter().all(|s| !s.closed));
    }
    env.advance(Duration::from_secs(600));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    for sid in &sids {
        closed_once(&h, sid, 1);
    }
    h.finish().await.unwrap();
}

/// Removes every `arrived_ms`, the field snapshots did not have; returns how many there were.
fn strip_arrivals(v: &mut Value) -> usize {
    match v {
        Value::Object(o) => {
            usize::from(o.remove("arrived_ms").is_some())
                + o.values_mut().map(strip_arrivals).sum::<usize>()
        }
        Value::Array(a) => a.iter_mut().map(strip_arrivals).sum(),
        _ => 0,
    }
}

/// A checkpoint written before arrival times were kept loads: its sessions and visits wait
/// from their last event time on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_without_arrival_times_loads_and_closes() {
    let env = support::test_env(918);
    let mut h = one_lane(env.clone()).await;
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    for i in 0..2u64 {
        let ev = http(&sid, "192.0.2.1", &decoy, i64::try_from(i).unwrap(), i);
        h.send_event_at(&ev, "farm-1", at(i)).await.unwrap();
    }
    h.settle().await.unwrap();
    h.checkpoint().await.unwrap();
    let state = h.state_backend().clone();
    let (e, d, p) = (
        h.event_store().clone(),
        h.derived_store().clone(),
        h.publisher().clone(),
    );
    h.kill().await;
    let mut checkpoint = state.load_latest().await.unwrap().unwrap();
    let mut stripped = 0;
    for st in &mut checkpoint.stages {
        if let Ok(mut blob) = serde_json::from_slice::<Value>(&st.data) {
            let n = strip_arrivals(&mut blob);
            if n > 0 {
                stripped += n;
                st.data = serde_json::to_vec(&blob).unwrap();
            }
        }
    }
    assert!(stripped >= 2, "session and visit: {stripped}");
    let old = MemoryStateBackend::new();
    old.commit(&checkpoint).await.unwrap();
    let h = Harness::builder()
        .env(env.clone())
        .configure(|c| c.lanes = 1)
        .state(old)
        .sinks(e, d, p)
        .start()
        .await
        .unwrap();
    env.advance(Duration::from_secs(600));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    assert!(summaries(&h, &sid).iter().all(|s| !s.closed));
    env.advance(Duration::from_secs(1200));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    closed_once(&h, &sid, 2);
    h.finish().await.unwrap();
}

/// A run stores a session's later events first (its earlier one was deferred or delivered
/// again behind them) and crashes before a checkpoint; the next run gets them in order. A store
/// that keeps the highest version must end with the complete, closed summary and visit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_crashed_run_stored_gives_way_to_the_replay() {
    let env = support::test_env(919);
    let decoy = support::decoy_id(&env);
    let [sid, other] = [(); 2].map(|()| support::session_id(&env));
    let ev = |i: u64| {
        let sid = if i == 5 { &other } else { &sid };
        http(sid, "192.0.2.1", &decoy, i64::try_from(i).unwrap() * 10, i)
    };
    let mut h = one_lane(env.clone()).await;
    for i in [3, 4] {
        h.send_event_at(&ev(i), "farm-1", at(i * 10)).await.unwrap();
    }
    h.settle().await.unwrap();
    let crashed = (summaries(&h, &sid).pop().unwrap(), visits(&h).remove(0));
    assert_eq!(crashed.0.counts.events, 2);
    h.kill().await;
    let mut h = one_lane(env.clone()).await;
    for i in 1..=5 {
        h.send_event_at(&ev(i), "farm-1", at(i * 10)).await.unwrap();
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(4000));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    let replay = closed_once(&h, &sid, 4);
    assert!(
        replay.version >= crashed.0.version,
        "{replay:?} {crashed:?}"
    );
    let visit = visits(&h).remove(0);
    assert!(visit.closed && visit.sessions.len() == 2, "{visit:?}");
    assert!(visit.version >= crashed.1.version, "{visit:?} {crashed:?}");
    h.finish().await.unwrap();
}

/// A source that does not answer while `hold` is set.
struct Held {
    inner: BusSource,
    hold: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl MessageSource for Held {
    fn describe(&self) -> String {
        "held".into()
    }

    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError> {
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        self.inner.fetch(max, wait).await
    }
}

/// A paused process (here: a source that does not answer while the clock moves on) still
/// holds the "nothing more" of before the pause. A tick must not take it for the present: the
/// session's next event reached the bus in the meantime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_answer_from_before_a_pause_is_not_believed() {
    let env = support::test_env(921);
    let bus = Arc::new(MemoryBus::new(env.clone(), Telemetry::default()));
    let stream = |name: &str, subject: &str| StreamSpec {
        name: name.into(),
        subjects: vec![subject.into()],
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    };
    bus.provision(&Topology {
        streams: vec![
            stream("QUARANTINE", "rsh.dlq.>"),
            stream("EVENTS", "rsh.farm.>"),
        ],
        consumers: vec![ConsumerSpec {
            stream: "EVENTS".into(),
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 100_000_000,
            max_deliveries: 10,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 1000,
        }],
        ..Default::default()
    })
    .await
    .unwrap();
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let publish = async |secs: i64, n: u64| {
        let ev = http(&sid, "192.0.2.1", &decoy, secs, n);
        let m = OutboundMessage::new("rsh.farm.1", serde_json::to_vec(&ev).unwrap())
            .producer_id("farm-1")
            .schema_version("1")
            .idempotency_key(format!("m{n}"));
        bus.publish(m).await.unwrap();
    };
    publish(0, 1).await;
    let hold = Arc::new(AtomicBool::new(false));
    let consumer: Arc<dyn Consumer> = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
    let derived = MemoryDerivedStore::new(100_000);
    let p = PipelineBuilder::new(env.clone())
        .config(PipelineConfig {
            lanes: 1,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 1_000_000,
            fetch_wait_ms: 5,
            ..PipelineConfig::default()
        })
        .state(Arc::new(MemoryStateBackend::new()))
        .sinks(Sinks {
            events: Some(Arc::new(MemoryEventStore::new(100_000))),
            derived: Some(Arc::new(derived.clone())),
            publisher: Some(Arc::new(MemoryPublisher::new(100_000))),
        })
        .start(Box::new(Held {
            inner: BusSource::new(vec![consumer]),
            hold: hold.clone(),
        }))
        .await
        .unwrap();
    let caught_up = async |received: u64| {
        for _ in 0..1000 {
            let s = p.status();
            if s.received >= received && s.source_idle {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{:?}", p.status());
    };
    let closed = || {
        derived.records().into_iter().filter_map(|(_, d)| match d {
            DerivedRecord::Session(s) if s.summary.closed => Some(s.summary),
            _ => None,
        })
    };
    caught_up(1).await;
    // The pause: the fetch in flight was asked for before it.
    hold.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(50)).await;
    env.advance(Duration::from_secs(10));
    publish(10, 2).await;
    env.advance(Duration::from_secs(4000));
    assert!(!p.status().source_idle, "an old answer is not believed");
    p.tick().await.unwrap();
    p.checkpoint().await.unwrap();
    assert_eq!(closed().count(), 0);
    hold.store(false, Ordering::SeqCst);
    caught_up(2).await;
    p.tick().await.unwrap();
    p.checkpoint().await.unwrap();
    let all: Vec<SessionSummary> = closed().collect();
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!((all[0].counts.events, all[0].counts.late_events), (2, 0));
    p.drain(Duration::from_secs(20)).await.unwrap();
}
