//! The rsh-store sinks: the whole pipeline over rsh-store's in-memory doubles, restarts,
//! store outages, the typed rows, and hostile records through the storage mapping.

use crate::support;
use crate::support::docker;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rsh_base::{BoxFuture, Env, SystemEnv, TestEnv};
use rsh_core::ids::Id;
use rsh_core::{Event, Severity, Timestamp};
use rsh_store::StoreError;
use rsh_store::events::{
    AggregateQuery, AggregateResult, DeleteRequest, DimFilter, EventBatch, EventStream,
    ExportQuery, Filter, InsertReport, Order, Rollup, RollupQuery, RollupRow, SearchPage,
    SearchQuery, TailPage, TailQuery, TimeRange,
};
use rsh_store::health::HealthReport;
use rsh_store::state::model::{
    Actor, ActorLink, Alert, AlertStatus, Campaign, CampaignStatus, Feed, Honeytoken, Indicator,
    ObjectRecord, TokenState, TokenTrip,
};
use rsh_store::state::{AlertDetails, RecordingRow, RecordingStatus, StateStoreExt};
use rsh_workers::alias::{ALIAS_RECORD_KIND, AliasKind, resolve_alias};
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::records::{
    AlertAction, AlertRecord, AlertState, Derived, DerivedRecord, FindingRecord, FindingSubject,
    IndicatorRecord, PlacementInfo, TokenTripRecord, TripObservation,
};
use rsh_workers::sinks::store::{DocKind, StoreBackends, StoreSinkSettings, StoreSinks};
use rsh_workers::sinks::{DerivedStore, StoredEvent};
use serde_json::{Value, json};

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

fn env(seed: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(TEST_START_UNIX_SECS, seed))
}

/// Every event the store holds (a window of a month around the test clock).
async fn stored(events: &dyn rsh_store::events::EventStore) -> Vec<Event> {
    let start = i64::try_from(TEST_START_UNIX_SECS).unwrap();
    let mut q = SearchQuery {
        range: TimeRange::new(
            Timestamp::from_unix_seconds(start - 30 * 86_400).unwrap(),
            Timestamp::from_unix_seconds(start + 30 * 86_400).unwrap(),
        ),
        filter: Filter::All,
        columns: None,
        order: Order::OldestFirst,
        limit: 1_000,
        after: None,
    };
    let mut out = Vec::new();
    loop {
        let page = events.search(&q).await.unwrap();
        for r in &page.rows {
            out.push(r.event().unwrap());
        }
        match page.next {
            Some(c) => q.after = Some(c),
            None => return out,
        }
    }
}

/// Everything the derived sink wrote, as one JSON text (for secret scans).
async fn everything(s: &StoreSinks) -> String {
    let mut all = Vec::new();
    for k in DocKind::ALL {
        for d in s.docs.list(*k, 100_000).await.unwrap() {
            all.push(serde_json::to_value(&d).unwrap());
        }
    }
    let st = s.reader.state();
    let rows = json!({
        "alerts": st.list_all::<Alert>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
        "actors": st.list_all::<Actor>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
        "links": st.list_all::<ActorLink>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
        "indicators": st.list_all::<Indicator>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
        "objects": st.list_all::<ObjectRecord>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
        "trips": st.list_all::<TokenTrip>(vec![], 10_000).await.unwrap().iter().map(|v| format!("{:?}", v.record)).collect::<Vec<_>>(),
    });
    all.push(rows);
    serde_json::to_string(&all).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn samples_go_through_the_store_doubles_once() {
    let env = env(11);
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let mut h = Harness::builder()
        .env(env.clone())
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    let samples = support::samples();
    for ev in &samples {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    // Duplicates (the same bytes published twice).
    for ev in samples.iter().take(5) {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(4 * 3600));
    h.tick().await.unwrap();
    h.settle().await.unwrap();
    assert!(
        h.stored_events().is_empty(),
        "the in-memory sinks are not used"
    );
    h.finish().await.unwrap();

    let events = stored(backends.events.as_ref()).await;
    assert_eq!(events.len(), samples.len(), "every event once");
    // The roll-ups count each once too: what the crashed run wrote was not written again.
    let start = i64::try_from(TEST_START_UNIX_SECS).unwrap();
    let rows = backends
        .events
        .rollup(&RollupQuery {
            rollup: Rollup::EventsHourly,
            range: TimeRange::new(
                Timestamp::from_unix_seconds(start - 30 * 86_400).unwrap(),
                Timestamp::from_unix_seconds(start + 30 * 86_400).unwrap(),
            ),
            filters: Vec::new(),
            group_by: Vec::new(),
            order_by: None,
            limit: 10,
        })
        .await
        .unwrap();
    let counted: u64 = rows.iter().map(|r| r.count("events")).sum();
    assert_eq!(counted, u64::try_from(samples.len()).unwrap(), "{rows:?}");
    let v = support::schema();
    for ev in &events {
        let errs = support::schema_errors(&v, ev);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(!ev.has_clear_secret());
        assert!(ev.event.id.is_some());
    }
    let sessions = sinks
        .reader
        .records(DocKind::Session, 10_000)
        .await
        .unwrap();
    assert!(!sessions.is_empty());
    for (_, r) in &sessions {
        let DerivedRecord::Session(s) = r else {
            panic!("{r:?}")
        };
        assert!(s.summary.closed, "{}", s.summary.session_id);
    }
    let text = everything(&sinks).await;
    assert!(!support::contains(
        text.as_bytes(),
        support::SAMPLE_PASSWORD.as_bytes()
    ));
    let ev_text = serde_json::to_string(&events).unwrap();
    assert!(!support::contains(
        ev_text.as_bytes(),
        support::SAMPLE_PASSWORD.as_bytes()
    ));
    eprintln!(
        "events={} sessions={} docs_written={}",
        events.len(),
        sessions.len(),
        sinks.derived.stats().docs_written.load(Ordering::Relaxed)
    );
}

/// The last event of a session, or of an aggregate of datagrams, writes the row that lets
/// retention know which recording is whose; a redelivery writes no second one.
#[tokio::test]
async fn the_last_event_of_a_session_registers_its_recording_once() {
    let env = env(23);
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let events = sinks.sinks().events.unwrap();
    let decoy = support::decoy_id(&env);
    let (one, many) = (support::session_id(&env), support::session_id(&env));
    let digest = "AB".repeat(32);
    let last = |sid: &str, n: u64, manifest: Option<&str>, action: &str| {
        let base = support::sample(rsh_core::Dataset::Connection);
        let mut ev = support::readdress(base, sid, "198.51.100.9", &decoy, 5, n);
        ev.event.action = Some(action.to_owned());
        ev.rshoney.capture = manifest.map(|m| {
            let mut capture = rsh_core::event::rshoney::Capture::default();
            capture
                .extra
                .insert("manifest_sha256".into(), Value::String(m.to_owned()));
            capture
        });
        StoredEvent {
            replayed: false,
            key: format!("evt:{n}"),
            event: ev,
        }
    };
    let mut batch = [
        last(&one, 1, None, "connection-open"),
        last(&one, 2, Some(&digest), "connection-close"),
        last(&many, 3, Some(&digest), "datagram-summary"),
        last(&many, 4, Some("not a digest"), "datagram-summary"),
    ];
    // Only the second session's node says that it marks the bytes it offers again.
    if let Some(capture) = batch[2].event.rshoney.capture.as_mut() {
        capture
            .extra
            .insert("marks_reoffers".into(), Value::Bool(true));
    }
    for _ in 0..2 {
        events.write(&batch).await.unwrap();
        events.flush().await.unwrap();
    }
    let mut rows: Vec<RecordingRow> = backends
        .state
        .list_all::<RecordingRow>(vec![], 100)
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.record)
        .collect();
    rows.sort_by_key(|r| r.aggregate);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].session_id, one);
    assert_eq!(rows[1].session_id, many);
    assert!(!rows[0].aggregate && rows[1].aggregate);
    assert!(!rows[0].marks_reoffers && rows[1].marks_reoffers);
    for r in &rows {
        assert_eq!(r.manifest_sha256, digest.to_lowercase());
        assert_eq!(r.status, RecordingStatus::Registered);
        assert_eq!(r.last_event, support::at(5));
        assert_eq!(r.source_ip.unwrap().to_string(), "198.51.100.9/32");
    }
}

/// Throughput of the whole chain (admission, every stage, the commit task, the rsh-store sinks
/// over the in-memory doubles, checkpoints) on a mixed stream. Run alone for a meaningful
/// figure: `cargo test --test it store_sinks::throughput -- --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn throughput_through_the_store_doubles() {
    const N: usize = 5000;
    let env = env(19);
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let mut h = Harness::builder()
        .env(env.clone())
        .custom_sinks(sinks.sinks())
        .channel_capacity(4096)
        // Room for the whole burst (the harness's channel does not redeliver deferrals).
        .configure(|c| {
            c.in_flight_max = N;
            c.admission.max_queued = N;
            c.admission.per_producer_queue = N;
        })
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sessions: Vec<String> = (0..50).map(|_| support::session_id(&env)).collect();
    let datasets = [
        rsh_core::Dataset::Http,
        rsh_core::Dataset::Credential,
        rsh_core::Dataset::Connection,
        rsh_core::Dataset::Command,
    ];
    let events: Vec<Vec<u8>> = (0..N)
        .map(|i| {
            let base = support::sample(datasets[i % datasets.len()]);
            let ip = format!("198.51.100.{}", i % 50);
            let ev = support::readdress(
                base,
                &sessions[i % 50],
                &ip,
                &decoy,
                (i / 10) as i64,
                i as u64,
            );
            serde_json::to_vec(&ev).unwrap()
        })
        .collect();
    let started = std::time::Instant::now();
    for (i, e) in events.into_iter().enumerate() {
        h.send_raw(e, &format!("farm-{}", i % 3)).await.unwrap();
    }
    h.settle().await.unwrap();
    let secs = started.elapsed().as_secs_f64();
    h.finish().await.unwrap();
    let stored = stored(backends.events.as_ref()).await.len();
    assert_eq!(stored, N);
    let rate = N as f64 / secs;
    eprintln!(
        "store doubles: {rate:.0} events/s ({N} events in {secs:.2} s; {} documents, {} rows)",
        sinks.derived.stats().docs_written.load(Ordering::Relaxed),
        sinks.derived.stats().rows_written.load(Ordering::Relaxed)
    );
    // Generous floor: debug build, other tests running in parallel.
    assert!(rate > 100.0, "{rate:.0} events/s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_rewrites_nothing_twice() {
    let env = env(12);
    let backends = StoreBackends::memory(env.clone());
    let state = rsh_workers::state::MemoryStateBackend::new();
    let samples = support::samples();

    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let mut h = Harness::builder()
        .env(env.clone())
        .state(state.clone())
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    for ev in samples.iter().take(samples.len() / 2) {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    // More, then a crash before they are settled.
    for ev in samples.iter().skip(samples.len() / 2) {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.kill().await;

    // Restart over the same stores; the bus redelivers everything unacknowledged (here:
    // everything, the second time).
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let mut h = Harness::builder()
        .env(env.clone())
        .state(state)
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    for ev in &samples {
        h.send_event(ev, "farm-1").await.unwrap();
    }
    h.settle().await.unwrap();
    env.advance(Duration::from_secs(4 * 3600));
    h.tick().await.unwrap();
    h.settle().await.unwrap();
    h.finish().await.unwrap();

    let events = stored(backends.events.as_ref()).await;
    assert_eq!(events.len(), samples.len(), "every event once");
    let mut ids: Vec<_> = events.iter().map(|e| e.event.id.clone()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), samples.len());
    // One document per session, at its latest version, closed.
    for (_, r) in sinks
        .reader
        .records(DocKind::Session, 10_000)
        .await
        .unwrap()
    {
        let DerivedRecord::Session(s) = r else {
            panic!()
        };
        assert!(s.summary.closed);
    }
}

/// An event store that fails while `down` is set.
struct Flaky {
    inner: Arc<dyn rsh_store::events::EventStore>,
    down: Arc<AtomicBool>,
}

impl rsh_store::events::EventStore for Flaky {
    fn insert<'a>(
        &'a self,
        batch: &'a EventBatch,
    ) -> BoxFuture<'a, Result<InsertReport, StoreError>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::Unavailable("down".into())) });
        }
        self.inner.insert(batch)
    }
    fn search<'a>(&'a self, q: &'a SearchQuery) -> BoxFuture<'a, Result<SearchPage, StoreError>> {
        self.inner.search(q)
    }
    fn aggregate<'a>(
        &'a self,
        q: &'a AggregateQuery,
    ) -> BoxFuture<'a, Result<AggregateResult, StoreError>> {
        self.inner.aggregate(q)
    }
    fn export<'a>(
        &'a self,
        q: &'a ExportQuery,
    ) -> BoxFuture<'a, Result<EventStream<'a>, StoreError>> {
        self.inner.export(q)
    }
    fn tail<'a>(&'a self, q: &'a TailQuery) -> BoxFuture<'a, Result<TailPage, StoreError>> {
        self.inner.tail(q)
    }
    fn rollup<'a>(
        &'a self,
        q: &'a RollupQuery,
    ) -> BoxFuture<'a, Result<Vec<RollupRow>, StoreError>> {
        self.inner.rollup(q)
    }
    fn delete<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, Result<u64, StoreError>> {
        self.inner.delete(req)
    }
    fn rebuild_rollups<'a>(
        &'a self,
        range: &'a TimeRange,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.rebuild_rollups(range)
    }
    fn delete_rollup_rows<'a>(
        &'a self,
        rollup: Rollup,
        before: Option<Timestamp>,
        filter: Option<&'a DimFilter>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete_rollup_rows(rollup, before, filter)
    }
    fn health(&self) -> BoxFuture<'_, HealthReport> {
        self.inner.health()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_store_outage_stops_the_pipeline_and_loses_nothing() {
    let env = env(13);
    let mut backends = StoreBackends::memory(env.clone());
    let down = Arc::new(AtomicBool::new(true));
    let real = backends.events.clone();
    backends.events = Arc::new(Flaky {
        inner: real.clone(),
        down: down.clone(),
    });
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let in_flight_max = 64;
    let h = Harness::builder()
        .env(env.clone())
        .configure(|c| {
            c.in_flight_max = in_flight_max;
            c.admission.max_queued = 32;
            c.admission.per_producer_queue = 32;
        })
        .custom_sinks(sinks.sinks())
        .start()
        .await
        .unwrap();
    let samples = support::samples();
    let sender = h.sender().unwrap();
    // A flood larger than the in-flight cap, sent from another task (the channel blocks when
    // the pipeline stops reading).
    let flood: Vec<Event> = (0..400u64)
        .map(|n| {
            let mut e = samples[usize::try_from(n).unwrap() % samples.len()].clone();
            e.event.id = Some(format!("flood-{n:05}"));
            e
        })
        .collect();
    let feeder = tokio::spawn({
        let sender = sender.clone();
        let flood = flood.clone();
        async move {
            for e in &flood {
                let bytes = serde_json::to_vec(e).unwrap();
                sender.send(bytes, "farm-1").await.unwrap();
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let m = h.metrics().unwrap().status();
    assert_eq!(
        m.committed, 0,
        "nothing acknowledged while the store is down"
    );
    // Held by the pipeline: the in-flight cap plus the admission queue, whatever the flood.
    assert!(
        m.in_flight <= i64::try_from(in_flight_max + 32).unwrap(),
        "in flight {} over the caps",
        m.in_flight
    );
    assert!(m.received < 400, "the pipeline stopped reading");
    assert!(h.settlements().unwrap().is_empty());
    assert!(stored(real.as_ref()).await.is_empty());
    // The store comes back.
    down.store(false, Ordering::SeqCst);
    feeder.await.unwrap();
    // `send` above bypassed the harness counter: settle on the pipeline's own count.
    h.running()
        .unwrap()
        .settle_all(400, Duration::from_secs(60))
        .await
        .unwrap();
    let log = h.finish().await.unwrap();
    assert_eq!(log.len(), 400);
    let events = stored(real.as_ref()).await;
    assert_eq!(events.len(), 400, "every event once");
    assert!(sinks.events.stats().resubmitted.load(Ordering::Relaxed) > 0);
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(i64::try_from(TEST_START_UNIX_SECS).unwrap() + secs).unwrap()
}

fn alert(action: AlertAction, count: u64, last: i64) -> AlertRecord {
    let mut a = AlertRecord::new("honeytoken-used", Severity::High, "Honeytoken used", "dk");
    a.alert_id = Some("alr_TESTALERT".into());
    a.action = action;
    a.status = if action == AlertAction::Closed {
        AlertState::Closed
    } else {
        AlertState::Open
    };
    a.count = count;
    a.first_seen = Some(ts(0));
    a.last_seen = Some(ts(last));
    a.sources = vec!["203.0.113.9".into()];
    a.sessions = vec!["ses_x".into()];
    a
}

fn direct(env: &Arc<TestEnv>) -> (StoreBackends, StoreSinks) {
    let backends = StoreBackends::memory(env.clone());
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    (backends, sinks)
}

#[tokio::test]
async fn an_alert_is_one_row_that_follows_the_engine() {
    let env = env(14);
    let (backends, sinks) = direct(&env);
    let recs = [
        Derived::published(
            "a/1",
            DerivedRecord::Alert(alert(AlertAction::Opened, 1, 0)),
        ),
        Derived::published(
            "a/2",
            DerivedRecord::Alert(alert(AlertAction::Renotified, 5, 60)),
        ),
    ];
    sinks.derived.write(&recs).await.unwrap();
    let rows = backends.state.list_all::<Alert>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.occurrences, 5);
    assert_eq!(rows[0].record.status, AlertStatus::Open);
    assert_eq!(rows[0].record.source_ip, "203.0.113.9/32".parse().ok());
    let rev = rows[0].meta.revision;
    // An analyst acknowledges it; a replay and an older record change nothing.
    let mut acked = rows[0].record.clone();
    acked.status = AlertStatus::Acknowledged;
    backends
        .state
        .update("usr:analyst", &acked, rev)
        .await
        .unwrap();
    sinks.derived.write(&recs).await.unwrap();
    let rows = backends.state.list_all::<Alert>(vec![], 10).await.unwrap();
    assert_eq!(rows[0].meta.revision, rev + 1);
    assert_eq!(rows[0].record.status, AlertStatus::Acknowledged);
    // Closed by the engine.
    let close = [Derived::published(
        "a/3",
        DerivedRecord::Alert(alert(AlertAction::Closed, 5, 900)),
    )];
    sinks.derived.write(&close).await.unwrap();
    sinks.derived.write(&close).await.unwrap();
    let rows = backends.state.list_all::<Alert>(vec![], 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.status, AlertStatus::Resolved);
    assert_eq!(rows[0].meta.revision, rev + 2);
    // Every engine record is kept once as a document.
    assert_eq!(
        sinks
            .reader
            .records(DocKind::Alert, 100)
            .await
            .unwrap()
            .len(),
        3
    );
    // A rate-cap notice has no row.
    let mut notice = AlertRecord::new("alerting", Severity::Low, "cap", "");
    notice.action = AlertAction::Notice;
    sinks
        .derived
        .write(&[Derived::stored("n/1", DerivedRecord::Alert(notice))])
        .await
        .unwrap();
    assert_eq!(
        backends
            .state
            .list_all::<Alert>(vec![], 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_replay_in_another_order_rewrites_an_alerts_texts() {
    let env = env(15);
    let (backends, sinks) = direct(&env);
    let write = async |key: &str, title: &str, count: u64, revision: Option<u64>| {
        let mut record = alert(AlertAction::Updated, count, 60);
        record.title = title.into();
        record.summary = Some(format!("{title}, {count} time(s)"));
        let mut written = Derived::published(key, DerivedRecord::Alert(record));
        written.revision = revision;
        sinks.derived.write(&[written]).await.unwrap();
        let row = backends
            .state
            .list_all::<Alert>(vec![], 10)
            .await
            .unwrap()
            .remove(0)
            .record;
        let details = backends
            .state
            .list_all::<AlertDetails>(vec![], 10)
            .await
            .unwrap()
            .remove(0)
            .record;
        assert_eq!(row.title, details.title);
        assert_eq!(row.summary, details.summary);
        (row.title, row.occurrences)
    };
    let first = write("r/1", "as the first run saw it", 3, None).await;
    assert_eq!(first, ("as the first run saw it".to_owned(), 3));
    // The same firings without a replay: the first texts stand.
    let same = write("r/2", "another text", 3, None).await;
    assert_eq!(same.0, "as the first run saw it");
    // A replay starts from the beginning: its first record says less than what is stored
    // and changes nothing, and must not use up what its later records are entitled to.
    let opened = write("r/2a", "as the replay opened it", 1, Some(2_000)).await;
    assert_eq!(opened, ("as the first run saw it".to_owned(), 3));
    // A later run that counts as many says it better.
    let replayed = write("r/3", "as the replay saw it", 3, Some(2_000)).await;
    assert_eq!(replayed, ("as the replay saw it".to_owned(), 3));
    // Neither that run's earlier records nor an older run's undo it.
    let behind = write("r/4", "part of the replay", 2, Some(2_000)).await;
    assert_eq!(behind, ("as the replay saw it".to_owned(), 3));
    let older = write("r/5", "the first run again", 3, Some(1_000)).await;
    assert_eq!(older, ("as the replay saw it".to_owned(), 3));
    // More firings still count, whichever run.
    let more = write("r/6", "one more firing", 4, None).await;
    assert_eq!(more, ("one more firing".to_owned(), 4));
}

fn cluster_finding(kind: &str, detail: serde_json::Value, at: i64) -> DerivedRecord {
    DerivedRecord::Finding(FindingRecord {
        stage: "cluster".into(),
        kind: kind.into(),
        severity: Severity::Low,
        detected_at: ts(at),
        subject: FindingSubject::default(),
        summary: String::new(),
        detail,
    })
}

fn alias_record(seq: u64, from: &str, to: Option<&str>) -> Derived {
    Derived::stored(
        format!("cluster:{seq}:alias:{from}"),
        DerivedRecord::Custom(rsh_workers::records::CustomRecord {
            kind: ALIAS_RECORD_KIND.into(),
            body: json!({"kind": "actor", "from": from, "to": to, "at": seq, "seq": seq}),
        }),
    )
}

fn joined(seq: u64, actor: &str, source: &str) -> Derived {
    Derived::stored(
        format!("cluster:{seq}:source_joined"),
        cluster_finding(
            "source_joined",
            json!({"seq": seq, "type": "source_joined", "actor": actor, "source": source,
                   "previous": null, "cause": {"by": "evidence"}}),
            i64::try_from(seq).unwrap() * 60,
        ),
    )
}

#[tokio::test]
async fn a_late_record_of_an_absorbed_actor_is_written_under_the_one_that_took_it_in() {
    let env = env(19);
    let (backends, sinks) = direct(&env);
    let merged = Derived::stored(
        "cluster:3:actors_merged",
        cluster_finding(
            "actors_merged",
            json!({"seq": 3, "type": "actors_merged", "survivor": "act_000001",
                   "absorbed": ["act_000002"], "size": 2, "cause": {"by": "settle"}}),
            180,
        ),
    );
    sinks
        .derived
        .write(&[
            joined(1, "act_000001", "source:203.0.113.5"),
            joined(2, "act_000002", "source:198.51.100.4"),
        ])
        .await
        .unwrap();
    sinks
        .derived
        .write(&[alias_record(3, "act_000002", Some("act_000001")), merged])
        .await
        .unwrap();
    let held = async || {
        resolve_alias(backends.docs.as_ref(), AliasKind::Actor, "act_000002")
            .await
            .unwrap()
    };
    assert_eq!(held().await, "act_000001");
    let actor = async |label: &str| {
        backends
            .state
            .list_all::<Actor>(vec![], 10)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.record)
            .find(|a| a.label == label)
            .unwrap()
    };
    let tag = "merged_into:act_000001".to_owned();
    assert!(actor("act_000002").await.tags.contains(&tag));
    // A membership that arrives late under the old identifier joins the survivor.
    sinks
        .derived
        .write(&[joined(4, "act_000002", "source:192.0.2.77")])
        .await
        .unwrap();
    let survivor = actor("act_000001").await.id;
    let links = backends
        .state
        .list_all::<ActorLink>(vec![], 20)
        .await
        .unwrap();
    let late = links
        .iter()
        .find(|l| l.record.target == "192.0.2.77")
        .unwrap();
    assert_eq!(late.record.actor_id, survivor);
    // Its own again (the merge was undone): the tag and the merge link go, and records
    // naming it are its own.
    sinks
        .derived
        .write(&[alias_record(5, "act_000002", None)])
        .await
        .unwrap();
    assert_eq!(held().await, "act_000002");
    let two = actor("act_000002").await;
    assert!(!two.tags.iter().any(|t| t.starts_with("merged_into:")));
    let links = backends
        .state
        .list_all::<ActorLink>(vec![], 20)
        .await
        .unwrap();
    assert!(!links.iter().any(|l| l.record.relation == "merged_into"));
    // The older merge written again (a replay) does not bring the alias back.
    sinks
        .derived
        .write(&[alias_record(3, "act_000002", Some("act_000001"))])
        .await
        .unwrap();
    assert_eq!(held().await, "act_000002");
}

#[tokio::test]
async fn cluster_changes_become_actors_campaigns_and_links() {
    let env = env(15);
    let (backends, sinks) = direct(&env);
    let recs = vec![
        Derived::stored(
            "cluster:1:actor_created",
            cluster_finding(
                "actor_created",
                json!({"seq": 1, "at": 0, "type": "actor_created", "actor": "act_000001",
                       "sources": ["source:203.0.113.5"], "split_from": null, "cause": {"by": "evidence"}}),
                0,
            ),
        ),
        Derived::stored(
            "cluster:2:source_joined",
            cluster_finding(
                "source_joined",
                json!({"seq": 2, "type": "source_joined", "actor": "act_000001",
                       "source": "source:198.51.100.4", "previous": null, "cause": {"by": "evidence"}}),
                60,
            ),
        ),
        Derived::stored(
            "cluster:3:campaign_started",
            cluster_finding(
                "campaign_started",
                json!({"seq": 3, "type": "campaign_started", "campaign": "cmp_000001",
                       "themes": [{"type": "vuln", "value": "CVE-2024-3400"}],
                       "actors": ["act_000001", "act_000002"], "started": (TEST_START_UNIX_SECS * 1000)}),
                120,
            ),
        ),
        Derived::stored(
            "cluster:4:actors_merged",
            cluster_finding(
                "actors_merged",
                json!({"seq": 4, "type": "actors_merged", "survivor": "act_000001",
                       "absorbed": ["act_000002"], "size": 3, "cause": {"by": "settle"}}),
                180,
            ),
        ),
        Derived::stored(
            "cluster:5:campaign_ended",
            cluster_finding(
                "campaign_ended",
                json!({"seq": 5, "type": "campaign_ended", "campaign": "cmp_000001",
                       "last_seen": (TEST_START_UNIX_SECS * 1000 + 240_000)}),
                900,
            ),
        ),
    ];
    sinks.derived.write(&recs).await.unwrap();
    let before = (
        backends.state.list_all::<Actor>(vec![], 10).await.unwrap(),
        backends
            .state
            .list_all::<ActorLink>(vec![], 10)
            .await
            .unwrap(),
        backends
            .state
            .list_all::<Campaign>(vec![], 10)
            .await
            .unwrap(),
    );
    // A replay (redelivery) changes nothing.
    sinks.derived.write(&recs).await.unwrap();
    let actors = backends.state.list_all::<Actor>(vec![], 10).await.unwrap();
    let links = backends
        .state
        .list_all::<ActorLink>(vec![], 10)
        .await
        .unwrap();
    let campaigns = backends
        .state
        .list_all::<Campaign>(vec![], 10)
        .await
        .unwrap();
    assert_eq!(
        (&actors, &links, &campaigns),
        (&before.0, &before.1, &before.2)
    );

    assert_eq!(actors.len(), 2);
    let one = actors
        .iter()
        .find(|a| a.record.label == "act_000001")
        .unwrap();
    assert_eq!(one.record.last_seen, ts(180));
    let two = actors
        .iter()
        .find(|a| a.record.label == "act_000002")
        .unwrap();
    assert!(
        two.record
            .tags
            .contains(&"merged_into:act_000001".to_owned())
    );
    let targets: Vec<_> = links
        .iter()
        .filter(|l| l.record.actor_id == one.record.id)
        .map(|l| {
            (
                l.record.target_kind.as_str(),
                l.record.target.as_str(),
                l.record.relation.as_str(),
            )
        })
        .collect();
    assert!(targets.contains(&("source", "203.0.113.5", "member")));
    assert!(targets.contains(&("source", "198.51.100.4", "member")));
    assert!(targets.contains(&("campaign", "cmp_000001", "participant")));
    assert!(links.iter().any(|l| l.record.actor_id == two.record.id
        && l.record.relation == "merged_into"
        && l.record.target == "act_000001"));
    assert_eq!(campaigns.len(), 1);
    assert_eq!(campaigns[0].record.status, CampaignStatus::Dormant);
    assert!(
        campaigns[0]
            .record
            .tags
            .contains(&"vuln:CVE-2024-3400".to_owned())
    );
    // The alert of a clustered actor points at the actor row.
    let mut a = alert(AlertAction::Opened, 1, 0);
    a.actors = vec!["act_000001".into()];
    sinks
        .derived
        .write(&[Derived::stored("a/1", DerivedRecord::Alert(a))])
        .await
        .unwrap();
    let rows = backends.state.list_all::<Alert>(vec![], 10).await.unwrap();
    assert_eq!(rows[0].record.actor_id, Some(one.record.id));
}

/// A merged campaign's members are its survivor's from then on: none stays with the campaign
/// that was taken in, whose row keeps what it said; taking it out again gives them back.
#[tokio::test]
async fn a_campaign_merge_leaves_nobody_in_the_absorbed_campaign() {
    let env = env(23);
    let (backends, sinks) = direct(&env);
    let ms = TEST_START_UNIX_SECS * 1000;
    let started = |seq: u64, name: &str, actor: &str, vuln: &str, after: i64| {
        Derived::stored(
            format!("cluster:{seq}:campaign_started"),
            cluster_finding(
                "campaign_started",
                json!({"seq": seq, "type": "campaign_started", "campaign": name,
                       "themes": [{"type": "vuln", "value": vuln}],
                       "actors": [actor], "started": ms}),
                after,
            ),
        )
    };
    let state = |name: &str, vuln: &str, members: Value| {
        json!({"campaign": name, "ongoing": true, "started": ms, "last_seen": ms + 60_000,
               "themes": [{"type": "vuln", "value": vuln}], "members": members,
               "complete": true})
    };
    let member = |actor: &str| json!({"actor": actor, "role": "participant"});
    let merged = Derived::stored(
        "cluster:3:campaign_ended",
        cluster_finding(
            "campaign_ended",
            json!({"seq": 3, "type": "campaign_ended", "campaign": "cmp_000002",
            "last_seen": ms + 60_000,
            "campaigns": [
                {"campaign": "cmp_000002", "merged_into": "cmp_000001"},
                state("cmp_000001", "CVE-2026-0001",
                      json!([member("act_000001"), member("act_000002")])),
            ]}),
            120,
        ),
    );
    let before = [
        started(1, "cmp_000001", "act_000001", "CVE-2026-0001", 0),
        started(2, "cmp_000002", "act_000002", "CVE-2026-0002", 30),
    ];
    sinks.derived.write(&before).await.unwrap();
    sinks
        .derived
        .write(std::slice::from_ref(&merged))
        .await
        .unwrap();

    let members = || async {
        let actors = backends.state.list_all::<Actor>(vec![], 10).await.unwrap();
        let mut out: Vec<(String, String)> = backends
            .state
            .list_all::<ActorLink>(vec![], 20)
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.record.target_kind == "campaign")
            .filter_map(|l| {
                let actor = actors.iter().find(|a| a.record.id == l.record.actor_id)?;
                Some((l.record.target.clone(), actor.record.label.clone()))
            })
            .collect();
        out.sort();
        out
    };
    let row = |c: &str, a: &str| (c.to_owned(), a.to_owned());
    let survivors = [
        row("cmp_000001", "act_000001"),
        row("cmp_000001", "act_000002"),
    ];
    assert_eq!(members().await, survivors);
    let campaigns = backends
        .state
        .list_all::<Campaign>(vec![], 10)
        .await
        .unwrap();
    let absorbed = campaigns
        .iter()
        .find(|c| c.record.name == "cmp_000002")
        .unwrap();
    assert_eq!(absorbed.record.status, CampaignStatus::Dormant);
    assert!(
        absorbed
            .record
            .tags
            .contains(&"vuln:CVE-2026-0002".to_owned()),
        "{:?}",
        absorbed.record.tags
    );
    // A redelivery changes nothing.
    sinks
        .derived
        .write(std::slice::from_ref(&merged))
        .await
        .unwrap();
    assert_eq!(members().await, survivors);

    let split = Derived::stored(
        "cluster:4:campaign_split",
        cluster_finding(
            "campaign_split",
            json!({"seq": 4, "type": "campaign_split", "campaign": "cmp_000001",
            "split_off": ["cmp_000002"], "cause": {"by": "undo"},
            "campaigns": [
                state("cmp_000001", "CVE-2026-0001", json!([member("act_000001")])),
                state("cmp_000002", "CVE-2026-0002", json!([member("act_000002")])),
            ]}),
            180,
        ),
    );
    sinks.derived.write(&[split]).await.unwrap();
    assert_eq!(
        members().await,
        [
            row("cmp_000001", "act_000001"),
            row("cmp_000002", "act_000002"),
        ]
    );
}

/// A split moves actors with no event of their own: the stored membership of every campaign
/// named is replaced by what the change says it holds.
#[tokio::test]
async fn a_campaign_split_moves_the_stored_membership() {
    let env = env(19);
    let (backends, sinks) = direct(&env);
    let ms = TEST_START_UNIX_SECS * 1000;
    let started = Derived::stored(
        "cluster:1:campaign_started",
        cluster_finding(
            "campaign_started",
            json!({"seq": 1, "type": "campaign_started", "campaign": "cmp_000001",
                   "themes": [{"type": "vuln", "value": "CVE-2024-3400"},
                              {"type": "payload_family", "value": "miner"}],
                   "actors": ["act_000001", "act_000002", "act_000003"], "started": ms}),
            0,
        ),
    );
    let state = |name: &str, theme: (&str, &str), members: Value, last: u64| {
        json!({"campaign": name, "ongoing": true, "started": ms, "last_seen": ms + last,
               "themes": [{"type": theme.0, "value": theme.1}], "members": members,
               "complete": true})
    };
    let split = Derived::stored(
        "cluster:2:campaign_split",
        cluster_finding(
            "campaign_split",
            json!({"seq": 2, "type": "campaign_split", "campaign": "cmp_000001",
            "split_off": ["cmp_000002"], "cause": {"by": "settle"},
            "campaigns": [
                state("cmp_000001", ("vuln", "CVE-2024-3400"),
                      json!([{"actor": "act_000001", "role": "exploiter"}]), 60_000),
                state("cmp_000002", ("payload_family", "miner"),
                      json!([{"actor": "act_000002", "role": "participant"},
                             {"actor": "act_000003", "role": "scanner"}]), 30_000),
            ]}),
            120,
        ),
    );
    sinks.derived.write(&[started]).await.unwrap();
    sinks
        .derived
        .write(std::slice::from_ref(&split))
        .await
        .unwrap();

    let read = || async {
        let actors = backends.state.list_all::<Actor>(vec![], 10).await.unwrap();
        let mut members: Vec<(String, String, String)> = backends
            .state
            .list_all::<ActorLink>(vec![], 20)
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.record.target_kind == "campaign")
            .filter_map(|l| {
                let actor = actors.iter().find(|a| a.record.id == l.record.actor_id)?;
                Some((
                    l.record.target.clone(),
                    actor.record.label.clone(),
                    l.record.relation.clone(),
                ))
            })
            .collect();
        members.sort();
        let campaigns = backends
            .state
            .list_all::<Campaign>(vec![], 10)
            .await
            .unwrap();
        (members, campaigns, actors)
    };
    let (members, campaigns, actors) = read().await;
    let row = |c: &str, a: &str, r: &str| (c.to_owned(), a.to_owned(), r.to_owned());
    assert_eq!(
        members,
        [
            row("cmp_000001", "act_000001", "exploiter"),
            row("cmp_000002", "act_000002", "participant"),
            row("cmp_000002", "act_000003", "scanner"),
        ]
    );
    let of = |name: &str| {
        campaigns
            .iter()
            .find(|c| c.record.name == name)
            .expect("stored")
    };
    assert_eq!(of("cmp_000002").record.status, CampaignStatus::Active);
    assert!(
        of("cmp_000001")
            .record
            .tags
            .contains(&"vuln:CVE-2024-3400".to_owned())
    );
    assert!(
        !of("cmp_000001")
            .record
            .tags
            .contains(&"payload_family:miner".to_owned()),
        "the theme left with its actors"
    );
    // The split is no activity of the actors that stayed or moved.
    assert!(actors.iter().all(|a| a.record.last_seen == ts(0)));

    // A redelivery changes nothing.
    sinks
        .derived
        .write(std::slice::from_ref(&split))
        .await
        .unwrap();
    let again = read().await;
    assert_eq!((&again.0, &again.1), (&members, &campaigns));
}

#[tokio::test]
async fn indicators_trips_and_samples_have_rows() {
    let env = env(16);
    let (backends, sinks) = direct(&env);
    // A planted honeytoken known to the state store.
    let token_id: Id<rsh_core::ids::kind::Honeytoken> = Id::generate(env.as_ref());
    backends
        .state
        .create(
            "usr:deception",
            &Honeytoken {
                id: token_id,
                kind: "aws_key".into(),
                label: "bait".into(),
                decoy_id: None,
                placement: None,
                fingerprint: "fp-1".into(),
                state: TokenState::Planted,
            },
        )
        .await
        .unwrap();
    let trip = |key: &str, id: Option<String>| {
        Derived::published(
            key,
            DerivedRecord::TokenTrip(TokenTripRecord {
                kind: "aws_key".into(),
                class: "api_key".into(),
                role: "credential".into(),
                placement: 3,
                planted: Some(PlacementInfo {
                    honeytoken_id: id,
                    ..PlacementInfo::default()
                }),
                observed: TripObservation {
                    decoy_id: None,
                    session_id: Some("ses_1".into()),
                    source_ip: Some("192.0.2.77".into()),
                    event_key: "evt:1:ab".into(),
                    field: "credential.password".into(),
                    at: ts(30),
                },
                offset: 0,
                length: 20,
                transformations: vec![],
                context: "user=[REDACTED]".into(),
                method: "mac".into(),
                key_standing: None,
            }),
        )
    };
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let recs = vec![
        trip("t/1", Some(token_id.to_string())),
        trip("t/2", Some("tok_not-a-token".into())),
        Derived::stored(
            "i/1",
            DerivedRecord::Indicator(IndicatorRecord {
                indicator_type: "sha256".into(),
                value: sha.into(),
                confidence: 0.6,
                expires_at: Some(ts(86_400)),
                sessions: vec!["ses_1".into()],
            }),
        ),
        Derived::stored(
            "i/2",
            DerivedRecord::Indicator(IndicatorRecord {
                indicator_type: "sha256".into(),
                value: sha.into(),
                confidence: 0.9,
                expires_at: Some(ts(3600)),
                sessions: vec![],
            }),
        ),
        Derived::stored(
            "m/1",
            DerivedRecord::Finding(FindingRecord {
                stage: "malware".into(),
                kind: "malware_analysis".into(),
                severity: Severity::High,
                detected_at: ts(40),
                subject: FindingSubject {
                    session_id: Some("ses_1".into()),
                    source_ip: Some("192.0.2.77".into()),
                    ..FindingSubject::default()
                },
                summary: "sample: malicious".into(),
                detail: json!({"sha256": sha, "verdict": "malicious", "hashes": {"size": 1234}}),
            }),
        ),
    ];
    sinks.derived.write(&recs).await.unwrap();
    sinks.derived.write(&recs).await.unwrap();

    let trips = backends
        .state
        .list_all::<TokenTrip>(vec![], 10)
        .await
        .unwrap();
    assert_eq!(trips.len(), 1, "unknown tokens are documents only");
    assert_eq!(trips[0].record.token_id, token_id);
    let tok = backends
        .state
        .get::<Honeytoken>(token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tok.record.state, TokenState::Tripped);
    assert_eq!(
        sinks
            .reader
            .records(DocKind::TokenTrip, 10)
            .await
            .unwrap()
            .len(),
        2
    );

    let feeds = backends.state.list_all::<Feed>(vec![], 10).await.unwrap();
    assert_eq!(feeds.len(), 1);
    assert!(!feeds[0].record.enabled);
    let inds = backends
        .state
        .list_all::<Indicator>(vec![], 10)
        .await
        .unwrap();
    assert_eq!(inds.len(), 1);
    assert_eq!(inds[0].record.confidence, Some(0.9));
    assert_eq!(inds[0].record.expires_at, Some(ts(86_400)));

    let objects = backends
        .state
        .list_all::<ObjectRecord>(vec![], 10)
        .await
        .unwrap();
    assert_eq!(objects.len(), 1);
    assert!(objects[0].record.flagged);
    assert_eq!(objects[0].record.size, 1234);
    assert_eq!(objects[0].record.severity, Some(Severity::High));
}

mod hostile {
    use super::*;
    use proptest::prelude::*;

    fn text() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            "[a-z_]{0,12}",
            Just("source:203.0.113.5".to_owned()),
            Just("../../etc/passwd\u{0}".to_owned()),
            Just("x".repeat(5_000)),
        ]
    }

    fn json_value() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            any::<u64>().prop_map(|n| json!(n)),
            text().prop_map(serde_json::Value::String),
        ];
        leaf.prop_recursive(3, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::Array),
                prop::collection::btree_map(
                    prop_oneof![
                        Just("type".to_owned()),
                        Just("actor".to_owned()),
                        Just("sources".to_owned()),
                        Just("campaign".to_owned()),
                        Just("campaigns".to_owned()),
                        Just("members".to_owned()),
                        Just("actors".to_owned()),
                        Just("absorbed".to_owned()),
                        Just("children".to_owned()),
                        Just("themes".to_owned()),
                        Just("sha256".to_owned()),
                        Just("hashes".to_owned()),
                        "[a-z]{1,6}"
                    ],
                    inner,
                    0..6
                )
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn record() -> impl Strategy<Value = DerivedRecord> {
        let kinds = prop_oneof![
            Just("actor_created"),
            Just("source_joined"),
            Just("actors_merged"),
            Just("actor_split"),
            Just("campaign_started"),
            Just("campaign_actor_joined"),
            Just("campaign_ended"),
            Just("campaign_split"),
            Just("malware_analysis"),
        ];
        prop_oneof![
            (text(), kinds, json_value(), any::<i32>()).prop_map(|(stage, kind, detail, at)| {
                let stage = if stage.len() % 2 == 0 {
                    "cluster".to_owned()
                } else {
                    "malware".to_owned()
                };
                DerivedRecord::Finding(FindingRecord {
                    stage,
                    kind: kind.to_owned(),
                    severity: Severity::Medium,
                    detected_at: ts(i64::from(at)),
                    subject: FindingSubject::default(),
                    summary: String::new(),
                    detail,
                })
            }),
            (text(), text(), text(), any::<u64>(), any::<i32>()).prop_map(
                |(id, title, src, count, at)| {
                    let mut a = AlertRecord::new(title.clone(), Severity::High, title, id.clone());
                    a.alert_id = Some(id);
                    a.count = count;
                    a.first_seen = Some(ts(i64::from(at)));
                    a.last_seen = Some(ts(i64::from(at) / 2));
                    a.sources = vec![src];
                    DerivedRecord::Alert(a)
                }
            ),
            (text(), text(), any::<f64>()).prop_map(|(t, v, c)| DerivedRecord::Indicator(
                IndicatorRecord {
                    indicator_type: t,
                    value: v,
                    confidence: c,
                    expires_at: None,
                    sessions: vec![],
                }
            )),
            (text(), json_value()).prop_map(|(kind, body)| DerivedRecord::Custom(
                rsh_workers::records::CustomRecord { kind, body }
            )),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]
        #[test]
        fn hostile_records_never_panic_the_storage_mapping(
            recs in prop::collection::vec((text(), record()), 1..8)
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let env = env(17);
                let (_backends, sinks) = direct(&env);
                let batch: Vec<Derived> = recs
                    .into_iter()
                    .map(|(k, r)| Derived::stored(k, r))
                    .collect();
                for d in &batch {
                    let _ = rsh_workers::sinks::store::mapping::doc_of(d);
                    for p in rsh_workers::sinks::store::mapping::projections(d) {
                        if let rsh_workers::sinks::store::mapping::Projection::ActorLink(l) = &p {
                            assert!(l.target.len() <= 1024);
                        }
                    }
                }
                // Through the real sink: may refuse (never panic), and every location is a
                // digest.
                let _ = sinks.derived.write(&batch).await;
                for d in &batch {
                    if let Some(p) = rsh_workers::sinks::store::mapping::doc_of(d) {
                        let loc = sinks.docs.location(p.kind, &p.entity);
                        assert!(loc.namespace.starts_with("rsh-workers/"));
                        assert_eq!(loc.key.len(), 64);
                    }
                }
            });
        }
    }
}

#[test]
fn settings_round_trip_and_validate() {
    let s = StoreSinkSettings::default();
    s.validate().unwrap();
    let v = serde_json::to_value(&s).unwrap();
    let back: StoreSinkSettings = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);
    let bad: Result<StoreSinkSettings, _> = serde_json::from_value(json!({"doc_shards": 0}));
    assert!(bad.unwrap().validate().is_err());
    let _ = TestEnv::default().now();
}

/// What keeps a replay's events out of the roll-ups, on a real ClickHouse: its roll-ups count
/// every row inserted, and the lookup finds those of the crashed run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_event_is_not_counted_again_on_clickhouse() {
    use rsh_store::events::EventStore as _;
    const PASSWORD: &str = "rsh-workers-replay";
    let _one = docker::stack_lock().lock().await;
    let manifest = env!("CARGO_MANIFEST_DIR");
    let test_xml = format!(
        "{manifest}/tests/fixtures/e2e/clickhouse-test-memory.xml:/etc/clickhouse-server/config.d/zz-rsh-workers-test.xml:ro"
    );
    let Some(ch) = docker::Container::start(
        "replay-ch",
        docker::CLICKHOUSE_IMAGE,
        &[
            ("CLICKHOUSE_DB", "rsh"),
            ("CLICKHOUSE_USER", "rsh"),
            ("CLICKHOUSE_PASSWORD", PASSWORD),
        ],
        &["--memory", "768m", "-v", &test_xml],
        8123,
    ) else {
        println!("SKIPPED: rsh-workers replay lookup: no Docker or no local ClickHouse image");
        return;
    };
    let env = env(61);
    let mut conn = rsh_store::StoreConfig::default();
    conn.clickhouse.url = format!("http://127.0.0.1:{}", ch.port);
    conn.clickhouse.database = "rsh".into();
    conn.clickhouse.user = "rsh".into();
    conn.clickhouse.password = rsh_store::Secret::new(PASSWORD);
    // Rows expire by event date; the test's dates are the test clock's.
    conn.retention.events_total_days = 20_000;
    conn.retention.events_hot_days = 20_000;
    conn.retention.source_rollup_days = 20_000;
    conn.retention.aggregates_days = None;
    let clickhouse = Arc::new(
        rsh_store::events::ClickHouseEventStore::new(
            conn.clickhouse.clone(),
            conn.retention.clone(),
            Arc::new(SystemEnv::default()),
        )
        .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    while clickhouse.ensure_schema().await.is_err() {
        assert!(Instant::now() < deadline, "clickhouse:\n{}", ch.logs());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let mut backends = StoreBackends::memory(env.clone());
    backends.events = clickhouse.clone();
    let sinks = StoreSinks::build(&backends, env.clone(), &settings()).unwrap();
    let events = sinks.sinks().events.unwrap();
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let batch: Vec<StoredEvent> = (0..20_u64)
        .map(|n| {
            let base = support::sample(rsh_core::Dataset::Connection);
            let secs = i64::try_from(n).unwrap();
            StoredEvent {
                replayed: false,
                key: format!("evt:replay-{n}"),
                event: support::readdress(base, &sid, "198.51.100.9", &decoy, secs, n),
            }
        })
        .collect();
    events.write(&batch[..15]).await.unwrap();
    events.flush().await.unwrap();
    let counted = async || {
        let start = i64::try_from(TEST_START_UNIX_SECS).unwrap();
        let rows = clickhouse
            .rollup(&RollupQuery {
                rollup: Rollup::EventsHourly,
                range: TimeRange::new(
                    Timestamp::from_unix_seconds(start - 86_400).unwrap(),
                    Timestamp::from_unix_seconds(start + 86_400).unwrap(),
                ),
                filters: Vec::new(),
                group_by: Vec::new(),
                order_by: None,
                limit: 10,
            })
            .await
            .unwrap();
        rows.iter().map(|r| r.count("events")).sum::<u64>()
    };
    assert_eq!(counted().await, 15);
    // The bus gives everything again, the five never written included.
    let replayed: Vec<StoredEvent> = batch
        .iter()
        .cloned()
        .map(|e| StoredEvent {
            replayed: true,
            ..e
        })
        .collect();
    events.write(&replayed).await.unwrap();
    events.flush().await.unwrap();
    assert_eq!(counted().await, 20);
    let stats = sinks.events.stats();
    assert_eq!(stats.replays_skipped.load(Ordering::Relaxed), 15);
    assert_eq!(stats.replay_lookups_failed.load(Ordering::Relaxed), 0);
}
