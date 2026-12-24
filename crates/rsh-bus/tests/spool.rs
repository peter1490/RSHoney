//! Store-and-forward spool: outage and recovery ordering, crash recovery with a torn
//! record, bounds and drop policy, deduplication on replay, back-pressure.

mod common;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rsh_base::{Env, SystemEnv, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::spool::codec::{self, SpoolRecord};
use rsh_bus::spool::{
    BatchOrder, FsyncPolicy, Journal, OverflowPolicy, SpoolConfig, SpoolingConfig,
    SpoolingPublisher, SubmitError,
};
use rsh_bus::{
    BusEvent, ConsumerSource, DropReason, OutboundMessage, Provisioner, Telemetry, Topology,
};

use common::suite::{consumer, stream};
use common::{Flaky, Mode, Recorder, wait_for};

const LONG: Duration = Duration::from_secs(10);

async fn bus(env: Arc<dyn Env>) -> MemoryBus {
    let bus = MemoryBus::new(env, Telemetry::default());
    bus.provision(&Topology {
        streams: vec![stream("EV", &["ev.>"])],
        consumers: vec![consumer("EV", "c")],
        ..Default::default()
    })
    .await
    .expect("provision");
    bus
}

fn small_spool(dir: &Path) -> SpoolConfig {
    SpoolConfig {
        dir: dir.to_owned(),
        max_bytes: 8 * 1024,
        segment_bytes: 4 * 1024,
        max_record_bytes: 1024,
        max_age_secs: 0,
        fsync: FsyncPolicy::Always,
        on_full: OverflowPolicy::DropOldest,
    }
}

fn spooling_cfg(spool: SpoolConfig) -> SpoolingConfig {
    let mut c = SpoolingConfig::new("farm-1", spool);
    c.publish_timeout_ms = 200;
    c.retry_initial_ms = 20;
    c.retry_max_ms = 100;
    c.batch_size = 8;
    c
}

fn ev(i: u32) -> OutboundMessage {
    OutboundMessage::new("ev.http", Bytes::from(i.to_be_bytes().to_vec()))
}

fn num(b: &Bytes) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[..4]);
    u32::from_be_bytes(a)
}

async fn drain(bus: &MemoryBus) -> Vec<u32> {
    let c = bus.bind_consumer("EV", "c").await.expect("bind");
    let mut out = Vec::new();
    loop {
        let got = c
            .fetch(100, Duration::from_millis(200))
            .await
            .expect("fetch");
        if got.is_empty() {
            return out;
        }
        for d in got {
            out.push(num(&d.payload));
            d.ack().await.expect("ack");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outage_and_recovery_preserve_order() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Up));
    let rec = Arc::new(Recorder::default());
    let telemetry = Telemetry::new(rec.clone());
    let mut spool = SpoolConfig::new(dir.path());
    spool.fsync = FsyncPolicy::Never;
    let p = SpoolingPublisher::start(flaky.clone(), spooling_cfg(spool), env, telemetry)
        .await
        .expect("start");

    for i in 0..20 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(wait_for(LONG, || bus.stream_len("EV") == Some(20)).await);

    flaky.set(Mode::Down);
    for i in 20..120 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(
        wait_for(LONG, || p.health().spool_records == 100).await,
        "{:?}",
        p.health()
    );
    assert_eq!(bus.stream_len("EV"), Some(20), "nothing reaches a down bus");
    let h = p.health();
    assert!(!h.connected);
    assert!(h.spool_bytes > 0);

    flaky.set(Mode::Up);
    for i in 120..130 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(
        wait_for(LONG, || bus.stream_len("EV") == Some(130)).await,
        "{:?}",
        p.health()
    );
    assert!(wait_for(LONG, || p.health().spool_records == 0).await);
    for i in 130..140 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(wait_for(LONG, || bus.stream_len("EV") == Some(140)).await);
    assert_eq!(
        drain(&bus).await,
        (0..140).collect::<Vec<_>>(),
        "order preserved"
    );

    let h = p.health();
    assert!(h.connected);
    // Messages submitted while the spool was draining were spooled behind it.
    assert!(h.replayed >= 100);
    assert_eq!(h.replayed, h.spooled);
    assert_eq!(h.dropped_oldest + h.dropped_expired + h.dropped_corrupt, 0);
    assert!(h.publish_latency.count >= 140);
    assert!(rec.count(|e| matches!(e, BusEvent::SpoolEngaged { .. })) >= 1);
    assert!(rec.count(|e| matches!(e, BusEvent::SpoolDrained)) >= 1);
    assert!(rec.count(|e| matches!(e, BusEvent::ConnectionChanged { connected: false })) >= 1);
    let snap = p.emit_health();
    assert_eq!(
        rec.count(|e| matches!(e, BusEvent::HealthReport(s) if s == &snap)),
        1
    );
    let json = serde_json::to_string(&BusEvent::HealthReport(snap)).expect("serialise");
    assert!(json.contains("\"event\":\"health_report\""));
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_bus_spools_after_timeout() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Hang));
    let p = SpoolingPublisher::start(
        flaky.clone(),
        spooling_cfg(SpoolConfig::new(dir.path())),
        env,
        Telemetry::default(),
    )
    .await
    .expect("start");
    let started = Instant::now();
    for i in 0..30 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "hot path not blocked"
    );
    assert!(
        wait_for(LONG, || p.health().spool_records == 30).await,
        "{:?}",
        p.health()
    );
    flaky.set(Mode::Up);
    assert!(wait_for(LONG, || bus.stream_len("EV") == Some(30)).await);
    assert_eq!(drain(&bus).await, (0..30).collect::<Vec<_>>());
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn record(i: u32, ms: u64) -> SpoolRecord {
    SpoolRecord {
        enqueued_unix_ms: ms,
        message: ev(i).idempotency_key(format!("k{i}")),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_recovery_with_torn_record() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let cfg = SpoolConfig::new(dir.path());
    {
        let (mut j, report) = Journal::open(cfg.clone(), env.clone()).expect("open");
        assert_eq!(report.pending_records, 0);
        for i in 0..5 {
            j.append(&record(i, now_ms())).expect("append");
        }
        j.flush().expect("flush");
    }
    // A crash in the middle of the sixth append leaves half a record behind.
    let seg = std::fs::read_dir(dir.path())
        .expect("ls")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "seg"))
        .expect("segment");
    let torn = codec::encode_record(&record(5, now_ms())).expect("encode");
    let before = std::fs::metadata(&seg).expect("meta").len();
    OpenOptions::new()
        .append(true)
        .open(&seg)
        .expect("open seg")
        .write_all(&torn[..torn.len() / 2])
        .expect("write");
    {
        let (mut j, report) = Journal::open(cfg.clone(), env.clone()).expect("reopen");
        assert_eq!(report.pending_records, 5);
        assert_eq!(report.truncated_bytes, (torn.len() / 2) as u64);
        assert_eq!(std::fs::metadata(&seg).expect("meta").len(), before);
        // Appends after recovery are readable.
        j.append(&record(6, now_ms())).expect("append");
        j.flush().expect("flush");
    }
    // A second process replays everything in order.
    let bus = bus(env.clone()).await;
    let p = SpoolingPublisher::start(
        Arc::new(bus.publisher()),
        spooling_cfg(cfg),
        env,
        Telemetry::default(),
    )
    .await
    .expect("start");
    assert!(wait_for(LONG, || bus.stream_len("EV") == Some(6)).await);
    assert_eq!(drain(&bus).await, vec![0, 1, 2, 3, 4, 6]);
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drop_oldest_when_full() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Down));
    let rec = Arc::new(Recorder::default());
    let spool = small_spool(dir.path());
    let max_bytes = spool.max_bytes;
    let p = SpoolingPublisher::start(
        flaky.clone(),
        spooling_cfg(spool),
        env,
        Telemetry::new(rec.clone()),
    )
    .await
    .expect("start");
    let n = 200u32;
    for i in 0..n {
        let m = OutboundMessage::new("ev.http", {
            let mut v = i.to_be_bytes().to_vec();
            v.resize(150, 0);
            Bytes::from(v)
        });
        p.submit(m).await.expect("submit");
    }
    assert!(
        wait_for(LONG, || {
            let h = p.health();
            h.queue_depth == 0 && h.spooled == u64::from(n)
        })
        .await,
        "{:?}",
        p.health()
    );
    let h = p.health();
    assert!(h.spool_bytes <= max_bytes, "{h:?}");
    assert!(h.dropped_oldest > 0, "{h:?}");
    assert_eq!(
        h.dropped_oldest + h.spool_records,
        u64::from(n),
        "every message accounted"
    );
    assert!(
        rec.count(|e| matches!(
            e,
            BusEvent::Dropped {
                reason: DropReason::SpoolFullOldest,
                ..
            }
        )) > 0
    );
    let kept = h.spool_records;
    flaky.set(Mode::Up);
    assert!(wait_for(LONG, || p.health().spool_records == 0).await);
    let got = drain(&bus).await;
    assert_eq!(got.len() as u64, kept);
    let expected: Vec<u32> = (n - kept as u32..n).collect();
    assert_eq!(got, expected, "the newest survive, in order");
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_new_tells_the_caller() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Down));
    let mut spool = small_spool(dir.path());
    spool.on_full = OverflowPolicy::RejectNew;
    spool.fsync = FsyncPolicy::Never;
    let mut cfg = spooling_cfg(spool);
    cfg.queue_max_messages = 10;
    cfg.max_block_ms = 20;
    let p = SpoolingPublisher::start(flaky.clone(), cfg, env, Telemetry::default())
        .await
        .expect("start");
    let mut accepted = Vec::new();
    let mut refused = None;
    let mut i = 0u32;
    for _ in 0..2000 {
        let mut v = i.to_be_bytes().to_vec();
        v.resize(150, 0);
        let started = Instant::now();
        match p.submit(OutboundMessage::new("ev.http", v)).await {
            Ok(()) => {
                accepted.push(i);
                i += 1;
            }
            Err(e) => {
                assert!(
                    started.elapsed() < Duration::from_millis(500),
                    "bounded wait"
                );
                // A refusal before the spool is full is transient back-pressure (slow disk);
                // keep going until the spool itself refuses.
                if matches!(
                    e,
                    SubmitError::Full {
                        spool_full: false,
                        ..
                    }
                ) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                refused = Some(e);
                break;
            }
        }
    }
    match refused {
        Some(SubmitError::Full { spool_full, .. }) => assert!(spool_full),
        other => panic!("expected Full, got {other:?}"),
    }
    assert!(matches!(
        p.try_submit(ev(9999)),
        Err(SubmitError::Full { .. })
    ));
    let h = p.health();
    assert_eq!(h.dropped_oldest, 0);
    assert!(h.rejected_full >= 2);
    flaky.set(Mode::Up);
    let n = accepted.len();
    assert!(
        wait_for(LONG, || bus.stream_len("EV") == Some(n)).await,
        "{:?}",
        p.health()
    );
    assert_eq!(drain(&bus).await, accepted, "nothing accepted is lost");
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_records_are_dropped() {
    let dir = tempfile::tempdir().expect("tmp");
    let env = Arc::new(TestEnv::default());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Down));
    let mut spool = SpoolConfig::new(dir.path());
    spool.max_age_secs = 60;
    let p = SpoolingPublisher::start(
        flaky.clone(),
        spooling_cfg(spool),
        env.clone(),
        Telemetry::default(),
    )
    .await
    .expect("start");
    for i in 0..10 {
        p.submit(ev(i)).await.expect("submit");
    }
    assert!(wait_for(LONG, || p.health().spool_records == 10).await);
    env.advance(Duration::from_secs(120));
    flaky.set(Mode::Up);
    assert!(
        wait_for(LONG, || p.health().dropped_expired == 10).await,
        "{:?}",
        p.health()
    );
    assert!(wait_for(LONG, || p.health().spool_records == 0).await);
    assert_eq!(bus.stream_len("EV"), Some(0));
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("ls").filter_map(Result::ok) {
        if e.file_name() != "LOCK" {
            std::fs::copy(e.path(), to.join(e.file_name())).expect("copy");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_after_crash_is_deduplicated() {
    let dir = tempfile::tempdir().expect("tmp");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    // Spool five messages while the bus is down, then stop.
    {
        let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Down));
        let p = SpoolingPublisher::start(
            flaky,
            spooling_cfg(SpoolConfig::new(&a)),
            env.clone(),
            Telemetry::default(),
        )
        .await
        .expect("start");
        for i in 0..5 {
            p.submit(ev(i)).await.expect("submit");
        }
        assert!(wait_for(LONG, || p.health().spool_records == 5).await);
        p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
    }
    // The state on disk before replay, as a crash before the cursor is saved would leave it.
    copy_dir(&a, &b);
    for d in [&a, &b] {
        let t = Telemetry::default();
        let p = SpoolingPublisher::start(
            Arc::new(bus.publisher()),
            spooling_cfg(SpoolConfig::new(d)),
            env.clone(),
            t.clone(),
        )
        .await
        .expect("start");
        assert!(wait_for(LONG, || p.health().spool_records == 0).await);
        if d == &b {
            assert_eq!(
                t.metrics.snapshot().duplicates,
                5,
                "replay recognised as duplicates"
            );
        }
        p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
    }
    assert_eq!(bus.stream_len("EV"), Some(5));
    assert_eq!(drain(&bus).await, vec![0, 1, 2, 3, 4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_persists_the_queue() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let flaky = Arc::new(Flaky::new(bus.publisher(), Mode::Hang));
    let mut cfg = spooling_cfg(SpoolConfig::new(dir.path()));
    cfg.publish_timeout_ms = 60_000;
    let p = SpoolingPublisher::start(flaky, cfg.clone(), env.clone(), Telemetry::default())
        .await
        .expect("start");
    for i in 0..10 {
        p.try_submit(ev(i)).expect("submit");
    }
    p.shutdown(Duration::from_millis(100))
        .await
        .expect("shutdown");
    assert!(matches!(p.try_submit(ev(99)), Err(SubmitError::Closed)));
    drop(p);
    let (mut j, report) = Journal::open(cfg.spool, env).expect("open");
    assert_eq!(report.pending_records, 10);
    let recs = j.read_batch(100, 1 << 20).expect("read");
    let got: Vec<u32> = recs.iter().map(|(_, r)| num(&r.message.payload)).collect();
    assert_eq!(got, (0..10).collect::<Vec<_>>());
    assert!(
        recs.iter()
            .all(|(_, r)| r.message.key().is_some_and(|k| k.starts_with("farm-1-")))
    );
}

#[tokio::test]
async fn invalid_messages_are_refused_up_front() {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let mut cfg = spooling_cfg(small_spool(dir.path()));
    cfg.max_payload = 2048;
    let p = SpoolingPublisher::start(Arc::new(bus.publisher()), cfg, env, Telemetry::default())
        .await
        .expect("start");
    assert!(matches!(
        p.try_submit(OutboundMessage::new("ev.*", "x")),
        Err(SubmitError::Invalid(_))
    ));
    // Fits the payload limit but not the spool's record limit.
    assert!(matches!(
        p.try_submit(OutboundMessage::new("ev.x", vec![0u8; 1500])),
        Err(SubmitError::Invalid(_))
    ));
    // A second publisher on the same spool directory is refused.
    let dir_cfg = spooling_cfg(small_spool(dir.path()));
    let second = SpoolingPublisher::start(
        Arc::new(bus.publisher()),
        dir_cfg,
        Arc::new(SystemEnv::new()),
        Telemetry::default(),
    )
    .await;
    assert!(second.is_err());
    p.shutdown(Duration::from_secs(1)).await.expect("shutdown");
}

/// Fails the chosen messages once each, as a bus does that loses some of a batch.
struct LosesSome {
    inner: rsh_bus::memory::MemoryPublisher,
    lose: parking_lot::Mutex<std::collections::BTreeSet<u32>>,
}

#[async_trait::async_trait]
impl rsh_bus::Publisher for LosesSome {
    async fn publish(
        &self,
        msg: OutboundMessage,
    ) -> Result<rsh_bus::PublishAck, rsh_bus::BusError> {
        if self.lose.lock().remove(&num(&msg.payload)) {
            return Err(rsh_bus::BusError::Disconnected);
        }
        self.inner.publish(msg).await
    }
}

async fn stored_after_losses(order: BatchOrder, lose: &[u32]) -> (Vec<u32>, u64) {
    let dir = tempfile::tempdir().expect("tmp");
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let bus = bus(env.clone()).await;
    let lossy = Arc::new(LosesSome {
        inner: bus.publisher(),
        lose: parking_lot::Mutex::new(lose.iter().copied().collect()),
    });
    let mut spool = SpoolConfig::new(dir.path());
    spool.fsync = FsyncPolicy::Never;
    let mut cfg = spooling_cfg(spool);
    cfg.order = order;
    let p = SpoolingPublisher::start(lossy.clone(), cfg, env, Telemetry::default())
        .await
        .expect("start");
    // All queued before the forwarder runs (a single thread): whole batches go out.
    for i in 0..40 {
        p.try_submit(ev(i)).expect("submit");
    }
    assert!(
        wait_for(LONG, || bus.stream_len("EV") == Some(40)).await,
        "{:?}",
        p.health()
    );
    assert!(wait_for(LONG, || p.health().spool_records == 0).await);
    assert!(lossy.lose.lock().is_empty(), "every loss happened");
    (drain(&bus).await, p.health().publish_failures)
}

#[tokio::test(flavor = "current_thread")]
async fn a_partly_failed_batch_keeps_its_order() {
    // One loss in the first batch, two in a row later (one of them while replaying).
    let lose = [3, 20, 21];
    let (stored, failures) = stored_after_losses(BatchOrder::Strict, &lose).await;
    assert_eq!(stored, (0..40).collect::<Vec<_>>());
    assert_eq!(failures, 3);
    // Publishing a batch all at once stores the messages after a lost one before it.
    let (stored, _) = stored_after_losses(BatchOrder::Relaxed, &lose).await;
    let mut sorted = stored.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..40).collect::<Vec<_>>());
    assert_ne!(stored, sorted);
    // `Auto` follows what the publisher says: this one has no cheap ordered batches.
    let (auto, _) = stored_after_losses(BatchOrder::Auto, &lose).await;
    assert_eq!(auto, stored);
}
