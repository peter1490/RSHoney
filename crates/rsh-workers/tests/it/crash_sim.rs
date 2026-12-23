//! Seeded runs of farms that go offline and worker processes that stop (cleanly, or after their
//! records reached the sinks but before their checkpoint), against the truth: every session
//! and visit ends closed, holds everything it was sent, and is in exactly one visit; every
//! session has its alerts, once. Derived from the crash simulator of the second review.
//!
//! A run is deterministic: the source hands out messages only when the run asks for them, so
//! what a worker had processed when it stopped depends on the seed alone. A failure prints the
//! seed; `RSH_CRASH_SIM_SEED` runs one seed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rsh_base::TestEnv;
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    Consumer, ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind,
    StreamSpec, Telemetry, Topology,
};
use rsh_core::Dataset;
use rsh_core::event::ConnectionPhase;
use rsh_workers::WorkerError;
use rsh_workers::harness::TEST_START_UNIX_SECS as T0;
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::records::{Derived, DerivedRecord, SessionSummary, VisitSummary};
use rsh_workers::sinks::{
    DerivedStore, MemoryDerivedStore, MemoryEventStore, MemoryPublisher, SinkError, Sinks,
};
use rsh_workers::source::{BusSource, Fetched, MessageSource};
use rsh_workers::state::MemoryStateBackend;
use serde_json::json;
use tokio::sync::mpsc;

use crate::stage_cluster_support as sc;
use crate::support;

const RULES: &str = r#"
format: 1
pack: crash-sim
version: 1
description: "crash simulator"
rules:
  - id: r.touch
    version: 1
    severity: high
    title: "touch {{rshoney.session.id}}"
    when: { field: event.dataset, eq: rshoney.command }
    dedup: { by: [rshoney.session.id] }
  - id: r.closed
    version: 1
    severity: low
    title: "closed {{rshoney.session.id}}"
    when: { field: event.dataset, eq: pipeline.session }
    dedup: { by: [rshoney.session.id] }
"#;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self, m: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % m.max(1)
    }

    fn pct(&mut self, pct: u64) -> bool {
        self.next(100) < pct
    }
}

#[derive(Debug)]
struct Cfg {
    seed: u64,
    streams: usize,
    lanes: usize,
    skew: i64,
    dups: bool,
    reorder: bool,
    farms: usize,
}

impl Cfg {
    fn of(seed: u64, streams: usize) -> Self {
        let mut r = Rng(seed ^ 0xabc);
        let lanes = 1 + usize::try_from(r.next(3)).unwrap();
        let skew = i64::try_from(r.next(11)).unwrap() - 5;
        // (The reviewer's simulator drew the acknowledgement window here.)
        r.next(3);
        let dups = r.pct(50);
        let reorder = r.pct(50);
        let farms = 2 + usize::try_from(r.next(4)).unwrap();
        Self {
            seed,
            streams,
            lanes,
            skew,
            dups,
            reorder,
            farms,
        }
    }
}

/// Hands out messages only when asked: each request fetches until the bus has nothing.
struct Gated {
    inner: BusSource,
    go: mpsc::UnboundedReceiver<()>,
    drained: mpsc::UnboundedSender<()>,
    open: bool,
}

#[async_trait]
impl MessageSource for Gated {
    fn describe(&self) -> String {
        "gated".into()
    }

    async fn fetch(&mut self, max: usize, wait: Duration) -> Result<Fetched, WorkerError> {
        if !self.open {
            // The pipeline has taken in every earlier answer: it asks again.
            let _ = self.drained.send(());
            if self.go.recv().await.is_none() {
                return Ok(Fetched::End);
            }
            self.open = true;
        }
        let r = self.inner.fetch(max, wait).await?;
        self.open = !matches!(r, Fetched::Idle);
        Ok(r)
    }
}

/// Keeps every record by key in the order first written, and every session write.
#[derive(Clone)]
struct Tee {
    inner: MemoryDerivedStore,
    last: Arc<Mutex<BTreeMap<String, (usize, DerivedRecord)>>>,
    sessions: Arc<Mutex<Vec<SessionSummary>>>,
}

#[async_trait]
impl DerivedStore for Tee {
    fn name(&self) -> &str {
        "tee"
    }

    async fn write(&self, batch: &[Derived]) -> Result<(), SinkError> {
        for d in batch {
            let mut last = self.last.lock();
            let n = last.get(&d.key).map_or(last.len(), |o| o.0);
            last.insert(d.key.clone(), (n, d.record.clone()));
            drop(last);
            if let DerivedRecord::Session(s) = &d.record {
                self.sessions.lock().push(s.summary.clone());
            }
        }
        self.inner.write(batch).await
    }
}

struct Stores {
    events: MemoryEventStore,
    tee: Tee,
    published: MemoryPublisher,
    state: MemoryStateBackend,
}

struct Worker {
    p: Pipeline,
    go: mpsc::UnboundedSender<()>,
    drained: mpsc::UnboundedReceiver<()>,
}

impl Worker {
    /// Everything the bus has to give now is fetched and dispatched, and the source is known
    /// to have nothing more: twice, since the fetch in flight was asked for before the clock
    /// last moved.
    async fn pump(&mut self) {
        for _ in 0..2 {
            self.go.send(()).unwrap();
            self.asks().await;
        }
    }

    async fn asks(&mut self) {
        tokio::time::timeout(Duration::from_secs(30), self.drained.recv())
            .await
            .expect("the pipeline asks for more")
            .expect("the source is there");
    }

    async fn drain(self) {
        // The source ends.
        drop(self.go);
        self.p.drain(Duration::from_secs(30)).await.unwrap();
    }

    /// Stops after the records reached the sinks and before the checkpoint.
    async fn crash(self, state: &MemoryStateBackend) {
        state.fail_next(u32::MAX);
        assert!(self.p.checkpoint().await.is_err());
        self.p.kill().await;
        state.fail_next(0);
    }
}

async fn start(
    bus: &Arc<MemoryBus>,
    c: &Cfg,
    env: Arc<TestEnv>,
    s: &Stores,
    rules: &std::path::Path,
) -> Worker {
    let mut consumers: Vec<Arc<dyn Consumer>> = Vec::new();
    for i in 0..c.streams {
        let name = format!("EVENTS{i}");
        consumers.push(bus.bind_consumer(&name, "ingest").await.unwrap());
    }
    let stages = BTreeMap::from([
        ("cluster".to_owned(), sc::config(json!({}))),
        (
            "alert".to_owned(),
            json!({ "rules_file": rules, "rate_caps": {"per_rule": 1_000_000, "global": 1_000_000} }),
        ),
    ]);
    let (go, go_rx) = mpsc::unbounded_channel();
    let (drained_tx, drained) = mpsc::unbounded_channel();
    let source = Gated {
        inner: BusSource::new(consumers),
        go: go_rx,
        drained: drained_tx,
        open: false,
    };
    let p = PipelineBuilder::new(env)
        .registry(sc::registry())
        .services(sc::services(&sc::Handle::default()))
        .stage_configs(stages)
        .config(PipelineConfig {
            lanes: c.lanes,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 1_000_000,
            fetch_wait_ms: 1,
            // No checkpoint from pressure: the run takes them.
            in_flight_max: 100_000,
            ..PipelineConfig::default()
        })
        .state(Arc::new(s.state.clone()))
        .sinks(Sinks {
            events: Some(Arc::new(s.events.clone())),
            derived: Some(Arc::new(s.tee.clone())),
            publisher: Some(Arc::new(s.published.clone())),
        })
        .start(Box::new(source))
        .await
        .unwrap();
    let mut w = Worker { p, go, drained };
    w.asks().await;
    w
}

async fn bus(streams: usize, env: Arc<TestEnv>) -> Arc<MemoryBus> {
    let spec = |name: &str, subject: String| StreamSpec {
        name: name.into(),
        subjects: vec![subject],
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    };
    let bus = Arc::new(MemoryBus::new(env, Telemetry::default()));
    let mut t = Topology {
        streams: vec![spec("QUARANTINE", "rsh.dlq.>".into())],
        ..Default::default()
    };
    for i in 0..streams {
        let name = format!("EVENTS{i}");
        t.streams.push(spec(&name, format!("rsh.farm.{i}.>")));
        t.consumers.push(ConsumerSpec {
            stream: name,
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 30_000,
            max_deliveries: 1000,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 100_000,
        });
    }
    bus.provision(&t).await.unwrap();
    bus
}

async fn publish(bus: &MemoryBus, farm: usize, streams: usize, bytes: &[u8], key: &str) {
    bus.publish(
        OutboundMessage::new(
            format!("rsh.farm.{}.f{farm}", farm % streams),
            bytes.to_vec(),
        )
        .producer_id(format!("farm-{farm}"))
        .schema_version("1")
        .idempotency_key(key.to_owned()),
    )
    .await
    .unwrap();
}

/// One event of the truth.
struct Ev {
    at: i64,
    session: usize,
    farm: usize,
    /// 0 connection open, 1 connection close, 2 command, 3 HTTP.
    kind: u8,
}

struct Truth {
    sids: Vec<String>,
    /// Events sent per session.
    expected: Vec<u64>,
    /// When each session's messages reached the bus.
    stamps: Vec<Vec<i64>>,
    has_command: BTreeSet<usize>,
    ends_closed: BTreeSet<usize>,
}

/// What a run got wrong, and how often it stopped a worker short of its checkpoint.
#[derive(Default)]
struct Outcome {
    problems: Vec<String>,
    crashes: usize,
    retractions: usize,
}

const SESSIONS: usize = 24;
const SOURCES: usize = 2;
const HORIZON: i64 = 3 * 3600;

type Spool = Vec<VecDeque<(i64, usize, Vec<u8>, String)>>;

/// The sessions, and what each farm will send when.
fn truth(c: &Cfg, rng: &mut Rng) -> (Truth, Spool) {
    let ids = TestEnv::new(T0, c.seed ^ 3);
    let sids: Vec<String> = (0..SESSIONS).map(|_| support::session_id(&ids)).collect();
    let decoy = support::decoy_id(&ids);
    let mut evs = Vec::new();
    let mut has_command = BTreeSet::new();
    let mut ends_closed = BTreeSet::new();
    for session in 0..SESSIONS {
        let farm = usize::try_from(rng.next(c.farms as u64)).unwrap();
        let mut at = i64::try_from(rng.next(HORIZON as u64)).unwrap();
        let n = 1 + rng.next(10);
        let connections = rng.pct(40);
        let mut push = |at, kind| {
            evs.push(Ev {
                at,
                session,
                farm,
                kind,
            });
        };
        if connections {
            push(at, 0);
        }
        for _ in 0..n {
            let span = if rng.pct(20) { 700 } else { 60 };
            at += 1 + i64::try_from(rng.next(span)).unwrap();
            let kind = 2 + u8::try_from(rng.next(2)).unwrap();
            if kind == 2 {
                has_command.insert(session);
            }
            push(at, kind);
        }
        if connections {
            push(at + 1, 1);
            ends_closed.insert(session);
        }
    }
    evs.sort_by_key(|e| e.at);
    let mut spool: Spool = (0..c.farms).map(|_| VecDeque::new()).collect();
    let mut expected = vec![0u64; SESSIONS];
    for (n, e) in evs.iter().enumerate() {
        let dataset = match e.kind {
            0 | 1 => Dataset::Connection,
            2 => Dataset::Command,
            _ => Dataset::Http,
        };
        // Two sources, so that sessions of several farms share their visits.
        let ip = format!("192.0.2.{}", e.session % SOURCES + 1);
        let mut ev = support::readdress(
            support::sample(dataset),
            &sids[e.session],
            &ip,
            &decoy,
            e.at,
            n as u64,
        );
        if let Some(conn) = ev.rshoney.connection.as_mut() {
            conn.phase = Some(if e.kind == 0 {
                ConnectionPhase::Open
            } else {
                ConnectionPhase::Close
            });
        }
        ev.event.sequence = Some(spool[e.farm].len() as u64 + 1);
        let fingerprint = format!("ja3-{}", e.session % 4);
        let ev = sc::inject(ev, json!({ "fingerprints": [["ja3", fingerprint]] }));
        expected[e.session] += 1;
        let bytes = serde_json::to_vec(&ev).unwrap();
        spool[e.farm].push_back((e.at, e.session, bytes, format!("f{}-{n}", e.farm)));
    }
    let truth = Truth {
        sids,
        expected,
        stamps: vec![Vec::new(); SESSIONS],
        has_command,
        ends_closed,
    };
    (truth, spool)
}

async fn run(c: &Cfg) -> Outcome {
    let mut rng = Rng(c.seed);
    let bus_env = Arc::new(TestEnv::new(T0, c.seed ^ 1));
    let worker_env = Arc::new(TestEnv::new(T0.saturating_add_signed(c.skew), c.seed ^ 2));
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, RULES).unwrap();
    let bus = bus(c.streams, bus_env.clone()).await;
    let stores = Stores {
        events: MemoryEventStore::new(1_000_000),
        tee: Tee {
            inner: MemoryDerivedStore::new(1_000_000),
            last: Arc::default(),
            sessions: Arc::default(),
        },
        published: MemoryPublisher::new(1_000_000),
        state: MemoryStateBackend::new(),
    };
    let (mut truth, mut spool) = truth(c, &mut rng);
    let advance = |secs: i64| {
        let d = Duration::from_secs(u64::try_from(secs).unwrap());
        bus_env.advance(d);
        worker_env.advance(d);
    };

    let mut online = vec![true; c.farms];
    let mut toggle: Vec<i64> = (0..c.farms)
        .map(|_| i64::try_from(rng.next(7200)).unwrap())
        .collect();
    let mut sent: Vec<(usize, Vec<u8>, String)> = Vec::new();
    let mut worker = Some(start(&bus, c, worker_env.clone(), &stores, &rules).await);
    let mut down_until = 0i64;
    let mut now = 0i64;
    let mut out = Outcome::default();
    let deadline = HORIZON + 7000;
    loop {
        let step = 5 + i64::try_from(rng.next(115)).unwrap();
        now += step;
        advance(step);
        let ending = now > deadline;
        for farm in 0..c.farms {
            if ending {
                online[farm] = true;
            } else if now >= toggle[farm] {
                online[farm] = !online[farm];
                let len = if online[farm] {
                    600 + rng.next(7200)
                } else if rng.pct(30) {
                    3600 + rng.next(20_000)
                } else {
                    30 + rng.next(1500)
                };
                toggle[farm] = now + i64::try_from(len).unwrap();
            }
            if !online[farm] {
                continue;
            }
            let cap = if ending {
                usize::MAX
            } else {
                1 + usize::try_from(rng.next(40)).unwrap()
            };
            let mut batch = Vec::new();
            while batch.len() < cap && spool[farm].front().is_some_and(|e| e.0 <= now) {
                batch.extend(spool[farm].pop_front());
            }
            if c.reorder {
                for i in 1..batch.len() {
                    if rng.pct(20) {
                        batch.swap(i - 1, i);
                    }
                }
            }
            for (_, session, bytes, key) in batch {
                publish(&bus, farm, c.streams, &bytes, &key).await;
                truth.stamps[session].push(now);
                if c.dups && rng.pct(5) {
                    sent.push((farm, bytes, key));
                }
            }
        }
        if c.dups && !ending && rng.pct(20) && !sent.is_empty() {
            let i = usize::try_from(rng.next(sent.len() as u64)).unwrap();
            let (farm, bytes, key) = sent.swap_remove(i);
            if online[farm] {
                publish(&bus, farm, c.streams, &bytes, &key).await;
            }
        }
        match worker.take() {
            None => {
                if now >= down_until || ending {
                    worker = Some(start(&bus, c, worker_env.clone(), &stores, &rules).await);
                }
            }
            Some(mut w) => {
                w.pump().await;
                w.p.tick().await.unwrap();
                if rng.pct(10) {
                    w.p.checkpoint().await.unwrap();
                }
                if !ending && rng.pct(6) {
                    if rng.pct(60) {
                        out.crashes += 1;
                        w.crash(&stores.state).await;
                    } else {
                        w.drain().await;
                    }
                    let pause = if rng.pct(50) {
                        rng.next(60)
                    } else {
                        rng.next(9000)
                    };
                    down_until = now + i64::try_from(pause).unwrap();
                } else {
                    worker = Some(w);
                }
            }
        }
        if ending && worker.is_some() && spool.iter().all(VecDeque::is_empty) {
            break;
        }
    }
    // Silence: redeliveries come back, then everything closes.
    let mut w = worker.unwrap();
    for i in 0..14 {
        advance(if i < 4 { 31 } else { 700 });
        w.pump().await;
        w.p.tick().await.unwrap();
        w.p.checkpoint().await.unwrap();
    }
    w.drain().await;
    judge(c, &stores, &truth, &mut out);
    out
}

fn judge(c: &Cfg, stores: &Stores, truth: &Truth, out: &mut Outcome) {
    let mut records: Vec<(usize, DerivedRecord)> =
        stores.tee.last.lock().values().cloned().collect();
    records.sort_by_key(|r| r.0);
    let mut sessions: BTreeMap<String, Vec<SessionSummary>> = BTreeMap::new();
    let mut visits: BTreeMap<String, VisitSummary> = BTreeMap::new();
    let mut touched: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut closed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, record) in &records {
        match record {
            DerivedRecord::Session(s) => sessions
                .entry(s.summary.session_id.clone())
                .or_default()
                .push(s.summary.clone()),
            // As every store does it: a higher version replaces.
            DerivedRecord::Visit(v) => {
                if visits
                    .get(&v.visit_id)
                    .is_none_or(|o| o.version < v.version)
                {
                    visits.insert(v.visit_id.clone(), v.clone());
                }
            }
            DerivedRecord::Alert(a) => {
                let by_session = if a.rule == "r.touch" {
                    &mut touched
                } else {
                    &mut closed
                };
                for s in &a.sessions {
                    let ids = by_session.entry(s.clone()).or_default();
                    ids.insert(a.alert_id.clone().unwrap_or_default());
                }
            }
            _ => {}
        }
    }
    // The row the state store would hold: a write replaces it unless the stored one is newer.
    let mut rows: BTreeMap<String, SessionSummary> = BTreeMap::new();
    for s in stores.tee.sessions.lock().iter() {
        if rows
            .get(&s.session_id)
            .is_none_or(|o| s.version >= o.version)
        {
            rows.insert(s.session_id.clone(), s.clone());
        }
    }
    let mut in_visits: BTreeMap<&str, u32> = BTreeMap::new();
    for v in visits.values() {
        out.retractions += usize::from(v.session_count == 0);
        if !v.closed {
            out.problems
                .push(format!("visit {} open at the end", v.visit_id));
        }
        for s in &v.sessions {
            *in_visits.entry(s.as_str()).or_default() += 1;
        }
    }
    for (i, sid) in truth.sids.iter().enumerate() {
        let expected = truth.expected[i];
        if let Some(r) = rows.get(sid)
            && (!r.closed || r.counts.events != expected)
        {
            out.problems.push(format!(
                "{sid}: the row holds {} of {expected} events, closed {}",
                r.counts.events, r.closed
            ));
        }
        let mut stamps = truth.stamps[i].clone();
        stamps.sort_unstable();
        let gap = stamps.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
        let Some(v) = sessions.get_mut(sid) else {
            out.problems.push(format!("{sid}: no summary"));
            continue;
        };
        v.sort_by_key(|s| s.version);
        let last = v.last().unwrap();
        if !last.closed || last.counts.events != expected {
            out.problems.push(format!(
                "{sid}: ends closed {} with {} of {expected} events, gap {gap}",
                last.closed, last.counts.events
            ));
        }
        // A session whose messages never lay further apart than its timeout closes once, with
        // all of them, unless its connections closed (a reordered tail is then late) or
        // several streams served its farm out of step.
        let early =
            last.counts.late_events > 0 || v.iter().any(|s| s.closed && s.counts.events < expected);
        if c.streams == 1 && gap < 890 && !truth.ends_closed.contains(&i) && early {
            out.problems.push(format!(
                "{sid}: closed early, {} late events, gap {gap}",
                last.counts.late_events
            ));
        }
        let visits_of = in_visits.get(sid.as_str()).copied().unwrap_or(0);
        if visits_of != 1 {
            out.problems
                .push(format!("{sid}: in {visits_of} visits, gap {gap}"));
        }
        let touch_alerts = touched.get(sid).map_or(0, BTreeSet::len);
        if touch_alerts != usize::from(truth.has_command.contains(&i)) {
            out.problems
                .push(format!("{sid}: {touch_alerts} alerts for its commands"));
        }
        let close_alerts = closed.get(sid).map_or(0, BTreeSet::len);
        if close_alerts != 1 {
            out.problems
                .push(format!("{sid}: {close_alerts} alerts for its close"));
        }
    }
}

/// The seeds, with their streams: the two the review found (5102, 7206); runs in which a
/// replay orders sessions otherwise than the run that crashed (5, 21, 27) or closes a session
/// from another item than it did (2); and farms served by several streams.
const SEEDS: &[(u64, usize)] = &[
    (5102, 1),
    (7206, 1),
    (2, 1),
    (5, 1),
    (21, 1),
    (27, 1),
    (8, 2),
    (9, 3),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stops_and_crashes_leave_the_stores_as_the_truth_has_them() {
    // `RSH_CRASH_SIM_SEED=7` or `=100..200` (one stream) instead of the list, to look further.
    let seeds: Vec<(u64, usize)> = match std::env::var("RSH_CRASH_SIM_SEED") {
        Ok(s) => {
            let (from, to) = s.split_once("..").unwrap_or((&s, &s));
            let (from, to): (u64, u64) = (from.parse().unwrap(), to.parse().unwrap());
            (from..=to).map(|seed| (seed, 1)).collect()
        }
        Err(_) => SEEDS.to_vec(),
    };
    let mut failed = Vec::new();
    let (mut crashes, mut retractions) = (0, 0);
    for (seed, streams) in seeds {
        let cfg = Cfg::of(seed, streams);
        let out = run(&cfg).await;
        crashes += out.crashes;
        retractions += out.retractions;
        if !out.problems.is_empty() {
            failed.push(format!("{cfg:?}: {:#?}", out.problems));
        }
    }
    println!("{crashes} crashes, {retractions} visit identifiers retracted");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(crashes > 0, "the seeds stop no worker");
}
