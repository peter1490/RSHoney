//! Delivery engine timelines. The sans-IO [`Lane`] is driven directly with `TestEnv`'s manual
//! clock; the tokio-driven [`DeliveryEngine`] runs on paused tokio time with an `Env` whose
//! monotonic clock follows it.

mod common;

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::T0;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_publish::Severity;
use rsh_publish::delivery::{
    BreakerPolicy, BreakerState, DeadLetterReason, DeadLetterStore, DeliveryEngine,
    DestinationSpec, Lane, LaneAction, LaneEvent, LanePolicy, MemoryDeadLetters, MemoryDeliveryLog,
    Outcome, RateLimit, RetryPolicy, backoff,
};
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::sink::{
    Batch, DeliveryError, DeliveryItem, ItemKind, Receipt, ResponseClass, Sink,
};
use rsh_publish::timestamp::Timestamp;
use serde_json::json;

const MS: Duration = Duration::from_millis(1);

fn item(id: &str) -> DeliveryItem {
    DeliveryItem {
        id: id.into(),
        kind: ItemKind::Alert,
        severity: Some(Severity::High),
        body: json!({"alert_id": id}),
    }
}

fn ok(n: usize) -> Result<Receipt, DeliveryError> {
    Ok(Receipt::new(Some(200), 1, n, 10))
}

fn transient(retry_after: Option<Duration>) -> Result<Receipt, DeliveryError> {
    Err(DeliveryError::Transient {
        class: ResponseClass::ServerError,
        status: Some(503),
        retry_after,
        detail: "server answered 503".into(),
    })
}

fn permanent() -> Result<Receipt, DeliveryError> {
    Err(DeliveryError::Permanent {
        class: ResponseClass::ClientError,
        status: Some(400),
        detail: "destination answered 400".into(),
    })
}

fn policy() -> LanePolicy {
    LanePolicy {
        queue_capacity: 100,
        batch_max_items: 3,
        batch_linger_ms: 1_000,
        attempt_timeout_ms: 5_000,
        retry: RetryPolicy {
            max_attempts: 4,
            initial_delay_ms: 1_000,
            max_delay_ms: 60_000,
            multiplier: 2,
            jitter_percent: 0,
            max_retry_after_ms: 10_000,
        },
        breaker: BreakerPolicy {
            failure_threshold: 100,
            open_for_ms: 5_000,
        },
        rate: RateLimit::default(),
    }
}

fn wall(env: &TestEnv) -> Timestamp {
    Timestamp::now(env)
}

/// Asks the lane for a batch now and returns it, failing on any other action.
fn send(lane: &mut Lane, env: &TestEnv) -> Batch {
    match lane.next_action(env.monotonic(), env).0 {
        LaneAction::Send(b) => b,
        other => panic!("expected Send, got {other:?}"),
    }
}

fn outcome(events: &[LaneEvent]) -> Outcome {
    events
        .iter()
        .find_map(|e| match e {
            LaneEvent::Attempt(r) => Some(r.outcome.clone()),
            _ => None,
        })
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Lane (sans-IO, TestEnv)

#[test]
fn batches_form_by_size_or_linger() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut lane = Lane::new("d", policy(), env.monotonic());
    assert_eq!(lane.next_action(env.monotonic(), &env).0, LaneAction::Idle);
    let t0 = env.monotonic();
    lane.enqueue(item("a"), t0).unwrap();
    lane.enqueue(item("b"), t0).unwrap();
    assert_eq!(
        lane.next_action(t0, &env).0,
        LaneAction::WaitUntil(t0 + 1_000 * MS)
    );
    env.advance(999 * MS);
    assert!(matches!(
        lane.next_action(env.monotonic(), &env).0,
        LaneAction::WaitUntil(_)
    ));
    env.advance(MS);
    let b = send(&mut lane, &env);
    assert_eq!(b.items.len(), 2);
    assert_eq!(b.attempt, 1);
    assert!(b.id.starts_with("bt-") && b.id.len() == 23, "{}", b.id);
    // Busy while in flight.
    assert_eq!(lane.next_action(env.monotonic(), &env).0, LaneAction::Busy);
    lane.on_result(env.monotonic(), wall(&env), ok(2), &env);
    // A full batch leaves without lingering.
    for i in 0..4 {
        lane.enqueue(item(&format!("c{i}")), env.monotonic())
            .unwrap();
    }
    let b = send(&mut lane, &env);
    assert_eq!(b.items.len(), 3);
    lane.on_result(env.monotonic(), wall(&env), ok(3), &env);
    // Draining flushes the remainder without lingering.
    lane.set_draining();
    assert_eq!(send(&mut lane, &env).items.len(), 1);
}

#[test]
fn queue_is_bounded() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut p = policy();
    p.queue_capacity = 2;
    let mut lane = Lane::new("d", p, env.monotonic());
    assert!(lane.enqueue(item("a"), env.monotonic()).is_ok());
    assert!(lane.enqueue(item("b"), env.monotonic()).is_ok());
    let back = lane.enqueue(item("c"), env.monotonic()).unwrap_err();
    assert_eq!(back.id, "c");
    assert_eq!(lane.queued(), 2);
}

#[test]
fn exponential_backoff_then_dead_letter() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut lane = Lane::new("d", policy(), env.monotonic());
    lane.enqueue(item("a"), env.monotonic()).unwrap();
    env.advance(1_000 * MS);
    let first = send(&mut lane, &env);
    let mut delays = Vec::new();
    for attempt in 1..=4u32 {
        let b = if attempt == 1 {
            first.clone()
        } else {
            send(&mut lane, &env)
        };
        assert_eq!(b.id, first.id, "the idempotency key survives retries");
        assert_eq!(b.attempt, attempt);
        let events = lane.on_result(env.monotonic(), wall(&env), transient(None), &env);
        match outcome(&events) {
            Outcome::Retrying { delay_ms } => {
                delays.push(delay_ms);
                // Not before the delay...
                env.advance(Duration::from_millis(delay_ms - 1));
                assert!(matches!(
                    lane.next_action(env.monotonic(), &env).0,
                    LaneAction::WaitUntil(_)
                ));
                env.advance(MS);
            }
            Outcome::DeadLettered { reason } => {
                assert_eq!(attempt, 4);
                assert_eq!(reason, DeadLetterReason::RetriesExhausted);
                let letter = events
                    .iter()
                    .find_map(|e| match e {
                        LaneEvent::DeadLettered(d) => Some(d.clone()),
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(letter.batch.id, first.id);
                assert_eq!(letter.error.unwrap().status(), Some(503));
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(delays, vec![1_000, 2_000, 4_000]);
    assert!(lane.is_empty());
}

#[test]
fn backoff_is_capped_and_jittered_deterministically() {
    let p = RetryPolicy {
        initial_delay_ms: 1_000,
        max_delay_ms: 5_000,
        multiplier: 2,
        jitter_percent: 20,
        ..RetryPolicy::default()
    };
    let a = TestEnv::new(T0 as u64, 42);
    let b = TestEnv::new(T0 as u64, 42);
    for retry in 1..=10 {
        let base = (1_000u64 << (retry - 1).min(20)).min(5_000);
        let d = backoff(&p, retry, &a).as_millis() as u64;
        assert!(
            d <= base && d >= base * 80 / 100,
            "retry {retry}: {d} vs {base}"
        );
        assert_eq!(
            backoff(&p, retry, &b).as_millis() as u64,
            d,
            "same seed, same jitter"
        );
    }
    // Huge retry counts saturate instead of overflowing.
    assert_eq!(
        backoff(
            &RetryPolicy {
                jitter_percent: 0,
                ..p.clone()
            },
            u32::MAX,
            &a
        ),
        Duration::from_millis(5_000)
    );
}

#[test]
fn retry_after_is_honoured_and_capped() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut lane = Lane::new("d", policy(), env.monotonic());
    lane.set_draining();
    lane.enqueue(item("a"), env.monotonic()).unwrap();
    send(&mut lane, &env);
    let ev = lane.on_result(
        env.monotonic(),
        wall(&env),
        transient(Some(Duration::from_secs(7))),
        &env,
    );
    assert_eq!(outcome(&ev), Outcome::Retrying { delay_ms: 7_000 });
    env.advance(7_000 * MS);
    send(&mut lane, &env);
    // Larger than the cap: the cap wins.
    let ev = lane.on_result(
        env.monotonic(),
        wall(&env),
        transient(Some(Duration::from_secs(3_600))),
        &env,
    );
    assert_eq!(outcome(&ev), Outcome::Retrying { delay_ms: 10_000 });
    // Smaller than the backoff: the backoff wins.
    env.advance(10_000 * MS);
    send(&mut lane, &env);
    let ev = lane.on_result(
        env.monotonic(),
        wall(&env),
        transient(Some(Duration::from_millis(1))),
        &env,
    );
    assert_eq!(outcome(&ev), Outcome::Retrying { delay_ms: 4_000 });
}

#[test]
fn permanent_errors_dead_letter_at_once() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut lane = Lane::new("d", policy(), env.monotonic());
    lane.set_draining();
    lane.enqueue(item("a"), env.monotonic()).unwrap();
    send(&mut lane, &env);
    let ev = lane.on_result(env.monotonic(), wall(&env), permanent(), &env);
    assert_eq!(
        outcome(&ev),
        Outcome::DeadLettered {
            reason: DeadLetterReason::Permanent
        }
    );
    assert!(lane.is_empty());
    assert_eq!(lane.breaker(), BreakerState::Closed { failures: 0 });
}

#[test]
fn breaker_opens_half_opens_and_closes() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut p = policy();
    p.retry.max_attempts = 100;
    p.retry.initial_delay_ms = 100;
    p.retry.max_delay_ms = 100;
    p.breaker = BreakerPolicy {
        failure_threshold: 2,
        open_for_ms: 5_000,
    };
    let mut lane = Lane::new("d", p, env.monotonic());
    lane.set_draining();
    lane.enqueue(item("a"), env.monotonic()).unwrap();

    send(&mut lane, &env);
    lane.on_result(env.monotonic(), wall(&env), transient(None), &env);
    assert_eq!(lane.breaker(), BreakerState::Closed { failures: 1 });
    env.advance(100 * MS);
    send(&mut lane, &env);
    let ev = lane.on_result(env.monotonic(), wall(&env), transient(None), &env);
    let until = env.monotonic() + 5_000 * MS;
    assert!(ev.contains(&LaneEvent::BreakerOpened(until)));
    assert_eq!(lane.breaker(), BreakerState::Open { until });

    // The backoff has passed, but the breaker holds the lane.
    env.advance(100 * MS);
    assert_eq!(
        lane.next_action(env.monotonic(), &env).0,
        LaneAction::WaitUntil(until)
    );
    // Half-open: one probe; it fails and the breaker re-opens.
    env.advance(4_900 * MS);
    let (action, ev) = lane.next_action(env.monotonic(), &env);
    assert!(matches!(action, LaneAction::Send(_)));
    assert!(ev.contains(&LaneEvent::BreakerHalfOpen));
    assert_eq!(lane.breaker(), BreakerState::HalfOpen);
    let ev = lane.on_result(env.monotonic(), wall(&env), transient(None), &env);
    let until = env.monotonic() + 5_000 * MS;
    assert!(ev.contains(&LaneEvent::BreakerOpened(until)));

    // Next probe succeeds and closes it.
    env.advance(5_000 * MS);
    let (action, _) = lane.next_action(env.monotonic(), &env);
    assert!(matches!(action, LaneAction::Send(_)));
    let ev = lane.on_result(env.monotonic(), wall(&env), ok(1), &env);
    assert!(ev.contains(&LaneEvent::BreakerClosed));
    assert_eq!(lane.breaker(), BreakerState::Closed { failures: 0 });
}

#[test]
fn rate_limit_spaces_requests() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut p = policy();
    p.batch_max_items = 1;
    p.rate = RateLimit {
        per_second: 2,
        burst: 1,
    };
    let mut lane = Lane::new("d", p, env.monotonic());
    for i in 0..3 {
        lane.enqueue(item(&format!("a{i}")), env.monotonic())
            .unwrap();
    }
    send(&mut lane, &env);
    lane.on_result(env.monotonic(), wall(&env), ok(1), &env);
    let t = env.monotonic();
    assert_eq!(
        lane.next_action(t, &env).0,
        LaneAction::WaitUntil(t + 500 * MS)
    );
    env.advance(500 * MS);
    send(&mut lane, &env);
}

#[test]
fn abandon_dead_letters_everything_left() {
    let env = TestEnv::new(T0 as u64, 1);
    let mut lane = Lane::new("d", policy(), env.monotonic());
    lane.set_draining();
    for i in 0..5 {
        lane.enqueue(item(&format!("a{i}")), env.monotonic())
            .unwrap();
    }
    send(&mut lane, &env);
    let letters = lane.abandon(wall(&env), &env);
    // The in-flight batch of three, then the remaining two.
    assert_eq!(
        letters
            .iter()
            .map(|d| d.batch.items.len())
            .collect::<Vec<_>>(),
        vec![3, 2]
    );
    assert!(
        letters
            .iter()
            .all(|d| d.reason == DeadLetterReason::Shutdown)
    );
    assert!(lane.is_empty());
}

#[test]
fn lane_timelines_are_deterministic_under_test_env() {
    let run = || {
        let env = TestEnv::new(T0 as u64, 9);
        let mut p = policy();
        p.retry.jitter_percent = 30;
        let mut lane = Lane::new("d", p, env.monotonic());
        let mut out = Vec::new();
        for i in 0..7 {
            lane.enqueue(item(&format!("a{i}")), env.monotonic())
                .unwrap();
        }
        let script = [
            transient(None),
            ok(3),
            transient(None),
            transient(None),
            ok(3),
            ok(1),
        ];
        let mut script = script.into_iter();
        for _ in 0..50 {
            match lane.next_action(env.monotonic(), &env).0 {
                LaneAction::Send(_) => {
                    let r = script.next().unwrap_or(ok(1));
                    for e in lane.on_result(env.monotonic(), wall(&env), r, &env) {
                        if let LaneEvent::Attempt(rec) = e {
                            out.push(serde_json::to_string(&rec).unwrap());
                        }
                    }
                }
                LaneAction::WaitUntil(t) => env.advance(t - env.monotonic()),
                LaneAction::Idle => break,
                LaneAction::Busy => unreachable!(),
            }
        }
        out
    };
    let a = run();
    assert_eq!(a.len(), 6);
    assert_eq!(a, run());
}

// ---------------------------------------------------------------------------------------------
// DeliveryEngine (tokio, paused time)

/// An `Env` whose clocks follow tokio's (paused) time, with seeded randomness.
struct TokioEnv {
    start: tokio::time::Instant,
    rng: Mutex<u64>,
}

impl TokioEnv {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: tokio::time::Instant::now(),
            rng: Mutex::new(7),
        })
    }
}

impl Env for TokioEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(T0 as u64) + self.monotonic()
    }
    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        let mut s = self.rng.lock();
        for b in buf {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
    }
}

#[derive(Default)]
struct ScriptedSink {
    name: String,
    script: Mutex<VecDeque<Result<Receipt, DeliveryError>>>,
    seen: Mutex<Vec<(Batch, Duration)>>,
    clock: Option<tokio::time::Instant>,
    hang: bool,
}

impl ScriptedSink {
    fn new(name: &str, script: Vec<Result<Receipt, DeliveryError>>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            script: Mutex::new(script.into()),
            seen: Mutex::new(Vec::new()),
            clock: Some(tokio::time::Instant::now()),
            hang: false,
        })
    }
    fn seen(&self) -> Vec<(Batch, Duration)> {
        self.seen.lock().clone()
    }
    fn items(&self) -> Vec<String> {
        self.seen()
            .iter()
            .flat_map(|(b, _)| b.items.iter().map(|i| i.id.clone()))
            .collect()
    }
}

impl Sink for ScriptedSink {
    fn name(&self) -> &str {
        &self.name
    }
    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        Box::pin(async move {
            let at = self.clock.map(|c| c.elapsed()).unwrap_or_default();
            self.seen.lock().push((batch.clone(), at));
            if self.hang {
                std::future::pending::<()>().await;
            }
            let next = self.script.lock().pop_front();
            next.unwrap_or_else(|| ok(batch.items.len()))
        })
    }
}

fn spec(sink: Arc<ScriptedSink>, policy: LanePolicy) -> DestinationSpec {
    DestinationSpec {
        sink,
        opsec: OpsecPolicy::none(),
        policy,
        min_severity: None,
        kinds: None,
    }
}

fn engine(
    specs: Vec<DestinationSpec>,
) -> (
    DeliveryEngine,
    Arc<MemoryDeliveryLog>,
    Arc<MemoryDeadLetters>,
) {
    let log = Arc::new(MemoryDeliveryLog::new(1_000));
    let dead = Arc::new(MemoryDeadLetters::new(1_000));
    let e = DeliveryEngine::start(specs, TokioEnv::new(), log.clone(), dead.clone());
    (e, log, dead)
}

#[tokio::test(start_paused = true)]
async fn engine_routes_filters_and_drains() {
    let siem = ScriptedSink::new("siem", vec![]);
    let pager = ScriptedSink::new("pager", vec![]);
    let mut siem_spec = spec(siem.clone(), policy());
    siem_spec.opsec = OpsecPolicy::strict_default();
    let mut pager_spec = spec(pager.clone(), policy());
    pager_spec.min_severity = Some(Severity::High);
    pager_spec.kinds = Some([ItemKind::Alert].into_iter().collect::<BTreeSet<_>>());
    let (e, log, dead) = engine(vec![siem_spec, pager_spec]);

    let mut low = item("e1");
    low.kind = ItemKind::Event;
    low.severity = Some(Severity::Low);
    low.body = json!({"event_id": "e1", "rshoney": {"sensor": "decoy-17"}, "source": {"ip": "198.18.0.1"}});
    let r = e.submit(&low);
    assert_eq!(r.queued, vec!["siem"]);
    assert_eq!(r.not_routed, vec!["pager"]);
    let r = e.submit(&item("a1"));
    assert_eq!(r.queued, vec!["pager", "siem"]);

    let report = e.shutdown(Duration::from_secs(60)).await;
    assert_eq!(report.drained, vec!["pager", "siem"]);
    assert_eq!(report.dead_lettered, 0);
    assert_eq!(siem.items(), vec!["e1", "a1"]);
    assert_eq!(pager.items(), vec!["a1"]);
    // The opsec filter ran before the item left.
    let body = &siem.seen()[0].0.items[0].body;
    assert!(body["rshoney"].get("sensor").is_none(), "{body}");
    assert_eq!(body["source"]["ip"], "198.18.0.1");
    // Drain did not wait for the batching delay.
    assert!(siem.seen()[0].1 < Duration::from_millis(1_000));
    assert!(dead.is_empty());
    assert_eq!(
        log.records()
            .iter()
            .filter(|r| r.outcome == Outcome::Delivered)
            .count(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn engine_retries_with_backoff_and_stable_batch_id() {
    let sink = ScriptedSink::new("siem", vec![transient(None), transient(None)]);
    let (e, log, _) = engine(vec![spec(sink.clone(), policy())]);
    e.submit(&item("a1"));
    tokio::time::sleep(Duration::from_secs(30)).await;
    let seen = sink.seen();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|(b, _)| b.id == seen[0].0.id));
    assert_eq!(
        seen.iter().map(|(b, _)| b.attempt).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    // Linger 1 s, then +1 s, then +2 s.
    let at: Vec<u128> = seen.iter().map(|(_, t)| t.as_millis()).collect();
    assert_eq!(at, vec![1_000, 2_000, 4_000]);
    let outcomes: Vec<_> = log.records().into_iter().map(|r| r.outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            Outcome::Retrying { delay_ms: 1_000 },
            Outcome::Retrying { delay_ms: 2_000 },
            Outcome::Delivered
        ]
    );
    e.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn engine_dead_letters_and_requeues() {
    let sink = ScriptedSink::new("siem", vec![permanent()]);
    let (e, log, dead) = engine(vec![spec(sink.clone(), policy())]);
    e.submit(&item("a1"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(dead.len(), 1);
    assert_eq!(dead.snapshot()[0].reason, DeadLetterReason::Permanent);
    // After the operator fixes the destination, dead letters go back in the queue.
    assert_eq!(e.requeue_dead_letters(Some("siem")), 1);
    assert!(dead.is_empty());
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(sink.items(), vec!["a1", "a1"]);
    assert_eq!(log.records().last().unwrap().outcome, Outcome::Delivered);
    e.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn engine_queue_full_goes_to_dead_letters() {
    let sink = ScriptedSink::new("siem", vec![]);
    let mut p = policy();
    p.queue_capacity = 1;
    let (e, log, dead) = engine(vec![spec(sink, p)]);
    assert_eq!(e.submit(&item("a1")).queued, vec!["siem"]);
    let r = e.submit(&item("a2"));
    assert_eq!(r.rejected, vec!["siem"]);
    assert_eq!(dead.snapshot()[0].reason, DeadLetterReason::QueueFull);
    assert_eq!(dead.snapshot()[0].batch.items[0].id, "a2");
    assert_eq!(log.records()[0].class, ResponseClass::Dropped);
    e.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn engine_breaker_is_observable() {
    let sink = ScriptedSink::new("siem", (0..10).map(|_| transient(None)).collect());
    let mut p = policy();
    p.retry.max_attempts = 50;
    p.retry.initial_delay_ms = 100;
    p.retry.max_delay_ms = 100;
    p.breaker = BreakerPolicy {
        failure_threshold: 3,
        open_for_ms: 60_000,
    };
    let (e, _, _) = engine(vec![spec(sink.clone(), p)]);
    e.submit(&item("a1"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(matches!(e.breaker("siem"), Some(BreakerState::Open { .. })));
    assert_eq!(sink.seen().len(), 3, "no attempts while open");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(sink.seen().len(), 4, "one half-open probe");
    assert!(e.breaker("nope").is_none());
    let report = e.shutdown(Duration::from_secs(1)).await;
    assert_eq!(report.dead_lettered, 1);
}

#[tokio::test(start_paused = true)]
async fn engine_shutdown_deadline_dead_letters_stuck_work() {
    let sink = Arc::new(ScriptedSink {
        name: "slow".into(),
        hang: true,
        ..ScriptedSink::default()
    });
    let mut p = policy();
    p.attempt_timeout_ms = 3_600_000;
    let (e, log, dead) = engine(vec![spec(sink.clone(), p)]);
    e.submit(&item("a1"));
    e.submit(&item("a2"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let report = e.shutdown(Duration::from_secs(10)).await;
    assert!(report.drained.is_empty());
    assert_eq!(report.dead_lettered, 1);
    let letters = dead.snapshot();
    assert_eq!(letters[0].reason, DeadLetterReason::Shutdown);
    assert_eq!(letters[0].batch.items.len(), 2);
    assert!(
        log.records()
            .iter()
            .any(|r| r.detail == "shutdown deadline")
    );
}

#[tokio::test(start_paused = true)]
async fn engine_attempt_timeout_is_transient() {
    let sink = Arc::new(ScriptedSink {
        name: "slow".into(),
        hang: true,
        ..ScriptedSink::default()
    });
    let mut p = policy();
    p.attempt_timeout_ms = 2_000;
    let (e, log, _) = engine(vec![spec(sink, p)]);
    e.submit(&item("a1"));
    tokio::time::sleep(Duration::from_secs(4)).await;
    let r = &log.records()[0];
    assert_eq!(r.class, ResponseClass::Timeout);
    assert!(matches!(r.outcome, Outcome::Retrying { .. }));
    drop(e);
}
