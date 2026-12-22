//! The delivery engine: reliable, observable, bounded delivery to every destination.
//!
//! Per destination there is one [`Lane`], a sans-IO state machine owning a bounded queue, the
//! batch being sent or awaiting retry, a circuit breaker and a token-bucket rate limit. All its
//! decisions take the monotonic time and randomness from [`rsh_base::Env`], so a lane's timeline
//! is deterministic under `TestEnv`. [`DeliveryEngine`] drives one lane per destination on tokio.
//!
//! Semantics:
//! * **At least once.** A batch keeps its id (the idempotency key) across retries; sinks also
//!   skip requests already accepted. A batch can still be delivered twice (lost response,
//!   shutdown during delivery); receivers deduplicate on the key.
//! * **Retry** on transient failures with exponential backoff and jitter, never earlier than a
//!   destination's `Retry-After` (capped); permanent failures and exhausted retries go to the
//!   dead-letter store.
//! * **Circuit breaker**: after `failure_threshold` consecutive transient failures the lane
//!   stops sending for `open_for_ms`, then lets one probe through (half-open); success closes
//!   it, failure re-opens it.
//! * **Rate limit**: one token per request batch.
//! * **Audit**: every attempt is written to the [`DeliveryLog`] (what, where, when, response
//!   class).
//! * **Drain**: [`DeliveryEngine::shutdown`] stops intake, flushes queues without waiting for
//!   batching delays, and dead-letters whatever is left at the deadline.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::alert::Severity;
use crate::opsec::{OpsecFilter, OpsecPolicy};
use crate::sink::{Batch, DeliveryError, DeliveryItem, ItemKind, Receipt, ResponseClass, Sink};
use crate::timestamp::Timestamp;

pub mod durable;
mod letters;
pub mod outbox;
pub use durable::{FileDeadLetterConfig, FileDeadLetters, FileDeliveryLog, FileLogConfig};

/// Retry settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetryPolicy {
    /// Attempts in total (first try included).
    pub max_attempts: u32,
    /// First retry delay, milliseconds.
    pub initial_delay_ms: u64,
    /// Longest delay, milliseconds.
    pub max_delay_ms: u64,
    /// Growth factor per attempt.
    pub multiplier: u32,
    /// Jitter: up to this percentage of the delay is randomly removed (0 = none, 100 = full
    /// jitter).
    pub jitter_percent: u8,
    /// Longest `Retry-After` honoured, milliseconds (a destination cannot park a lane forever).
    pub max_retry_after_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            initial_delay_ms: 1_000,
            max_delay_ms: 300_000,
            multiplier: 2,
            jitter_percent: 20,
            max_retry_after_ms: 3_600_000,
        }
    }
}

/// Backoff before retry number `retry` (1 = first retry), jitter drawn from `env`.
pub fn backoff(p: &RetryPolicy, retry: u32, env: &dyn Env) -> Duration {
    let exp = retry.saturating_sub(1).min(63);
    let factor = u64::from(p.multiplier.max(1))
        .checked_pow(exp)
        .unwrap_or(u64::MAX);
    let base = p
        .initial_delay_ms
        .saturating_mul(factor)
        .min(p.max_delay_ms);
    let jitter = u64::from(p.jitter_percent.min(100));
    let span = base.saturating_mul(jitter) / 100;
    let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
    let cut = if span == 0 {
        0
    } else {
        // Uniform in [0, span].
        u64::try_from(u128::from(r) * u128::from(span) / u128::from(u64::MAX)).unwrap_or(span)
    };
    Duration::from_millis(base.saturating_sub(cut))
}

/// Circuit-breaker settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BreakerPolicy {
    /// Consecutive transient failures that open the breaker (0 disables it).
    pub failure_threshold: u32,
    /// How long the breaker stays open before a probe, milliseconds.
    pub open_for_ms: u64,
}

impl Default for BreakerPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            open_for_ms: 30_000,
        }
    }
}

/// Breaker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BreakerState {
    /// Sending normally.
    Closed {
        /// Consecutive transient failures.
        failures: u32,
    },
    /// Not sending until the monotonic instant `until`.
    Open {
        /// Monotonic time.
        #[serde(with = "duration_ms")]
        until: Duration,
    },
    /// The next send is a probe.
    HalfOpen,
}

mod duration_ms {
    use std::time::Duration;
    pub fn serialize<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Token bucket settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    /// Sends per second on average (0 = unlimited).
    pub per_second: u32,
    /// Sends allowed in a burst.
    pub burst: u32,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            per_second: 0,
            burst: 10,
        }
    }
}

/// A token bucket on monotonic time. One token = 1 000 000 micro-tokens.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    limit: RateLimit,
    micro: u64,
    last: Duration,
}

const MICRO: u64 = 1_000_000;

impl TokenBucket {
    /// A full bucket.
    pub fn new(limit: RateLimit, now: Duration) -> Self {
        let micro = u64::from(limit.burst.max(1)).saturating_mul(MICRO);
        Self {
            limit,
            micro,
            last: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let elapsed = now.saturating_sub(self.last);
        self.last = self.last.max(now);
        // per_second tokens per second = per_second * 1e6 micro per 1e9 ns.
        let add = elapsed.as_nanos() * u128::from(self.limit.per_second) / 1_000;
        let cap = u64::from(self.limit.burst.max(1)).saturating_mul(MICRO);
        let add = u64::try_from(add).unwrap_or(u64::MAX);
        self.micro = self.micro.saturating_add(add).min(cap);
    }

    /// Takes a token, or returns when one will be available.
    pub fn try_take(&mut self, now: Duration) -> Result<(), Duration> {
        if self.limit.per_second == 0 {
            return Ok(());
        }
        self.refill(now);
        if self.micro >= MICRO {
            self.micro = self.micro.saturating_sub(MICRO);
            return Ok(());
        }
        let missing = MICRO.saturating_sub(self.micro);
        let ns = u128::from(missing) * 1_000 / u128::from(self.limit.per_second);
        let wait = Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX).max(1));
        Err(now.saturating_add(wait))
    }
}

/// Lane settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LanePolicy {
    /// Most items waiting in the queue.
    pub queue_capacity: usize,
    /// Most items per batch.
    pub batch_max_items: usize,
    /// Longest wait for a batch to fill, milliseconds.
    pub batch_linger_ms: u64,
    /// Time allowed for one delivery attempt, milliseconds.
    pub attempt_timeout_ms: u64,
    /// Retry.
    pub retry: RetryPolicy,
    /// Circuit breaker.
    pub breaker: BreakerPolicy,
    /// Rate limit.
    pub rate: RateLimit,
}

impl Default for LanePolicy {
    fn default() -> Self {
        Self {
            queue_capacity: 10_000,
            batch_max_items: 100,
            batch_linger_ms: 1_000,
            attempt_timeout_ms: 30_000,
            retry: RetryPolicy::default(),
            breaker: BreakerPolicy::default(),
            rate: RateLimit::default(),
        }
    }
}

/// Why a batch was dead-lettered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadLetterReason {
    /// The destination refused it permanently.
    Permanent,
    /// Every attempt failed.
    RetriesExhausted,
    /// The queue was full when it arrived.
    QueueFull,
    /// Still undelivered at the shutdown deadline.
    Shutdown,
}

/// A batch that could not be delivered.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeadLetter {
    /// Destination.
    pub destination: String,
    /// The batch (items already through the opsec filter).
    pub batch: Batch,
    /// Why.
    pub reason: DeadLetterReason,
    /// The last error, if any.
    pub error: Option<DeliveryError>,
    /// When.
    pub at: Timestamp,
}

/// Where dead letters go.
pub trait DeadLetterStore: Send + Sync + 'static {
    /// Stores one. An item is held once per destination: items an older letter of the same
    /// destination holds are taken away from it, so storing a replayed batch again replaces it.
    fn put(&self, letter: DeadLetter);
    /// Removes and returns every letter for `destination` (all when `None`).
    fn take(&self, destination: Option<&str>) -> Vec<DeadLetter>;
    /// Number stored.
    fn len(&self) -> usize;
    /// Whether empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// An in-memory, bounded dead-letter store (oldest dropped and counted beyond capacity).
#[derive(Debug)]
pub struct MemoryDeadLetters {
    inner: Mutex<(letters::Letters, u64)>,
    capacity: usize,
    dropped: AtomicU64,
}

impl MemoryDeadLetters {
    /// A store holding at most `capacity` letters.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new((letters::Letters::default(), 0)),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
        }
    }

    /// Letters dropped because the store was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// A copy of the stored letters.
    pub fn snapshot(&self) -> Vec<DeadLetter> {
        self.inner.lock().0.snapshot()
    }
}

impl DeadLetterStore for MemoryDeadLetters {
    fn put(&self, letter: DeadLetter) {
        let mut guard = self.inner.lock();
        let (live, next_seq) = &mut *guard;
        *next_seq = next_seq.saturating_add(1);
        live.insert(*next_seq, letter);
        while live.len() > self.capacity && live.evict_oldest().is_some() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn take(&self, destination: Option<&str>) -> Vec<DeadLetter> {
        let taken = self.inner.lock().0.take(destination);
        taken.into_iter().map(|(_, d)| d).collect()
    }

    fn len(&self) -> usize {
        self.inner.lock().0.len()
    }
}

/// Outcome of one attempt, as recorded in the delivery log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// Delivered.
    Delivered,
    /// Will be retried after `delay_ms`.
    Retrying {
        /// Delay before the next attempt.
        delay_ms: u64,
    },
    /// Dead-lettered.
    DeadLettered {
        /// Why.
        reason: DeadLetterReason,
    },
}

/// One line of the delivery audit trail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    /// Wall-clock time.
    pub at: Timestamp,
    /// Destination.
    pub destination: String,
    /// Batch id (idempotency key).
    pub batch_id: String,
    /// Attempt number.
    pub attempt: u32,
    /// Item ids.
    pub items: Vec<String>,
    /// Response class.
    pub class: ResponseClass,
    /// HTTP status, if any.
    pub status: Option<u16>,
    /// Outcome.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// Redacted detail.
    pub detail: String,
}

/// The delivery audit trail.
pub trait DeliveryLog: Send + Sync + 'static {
    /// Records one attempt.
    fn record(&self, record: DeliveryRecord);
}

/// An in-memory, bounded delivery log.
#[derive(Debug)]
pub struct MemoryDeliveryLog {
    inner: Mutex<VecDeque<DeliveryRecord>>,
    capacity: usize,
    dropped: AtomicU64,
}

impl MemoryDeliveryLog {
    /// A log holding at most `capacity` records.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
        }
    }

    /// A copy of the records.
    pub fn records(&self) -> Vec<DeliveryRecord> {
        self.inner.lock().iter().cloned().collect()
    }

    /// Records dropped because the log was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl DeliveryLog for MemoryDeliveryLog {
    fn record(&self, record: DeliveryRecord) {
        let mut q = self.inner.lock();
        if q.len() >= self.capacity {
            q.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(record);
    }
}

/// What a lane wants to do next.
#[derive(Clone, Debug, PartialEq)]
pub enum LaneAction {
    /// Send this batch now, then report with [`Lane::on_result`].
    Send(Batch),
    /// Nothing to do before this monotonic instant (or until new items arrive).
    WaitUntil(Duration),
    /// Nothing queued.
    Idle,
    /// A batch is in flight.
    Busy,
}

/// Something that happened in a lane.
#[derive(Clone, Debug, PartialEq)]
pub enum LaneEvent {
    /// An attempt finished (delivered, retrying or dead-lettered).
    Attempt(DeliveryRecord),
    /// A batch was dead-lettered. It comes before the [`LaneEvent::Attempt`] that says so:
    /// handled in order, the letter is stored before anything records that it was.
    DeadLettered(DeadLetter),
    /// The breaker opened until the monotonic instant.
    BreakerOpened(Duration),
    /// The breaker moved to half-open.
    BreakerHalfOpen,
    /// The breaker closed after a successful probe.
    BreakerClosed,
}

#[derive(Clone, Debug)]
struct Queued {
    item: DeliveryItem,
    at: Duration,
}

#[derive(Clone, Debug)]
struct Pending {
    batch: Batch,
    next_at: Duration,
}

/// The per-destination state machine.
#[derive(Debug)]
pub struct Lane {
    name: String,
    policy: LanePolicy,
    queue: VecDeque<Queued>,
    pending: Option<Pending>,
    in_flight: bool,
    breaker: BreakerState,
    bucket: TokenBucket,
    draining: bool,
}

impl Lane {
    /// An empty lane.
    pub fn new(name: &str, policy: LanePolicy, now: Duration) -> Self {
        let bucket = TokenBucket::new(policy.rate.clone(), now);
        Self {
            name: name.to_owned(),
            policy,
            queue: VecDeque::new(),
            pending: None,
            in_flight: false,
            breaker: BreakerState::Closed { failures: 0 },
            bucket,
            draining: false,
        }
    }

    /// Destination name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Breaker state.
    pub fn breaker(&self) -> BreakerState {
        self.breaker
    }

    /// Items queued (not counting the pending batch).
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Whether nothing is queued, pending or in flight.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.pending.is_none() && !self.in_flight
    }

    /// Stops batching delays: batches are formed as soon as items are present.
    pub fn set_draining(&mut self) {
        self.draining = true;
    }

    /// Queues an item, or gives it back when the queue is full.
    pub fn enqueue(&mut self, item: DeliveryItem, now: Duration) -> Result<(), DeliveryItem> {
        if self.queue.len() >= self.policy.queue_capacity {
            return Err(item);
        }
        self.queue.push_back(Queued { item, at: now });
        Ok(())
    }

    /// The next action at monotonic time `now`. Batch ids are drawn from `env`.
    pub fn next_action(&mut self, now: Duration, env: &dyn Env) -> (LaneAction, Vec<LaneEvent>) {
        let mut events = Vec::new();
        if self.in_flight {
            return (LaneAction::Busy, events);
        }
        if self.pending.is_none() {
            let Some(oldest) = self.queue.front() else {
                return (LaneAction::Idle, events);
            };
            let linger = Duration::from_millis(self.policy.batch_linger_ms);
            let ready_at = oldest.at.saturating_add(linger);
            let full = self.queue.len() >= self.policy.batch_max_items.max(1);
            if !full && !self.draining && now < ready_at {
                return (LaneAction::WaitUntil(ready_at), events);
            }
            let n = self.queue.len().min(self.policy.batch_max_items.max(1));
            let items: Vec<DeliveryItem> = self.queue.drain(..n).map(|q| q.item).collect();
            let id = format!("bt-{}", hex::encode(rsh_base::random_array::<10>(env)));
            self.pending = Some(Pending {
                batch: Batch {
                    id,
                    destination: self.name.clone(),
                    attempt: 0,
                    items,
                },
                next_at: now,
            });
        }
        let Some(p) = self.pending.as_mut() else {
            return (LaneAction::Idle, events);
        };
        if now < p.next_at {
            return (LaneAction::WaitUntil(p.next_at), events);
        }
        match self.breaker {
            BreakerState::Open { until } if now < until => {
                return (LaneAction::WaitUntil(until), events);
            }
            BreakerState::Open { .. } => {
                self.breaker = BreakerState::HalfOpen;
                events.push(LaneEvent::BreakerHalfOpen);
            }
            _ => {}
        }
        if let Err(at) = self.bucket.try_take(now) {
            return (LaneAction::WaitUntil(at), events);
        }
        p.batch.attempt = p.batch.attempt.saturating_add(1);
        self.in_flight = true;
        (LaneAction::Send(p.batch.clone()), events)
    }

    fn breaker_failure(&mut self, now: Duration, events: &mut Vec<LaneEvent>) {
        let threshold = self.policy.breaker.failure_threshold;
        if threshold == 0 {
            return;
        }
        let open_until = now.saturating_add(Duration::from_millis(self.policy.breaker.open_for_ms));
        match self.breaker {
            BreakerState::Closed { failures } => {
                let f = failures.saturating_add(1);
                if f >= threshold {
                    self.breaker = BreakerState::Open { until: open_until };
                    events.push(LaneEvent::BreakerOpened(open_until));
                } else {
                    self.breaker = BreakerState::Closed { failures: f };
                }
            }
            BreakerState::HalfOpen | BreakerState::Open { .. } => {
                self.breaker = BreakerState::Open { until: open_until };
                events.push(LaneEvent::BreakerOpened(open_until));
            }
        }
    }

    fn breaker_success(&mut self, events: &mut Vec<LaneEvent>) {
        if self.breaker == BreakerState::HalfOpen {
            events.push(LaneEvent::BreakerClosed);
        }
        self.breaker = BreakerState::Closed { failures: 0 };
    }

    /// Reports the result of the batch returned by the last [`LaneAction::Send`].
    pub fn on_result(
        &mut self,
        now: Duration,
        wall: Timestamp,
        result: Result<Receipt, DeliveryError>,
        env: &dyn Env,
    ) -> Vec<LaneEvent> {
        let mut events = Vec::new();
        self.in_flight = false;
        let Some(p) = self.pending.take() else {
            return events;
        };
        let name = self.name.clone();
        let record = |class, status, outcome, detail: String| DeliveryRecord {
            at: wall,
            destination: name.clone(),
            batch_id: p.batch.id.clone(),
            attempt: p.batch.attempt,
            items: p.batch.items.iter().map(|i| i.id.clone()).collect(),
            class,
            status,
            outcome,
            detail: crate::escape::visible(&detail, 1024),
        };
        match result {
            Ok(r) => {
                self.breaker_success(&mut events);
                events.push(LaneEvent::Attempt(record(
                    r.class,
                    r.status,
                    Outcome::Delivered,
                    format!("{} request(s), {} bytes", r.requests, r.bytes),
                )));
            }
            Err(e) if e.is_retryable() => {
                self.breaker_failure(now, &mut events);
                if p.batch.attempt >= self.policy.retry.max_attempts.max(1) {
                    let reason = DeadLetterReason::RetriesExhausted;
                    let attempted = record(
                        e.class(),
                        e.status(),
                        Outcome::DeadLettered { reason },
                        e.detail().to_owned(),
                    );
                    events.push(LaneEvent::DeadLettered(DeadLetter {
                        destination: self.name.clone(),
                        batch: p.batch,
                        reason,
                        error: Some(e),
                        at: wall,
                    }));
                    events.push(LaneEvent::Attempt(attempted));
                } else {
                    let mut delay = backoff(&self.policy.retry, p.batch.attempt, env);
                    if let Some(ra) = e.retry_after() {
                        let cap = Duration::from_millis(self.policy.retry.max_retry_after_ms);
                        delay = delay.max(ra.min(cap));
                    }
                    events.push(LaneEvent::Attempt(record(
                        e.class(),
                        e.status(),
                        Outcome::Retrying {
                            delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        },
                        e.detail().to_owned(),
                    )));
                    self.pending = Some(Pending {
                        next_at: now.saturating_add(delay),
                        batch: p.batch,
                    });
                }
            }
            Err(e) => {
                // The destination answered: it is reachable, whatever it thought of the batch.
                if matches!(
                    e.class(),
                    ResponseClass::ClientError | ResponseClass::Redirect
                ) {
                    self.breaker_success(&mut events);
                }
                let reason = DeadLetterReason::Permanent;
                let attempted = record(
                    e.class(),
                    e.status(),
                    Outcome::DeadLettered { reason },
                    e.detail().to_owned(),
                );
                events.push(LaneEvent::DeadLettered(DeadLetter {
                    destination: self.name.clone(),
                    batch: p.batch,
                    reason,
                    error: Some(e),
                    at: wall,
                }));
                events.push(LaneEvent::Attempt(attempted));
            }
        }
        events
    }

    /// Empties the lane (shutdown deadline): the pending batch and the queue become dead
    /// letters.
    pub fn abandon(&mut self, wall: Timestamp, env: &dyn Env) -> Vec<DeadLetter> {
        let mut out = Vec::new();
        self.in_flight = false;
        if let Some(p) = self.pending.take() {
            out.push(DeadLetter {
                destination: self.name.clone(),
                batch: p.batch,
                reason: DeadLetterReason::Shutdown,
                error: None,
                at: wall,
            });
        }
        while !self.queue.is_empty() {
            let n = self.queue.len().min(self.policy.batch_max_items.max(1));
            let items: Vec<DeliveryItem> = self.queue.drain(..n).map(|q| q.item).collect();
            out.push(DeadLetter {
                destination: self.name.clone(),
                batch: Batch {
                    id: format!("bt-{}", hex::encode(rsh_base::random_array::<10>(env))),
                    destination: self.name.clone(),
                    attempt: 0,
                    items,
                },
                reason: DeadLetterReason::Shutdown,
                error: None,
                at: wall,
            });
        }
        out
    }
}

/// One destination for the engine.
pub struct DestinationSpec {
    /// The sink.
    pub sink: Arc<dyn Sink>,
    /// Opsec rules applied to every item before it is queued.
    pub opsec: OpsecPolicy,
    /// Lane settings.
    pub policy: LanePolicy,
    /// Items below this severity are not routed here (items without severity always are).
    pub min_severity: Option<Severity>,
    /// When set, only these item kinds are routed here.
    pub kinds: Option<BTreeSet<ItemKind>>,
}

struct LaneHandle {
    lane: Arc<Mutex<Lane>>,
    notify: Arc<Notify>,
    opsec: OpsecFilter,
    min_severity: Option<Severity>,
    kinds: Option<BTreeSet<ItemKind>>,
    task: Option<JoinHandle<()>>,
}

/// Result of [`DeliveryEngine::submit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmitReport {
    /// Destinations the item was queued for.
    pub queued: Vec<String>,
    /// Destinations that do not take this item (severity or kind routing).
    pub not_routed: Vec<String>,
    /// Destinations whose queue was full (the item was dead-lettered there).
    pub rejected: Vec<String>,
}

/// Result of [`DeliveryEngine::shutdown`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Destinations that finished every queued item before the deadline.
    pub drained: Vec<String>,
    /// Batches dead-lettered at the deadline.
    pub dead_lettered: usize,
}

struct Shared {
    env: Arc<dyn Env>,
    log: Arc<dyn DeliveryLog>,
    dead: Arc<dyn DeadLetterStore>,
    stopping: AtomicBool,
}

impl Shared {
    fn handle_events(&self, events: Vec<LaneEvent>) {
        for e in events {
            match e {
                LaneEvent::Attempt(r) => {
                    tracing::debug!(
                        destination = %r.destination,
                        batch = %r.batch_id,
                        attempt = r.attempt,
                        class = ?r.class,
                        status = ?r.status,
                        "delivery attempt"
                    );
                    self.log.record(r);
                }
                LaneEvent::DeadLettered(d) => {
                    tracing::warn!(destination = %d.destination, batch = %d.batch.id, reason = ?d.reason, "dead-lettered");
                    self.dead.put(d);
                }
                LaneEvent::BreakerOpened(_) => tracing::warn!("circuit breaker opened"),
                LaneEvent::BreakerHalfOpen => tracing::info!("circuit breaker half-open"),
                LaneEvent::BreakerClosed => tracing::info!("circuit breaker closed"),
            }
        }
    }
}

/// Drives one lane per destination on tokio.
pub struct DeliveryEngine {
    lanes: BTreeMap<String, LaneHandle>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for DeliveryEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryEngine")
            .field("destinations", &self.lanes.keys().collect::<Vec<_>>())
            .finish()
    }
}

async fn run_lane(
    lane: Arc<Mutex<Lane>>,
    notify: Arc<Notify>,
    sink: Arc<dyn Sink>,
    shared: Arc<Shared>,
    attempt_timeout: Duration,
) {
    loop {
        let env = shared.env.as_ref();
        let (action, events) = lane.lock().next_action(env.monotonic(), env);
        shared.handle_events(events);
        match action {
            LaneAction::Send(batch) => {
                let result = match tokio::time::timeout(attempt_timeout, sink.deliver(&batch)).await
                {
                    Ok(r) => r,
                    Err(_) => Err(DeliveryError::transient(
                        ResponseClass::Timeout,
                        "attempt timed out",
                    )),
                };
                let events =
                    lane.lock()
                        .on_result(env.monotonic(), Timestamp::now(env), result, env);
                shared.handle_events(events);
            }
            LaneAction::WaitUntil(t) => {
                let d = t.saturating_sub(env.monotonic());
                tokio::select! {
                    () = tokio::time::sleep(d) => {}
                    () = notify.notified() => {}
                }
            }
            LaneAction::Idle | LaneAction::Busy => {
                if shared.stopping.load(Ordering::SeqCst) && lane.lock().is_empty() {
                    return;
                }
                notify.notified().await;
            }
        }
    }
}

impl DeliveryEngine {
    /// Starts one worker per destination. Must be called inside a tokio runtime.
    pub fn start(
        destinations: Vec<DestinationSpec>,
        env: Arc<dyn Env>,
        log: Arc<dyn DeliveryLog>,
        dead: Arc<dyn DeadLetterStore>,
    ) -> Self {
        let shared = Arc::new(Shared {
            env,
            log,
            dead,
            stopping: AtomicBool::new(false),
        });
        let mut lanes = BTreeMap::new();
        for d in destinations {
            let name = d.sink.name().to_owned();
            let lane = Arc::new(Mutex::new(Lane::new(
                &name,
                d.policy.clone(),
                shared.env.monotonic(),
            )));
            let notify = Arc::new(Notify::new());
            let task = tokio::spawn(run_lane(
                lane.clone(),
                notify.clone(),
                d.sink.clone(),
                shared.clone(),
                Duration::from_millis(d.policy.attempt_timeout_ms.max(1)),
            ));
            lanes.insert(
                name,
                LaneHandle {
                    lane,
                    notify,
                    opsec: d.opsec.compile(),
                    min_severity: d.min_severity,
                    kinds: d.kinds,
                    task: Some(task),
                },
            );
        }
        Self { lanes, shared }
    }

    /// Routes an item to every destination that takes it, after that destination's opsec
    /// filter. Refused once shutdown has started.
    pub fn submit(&self, item: &DeliveryItem) -> SubmitReport {
        let mut report = SubmitReport::default();
        let stopping = self.shared.stopping.load(Ordering::SeqCst);
        for (name, h) in &self.lanes {
            let routed = h
                .min_severity
                .is_none_or(|min| item.severity.is_none_or(|s| s >= min))
                && h.kinds.as_ref().is_none_or(|k| k.contains(&item.kind));
            if !routed {
                report.not_routed.push(name.clone());
                continue;
            }
            let filtered = DeliveryItem {
                id: item.id.clone(),
                kind: item.kind,
                severity: item.severity,
                body: h.opsec.apply(&item.body),
            };
            let env = self.shared.env.as_ref();
            let result = if stopping {
                Err(filtered)
            } else {
                h.lane.lock().enqueue(filtered, env.monotonic())
            };
            match result {
                Ok(()) => {
                    h.notify.notify_one();
                    report.queued.push(name.clone());
                }
                Err(it) => {
                    let wall = Timestamp::now(env);
                    let batch = Batch {
                        id: format!("bt-{}", hex::encode(rsh_base::random_array::<10>(env))),
                        destination: name.clone(),
                        attempt: 0,
                        items: vec![it],
                    };
                    let reason = if stopping {
                        DeadLetterReason::Shutdown
                    } else {
                        DeadLetterReason::QueueFull
                    };
                    let record = DeliveryRecord {
                        at: wall,
                        destination: name.clone(),
                        batch_id: batch.id.clone(),
                        attempt: 0,
                        items: vec![item.id.clone()],
                        class: ResponseClass::Dropped,
                        status: None,
                        outcome: Outcome::DeadLettered { reason },
                        detail: "not queued".into(),
                    };
                    // Stored first: a crash in between must not leave a record of a letter
                    // that does not exist.
                    self.shared.dead.put(DeadLetter {
                        destination: name.clone(),
                        batch,
                        reason,
                        error: None,
                        at: wall,
                    });
                    self.shared.log.record(record);
                    report.rejected.push(name.clone());
                }
            }
        }
        report
    }

    /// Re-queues dead letters of `destination` (all destinations when `None`) for another
    /// round of attempts. Returns the number of items re-queued. Letters of destinations this
    /// engine does not have are left alone, and items a full queue cannot take stay dead
    /// letters. Re-queued items are held in memory like any queued item.
    pub fn requeue_dead_letters(&self, destination: Option<&str>) -> usize {
        let mut n = 0usize;
        let lanes = self
            .lanes
            .iter()
            .filter(|(name, _)| destination.is_none_or(|d| d == name.as_str()));
        for (name, h) in lanes {
            for mut d in self.shared.dead.take(Some(name)) {
                let now = self.shared.env.monotonic();
                let mut left = Vec::new();
                {
                    let mut lane = h.lane.lock();
                    for it in std::mem::take(&mut d.batch.items) {
                        match lane.enqueue(it, now) {
                            Ok(()) => n = n.saturating_add(1),
                            Err(it) => left.push(it),
                        }
                    }
                }
                if !left.is_empty() {
                    d.batch.items = left;
                    self.shared.dead.put(d);
                }
            }
            h.notify.notify_one();
        }
        n
    }

    /// Breaker state of a destination.
    pub fn breaker(&self, destination: &str) -> Option<BreakerState> {
        self.lanes.get(destination).map(|h| h.lane.lock().breaker())
    }

    /// Stops intake, flushes every queue without batching delays, waits up to `grace`, then
    /// dead-letters whatever is left.
    pub async fn shutdown(mut self, grace: Duration) -> DrainReport {
        self.shared.stopping.store(true, Ordering::SeqCst);
        for h in self.lanes.values() {
            h.lane.lock().set_draining();
            h.notify.notify_one();
        }
        let mut report = DrainReport::default();
        let deadline = tokio::time::Instant::now() + grace;
        for (name, h) in self.lanes.iter_mut() {
            // The handle stays in its lane while it is awaited: if this future is dropped
            // part-way (the caller was cancelled), `Drop` still finds and aborts the worker.
            // Taking it out first would detach a worker that keeps delivering.
            let Some(task) = h.task.as_mut() else {
                continue;
            };
            match tokio::time::timeout_at(deadline, task).await {
                Ok(_) => {
                    h.task = None;
                    report.drained.push(name.clone());
                }
                Err(_) => {
                    if let Some(task) = h.task.take() {
                        task.abort();
                    }
                    let env = self.shared.env.as_ref();
                    let letters = h.lane.lock().abandon(Timestamp::now(env), env);
                    report.dead_lettered = report.dead_lettered.saturating_add(letters.len());
                    for d in letters {
                        let record = DeliveryRecord {
                            at: d.at,
                            destination: d.destination.clone(),
                            batch_id: d.batch.id.clone(),
                            attempt: d.batch.attempt,
                            items: d.batch.items.iter().map(|i| i.id.clone()).collect(),
                            class: ResponseClass::Dropped,
                            status: None,
                            outcome: Outcome::DeadLettered {
                                reason: DeadLetterReason::Shutdown,
                            },
                            detail: "shutdown deadline".into(),
                        };
                        self.shared.dead.put(d);
                        self.shared.log.record(record);
                    }
                }
            }
        }
        report
    }
}

impl Drop for DeliveryEngine {
    fn drop(&mut self) {
        for h in self.lanes.values_mut() {
            if let Some(t) = h.task.take() {
                t.abort();
            }
        }
    }
}
