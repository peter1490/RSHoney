//! Datagram plumbing of the sans-IO datagram services (`snmp`, `ike`).
//!
//! The node hands a datagram service one datagram at a time and sends back what
//! [`ServiceInstance::datagram`](crate::services::ServiceInstance::datagram) returns, to the
//! sender; it also calls the instance's timer hook
//! ([`ServiceInstance::tick`](crate::services::ServiceInstance::tick)) and sends what it
//! returns to peers that recently sent to the instance. The engines are sans-IO state
//! machines with timers of their own; this module drives them:
//!
//! * [`Driver`] runs the engine under a lock that is never held across an await, fires the
//!   engine's due timers on every datagram and every tick, and folds short engine-requested
//!   delays into the reply: when handling a datagram makes the engine schedule a delayed
//!   answer, the datagram's task waits, lock released, until the engine releases it, for at
//!   most [`DatagramSettings::max_fold_delay_ms`];
//! * due sends are routed to the sender of the datagram being handled, to another task
//!   waiting for that peer ([`Outbox`]), or to a bounded queue of unsolicited sends
//!   (retransmissions, answers released after the fold bound) that the next tick hands to
//!   the node ([`tick`]); the node checks each against its reflection and amplification
//!   guard;
//! * [`Aggregator`] turns the engines' one-event-per-datagram telemetry into a bounded stream:
//!   per source and time window, the first event of each kind is published, repeats are
//!   counted, and a summary closes the window; a global token bucket caps what is published,
//!   and what does not fit is merged into one overflow summary. Windows close on time at
//!   ticks, and all of them at shutdown ([`shutdown`]).
//!
//! Every bound is configurable in the service descriptor's `node` section.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, Env};
use rsh_core::Timestamp;
use rsh_core::event::{ActorBlock, Event, Payload, SessionBlock};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::events::Emitter;
use crate::shared::boxed;

/// Rounds of the fold loop for one datagram (each round waits for the engine's next timer).
const MAX_FOLD_ROUNDS: usize = 64;
/// Longest category label kept in a summary.
const MAX_CATEGORY_LEN: usize = 96;

fn bump(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Node-side behaviour of a datagram service (descriptor section `node`). These are host
/// protection bounds, not persona: the engine persona decides what is answered and when.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DatagramSettings {
    /// Longest wait, in milliseconds, for a delayed answer the engine scheduled for the
    /// datagram being handled. An answer the engine releases later is never sent.
    pub max_fold_delay_ms: u64,
    /// Answers kept for one waiting peer; beyond it they are dropped and counted.
    pub max_outbox_per_peer: usize,
    /// Largest datagram sent; larger answers are dropped and counted (the engines cap their
    /// answers first; this is a backstop).
    pub max_reply_bytes: usize,
    /// Engine events kept between two drains (one engine call); beyond it they are counted.
    pub max_engine_events: usize,
    /// Unsolicited sends (retransmissions, late answers) kept until the next tick; beyond
    /// it they are dropped and counted.
    pub max_unsolicited: usize,
    /// Telemetry aggregation.
    pub events: AggregationSettings,
}

impl Default for DatagramSettings {
    fn default() -> Self {
        Self {
            max_fold_delay_ms: 2_000,
            max_outbox_per_peer: 8,
            max_reply_bytes: 65_507,
            max_engine_events: 4_096,
            max_unsolicited: 256,
            events: AggregationSettings::default(),
        }
    }
}

impl DatagramSettings {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_outbox_per_peer == 0
            || self.max_reply_bytes == 0
            || self.max_engine_events == 0
            || self.max_unsolicited == 0
        {
            return Err(
                "node: max_outbox_per_peer, max_reply_bytes, max_engine_events and max_unsolicited must be positive"
                    .into(),
            );
        }
        self.events.validate()
    }
}

/// Per-source, per-window aggregation of telemetry (descriptor section `node.events`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AggregationSettings {
    /// Window length, in milliseconds, counted from a source's first datagram.
    pub window_ms: u64,
    /// Sources with an open window; the oldest window is closed early to make room.
    pub max_sources: usize,
    /// Distinct event kinds counted per window (and first occurrences published), credentials
    /// excepted.
    pub max_kinds_per_source: usize,
    /// Distinct credential attempts published per source and window (beyond, counted), so
    /// that protocol chatter never crowds credentials out and one source cannot spend the
    /// whole budget on a brute force.
    pub max_credentials_per_source: usize,
    /// Sample size of lists in summaries (overflow sources).
    pub max_samples: usize,
    /// Events published at once (token bucket burst), all sources together.
    pub burst: u32,
    /// Sustained events per second, all sources together.
    pub per_sec: u32,
}

impl Default for AggregationSettings {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_sources: 1_024,
            max_kinds_per_source: 32,
            max_credentials_per_source: 32,
            max_samples: 8,
            burst: 200,
            per_sec: 50,
        }
    }
}

impl AggregationSettings {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms == 0
            || self.max_sources == 0
            || self.max_kinds_per_source == 0
            || self.max_credentials_per_source == 0
            || self.burst == 0
        {
            return Err(
                "node.events: window_ms, max_sources, max_kinds_per_source, max_credentials_per_source and burst must be positive"
                    .into(),
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Engines
// ---------------------------------------------------------------------------------------------

/// A datagram an engine wants sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Out {
    /// Destination.
    pub peer: SocketAddr,
    /// Decoy address it leaves from.
    pub local: SocketAddr,
    /// Payload.
    pub bytes: Bytes,
}

/// What one engine call produced.
#[derive(Debug)]
pub struct Step<V> {
    /// Datagrams to send.
    pub outs: Vec<Out>,
    /// Telemetry, in order.
    pub events: Vec<V>,
}

impl<V> Default for Step<V> {
    fn default() -> Self {
        Self {
            outs: Vec::new(),
            events: Vec::new(),
        }
    }
}

/// A sans-IO datagram engine as the driver sees it.
pub trait Engine: Send + 'static {
    /// Telemetry item.
    type Event: Send + 'static;
    /// Feeds one datagram received from `peer` on decoy address `local`.
    fn datagram(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Step<Self::Event>;
    /// Fires the timers due at `now`.
    fn timeout(&mut self, now: Duration) -> Step<Self::Event>;
    /// When the next timer is due.
    fn next_timeout(&mut self) -> Option<Duration>;
    /// Delayed sends waiting for their time.
    fn pending(&self) -> usize;
    /// Publishes what the engine holds back (summaries it keeps open), at shutdown.
    fn flush(&mut self) -> Vec<Self::Event> {
        Vec::new()
    }
}

/// Engine observer target: events land here during an engine call and are drained right
/// after it, under the same lock, so each datagram gets the events it caused.
pub struct EventBuffer<T> {
    items: Mutex<Vec<T>>,
    max: usize,
    dropped: AtomicU64,
}

impl<T> std::fmt::Debug for EventBuffer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBuffer")
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

impl<T> EventBuffer<T> {
    /// A buffer keeping at most `max` events between drains.
    pub fn new(max: usize) -> Self {
        Self {
            items: Mutex::new(Vec::new()),
            max: max.max(1),
            dropped: AtomicU64::new(0),
        }
    }

    /// Adds one event (counted and discarded when full).
    pub fn push(&self, item: T) {
        let mut items = self.items.lock();
        if items.len() < self.max {
            items.push(item);
        } else {
            bump(&self.dropped, 1);
        }
    }

    /// Takes everything buffered.
    pub fn drain(&self) -> Vec<T> {
        std::mem::take(&mut *self.items.lock())
    }

    /// Events discarded because the buffer was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------------------------

type PeerKey = (SocketAddr, SocketAddr);

/// Sends that came due while another task held the engine, for tasks waiting on that peer.
#[derive(Debug)]
pub struct Outbox {
    waiters: HashMap<PeerKey, u32>,
    queued: HashMap<PeerKey, Vec<Bytes>>,
    max_per_peer: usize,
}

impl Outbox {
    /// An empty outbox.
    pub fn new(max_per_peer: usize) -> Self {
        Self {
            waiters: HashMap::new(),
            queued: HashMap::new(),
            max_per_peer: max_per_peer.max(1),
        }
    }

    /// A task starts waiting for `key`.
    pub fn register(&mut self, key: PeerKey) {
        let n = self.waiters.entry(key).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// A task stops waiting; returns the sends left over when nobody waits any more.
    pub fn unregister(&mut self, key: PeerKey) -> Vec<Bytes> {
        let last = match self.waiters.get_mut(&key) {
            Some(n) => {
                *n = n.saturating_sub(1);
                *n == 0
            }
            None => true,
        };
        if last {
            self.waiters.remove(&key);
            self.queued.remove(&key).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Queues a send for a waiting task. `false`: nobody waits or the queue is full.
    pub fn offer(&mut self, key: PeerKey, bytes: Bytes) -> bool {
        if !self.waiters.contains_key(&key) {
            return false;
        }
        let q = self.queued.entry(key).or_default();
        if q.len() >= self.max_per_peer {
            return false;
        }
        q.push(bytes);
        true
    }

    /// Takes the sends queued for `key`.
    pub fn take(&mut self, key: PeerKey) -> Vec<Bytes> {
        self.queued.remove(&key).unwrap_or_default()
    }

    /// Peers with a waiting task.
    pub fn waiting(&self) -> usize {
        self.waiters.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------

/// Counters of a driver.
#[derive(Debug, Default)]
pub struct DriverCounters {
    datagrams: AtomicU64,
    replies: AtomicU64,
    reply_bytes: AtomicU64,
    folded: AtomicU64,
    fold_expired: AtomicU64,
    unsolicited_queued: AtomicU64,
    unsolicited_handed: AtomicU64,
    unsolicited_dropped: AtomicU64,
    oversize_dropped: AtomicU64,
}

/// A snapshot of [`DriverCounters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DriverStats {
    /// Datagrams handed to the engine.
    pub datagrams: u64,
    /// Datagrams returned to the node for sending.
    pub replies: u64,
    /// Their bytes.
    pub reply_bytes: u64,
    /// Delayed answers delivered by waiting for them.
    pub folded: u64,
    /// Waits that ended before every delayed answer was released.
    pub fold_expired: u64,
    /// Sends with nobody waiting for them (retransmissions, late answers), queued for the
    /// next tick.
    pub unsolicited_queued: u64,
    /// Queued sends handed to the node by a tick (the node's guard may still refuse them).
    pub unsolicited_handed: u64,
    /// Unsolicited sends dropped because the queue was full (or oversize).
    pub unsolicited_dropped: u64,
    /// Answers above `max_reply_bytes`: never sent.
    pub oversize_dropped: u64,
}

impl DriverCounters {
    fn snapshot(&self) -> DriverStats {
        let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
        DriverStats {
            datagrams: l(&self.datagrams),
            replies: l(&self.replies),
            reply_bytes: l(&self.reply_bytes),
            folded: l(&self.folded),
            fold_expired: l(&self.fold_expired),
            unsolicited_queued: l(&self.unsolicited_queued),
            unsolicited_handed: l(&self.unsolicited_handed),
            unsolicited_dropped: l(&self.unsolicited_dropped),
            oversize_dropped: l(&self.oversize_dropped),
        }
    }
}

struct DriverState<E> {
    engine: E,
    outbox: Outbox,
    queue: VecDeque<Out>,
}

/// The result of one datagram.
#[derive(Debug)]
pub struct Ran<V> {
    /// Datagrams for the sender, in order.
    pub replies: Vec<Bytes>,
    /// Telemetry produced meanwhile (the datagram's and any timer's).
    pub events: Vec<V>,
}

/// Runs an engine for the node's datagram path.
pub struct Driver<E: Engine> {
    state: Mutex<DriverState<E>>,
    env: Arc<dyn Env>,
    settings: DatagramSettings,
    counters: DriverCounters,
}

impl<E: Engine> std::fmt::Debug for Driver<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver")
            .field("stats", &self.counters.snapshot())
            .finish_non_exhaustive()
    }
}

impl<E: Engine> Driver<E> {
    /// A driver over `engine`.
    pub fn new(engine: E, env: Arc<dyn Env>, settings: DatagramSettings) -> Self {
        Self {
            state: Mutex::new(DriverState {
                engine,
                outbox: Outbox::new(settings.max_outbox_per_peer),
                queue: VecDeque::new(),
            }),
            env,
            settings,
            counters: DriverCounters::default(),
        }
    }

    /// Counters.
    pub fn stats(&self) -> DriverStats {
        self.counters.snapshot()
    }

    /// Runs `f` on the engine (introspection).
    pub fn with_engine<R>(&self, f: impl FnOnce(&mut E) -> R) -> R {
        f(&mut self.state.lock().engine)
    }

    /// Peers with a task waiting for a delayed answer.
    pub fn waiting(&self) -> usize {
        self.state.lock().outbox.waiting()
    }

    fn route(
        &self,
        outbox: &mut Outbox,
        queue: &mut VecDeque<Out>,
        mine: Option<PeerKey>,
        outs: Vec<Out>,
        replies: &mut Vec<Bytes>,
    ) {
        for o in outs {
            let key = (o.peer, o.local);
            if Some(key) == mine {
                replies.push(o.bytes);
            } else if !outbox.offer(key, o.bytes.clone()) {
                self.enqueue(queue, o);
            }
        }
    }

    fn enqueue(&self, queue: &mut VecDeque<Out>, o: Out) {
        if queue.len() < self.settings.max_unsolicited.max(1)
            && o.bytes.len() <= self.settings.max_reply_bytes
        {
            queue.push_back(o);
            bump(&self.counters.unsolicited_queued, 1);
        } else {
            bump(&self.counters.unsolicited_dropped, 1);
        }
    }

    /// Timer path: fires the engine's due timers at `now` and returns the sends nobody waits
    /// for (queued since the last tick, and due now) with the telemetry produced.
    pub fn tick(&self, now: Duration) -> Step<E::Event> {
        let mut st = self.state.lock();
        let st = &mut *st;
        let due = st.engine.timeout(now);
        let mut none = Vec::new();
        self.route(&mut st.outbox, &mut st.queue, None, due.outs, &mut none);
        let outs: Vec<Out> = st.queue.drain(..).collect();
        bump(&self.counters.unsolicited_handed, as_u64(outs.len()));
        Step {
            outs,
            events: due.events,
        }
    }

    /// Shutdown path: what the engine holds back.
    pub fn flush(&self) -> Vec<E::Event> {
        self.state.lock().engine.flush()
    }

    /// Handles one datagram from `peer` to decoy address `local`: fires due timers, feeds
    /// the engine, waits for a delayed answer it scheduled (bounded), and returns the answers
    /// for the sender with the telemetry produced meanwhile.
    pub async fn run(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
        payload: &[u8],
        cancel: &CancellationToken,
    ) -> Ran<E::Event> {
        bump(&self.counters.datagrams, 1);
        let mine = (peer, local);
        let mut ran = Ran {
            replies: Vec::new(),
            events: Vec::new(),
        };
        let start = self.env.monotonic();
        let scheduled = {
            let mut st = self.state.lock();
            let st = &mut *st;
            let now = self.env.monotonic();
            let due = st.engine.timeout(now);
            self.route(
                &mut st.outbox,
                &mut st.queue,
                Some(mine),
                due.outs,
                &mut ran.replies,
            );
            ran.events.extend(due.events);
            let before = st.engine.pending();
            let step = st.engine.datagram(now, peer, local, payload);
            self.route(
                &mut st.outbox,
                &mut st.queue,
                Some(mine),
                step.outs,
                &mut ran.replies,
            );
            ran.events.extend(step.events);
            let scheduled = st.engine.pending().saturating_sub(before);
            if scheduled > 0 {
                st.outbox.register(mine);
            }
            scheduled
        };
        if scheduled > 0 {
            self.fold(mine, start, scheduled, cancel, &mut ran).await;
        }
        let max = self.settings.max_reply_bytes;
        let before = ran.replies.len();
        ran.replies.retain(|r| r.len() <= max);
        bump(
            &self.counters.oversize_dropped,
            as_u64(before.saturating_sub(ran.replies.len())),
        );
        bump(&self.counters.replies, as_u64(ran.replies.len()));
        bump(
            &self.counters.reply_bytes,
            ran.replies.iter().map(|r| as_u64(r.len())).sum(),
        );
        ran
    }

    /// Waits for the `scheduled` delayed answers of `mine`, firing the engine's timers as
    /// they come due, until the fold bound.
    async fn fold(
        &self,
        mine: PeerKey,
        start: Duration,
        scheduled: usize,
        cancel: &CancellationToken,
        ran: &mut Ran<E::Event>,
    ) {
        let bound = Duration::from_millis(self.settings.max_fold_delay_ms);
        let deadline = start.saturating_add(bound);
        let real_deadline = tokio::time::Instant::now() + bound;
        let first = ran.replies.len();
        for _ in 0..MAX_FOLD_ROUNDS {
            let next = {
                let mut st = self.state.lock();
                ran.replies.extend(st.outbox.take(mine));
                if ran.replies.len().saturating_sub(first) >= scheduled {
                    None
                } else {
                    st.engine.next_timeout()
                }
            };
            let Some(due) = next else { break };
            if due > deadline || tokio::time::Instant::now() >= real_deadline {
                break;
            }
            let now = self.env.monotonic();
            if due > now {
                let wait = due.saturating_sub(now).max(Duration::from_millis(1));
                tokio::select! {
                    () = tokio::time::sleep_until((tokio::time::Instant::now() + wait).min(real_deadline)) => {}
                    () = cancel.cancelled() => break,
                }
            }
            let mut st = self.state.lock();
            let st = &mut *st;
            let now = self.env.monotonic();
            let step = st.engine.timeout(now);
            self.route(
                &mut st.outbox,
                &mut st.queue,
                Some(mine),
                step.outs,
                &mut ran.replies,
            );
            ran.events.extend(step.events);
        }
        let mut st = self.state.lock();
        let st = &mut *st;
        ran.replies.extend(st.outbox.take(mine));
        // Answers that arrived for this peer after we stopped waiting leave with the next tick.
        for bytes in st.outbox.unregister(mine) {
            self.enqueue(
                &mut st.queue,
                Out {
                    peer: mine.0,
                    local: mine.1,
                    bytes,
                },
            );
        }
        let got = ran.replies.len().saturating_sub(first);
        bump(&self.counters.folded, as_u64(got));
        if got < scheduled {
            bump(&self.counters.fold_expired, 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Telemetry aggregation
// ---------------------------------------------------------------------------------------------

/// One telemetry item from an engine event.
#[derive(Debug)]
pub struct Item {
    /// Source address the activity belongs to.
    pub source: IpAddr,
    /// Published label of the kind (`request:get:response`, `credential:community`…). A
    /// small vocabulary from the engine's enums; never a secret.
    pub category: String,
    /// What makes two items the same within a window (hashed in memory, never published;
    /// may contain secrets).
    pub dedup: String,
    /// The event to publish when this is the first of its kind in the window; `None` for
    /// items that are only counted.
    pub event: Option<Box<Event>>,
}

impl Item {
    /// Credential attempts (category `credential:…`) have their own per-source limit.
    pub fn is_credential(&self) -> bool {
        is_credential(&self.category)
    }
}

fn is_credential(category: &str) -> bool {
    category.starts_with("credential:")
}

/// A closed window, published as the `aggregate` of a summary event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Summary {
    /// The source (absent when several sources were merged after the budget ran out).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// First source port seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// Decoy address of the first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    /// Node session of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Actor key of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Sources in this summary (1, or more after an overflow merge).
    pub sources: u64,
    /// Some of the merged sources.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sample_sources: Vec<IpAddr>,
    /// Window start (first datagram).
    pub start: Timestamp,
    /// Last datagram.
    pub end: Timestamp,
    /// Datagrams received.
    pub datagrams: u64,
    /// Their bytes.
    pub bytes_in: u64,
    /// Datagrams sent back.
    pub replies: u64,
    /// Their bytes.
    pub bytes_out: u64,
    /// Distinct source ports (bounded count).
    pub source_ports: u64,
    /// Items by kind.
    pub counts: BTreeMap<String, u64>,
    /// Items whose kind did not fit in the table.
    pub other_kinds: u64,
    /// Events published during the window.
    pub published: u64,
    /// Repeats of a kind already published (counted only).
    pub repeats: u64,
    /// Items not published because the event budget was spent.
    pub suppressed: u64,
}

impl Summary {
    fn merge(&mut self, w: &Summary, max_samples: usize) {
        self.sources = self.sources.saturating_add(w.sources);
        if let Some(s) = w.source
            && self.sample_sources.len() < max_samples
            && !self.sample_sources.contains(&s)
        {
            self.sample_sources.push(s);
        }
        if w.start < self.start {
            self.start = w.start;
        }
        if w.end > self.end {
            self.end = w.end;
        }
        self.datagrams = self.datagrams.saturating_add(w.datagrams);
        self.bytes_in = self.bytes_in.saturating_add(w.bytes_in);
        self.replies = self.replies.saturating_add(w.replies);
        self.bytes_out = self.bytes_out.saturating_add(w.bytes_out);
        self.source_ports = self.source_ports.saturating_add(w.source_ports);
        self.published = self.published.saturating_add(w.published);
        self.repeats = self.repeats.saturating_add(w.repeats);
        self.suppressed = self.suppressed.saturating_add(w.suppressed);
        self.other_kinds = self.other_kinds.saturating_add(w.other_kinds);
        for (k, v) in &w.counts {
            if let Some(c) = self.counts.get_mut(k) {
                *c = c.saturating_add(*v);
            } else if self.counts.len() < max_samples.saturating_mul(4).max(8) {
                self.counts.insert(k.clone(), *v);
            } else {
                self.other_kinds = self.other_kinds.saturating_add(*v);
            }
        }
    }
}

struct Window {
    opened: Duration,
    conn: ConnInfo,
    actor: Option<String>,
    summary: Summary,
    seen: HashSet<u64>,
    seen_credentials: HashSet<u64>,
    ports: HashSet<u16>,
}

struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Duration,
}

impl Bucket {
    fn new(cap: u32, per_sec: u32, now: Duration) -> Self {
        Self {
            tokens: f64::from(cap),
            cap: f64::from(cap),
            rate: f64::from(per_sec),
            last: now,
        }
    }

    fn take(&mut self, now: Duration) -> bool {
        let dt = now.saturating_sub(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source, per-window aggregation with a global publication budget.
pub struct Aggregator {
    settings: AggregationSettings,
    windows: HashMap<IpAddr, Window>,
    order: VecDeque<IpAddr>,
    closed: Vec<Summary>,
    overflow: Option<(Duration, Summary)>,
    budget: Bucket,
    hasher: RandomState,
    published: u64,
    suppressed: u64,
}

impl std::fmt::Debug for Aggregator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aggregator")
            .field("windows", &self.windows.len())
            .field("published", &self.published)
            .field("suppressed", &self.suppressed)
            .finish_non_exhaustive()
    }
}

/// Aggregation counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AggregatorStats {
    /// Open windows.
    pub windows: usize,
    /// Events published (items and summaries).
    pub published: u64,
    /// Items and summaries not published because the budget was spent (merged instead).
    pub suppressed: u64,
}

fn empty_summary(wall: Timestamp) -> Summary {
    Summary {
        source: None,
        source_port: None,
        local: None,
        session_id: None,
        actor: None,
        sources: 0,
        sample_sources: Vec::new(),
        start: wall,
        end: wall,
        datagrams: 0,
        bytes_in: 0,
        replies: 0,
        bytes_out: 0,
        source_ports: 0,
        counts: BTreeMap::new(),
        other_kinds: 0,
        published: 0,
        repeats: 0,
        suppressed: 0,
    }
}

impl Aggregator {
    /// An aggregator starting at monotonic time `now`.
    pub fn new(settings: AggregationSettings, now: Duration) -> Self {
        let budget = Bucket::new(settings.burst, settings.per_sec, now);
        Self {
            settings,
            windows: HashMap::new(),
            order: VecDeque::new(),
            closed: Vec::new(),
            overflow: None,
            budget,
            hasher: RandomState::new(),
            published: 0,
            suppressed: 0,
        }
    }

    /// Counters.
    pub fn stats(&self) -> AggregatorStats {
        AggregatorStats {
            windows: self.windows.len(),
            published: self.published,
            suppressed: self.suppressed,
        }
    }

    fn window_len(&self) -> Duration {
        Duration::from_millis(self.settings.window_ms.max(1))
    }

    fn close(&mut self, ip: IpAddr) {
        if let Some(w) = self.windows.remove(&ip) {
            let mut s = w.summary;
            s.source_ports = as_u64(w.ports.len());
            self.closed.push(s);
        }
    }

    /// Records one datagram of `conn`'s peer (opening its window when needed).
    pub fn datagram(
        &mut self,
        now: Duration,
        wall: Timestamp,
        conn: &ConnInfo,
        actor: Option<&str>,
        bytes: usize,
    ) {
        let ip = conn.peer.ip();
        if !self.windows.contains_key(&ip) {
            while self.windows.len() >= self.settings.max_sources.max(1) {
                match self.order.pop_front() {
                    Some(old) => self.close(old),
                    None => break,
                }
            }
            let mut summary = empty_summary(wall);
            summary.source = Some(ip);
            summary.source_port = Some(conn.peer.port());
            summary.local = Some(conn.local);
            summary.session_id = Some(conn.session_id.clone());
            summary.actor = actor.map(str::to_owned);
            summary.sources = 1;
            self.windows.insert(
                ip,
                Window {
                    opened: now,
                    conn: conn.clone(),
                    actor: actor.map(str::to_owned),
                    summary,
                    seen: HashSet::new(),
                    seen_credentials: HashSet::new(),
                    ports: HashSet::new(),
                },
            );
            self.order.push_back(ip);
        }
        if let Some(w) = self.windows.get_mut(&ip) {
            let s = &mut w.summary;
            s.datagrams = s.datagrams.saturating_add(1);
            s.bytes_in = s.bytes_in.saturating_add(as_u64(bytes));
            s.end = wall;
            if w.ports.len() < 64 {
                w.ports.insert(conn.peer.port());
            }
        }
    }

    /// Records the answers sent to `source`.
    pub fn replied(&mut self, source: IpAddr, count: usize, bytes: usize) {
        if let Some(w) = self.windows.get_mut(&source) {
            let s = &mut w.summary;
            s.replies = s.replies.saturating_add(as_u64(count));
            s.bytes_out = s.bytes_out.saturating_add(as_u64(bytes));
        }
    }

    /// Offers one item; returns the event to publish now, stamped for its source, if any.
    /// `current` is the connection of the datagram being handled (events are built with its
    /// emitter and re-stamped when the item belongs to another source).
    pub fn offer(
        &mut self,
        now: Duration,
        wall: Timestamp,
        item: Item,
        current: &ConnInfo,
    ) -> Option<Box<Event>> {
        let hash = self.hasher.hash_one(item.dedup.as_str());
        let credential = item.is_credential();
        let mut category = item.category;
        if category.len() > MAX_CATEGORY_LEN {
            let mut cut = MAX_CATEGORY_LEN;
            while !category.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            category.truncate(cut);
        }
        let max_kinds = self.settings.max_kinds_per_source;
        let max_credentials = self.settings.max_credentials_per_source;
        let Some(w) = self.windows.get_mut(&item.source) else {
            // An item for a source without an open window (a timer's event about an earlier
            // source): published if the budget allows, otherwise counted in the overflow.
            if item.event.is_some() && self.budget.take(now) {
                self.published = self.published.saturating_add(1);
                let mut e = item.event?;
                if item.source != current.peer.ip() {
                    restamp(&mut e, item.source, None, None, None, None);
                }
                return Some(e);
            }
            if item.event.is_some() {
                self.suppressed = self.suppressed.saturating_add(1);
                let ov = self
                    .overflow
                    .get_or_insert_with(|| (now, empty_summary(wall)));
                ov.1.suppressed = ov.1.suppressed.saturating_add(1);
            }
            return None;
        };
        let s = &mut w.summary;
        if let Some(c) = s.counts.get_mut(&category) {
            *c = c.saturating_add(1);
        } else {
            let (same_class, limit) = if credential {
                (
                    s.counts.keys().filter(|k| is_credential(k)).count(),
                    max_credentials,
                )
            } else {
                (
                    s.counts.keys().filter(|k| !is_credential(k)).count(),
                    max_kinds,
                )
            };
            if same_class < limit {
                s.counts.insert(category, 1);
            } else {
                s.other_kinds = s.other_kinds.saturating_add(1);
            }
        }
        let event = item.event?;
        let (seen, limit) = if credential {
            (&mut w.seen_credentials, max_credentials)
        } else {
            (&mut w.seen, max_kinds)
        };
        let first = if seen.contains(&hash) {
            false
        } else if seen.len() < limit {
            seen.insert(hash);
            true
        } else {
            false
        };
        if !first {
            s.repeats = s.repeats.saturating_add(1);
            return None;
        }
        if !self.budget.take(now) {
            s.suppressed = s.suppressed.saturating_add(1);
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        s.published = s.published.saturating_add(1);
        self.published = self.published.saturating_add(1);
        let mut e = event;
        if item.source != current.peer.ip() {
            restamp(
                &mut e,
                item.source,
                Some(w.conn.peer.port()),
                Some(w.conn.local),
                Some(&w.conn.session_id),
                w.actor.as_deref(),
            );
        }
        Some(e)
    }

    /// Closes the windows that ended by `now` (and those evicted earlier) and returns the
    /// summaries to publish within the budget; the rest is merged into one overflow summary,
    /// published at most once per window length.
    pub fn close_due(&mut self, now: Duration) -> Vec<Summary> {
        let len = self.window_len();
        loop {
            let due = match self.order.front().and_then(|ip| self.windows.get(ip)) {
                Some(w) => w.opened.saturating_add(len) <= now,
                None => false,
            };
            if !due {
                break;
            }
            if let Some(ip) = self.order.pop_front() {
                self.close(ip);
            }
        }
        let mut out = Vec::new();
        for s in std::mem::take(&mut self.closed) {
            let needed = s.datagrams > 1 || s.repeats > 0 || s.suppressed > 0 || s.other_kinds > 0;
            if !needed {
                continue;
            }
            if self.budget.take(now) {
                self.published = self.published.saturating_add(1);
                out.push(s);
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
                let max_samples = self.settings.max_samples;
                let ov = self
                    .overflow
                    .get_or_insert_with(|| (now, empty_summary(s.start)));
                if ov.1.sources == 0 && ov.1.datagrams == 0 {
                    ov.1.start = s.start;
                }
                ov.1.merge(&s, max_samples);
            }
        }
        let overflow_due = self
            .overflow
            .as_ref()
            .is_some_and(|(since, _)| since.saturating_add(len) <= now);
        if overflow_due
            && self.budget.take(now)
            && let Some((_, s)) = self.overflow.take()
        {
            self.published = self.published.saturating_add(1);
            out.push(s);
        }
        out
    }

    /// Closes every window (shutdown, tests) and returns what [`Self::close_due`] would.
    pub fn close_all(&mut self, now: Duration) -> Vec<Summary> {
        while let Some(ip) = self.order.pop_front() {
            self.close(ip);
        }
        if let Some((since, _)) = self.overflow.as_mut() {
            *since = Duration::ZERO;
        }
        self.close_due(now)
    }
}

/// Re-stamps an event built with the emitter of another source's datagram.
pub fn restamp(
    e: &mut Event,
    source: IpAddr,
    port: Option<u16>,
    local: Option<SocketAddr>,
    session: Option<&str>,
    actor: Option<&str>,
) {
    let src = e.source.get_or_insert_with(Default::default);
    src.ip = Some(source);
    src.port = port;
    if let Some(l) = local {
        let dst = e.destination.get_or_insert_with(Default::default);
        dst.ip = Some(l.ip());
        dst.port = Some(l.port());
    }
    e.network_mut().network_type = Some(if source.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned());
    e.rshoney.session = session.map(|s| SessionBlock {
        id: Some(s.to_owned()),
        ..SessionBlock::default()
    });
    e.rshoney.actor = actor.map(|a| {
        let mut block = ActorBlock::default();
        block
            .extra
            .insert("key".to_owned(), serde_json::Value::String(a.to_owned()));
        block
    });
}

/// Builds the summary event of a closed window: `payload` carries `aggregate` in its extra
/// keys (the caller chooses the dataset), stamped for the window's source.
pub fn summary_event(emitter: &Emitter, payload: Payload, summary: &Summary) -> Box<Event> {
    let mut e = boxed::event(emitter, payload);
    e.event.action = Some("datagram-summary".into());
    e.event.start = Some(summary.start);
    e.event.end = Some(summary.end);
    e.event.duration = summary
        .end
        .duration_since(summary.start)
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    match summary.source {
        Some(ip) => restamp(
            &mut e,
            ip,
            summary.source_port,
            summary.local,
            summary.session_id.as_deref(),
            summary.actor.as_deref(),
        ),
        None => {
            e.source = None;
            e.rshoney.session = None;
            e.rshoney.actor = None;
        }
    }
    e
}

/// Serves one datagram of the node's datagram path: runs the engine through `driver`, turns
/// its events into items with `items`, aggregates them, closes due windows (their summaries
/// built with `summary_payload`) and publishes what passed, then returns the answers.
pub async fn serve<E: Engine>(
    driver: &Driver<E>,
    telemetry: &Mutex<Aggregator>,
    env: &Arc<dyn Env>,
    payload: &[u8],
    ctx: &crate::services::SessionCtx,
    mut items: impl FnMut(E::Event, &Emitter) -> Vec<Item>,
    summary_payload: impl Fn(&Summary) -> Payload,
) -> Vec<Bytes> {
    let conn = &ctx.conn;
    let ran = driver
        .run(conn.peer, conn.local, payload, &ctx.cancel)
        .await;
    let events = {
        let now = env.monotonic();
        let wall = Timestamp::now(env.as_ref());
        let mut agg = telemetry.lock();
        agg.datagram(now, wall, conn, ctx.actor.as_deref(), payload.len());
        agg.replied(
            conn.peer.ip(),
            ran.replies.len(),
            ran.replies.iter().map(Bytes::len).sum(),
        );
        let mut out = Vec::new();
        for ev in ran.events {
            for item in items(ev, &ctx.emitter) {
                if let Some(e) = agg.offer(now, wall, item, conn) {
                    out.push(e);
                }
            }
        }
        for s in agg.close_due(now) {
            out.push(summary_event(&ctx.emitter, summary_payload(&s), &s));
        }
        out
    };
    for e in events {
        boxed::emit(&ctx.emitter, e).await;
    }
    ran.replies
}

/// Serves one timer tick: fires the engine's due timers, hands the queued unsolicited sends
/// to the node (counted as answers in their source's window), aggregates the timers'
/// telemetry and publishes the windows that ended.
pub async fn tick<E: Engine>(
    driver: &Driver<E>,
    telemetry: &Mutex<Aggregator>,
    now: Duration,
    ctx: &crate::services::TickCtx,
    mut items: impl FnMut(E::Event, &Emitter) -> Vec<Item>,
    summary_payload: impl Fn(&Summary) -> Payload,
) -> Vec<crate::services::DatagramOut> {
    let step = driver.tick(now);
    let conn = ctx.emitter.conn();
    let events = {
        let wall = Timestamp::now(ctx.env.as_ref());
        let mut agg = telemetry.lock();
        for o in &step.outs {
            agg.replied(o.peer.ip(), 1, o.bytes.len());
        }
        let mut out = Vec::new();
        for ev in step.events {
            for item in items(ev, &ctx.emitter) {
                if let Some(e) = agg.offer(now, wall, item, &conn) {
                    out.push(e);
                }
            }
        }
        for s in agg.close_due(now) {
            out.push(summary_event(&ctx.emitter, summary_payload(&s), &s));
        }
        out
    };
    for e in events {
        boxed::emit(&ctx.emitter, e).await;
    }
    step.outs
        .into_iter()
        .map(|o| crate::services::DatagramOut {
            peer: o.peer,
            local: o.local,
            bytes: o.bytes,
        })
        .collect()
}

/// Shutdown: publishes what the engine holds back and closes every window.
pub async fn shutdown<E: Engine>(
    driver: &Driver<E>,
    telemetry: &Mutex<Aggregator>,
    ctx: &crate::services::TickCtx,
    mut items: impl FnMut(E::Event, &Emitter) -> Vec<Item>,
    summary_payload: impl Fn(&Summary) -> Payload,
) {
    let flushed = driver.flush();
    let conn = ctx.emitter.conn();
    let events = {
        let now = ctx.env.monotonic();
        let wall = Timestamp::now(ctx.env.as_ref());
        let mut agg = telemetry.lock();
        let mut out = Vec::new();
        for ev in flushed {
            for item in items(ev, &ctx.emitter) {
                if let Some(e) = agg.offer(now, wall, item, &conn) {
                    out.push(e);
                }
            }
        }
        for s in agg.close_all(now) {
            out.push(summary_event(&ctx.emitter, summary_payload(&s), &s));
        }
        out
    };
    for e in events {
        boxed::emit(&ctx.emitter, e).await;
    }
}

/// The `aggregate` value of a summary.
pub fn summary_value(summary: &Summary) -> serde_json::Value {
    serde_json::to_value(summary).unwrap_or(serde_json::Value::Null)
}

/// The name of a serde enum value (unit variant, or the tag of a tagged variant).
pub fn variant_name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Object(m)) => m
            .get("kind")
            .or_else(|| m.get("layer"))
            .and_then(|k| k.as_str())
            .map(str::to_owned)
            .or_else(|| m.keys().next().cloned())
            .unwrap_or_else(|| "unknown".into()),
        _ => "unknown".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::Transport;
    use rsh_core::event::AnomalyDetail;

    fn conn(ip: [u8; 4], port: u16) -> ConnInfo {
        ConnInfo {
            peer: SocketAddr::from((ip, port)),
            local: SocketAddr::from(([192, 0, 2, 10], 161)),
            transport: Transport::Udp,
            decoy_id: "dcy_test".into(),
            session_id: "ses_test".into(),
            tls: None,
        }
    }

    fn ts() -> Timestamp {
        Timestamp::from_unix_seconds(1_767_225_600).expect("timestamp")
    }

    fn item(ip: [u8; 4], kind: &str) -> Item {
        let e = Event::from_payload(
            ts(),
            Payload::Anomaly(AnomalyDetail {
                protocol: Some("snmp".into()),
                code: Some(kind.into()),
                ..AnomalyDetail::default()
            }),
        );
        Item {
            source: IpAddr::from(ip),
            category: kind.into(),
            dedup: kind.into(),
            event: Some(Box::new(e)),
        }
    }

    fn settings() -> AggregationSettings {
        AggregationSettings {
            window_ms: 1_000,
            max_sources: 4,
            max_kinds_per_source: 3,
            max_credentials_per_source: 2,
            max_samples: 2,
            burst: 5,
            per_sec: 0,
        }
    }

    #[test]
    fn credentials_are_never_crowded_out_but_are_bounded() {
        let mut a = Aggregator::new(
            AggregationSettings {
                burst: 100,
                ..settings()
            },
            Duration::ZERO,
        );
        let ip = [203, 0, 113, 7];
        let c = conn(ip, 4000);
        let t = Duration::from_millis(1);
        a.datagram(t, ts(), &c, None, 40);
        for kind in ["a", "b", "c", "d"] {
            let _ = a.offer(t, ts(), item(ip, kind), &c);
        }
        // Three kinds published, the fourth counted; credentials still go through.
        let cred = |n: u8| Item {
            category: "credential:community:rejected".into(),
            dedup: format!("credential|guess-{n}"),
            ..item(ip, "x")
        };
        assert!(a.offer(t, ts(), cred(1), &c).is_some());
        assert!(a.offer(t, ts(), cred(1), &c).is_none(), "same attempt");
        assert!(a.offer(t, ts(), cred(2), &c).is_some());
        assert!(a.offer(t, ts(), cred(3), &c).is_none(), "per-source limit");
        let s = a.close_all(Duration::from_secs(5));
        assert_eq!(s.len(), 1);
        assert_eq!(
            s[0].counts.get("credential:community:rejected"),
            Some(&4),
            "{s:?}"
        );
        assert_eq!(s[0].other_kinds, 1, "{s:?}");
        assert_eq!(s[0].repeats, 3, "{s:?}");
    }

    #[test]
    fn first_of_a_kind_is_published_repeats_are_counted() {
        let mut a = Aggregator::new(settings(), Duration::ZERO);
        let c = conn([203, 0, 113, 1], 4000);
        let t = Duration::from_millis(10);
        a.datagram(t, ts(), &c, None, 40);
        assert!(
            a.offer(t, ts(), item([203, 0, 113, 1], "get"), &c)
                .is_some()
        );
        a.datagram(t, ts(), &c, None, 40);
        assert!(
            a.offer(t, ts(), item([203, 0, 113, 1], "get"), &c)
                .is_none()
        );
        assert!(a.close_due(t).is_empty());
        let s = a.close_due(Duration::from_millis(1_100));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].datagrams, 2);
        assert_eq!(s[0].repeats, 1);
        assert_eq!(s[0].counts.get("get"), Some(&2));
        assert_eq!(a.stats().windows, 0);
    }

    #[test]
    fn the_budget_caps_publication_and_merges_the_rest() {
        let mut a = Aggregator::new(settings(), Duration::ZERO);
        let t = Duration::from_millis(1);
        let mut published = 0;
        for i in 0..50u8 {
            let c = conn([198, 51, 100, i], 1000);
            a.datagram(t, ts(), &c, None, 10);
            a.datagram(t, ts(), &c, None, 10);
            if a.offer(t, ts(), item([198, 51, 100, i], "get"), &c)
                .is_some()
            {
                published += 1;
            }
        }
        // Burst 5, no refill: at most five items, and four open windows at any time.
        assert_eq!(published, 5);
        assert!(a.stats().windows <= 4);
        let summaries = a.close_all(Duration::from_secs(10));
        assert!(summaries.len() <= 1, "{summaries:?}");
        assert!(a.stats().suppressed > 0);
    }

    #[test]
    fn outbox_only_keeps_sends_for_waiting_peers() {
        let mut o = Outbox::new(2);
        let k = (
            SocketAddr::from(([203, 0, 113, 9], 1)),
            SocketAddr::from(([192, 0, 2, 10], 161)),
        );
        assert!(!o.offer(k, Bytes::from_static(b"x")));
        o.register(k);
        assert!(o.offer(k, Bytes::from_static(b"a")));
        assert!(o.offer(k, Bytes::from_static(b"b")));
        assert!(!o.offer(k, Bytes::from_static(b"c")));
        assert_eq!(o.take(k).len(), 2);
        assert!(o.offer(k, Bytes::from_static(b"d")));
        assert_eq!(o.unregister(k).len(), 1);
        assert_eq!(o.waiting(), 0);
    }

    #[test]
    fn variant_names() {
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum U {
            OneThing,
        }
        #[derive(Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum T {
            TooShort { len: usize },
        }
        assert_eq!(variant_name(&U::OneThing), "one_thing");
        assert_eq!(variant_name(&T::TooShort { len: 1 }), "too_short");
    }
}
