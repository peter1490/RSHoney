//! In-memory bus with the same delivery semantics as the JetStream backend.
//!
//! For tests and single-process development. Streams, durable consumers, deduplication,
//! retention by age, size and count, acknowledgement waits, negative acknowledgements with
//! delay, delivery limits and dead-lettering, and key-value buckets with TTL, compare-and-set
//! and watch all behave as they do on JetStream (see the shared test suite). State lives for
//! the life of the [`MemoryBus`] value and its clones.
//!
//! Timers (acknowledgement wait, redelivery delay, TTL, retention age, deduplication window)
//! run on [`rsh_base::Env::monotonic`]; the wait in [`Consumer::fetch`] runs on the tokio
//! clock.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::Bound;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;
use parking_lot::Mutex;
use rsh_base::Env;
use tokio::sync::{Notify, broadcast};

use crate::config::{
    ConsumerSpec, KvBucketSpec, ProvisionReport, StartTimeSpec, StreamSpec, Topology,
};
use crate::error::BusError;
use crate::message::{
    Acker, DeadLetterReason, Delivery, DeliveryParts, Headers, OutboundMessage, PublishAck,
    dead_letter_message, header,
};
use crate::subject::{patterns_overlap, subject_matches, validate_key, validate_key_pattern};
use crate::telemetry::{BusEvent, Telemetry};
use crate::traits::{
    Consumer, ConsumerSource, KeyListing, KvEntry, KvEvent, KvSource, KvStore, Provisioner,
    Publisher, ttl_secs,
};

/// Default largest payload accepted, matching the NATS server default (1 MiB).
pub const DEFAULT_MAX_PAYLOAD: usize = 1024 * 1024;
/// Capacity of each key-value watch channel; a watcher that falls further behind gets
/// [`BusError::WatchLagged`].
pub const WATCH_CAPACITY: usize = 1024;

struct StoredMsg {
    subject: String,
    headers: Headers,
    payload: Bytes,
    published: SystemTime,
    stored_at: Duration,
    size: u64,
}

#[derive(Clone, Copy)]
enum FlightState {
    Pending { deadline: Duration },
    Waiting { available_at: Duration },
}

struct InFlight {
    deliveries: u32,
    state: FlightState,
}

struct MemConsumerState {
    spec: ConsumerSpec,
    next_seq: u64,
    in_flight: BTreeMap<u64, InFlight>,
}

struct MemStream {
    spec: StreamSpec,
    msgs: BTreeMap<u64, StoredMsg>,
    next_seq: u64,
    bytes: u64,
    dedup: HashMap<String, (u64, Duration)>,
    dedup_order: VecDeque<(Duration, String)>,
    consumers: BTreeMap<String, MemConsumerState>,
}

impl MemStream {
    fn new(spec: StreamSpec) -> Self {
        Self {
            spec,
            msgs: BTreeMap::new(),
            next_seq: 1,
            bytes: 0,
            dedup: HashMap::new(),
            dedup_order: VecDeque::new(),
            consumers: BTreeMap::new(),
        }
    }

    fn pop_oldest(&mut self) {
        if let Some((_, m)) = self.msgs.pop_first() {
            self.bytes = self.bytes.saturating_sub(m.size);
        }
    }

    fn enforce_limits(&mut self, now: Duration) {
        let max_age = Duration::from_secs(self.spec.max_age_secs);
        if self.spec.max_age_secs > 0 {
            while self
                .msgs
                .first_key_value()
                .is_some_and(|(_, m)| now.saturating_sub(m.stored_at) > max_age)
            {
                self.pop_oldest();
            }
        }
        while self.spec.max_messages > 0 && self.msgs.len() as u64 > self.spec.max_messages {
            self.pop_oldest();
        }
        while self.spec.max_bytes > 0 && self.bytes > self.spec.max_bytes && !self.msgs.is_empty() {
            self.pop_oldest();
        }
        let window = Duration::from_secs(self.spec.duplicate_window_secs);
        while let Some((at, _)) = self.dedup_order.front() {
            if now.saturating_sub(*at) <= window {
                break;
            }
            if let Some((_, key)) = self.dedup_order.pop_front()
                && self
                    .dedup
                    .get(&key)
                    .is_some_and(|(_, t)| now.saturating_sub(*t) > window)
            {
                self.dedup.remove(&key);
            }
        }
    }
}

#[derive(Default)]
struct State {
    streams: BTreeMap<String, MemStream>,
    buckets: BTreeMap<String, Arc<MemKvBucket>>,
    /// Counter naming ephemeral (start-time) consumers.
    next_ephemeral: u64,
}

struct Inner {
    env: Arc<dyn Env>,
    telemetry: Telemetry,
    max_payload: usize,
    state: Mutex<State>,
    notify: Notify,
}

/// The in-memory bus. Cheap to clone; clones share state.
#[derive(Clone)]
pub struct MemoryBus {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for MemoryBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBus").finish_non_exhaustive()
    }
}

impl MemoryBus {
    /// A new, empty bus. Provision it before publishing.
    pub fn new(env: Arc<dyn Env>, telemetry: Telemetry) -> Self {
        Self::with_max_payload(env, telemetry, DEFAULT_MAX_PAYLOAD)
    }

    /// A new bus that refuses payloads above `max_payload` bytes.
    pub fn with_max_payload(env: Arc<dyn Env>, telemetry: Telemetry, max_payload: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                env,
                telemetry,
                max_payload,
                state: Mutex::new(State::default()),
                notify: Notify::new(),
            }),
        }
    }

    /// A handle that can only publish, like a farm node's write-only credential.
    pub fn publisher(&self) -> MemoryPublisher {
        MemoryPublisher { bus: self.clone() }
    }

    /// Number of messages currently stored in `stream`.
    pub fn stream_len(&self, stream: &str) -> Option<usize> {
        self.inner
            .state
            .lock()
            .streams
            .get(stream)
            .map(|s| s.msgs.len())
    }

    fn now(&self) -> Duration {
        self.inner.env.monotonic()
    }
}

fn publish_locked(
    state: &mut State,
    msg: &OutboundMessage,
    max_payload: usize,
    now: Duration,
    wall: SystemTime,
) -> Result<PublishAck, BusError> {
    msg.validate(max_payload)?;
    let stream = state
        .streams
        .values_mut()
        .find(|s| {
            s.spec
                .subjects
                .iter()
                .any(|p| subject_matches(p, &msg.subject))
        })
        .ok_or_else(|| BusError::NoStream(msg.subject.clone()))?;
    let limit = stream.spec.max_message_bytes as usize;
    if limit > 0 && msg.payload.len() > limit {
        return Err(BusError::TooLarge {
            size: msg.payload.len(),
            limit,
        });
    }
    stream.enforce_limits(now);
    if let Some(key) = msg.headers.get(header::IDEMPOTENCY_KEY)
        && let Some((seq, _)) = stream.dedup.get(key)
    {
        return Ok(PublishAck {
            stream: stream.spec.name.clone(),
            sequence: *seq,
            duplicate: true,
        });
    }
    let seq = stream.next_seq;
    stream.next_seq = seq.saturating_add(1);
    let size = msg.encoded_len() as u64;
    stream.msgs.insert(
        seq,
        StoredMsg {
            subject: msg.subject.clone(),
            headers: msg.headers.clone(),
            payload: msg.payload.clone(),
            published: wall,
            stored_at: now,
            size,
        },
    );
    stream.bytes = stream.bytes.saturating_add(size);
    if let Some(key) = msg.headers.get(header::IDEMPOTENCY_KEY) {
        stream.dedup.insert(key.to_owned(), (seq, now));
        stream.dedup_order.push_back((now, key.to_owned()));
    }
    stream.enforce_limits(now);
    Ok(PublishAck {
        stream: stream.spec.name.clone(),
        sequence: seq,
        duplicate: false,
    })
}

#[async_trait]
impl Publisher for MemoryBus {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        let now = self.now();
        let wall = self.inner.env.now();
        let ack = {
            let mut st = self.inner.state.lock();
            publish_locked(&mut st, &msg, self.inner.max_payload, now, wall)?
        };
        self.inner.notify.notify_waiters();
        Ok(ack)
    }

    /// One message at a time costs nothing in memory.
    fn batches_in_order(&self) -> bool {
        true
    }
}

/// Publish-only handle on a [`MemoryBus`].
#[derive(Clone, Debug)]
pub struct MemoryPublisher {
    bus: MemoryBus,
}

#[async_trait]
impl Publisher for MemoryPublisher {
    async fn publish(&self, msg: OutboundMessage) -> Result<PublishAck, BusError> {
        self.bus.publish(msg).await
    }

    fn batches_in_order(&self) -> bool {
        true
    }
}

#[async_trait]
impl Provisioner for MemoryBus {
    async fn provision(&self, topology: &Topology) -> Result<ProvisionReport, BusError> {
        topology.validate()?;
        let mut st = self.inner.state.lock();
        for spec in &topology.streams {
            for other in st.streams.values() {
                if other.spec.name == spec.name {
                    continue;
                }
                for a in &spec.subjects {
                    if other.spec.subjects.iter().any(|b| patterns_overlap(a, b)) {
                        return Err(BusError::InvalidConfig(format!(
                            "stream {} overlaps existing stream {}",
                            spec.name, other.spec.name
                        )));
                    }
                }
            }
        }
        let mut report = ProvisionReport::default();
        for spec in &topology.streams {
            match st.streams.get_mut(&spec.name) {
                Some(s) => s.spec = spec.clone(),
                None => {
                    st.streams
                        .insert(spec.name.clone(), MemStream::new(spec.clone()));
                }
            }
            report.streams.push(spec.name.clone());
        }
        for spec in &topology.consumers {
            let stream = st
                .streams
                .get_mut(&spec.stream)
                .ok_or_else(|| BusError::StreamNotFound(spec.stream.clone()))?;
            match stream.consumers.get_mut(&spec.name) {
                Some(c) => c.spec = spec.clone(),
                None => {
                    let first = stream
                        .msgs
                        .first_key_value()
                        .map_or(stream.next_seq, |(k, _)| *k);
                    stream.consumers.insert(
                        spec.name.clone(),
                        MemConsumerState {
                            spec: spec.clone(),
                            next_seq: first,
                            in_flight: BTreeMap::new(),
                        },
                    );
                }
            }
            report
                .consumers
                .push(format!("{}/{}", spec.stream, spec.name));
        }
        for spec in &topology.kv_buckets {
            match st.buckets.get(&spec.bucket) {
                Some(b) => *b.spec.lock() = spec.clone(),
                None => {
                    let b = Arc::new(MemKvBucket::new(spec.clone(), self.inner.env.clone()));
                    st.buckets.insert(spec.bucket.clone(), b);
                }
            }
            report.kv_buckets.push(spec.bucket.clone());
        }
        Ok(report)
    }
}

#[async_trait]
impl ConsumerSource for MemoryBus {
    async fn bind_consumer(&self, stream: &str, name: &str) -> Result<Arc<dyn Consumer>, BusError> {
        let st = self.inner.state.lock();
        let s = st
            .streams
            .get(stream)
            .ok_or_else(|| BusError::StreamNotFound(stream.to_owned()))?;
        if !s.consumers.contains_key(name) {
            return Err(BusError::ConsumerNotFound(name.to_owned()));
        }
        Ok(Arc::new(MemoryConsumer {
            bus: self.clone(),
            stream: stream.to_owned(),
            name: name.to_owned(),
            ephemeral: false,
        }))
    }

    async fn bind_from_time(&self, spec: &StartTimeSpec) -> Result<Arc<dyn Consumer>, BusError> {
        spec.validate()?;
        let mut st = self.inner.state.lock();
        let State {
            streams,
            next_ephemeral,
            ..
        } = &mut *st;
        let s = streams
            .get_mut(&spec.stream)
            .ok_or_else(|| BusError::StreamNotFound(spec.stream.clone()))?;
        let name = loop {
            *next_ephemeral = next_ephemeral.saturating_add(1);
            let candidate = format!("rsh-start-time-{next_ephemeral}");
            if !s.consumers.contains_key(&candidate) {
                break candidate;
            }
        };
        let first = s
            .msgs
            .iter()
            .find(|(_, m)| m.published >= spec.start)
            .map_or(s.next_seq, |(k, _)| *k);
        let consumer_spec = ConsumerSpec {
            stream: spec.stream.clone(),
            name: name.clone(),
            filter_subjects: spec.filter_subjects.clone(),
            ack_wait_ms: spec.ack_wait_ms,
            max_deliveries: spec.max_deliveries,
            dead_letter_subject: spec.dead_letter_subject.clone(),
            max_ack_pending: spec.max_ack_pending,
        };
        s.consumers.insert(
            name.clone(),
            MemConsumerState {
                spec: consumer_spec,
                next_seq: first,
                in_flight: BTreeMap::new(),
            },
        );
        Ok(Arc::new(MemoryConsumer {
            bus: self.clone(),
            stream: spec.stream.clone(),
            name,
            ephemeral: true,
        }))
    }
}

/// A durable consumer on a [`MemoryBus`], or an ephemeral start-time one (removed when the
/// handle is dropped).
pub struct MemoryConsumer {
    bus: MemoryBus,
    stream: String,
    name: String,
    ephemeral: bool,
}

impl Drop for MemoryConsumer {
    fn drop(&mut self) {
        if self.ephemeral {
            let mut st = self.bus.inner.state.lock();
            if let Some(s) = st.streams.get_mut(&self.stream) {
                s.consumers.remove(&self.name);
            }
        }
    }
}

struct DeadLetterJob {
    parts: DeliveryParts,
}

impl MemoryConsumer {
    /// Collects up to `max` deliveries under the lock. Messages over the delivery limit are
    /// dead-lettered in place.
    fn collect(&self, max: usize) -> Result<(Vec<DeliveryParts>, Option<Duration>), BusError> {
        let inner = &self.bus.inner;
        let now = inner.env.monotonic();
        let wall = inner.env.now();
        let mut st = inner.state.lock();
        let mut out = Vec::new();
        let mut dead: Vec<DeadLetterJob> = Vec::new();
        let mut next_due: Option<Duration> = None;
        {
            let stream = st
                .streams
                .get_mut(&self.stream)
                .ok_or_else(|| BusError::StreamNotFound(self.stream.clone()))?;
            stream.enforce_limits(now);
            let MemStream {
                msgs,
                consumers,
                spec: stream_spec,
                ..
            } = stream;
            let c = consumers
                .get_mut(&self.name)
                .ok_or_else(|| BusError::ConsumerNotFound(self.name.clone()))?;
            let ack_wait = Duration::from_millis(c.spec.ack_wait_ms);
            // Redeliveries first, in stream order.
            let seqs: Vec<u64> = c.in_flight.keys().copied().collect();
            for seq in seqs {
                if out.len() >= max {
                    break;
                }
                let Some(msg) = msgs.get(&seq) else {
                    c.in_flight.remove(&seq);
                    continue;
                };
                let Some(f) = c.in_flight.get_mut(&seq) else {
                    continue;
                };
                let due = match f.state {
                    FlightState::Pending { deadline } => deadline,
                    FlightState::Waiting { available_at } => available_at,
                };
                if due > now {
                    next_due = Some(next_due.map_or(due, |d: Duration| d.min(due)));
                    continue;
                }
                f.deliveries = f.deliveries.saturating_add(1);
                let parts = DeliveryParts {
                    subject: msg.subject.clone(),
                    headers: msg.headers.clone(),
                    payload: msg.payload.clone(),
                    stream: stream_spec.name.clone(),
                    consumer: c.spec.name.clone(),
                    stream_sequence: seq,
                    delivery_count: f.deliveries,
                    published: msg.published,
                };
                if f.deliveries > c.spec.max_deliveries {
                    // Keep it pending until the dead-letter publish below succeeds.
                    f.state = FlightState::Pending {
                        deadline: now.saturating_add(ack_wait),
                    };
                    dead.push(DeadLetterJob { parts });
                    continue;
                }
                f.state = FlightState::Pending {
                    deadline: now.saturating_add(ack_wait),
                };
                out.push(parts);
            }
            // New messages.
            while out.len() < max && c.in_flight.len() < c.spec.max_ack_pending as usize {
                let Some((&seq, msg)) = msgs.range(c.next_seq..).next() else {
                    break;
                };
                c.next_seq = seq.saturating_add(1);
                let wanted = c.spec.filter_subjects.is_empty()
                    || c.spec
                        .filter_subjects
                        .iter()
                        .any(|p| subject_matches(p, &msg.subject));
                if !wanted {
                    continue;
                }
                c.in_flight.insert(
                    seq,
                    InFlight {
                        deliveries: 1,
                        state: FlightState::Pending {
                            deadline: now.saturating_add(ack_wait),
                        },
                    },
                );
                out.push(DeliveryParts {
                    subject: msg.subject.clone(),
                    headers: msg.headers.clone(),
                    payload: msg.payload.clone(),
                    stream: stream_spec.name.clone(),
                    consumer: c.spec.name.clone(),
                    stream_sequence: seq,
                    delivery_count: 1,
                    published: msg.published,
                });
            }
        }
        for job in dead {
            // Errors leave the message pending: it comes back after the ack wait.
            let _ = dead_letter_locked(
                &mut st,
                &self.bus,
                &job.parts,
                &DeadLetterReason::MaxDeliveries,
                now,
                wall,
            );
        }
        Ok((out, next_due))
    }
}

/// Publishes a delivery to its consumer's dead-letter subject (if any) and removes it from
/// the consumer's in-flight set. Must be called with the state lock held.
fn dead_letter_locked(
    st: &mut State,
    bus: &MemoryBus,
    parts: &DeliveryParts,
    reason: &DeadLetterReason,
    now: Duration,
    wall: SystemTime,
) -> Result<(), BusError> {
    let dlq_subject = st
        .streams
        .get(&parts.stream)
        .and_then(|s| s.consumers.get(&parts.consumer))
        .map(|c| c.spec.dead_letter_subject.clone())
        .ok_or_else(|| BusError::ConsumerNotFound(parts.consumer.clone()))?;
    let published = match &dlq_subject {
        Some(subject) => {
            let d = Delivery::new(parts.clone(), Box::new(NoopAcker));
            let msg = dead_letter_message(&d, subject, reason);
            publish_locked(st, &msg, bus.inner.max_payload, now, wall)?;
            true
        }
        None => false,
    };
    if let Some(c) = st
        .streams
        .get_mut(&parts.stream)
        .and_then(|s| s.consumers.get_mut(&parts.consumer))
    {
        c.in_flight.remove(&parts.stream_sequence);
    }
    let t = &bus.inner.telemetry;
    t.metrics.add_dead_lettered();
    t.emit(BusEvent::DeadLettered {
        stream: parts.stream.clone(),
        consumer: parts.consumer.clone(),
        sequence: parts.stream_sequence,
        subject: parts.subject.clone(),
        reason: reason.code().to_owned(),
        published,
    });
    if published {
        bus.inner.notify.notify_waiters();
    }
    Ok(())
}

struct NoopAcker;

#[async_trait]
impl Acker for NoopAcker {
    async fn ack(&self, _: &Delivery) -> Result<(), BusError> {
        Ok(())
    }
    async fn nak(&self, _: &Delivery, _: Duration) -> Result<(), BusError> {
        Ok(())
    }
    async fn dead_letter(&self, _: &Delivery, _: DeadLetterReason) -> Result<(), BusError> {
        Ok(())
    }
    async fn in_progress(&self, _: &Delivery) -> Result<(), BusError> {
        Ok(())
    }
}

#[async_trait]
impl Consumer for MemoryConsumer {
    async fn fetch(
        &self,
        max_messages: usize,
        max_wait: Duration,
    ) -> Result<Vec<Delivery>, BusError> {
        let max = max_messages.max(1);
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            let notified = self.bus.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (parts, next_due) = self.collect(max)?;
            if !parts.is_empty() {
                let t = &self.bus.inner.telemetry;
                let out = parts
                    .into_iter()
                    .map(|p| {
                        t.metrics.add_delivered(p.delivery_count > 1);
                        if p.delivery_count > 1 {
                            t.emit(BusEvent::Redelivered {
                                stream: p.stream.clone(),
                                consumer: p.consumer.clone(),
                                sequence: p.stream_sequence,
                                delivery_count: p.delivery_count,
                            });
                        }
                        let acker = MemoryAcker {
                            bus: self.bus.clone(),
                        };
                        Delivery::new(p, Box::new(acker))
                    })
                    .collect();
                return Ok(out);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(Vec::new());
            }
            let mut wake = deadline;
            if let Some(due) = next_due {
                let env_now = self.bus.inner.env.monotonic();
                let until = due.saturating_sub(env_now).max(Duration::from_millis(1));
                wake = wake.min(now + until);
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    fn stream(&self) -> &str {
        &self.stream
    }

    fn name(&self) -> &str {
        &self.name
    }
}

struct MemoryAcker {
    bus: MemoryBus,
}

impl MemoryAcker {
    fn with_flight<R>(
        &self,
        d: &Delivery,
        f: impl FnOnce(&mut MemConsumerState, Duration) -> R,
    ) -> Result<R, BusError> {
        let now = self.bus.now();
        let mut st = self.bus.inner.state.lock();
        let c = st
            .streams
            .get_mut(&d.stream)
            .and_then(|s| s.consumers.get_mut(&d.consumer))
            .ok_or_else(|| BusError::ConsumerNotFound(d.consumer.clone()))?;
        Ok(f(c, now))
    }

    fn parts(d: &Delivery) -> DeliveryParts {
        DeliveryParts {
            subject: d.subject.clone(),
            headers: d.headers.clone(),
            payload: d.payload.clone(),
            stream: d.stream.clone(),
            consumer: d.consumer.clone(),
            stream_sequence: d.stream_sequence,
            delivery_count: d.delivery_count,
            published: d.published,
        }
    }

    fn do_dead_letter(&self, d: &Delivery, reason: &DeadLetterReason) -> Result<(), BusError> {
        let now = self.bus.now();
        let wall = self.bus.inner.env.now();
        let mut st = self.bus.inner.state.lock();
        let still_in_flight = st
            .streams
            .get(&d.stream)
            .and_then(|s| s.consumers.get(&d.consumer))
            .is_some_and(|c| c.in_flight.contains_key(&d.stream_sequence));
        if !still_in_flight {
            return Ok(());
        }
        dead_letter_locked(&mut st, &self.bus, &Self::parts(d), reason, now, wall)
    }
}

#[async_trait]
impl Acker for MemoryAcker {
    async fn ack(&self, d: &Delivery) -> Result<(), BusError> {
        self.with_flight(d, |c, _| {
            c.in_flight.remove(&d.stream_sequence);
        })?;
        self.bus.inner.telemetry.metrics.add_acked();
        Ok(())
    }

    async fn nak(&self, d: &Delivery, delay: Duration) -> Result<(), BusError> {
        let max = self.with_flight(d, |c, _| c.spec.max_deliveries)?;
        if d.delivery_count >= max {
            return self.do_dead_letter(d, &DeadLetterReason::MaxDeliveries);
        }
        self.with_flight(d, |c, now| {
            if let Some(f) = c.in_flight.get_mut(&d.stream_sequence) {
                f.state = FlightState::Waiting {
                    available_at: now.saturating_add(delay),
                };
            }
        })?;
        self.bus.inner.telemetry.metrics.add_nakked();
        self.bus.inner.notify.notify_waiters();
        Ok(())
    }

    async fn dead_letter(&self, d: &Delivery, reason: DeadLetterReason) -> Result<(), BusError> {
        self.do_dead_letter(d, &reason)
    }

    async fn in_progress(&self, d: &Delivery) -> Result<(), BusError> {
        self.with_flight(d, |c, now| {
            let wait = Duration::from_millis(c.spec.ack_wait_ms);
            if let Some(f) = c.in_flight.get_mut(&d.stream_sequence) {
                f.state = FlightState::Pending {
                    deadline: now.saturating_add(wait),
                };
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Key-value
// ---------------------------------------------------------------------------------------------

struct KvSlot {
    value: Option<Bytes>,
    revision: u64,
    expires_at: Option<Duration>,
}

struct KvState {
    entries: BTreeMap<String, KvSlot>,
    revision: u64,
}

struct MemKvBucket {
    spec: Mutex<KvBucketSpec>,
    env: Arc<dyn Env>,
    state: Mutex<KvState>,
    tx: broadcast::Sender<KvEvent>,
}

impl MemKvBucket {
    fn new(spec: KvBucketSpec, env: Arc<dyn Env>) -> Self {
        let (tx, _) = broadcast::channel(WATCH_CAPACITY);
        Self {
            spec: Mutex::new(spec),
            env,
            state: Mutex::new(KvState {
                entries: BTreeMap::new(),
                revision: 0,
            }),
            tx,
        }
    }
}

/// A key-value bucket on a [`MemoryBus`].
pub struct MemoryKv {
    bucket: Arc<MemKvBucket>,
}

#[async_trait]
impl KvSource for MemoryBus {
    async fn open_kv(&self, bucket: &str) -> Result<Arc<dyn KvStore>, BusError> {
        let st = self.inner.state.lock();
        let b = st
            .buckets
            .get(bucket)
            .ok_or_else(|| BusError::BucketNotFound(bucket.to_owned()))?;
        Ok(Arc::new(MemoryKv { bucket: b.clone() }))
    }
}

impl MemoryKv {
    fn live(slot: Option<&KvSlot>, now: Duration) -> Option<&KvSlot> {
        slot.filter(|s| s.value.is_some() && s.expires_at.is_none_or(|e| e > now))
    }

    fn write(
        &self,
        key: &str,
        value: Option<Bytes>,
        ttl: Option<Duration>,
        expected: Option<Option<u64>>,
    ) -> Result<u64, BusError> {
        validate_key(key)?;
        let spec = self.bucket.spec.lock().clone();
        if ttl.is_some() && !spec.per_key_ttl {
            return Err(BusError::TtlNotEnabled(spec.bucket.clone()));
        }
        if let Some(v) = &value {
            let limit = spec.max_value_bytes as usize;
            if limit > 0 && v.len() > limit {
                return Err(BusError::TooLarge {
                    size: v.len(),
                    limit,
                });
            }
        }
        let now = self.bucket.env.monotonic();
        let mut st = self.bucket.state.lock();
        if let Some(expected) = expected {
            let slot = st.entries.get(key);
            let ok = match expected {
                // Create: absent, deleted or expired.
                None => Self::live(slot, now).is_none(),
                // Update: the last write to this key (a delete included) has this revision.
                Some(rev) => {
                    slot.is_some_and(|s| s.revision == rev && s.expires_at.is_none_or(|e| e > now))
                }
            };
            if !ok {
                return Err(BusError::KvConflict(key.to_owned()));
            }
        }
        st.revision = st.revision.saturating_add(1);
        let revision = st.revision;
        let mut expires_at = ttl.map(|t| now.saturating_add(Duration::from_secs(ttl_secs(t))));
        if spec.max_age_secs > 0 && value.is_some() {
            let bucket_exp = now.saturating_add(Duration::from_secs(spec.max_age_secs));
            expires_at = Some(expires_at.map_or(bucket_exp, |e| e.min(bucket_exp)));
        }
        let event = match &value {
            Some(v) => KvEvent::Put(KvEntry {
                key: key.to_owned(),
                value: v.clone(),
                revision,
            }),
            None => KvEvent::Delete {
                key: key.to_owned(),
                revision,
            },
        };
        st.entries.insert(
            key.to_owned(),
            KvSlot {
                value,
                revision,
                expires_at,
            },
        );
        // Lazily drop expired entries so memory stays bounded by live keys.
        st.entries
            .retain(|_, s| s.expires_at.is_none_or(|e| e > now) || s.revision == revision);
        drop(st);
        let _ = self.bucket.tx.send(event);
        Ok(revision)
    }
}

#[async_trait]
impl KvStore for MemoryKv {
    async fn get(&self, key: &str) -> Result<Option<KvEntry>, BusError> {
        validate_key(key)?;
        let now = self.bucket.env.monotonic();
        let st = self.bucket.state.lock();
        Ok(Self::live(st.entries.get(key), now).and_then(|s| {
            s.value.as_ref().map(|v| KvEntry {
                key: key.to_owned(),
                value: v.clone(),
                revision: s.revision,
            })
        }))
    }

    async fn put(&self, key: &str, value: Bytes, ttl: Option<Duration>) -> Result<u64, BusError> {
        self.write(key, Some(value), ttl, None)
    }

    async fn compare_and_set(
        &self,
        key: &str,
        value: Bytes,
        expected_revision: Option<u64>,
        ttl: Option<Duration>,
    ) -> Result<u64, BusError> {
        self.write(key, Some(value), ttl, Some(expected_revision))
    }

    async fn delete(&self, key: &str) -> Result<(), BusError> {
        self.write(key, None, None, None).map(|_| ())
    }

    async fn watch(
        &self,
        pattern: &str,
    ) -> Result<BoxStream<'static, Result<KvEvent, BusError>>, BusError> {
        validate_key_pattern(pattern)?;
        let pattern = pattern.to_owned();
        let rx = self.bucket.tx.subscribe();
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(ev) => Some((Ok(ev), rx)),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    Some((Err(BusError::WatchLagged(n)), rx))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        })
        .filter(move |item| {
            let keep = match item {
                Ok(KvEvent::Put(e)) => subject_matches(&pattern, &e.key),
                Ok(KvEvent::Delete { key, .. }) => subject_matches(&pattern, key),
                Err(_) => true,
            };
            futures::future::ready(keep)
        });
        Ok(stream.boxed())
    }

    async fn keys(&self, prefix: &str, limit: usize) -> Result<KeyListing, BusError> {
        let now = self.bucket.env.monotonic();
        let st = self.bucket.state.lock();
        let mut out = KeyListing::default();
        for (k, slot) in &st.entries {
            if !k.starts_with(prefix) || Self::live(Some(slot), now).is_none() {
                continue;
            }
            if out.keys.len() >= limit {
                out.truncated = true;
                break;
            }
            out.keys.push(k.clone());
        }
        Ok(out)
    }

    async fn keys_after(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<KeyListing, BusError> {
        let now = self.bucket.env.monotonic();
        let st = self.bucket.state.lock();
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut out = KeyListing::default();
        for (k, slot) in st.entries.range::<str, _>((from, Bound::Unbounded)) {
            if !k.starts_with(prefix) || Self::live(Some(slot), now).is_none() {
                continue;
            }
            if out.keys.len() >= limit {
                out.truncated = true;
                break;
            }
            out.keys.push(k.clone());
        }
        Ok(out)
    }
}
