//! Store-and-forward publishing for farm nodes.
//!
//! [`SpoolingPublisher`] puts the caller's message in a bounded memory queue and returns. A
//! forwarder task publishes queued messages to the bus. When the bus fails or is slower
//! than the publish timeout, messages go to an on-disk [`Journal`] instead and are replayed,
//! oldest first, when the bus is back. While anything is spooled, new messages are spooled
//! behind it, so the bus sees messages in submission order.
//!
//! Every message gets an idempotency key before it is queued (unless the caller set one), so
//! a message published twice — after a timeout whose acknowledgement was lost, or replayed
//! after a crash before the journal cursor was saved — is stored once by the bus, provided
//! the replay happens within the stream's deduplication window.
//!
//! The caller is never blocked for longer than `max_block_ms`. When the memory queue is
//! full (which, with [`OverflowPolicy::RejectNew`], happens once the spool is full too), the
//! caller gets [`SubmitError::Full`] and decides what to do.

pub mod codec;
pub mod journal;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub use self::codec::SpoolRecord;
pub use self::journal::{
    AppendOutcome, FsyncPolicy, Journal, OverflowPolicy, Position, RecoveryReport, SpoolConfig,
};

use crate::error::BusError;
use crate::message::{OutboundMessage, PublishAck, header};
use crate::telemetry::{BusEvent, DropReason, HealthSnapshot, Telemetry};
use crate::traits::Publisher;

/// Whether the bus must store the messages of a batch in the order they were submitted when
/// some of them fail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchOrder {
    /// Keep the order when the publisher says that costs no throughput
    /// ([`Publisher::batches_in_order`]); publish all at once otherwise.
    #[default]
    Auto,
    /// Keep the order whatever it costs ([`Publisher::publish_ordered`]).
    Strict,
    /// Publish a batch all at once: after a partial failure, later messages may be stored
    /// before the replayed one.
    Relaxed,
}

/// Configuration of a [`SpoolingPublisher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolingConfig {
    /// Identity of this producer; set as [`header::PRODUCER_ID`] when absent and used as the
    /// prefix of generated idempotency keys. `[A-Za-z0-9_-]{1,64}`.
    pub producer_id: String,
    /// Most messages in the memory queue.
    #[serde(default = "default_queue_messages")]
    pub queue_max_messages: usize,
    /// Most bytes in the memory queue.
    #[serde(default = "default_queue_bytes")]
    pub queue_max_bytes: usize,
    /// Longest [`SpoolingPublisher::submit`] waits for queue space, in milliseconds.
    #[serde(default = "default_max_block")]
    pub max_block_ms: u64,
    /// A publish not acknowledged within this time counts as failed, in milliseconds.
    #[serde(default = "default_publish_timeout")]
    pub publish_timeout_ms: u64,
    /// Messages published at once.
    #[serde(default = "default_batch")]
    pub batch_size: usize,
    /// Whether the messages of a batch reach the bus in order even when some of them fail.
    #[serde(default)]
    pub order: BatchOrder,
    /// First delay before retrying the bus after a failure, in milliseconds.
    #[serde(default = "default_retry_initial")]
    pub retry_initial_ms: u64,
    /// Longest delay between retries, in milliseconds.
    #[serde(default = "default_retry_max")]
    pub retry_max_ms: u64,
    /// Largest payload accepted, in bytes.
    #[serde(default = "default_max_payload")]
    pub max_payload: usize,
    /// The on-disk spool.
    pub spool: SpoolConfig,
}

fn default_queue_messages() -> usize {
    10_000
}
fn default_queue_bytes() -> usize {
    64 * 1024 * 1024
}
fn default_max_block() -> u64 {
    50
}
fn default_publish_timeout() -> u64 {
    2_000
}
fn default_batch() -> usize {
    64
}
fn default_retry_initial() -> u64 {
    200
}
fn default_retry_max() -> u64 {
    10_000
}
fn default_max_payload() -> usize {
    1024 * 1024
}

impl SpoolingConfig {
    /// Defaults for `producer_id`, spooling to `spool`.
    pub fn new(producer_id: impl Into<String>, spool: SpoolConfig) -> Self {
        Self {
            producer_id: producer_id.into(),
            queue_max_messages: default_queue_messages(),
            queue_max_bytes: default_queue_bytes(),
            max_block_ms: default_max_block(),
            publish_timeout_ms: default_publish_timeout(),
            batch_size: default_batch(),
            order: BatchOrder::default(),
            retry_initial_ms: default_retry_initial(),
            retry_max_ms: default_retry_max(),
            max_payload: default_max_payload(),
            spool,
        }
    }

    /// Checks every bound.
    pub fn validate(&self) -> Result<(), BusError> {
        crate::subject::validate_name(&self.producer_id)?;
        self.spool.validate()?;
        if self.queue_max_messages == 0 || self.queue_max_bytes == 0 || self.batch_size == 0 {
            return Err(BusError::InvalidConfig(
                "queue bounds and batch size must be positive".into(),
            ));
        }
        if self.publish_timeout_ms == 0 || self.retry_initial_ms == 0 {
            return Err(BusError::InvalidConfig("timeouts must be positive".into()));
        }
        Ok(())
    }
}

/// Why a message was not accepted.
#[derive(Debug, Error)]
pub enum SubmitError {
    /// The memory queue is full (and, with `RejectNew`, the spool too). Nothing was kept.
    #[error("bus back-pressure: queue full ({queue_depth} messages), spool full: {spool_full}")]
    Full {
        /// Messages in the memory queue.
        queue_depth: u64,
        /// Whether the spool refused appends.
        spool_full: bool,
    },
    /// The message is malformed or too large.
    #[error("invalid message: {0}")]
    Invalid(BusError),
    /// The publisher is shut down.
    #[error("publisher closed")]
    Closed,
}

struct Queue {
    items: VecDeque<(OutboundMessage, usize)>,
    bytes: usize,
}

struct Shared {
    cfg: SpoolingConfig,
    env: Arc<dyn Env>,
    telemetry: Telemetry,
    inner: Arc<dyn Publisher>,
    queue: Mutex<Queue>,
    wake: Notify,
    space: Notify,
    closing: AtomicBool,
    spool_full: AtomicBool,
    in_backpressure: AtomicBool,
    /// Records in the journal awaiting replay (mirrors the journal, readable without its lock).
    pending: AtomicU64,
    journal: Arc<Mutex<Journal>>,
}

/// A publisher that never loses a message to a bus outage while its spool has room.
pub struct SpoolingPublisher {
    shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SpoolingPublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoolingPublisher")
            .field("producer_id", &self.shared.cfg.producer_id)
            .finish_non_exhaustive()
    }
}

fn encoded_body_len(m: &OutboundMessage) -> usize {
    // version + timestamp + subject len + header count + payload len, plus variable parts.
    let fixed = 1usize + 8 + 2 + 2 + 4;
    let headers: usize = m
        .headers
        .iter()
        .map(|(k, v)| 6usize.saturating_add(k.len()).saturating_add(v.len()))
        .fold(0, usize::saturating_add);
    fixed
        .saturating_add(m.subject.len())
        .saturating_add(headers)
        .saturating_add(m.payload.len())
}

impl SpoolingPublisher {
    /// Opens the spool (recovering it after a crash), then starts the forwarder on the
    /// current tokio runtime. Spooled records from a previous run are replayed first.
    pub async fn start(
        inner: Arc<dyn Publisher>,
        cfg: SpoolingConfig,
        env: Arc<dyn Env>,
        telemetry: Telemetry,
    ) -> Result<Self, BusError> {
        cfg.validate()?;
        let spool_cfg = cfg.spool.clone();
        let env2 = env.clone();
        let (journal, report) = tokio::task::spawn_blocking(move || Journal::open(spool_cfg, env2))
            .await
            .map_err(|e| BusError::Spool(format!("open task: {e}")))??;
        telemetry.metrics.set_spool(
            journal.pending_records(),
            journal.disk_bytes(),
            journal.segment_count(),
        );
        telemetry.emit(BusEvent::SpoolRecovered {
            records: report.pending_records,
            truncated_bytes: report.truncated_bytes,
            corrupt_segments: report.corrupt_segments,
        });
        let shared = Arc::new(Shared {
            cfg,
            env,
            telemetry,
            inner,
            queue: Mutex::new(Queue {
                items: VecDeque::new(),
                bytes: 0,
            }),
            wake: Notify::new(),
            space: Notify::new(),
            closing: AtomicBool::new(false),
            spool_full: AtomicBool::new(false),
            in_backpressure: AtomicBool::new(false),
            pending: AtomicU64::new(journal.pending_records()),
            journal: Arc::new(Mutex::new(journal)),
        });
        let task = tokio::spawn(forwarder(shared.clone()));
        Ok(Self {
            shared,
            task: Mutex::new(Some(task)),
        })
    }

    fn prepare(&self, mut msg: OutboundMessage) -> Result<(OutboundMessage, usize), SubmitError> {
        let cfg = &self.shared.cfg;
        if msg.headers.get(header::PRODUCER_ID).is_none() {
            msg.headers
                .insert(header::PRODUCER_ID, cfg.producer_id.clone());
        }
        if msg.key().is_none() {
            let rnd: [u8; 16] = rsh_base::random_array(self.shared.env.as_ref());
            msg.headers.insert(
                header::IDEMPOTENCY_KEY,
                format!("{}-{}", cfg.producer_id, hex::encode(rnd)),
            );
        }
        msg.validate(cfg.max_payload)
            .map_err(SubmitError::Invalid)?;
        let body = encoded_body_len(&msg);
        let limit = cfg.spool.max_record_bytes as usize;
        if body > limit {
            return Err(SubmitError::Invalid(BusError::TooLarge {
                size: body,
                limit,
            }));
        }
        let size = msg.encoded_len();
        Ok((msg, size))
    }

    fn push(&self, msg: OutboundMessage, size: usize) -> Result<(), OutboundMessage> {
        let cfg = &self.shared.cfg;
        let mut q = self.shared.queue.lock();
        let full = q.items.len() >= cfg.queue_max_messages
            || q.bytes.saturating_add(size) > cfg.queue_max_bytes;
        if full {
            return Err(msg);
        }
        q.items.push_back((msg, size));
        q.bytes = q.bytes.saturating_add(size);
        self.shared
            .telemetry
            .metrics
            .set_queue(q.items.len() as u64, q.bytes as u64);
        drop(q);
        self.shared.telemetry.metrics.add_submitted();
        self.shared.in_backpressure.store(false, Ordering::Relaxed);
        self.shared.wake.notify_one();
        Ok(())
    }

    fn full_error(&self) -> SubmitError {
        let depth = self.shared.queue.lock().items.len() as u64;
        let spool_full = self.shared.spool_full.load(Ordering::Relaxed);
        let t = &self.shared.telemetry;
        t.metrics.add_rejected_full();
        if !self.shared.in_backpressure.swap(true, Ordering::Relaxed) {
            t.emit(BusEvent::Backpressure {
                queue_depth: depth,
                spool_bytes: t.metrics.snapshot().spool_bytes,
            });
        }
        SubmitError::Full {
            queue_depth: depth,
            spool_full,
        }
    }

    /// Queues `msg` without waiting. Never blocks.
    pub fn try_submit(&self, msg: OutboundMessage) -> Result<(), SubmitError> {
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(SubmitError::Closed);
        }
        let (msg, size) = self.prepare(msg)?;
        self.push(msg, size).map_err(|_| self.full_error())
    }

    /// Queues `msg`, waiting at most `max_block_ms` for queue space.
    pub async fn submit(&self, msg: OutboundMessage) -> Result<(), SubmitError> {
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(SubmitError::Closed);
        }
        let (mut msg, size) = self.prepare(msg)?;
        let deadline = Instant::now() + Duration::from_millis(self.shared.cfg.max_block_ms);
        loop {
            let space = self.shared.space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            match self.push(msg, size) {
                Ok(()) => return Ok(()),
                Err(back) => msg = back,
            }
            if Instant::now() >= deadline || self.shared.closing.load(Ordering::Acquire) {
                return Err(self.full_error());
            }
            tokio::select! {
                _ = &mut space => {}
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    /// A snapshot of every metric; `connected` also reflects the bus client's state.
    pub fn health(&self) -> HealthSnapshot {
        let mut s = self.shared.telemetry.metrics.snapshot();
        s.connected = s.connected && self.shared.inner.is_connected();
        s
    }

    /// Emits [`BusEvent::HealthReport`] with the current snapshot; call it on a timer to
    /// publish the bus's health as a typed event.
    pub fn emit_health(&self) -> HealthSnapshot {
        let s = self.health();
        self.shared
            .telemetry
            .emit(BusEvent::HealthReport(s.clone()));
        s
    }

    /// Stops accepting messages, gives the forwarder up to `grace` to publish (or spool)
    /// what is queued, then writes anything still queued to the spool and flushes it.
    pub async fn shutdown(&self, grace: Duration) -> Result<(), BusError> {
        self.shared.closing.store(true, Ordering::Release);
        self.shared.wake.notify_one();
        self.shared.space.notify_waiters();
        let task = self.task.lock().take();
        if let Some(mut task) = task
            && tokio::time::timeout(grace, &mut task).await.is_err()
        {
            task.abort();
            let _ = task.await;
        }
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || {
            let leftovers: Vec<OutboundMessage> = {
                let mut q = shared.queue.lock();
                q.bytes = 0;
                q.items.drain(..).map(|(m, _)| m).collect()
            };
            let mut j = shared.journal.lock();
            let mut lost = 0u64;
            let now_ms = j.now_unix_ms();
            for m in leftovers {
                let rec = SpoolRecord {
                    enqueued_unix_ms: now_ms,
                    message: m,
                };
                match j.append(&rec) {
                    Ok(AppendOutcome::Appended { dropped }) => {
                        shared.telemetry.metrics.add_spooled(1);
                        if dropped > 0 {
                            shared
                                .telemetry
                                .metrics
                                .add_dropped(DropReason::SpoolFullOldest, dropped);
                        }
                    }
                    _ => lost = lost.saturating_add(1),
                }
            }
            if lost > 0 {
                shared
                    .telemetry
                    .metrics
                    .add_dropped(DropReason::SpoolFullOldest, lost);
                shared.telemetry.emit(BusEvent::Dropped {
                    count: lost,
                    reason: DropReason::SpoolFullOldest,
                });
            }
            shared.telemetry.metrics.set_queue(0, 0);
            update_spool_gauge(&shared, &j);
            j.flush()
        })
        .await
        .map_err(|e| BusError::Spool(format!("shutdown task: {e}")))?
    }
}

impl Drop for SpoolingPublisher {
    fn drop(&mut self) {
        self.shared.closing.store(true, Ordering::Release);
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Forwarder
// ---------------------------------------------------------------------------------------------

enum PublishOutcome {
    Ok,
    Permanent(BusError),
    Transient(BusError),
}

/// Publishes a batch. The outcomes are in the order of the messages; when the order is kept,
/// they stop at the first transient failure.
async fn publish_all(shared: &Arc<Shared>, msgs: &[OutboundMessage]) -> Vec<PublishOutcome> {
    let timeout = Duration::from_millis(shared.cfg.publish_timeout_ms);
    let ordered = match shared.cfg.order {
        BatchOrder::Auto => shared.inner.batches_in_order(),
        BatchOrder::Strict => true,
        BatchOrder::Relaxed => false,
    };
    if ordered {
        let attempts = shared.inner.publish_ordered(msgs, timeout).await;
        return attempts
            .into_iter()
            .map(|a| outcome(shared, a.outcome, a.took))
            .collect();
    }
    let futs = msgs.iter().map(|m| {
        let inner = shared.inner.clone();
        let m = m.clone();
        async move {
            let start = Instant::now();
            let r = tokio::time::timeout(timeout, inner.publish(m)).await;
            (r, start.elapsed())
        }
    });
    let results = futures::future::join_all(futs).await;
    results
        .into_iter()
        .map(|(r, elapsed)| {
            let r = r.unwrap_or_else(|_| Err(BusError::Timeout("publish acknowledgement".into())));
            outcome(shared, r, elapsed)
        })
        .collect()
}

fn outcome(
    shared: &Shared,
    result: Result<PublishAck, BusError>,
    took: Duration,
) -> PublishOutcome {
    let metrics = &shared.telemetry.metrics;
    match result {
        Ok(ack) => {
            metrics.add_published(ack.duplicate, took);
            PublishOutcome::Ok
        }
        Err(e) => {
            metrics.add_publish_failure();
            if e.is_transient() {
                PublishOutcome::Transient(e)
            } else {
                PublishOutcome::Permanent(e)
            }
        }
    }
}

fn set_connected(shared: &Shared, connected: bool) {
    let before = shared.telemetry.metrics.set_connected(connected);
    if before != connected {
        shared
            .telemetry
            .emit(BusEvent::ConnectionChanged { connected });
    }
}

fn record_drop(shared: &Shared, reason: DropReason, n: u64) {
    if n == 0 {
        return;
    }
    shared.telemetry.metrics.add_dropped(reason, n);
    shared
        .telemetry
        .emit(BusEvent::Dropped { count: n, reason });
}

fn update_spool_gauge(shared: &Shared, j: &Journal) {
    shared.pending.store(j.pending_records(), Ordering::Release);
    shared
        .telemetry
        .metrics
        .set_spool(j.pending_records(), j.disk_bytes(), j.segment_count());
}

fn update_queue_gauge(shared: &Shared) {
    let q = shared.queue.lock();
    shared
        .telemetry
        .metrics
        .set_queue(q.items.len() as u64, q.bytes as u64);
}

/// Removes the first `n` messages from the queue once they are handled.
fn pop_front(shared: &Shared, n: usize) {
    let mut q = shared.queue.lock();
    for _ in 0..n {
        if let Some((_, size)) = q.items.pop_front() {
            q.bytes = q.bytes.saturating_sub(size);
        }
    }
    shared
        .telemetry
        .metrics
        .set_queue(q.items.len() as u64, q.bytes as u64);
    drop(q);
    shared.space.notify_waiters();
}

/// Appends messages to the journal. Returns how many were appended (a prefix).
async fn spool_messages(shared: &Arc<Shared>, msgs: Vec<OutboundMessage>) -> usize {
    let s = shared.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut j = s.journal.lock();
        let now_ms = j.now_unix_ms();
        let mut appended = 0usize;
        let mut dropped = 0u64;
        let mut full = false;
        for m in msgs {
            let rec = SpoolRecord {
                enqueued_unix_ms: now_ms,
                message: m,
            };
            match j.append(&rec) {
                Ok(AppendOutcome::Appended { dropped: d }) => {
                    appended = appended.saturating_add(1);
                    dropped = dropped.saturating_add(d);
                }
                Ok(AppendOutcome::Full) => {
                    full = true;
                    break;
                }
                Err(BusError::TooLarge { .. }) => {
                    // Cannot happen after `prepare`; count it as handled to avoid a stall.
                    appended = appended.saturating_add(1);
                    record_drop(&s, DropReason::Rejected, 1);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "rsh-bus spool: append failed");
                    break;
                }
            }
        }
        if let Err(e) = j.sync_if_due(false) {
            tracing::warn!(error = %e, "rsh-bus spool: fsync failed");
        }
        update_spool_gauge(&s, &j);
        (appended, dropped, full)
    })
    .await;
    match res {
        Ok((appended, dropped, full)) => {
            shared.spool_full.store(full, Ordering::Relaxed);
            shared.telemetry.metrics.add_spooled(appended as u64);
            record_drop(shared, DropReason::SpoolFullOldest, dropped);
            appended
        }
        Err(e) => {
            tracing::warn!(error = %e, "rsh-bus spool: append task failed");
            0
        }
    }
}

struct ForwarderState {
    direct: bool,
    backoff: Duration,
    next_retry: Instant,
}

fn spool_pending(shared: &Shared) -> u64 {
    shared.pending.load(Ordering::Acquire)
}

/// Handles one batch from the memory queue. Returns whether anything was done.
async fn drain_queue(shared: &Arc<Shared>, st: &mut ForwarderState) -> bool {
    let batch: Vec<OutboundMessage> = {
        let q = shared.queue.lock();
        q.items
            .iter()
            .take(shared.cfg.batch_size)
            .map(|(m, _)| m.clone())
            .collect()
    };
    if batch.is_empty() {
        return false;
    }
    let closing = shared.closing.load(Ordering::Acquire);
    if st.direct && spool_pending(shared) == 0 {
        let results = publish_all(shared, &batch).await;
        let mut failed_at = None;
        for (i, r) in results.into_iter().enumerate() {
            match r {
                PublishOutcome::Ok => {}
                PublishOutcome::Permanent(e) => {
                    tracing::warn!(error = %e, "rsh-bus: message refused by the bus");
                    record_drop(shared, DropReason::Rejected, 1);
                }
                PublishOutcome::Transient(e) => {
                    failed_at = Some((i, e));
                    break;
                }
            }
        }
        match failed_at {
            None => {
                set_connected(shared, true);
                pop_front(shared, batch.len());
            }
            Some((i, e)) => {
                set_connected(shared, false);
                st.direct = false;
                st.next_retry = Instant::now() + st.backoff;
                shared.telemetry.emit(BusEvent::SpoolEngaged {
                    reason: e.to_string(),
                });
                pop_front(shared, i);
                // The failed message and everything after it (even if published: the
                // idempotency key deduplicates the replay) go to the spool, in order.
                let rest: Vec<OutboundMessage> = batch.into_iter().skip(i).collect();
                let n = rest.len();
                let appended = spool_messages(shared, rest).await;
                pop_front(shared, appended);
                if appended < n {
                    return false;
                }
            }
        }
        true
    } else {
        if shared.spool_full.load(Ordering::Relaxed) && !closing {
            // Retry an append only after a replay has made room (commit clears the flag).
            return false;
        }
        let n = batch.len();
        let appended = spool_messages(shared, batch).await;
        pop_front(shared, appended);
        appended > 0 || n == 0
    }
}

/// Replays one batch from the journal. Returns whether anything was done.
async fn replay(shared: &Arc<Shared>, st: &mut ForwarderState) -> bool {
    if Instant::now() < st.next_retry {
        return false;
    }
    let s = shared.clone();
    let batch = shared.cfg.batch_size;
    let read = tokio::task::spawn_blocking(move || {
        let mut j = s.journal.lock();
        let now_ms = j.now_unix_ms();
        let expired = j.drop_expired_segments(now_ms).unwrap_or(0);
        let recs = j.read_batch(batch, 4 * 1024 * 1024);
        let corrupt = j.take_corrupt_drops();
        update_spool_gauge(&s, &j);
        (recs, expired, corrupt, now_ms)
    })
    .await;
    let Ok((recs, expired, corrupt, now_ms)) = read else {
        return false;
    };
    record_drop(shared, DropReason::Expired, expired);
    record_drop(shared, DropReason::Corrupt, corrupt);
    let recs = match recs {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "rsh-bus spool: read failed");
            st.next_retry = Instant::now() + st.backoff;
            return false;
        }
    };
    if recs.is_empty() {
        let pending = spool_pending(shared);
        if pending == 0 && !st.direct {
            st.direct = true;
            shared.telemetry.emit(BusEvent::SpoolDrained);
        } else if pending > 0 {
            // Nothing readable although records are counted: do not spin.
            st.next_retry = Instant::now() + st.backoff;
        }
        return expired > 0 || corrupt > 0;
    }
    let max_age_ms = shared.cfg.spool.max_age_secs.saturating_mul(1000);
    let mut to_send = Vec::new();
    let mut expired_idx = Vec::new();
    for (i, (_, r)) in recs.iter().enumerate() {
        if max_age_ms > 0 && now_ms.saturating_sub(r.enqueued_unix_ms) > max_age_ms {
            expired_idx.push(i);
        } else {
            to_send.push((i, r.message.clone()));
        }
    }
    let msgs: Vec<OutboundMessage> = to_send.iter().map(|(_, m)| m.clone()).collect();
    let results = publish_all(shared, &msgs).await;
    let mut ok_upto: Option<usize> = None; // index in recs of the last handled record
    let mut handled_prefix = true;
    let mut send_iter = to_send.iter().map(|(i, _)| *i).zip(results);
    let mut next_send = send_iter.next();
    let mut replayed = 0u64;
    let mut failure: Option<BusError> = None;
    for i in 0..recs.len() {
        if !handled_prefix {
            break;
        }
        if expired_idx.contains(&i) {
            record_drop(shared, DropReason::Expired, 1);
            ok_upto = Some(i);
            continue;
        }
        match next_send.take() {
            Some((idx, outcome)) if idx == i => {
                match outcome {
                    PublishOutcome::Ok => {
                        replayed = replayed.saturating_add(1);
                        ok_upto = Some(i);
                    }
                    PublishOutcome::Permanent(e) => {
                        tracing::warn!(error = %e, "rsh-bus: spooled message refused by the bus");
                        record_drop(shared, DropReason::Rejected, 1);
                        ok_upto = Some(i);
                    }
                    PublishOutcome::Transient(e) => {
                        failure = Some(e);
                        handled_prefix = false;
                    }
                }
                next_send = send_iter.next();
            }
            other => {
                next_send = other;
                handled_prefix = false;
            }
        }
    }
    shared.telemetry.metrics.add_replayed(replayed);
    if let Some(i) = ok_upto
        && let Some((pos, _)) = recs.get(i)
    {
        let pos = *pos;
        let s = shared.clone();
        let committed = tokio::task::spawn_blocking(move || {
            let mut j = s.journal.lock();
            let r = j.commit(pos);
            update_spool_gauge(&s, &j);
            r
        })
        .await;
        match committed {
            Ok(Ok(())) => shared.spool_full.store(false, Ordering::Relaxed),
            Ok(Err(e)) => tracing::warn!(error = %e, "rsh-bus spool: commit failed"),
            Err(e) => tracing::warn!(error = %e, "rsh-bus spool: commit task failed"),
        }
    }
    match failure {
        Some(e) => {
            tracing::debug!(error = %e, "rsh-bus: replay failed, backing off");
            set_connected(shared, false);
            st.next_retry = Instant::now() + st.backoff;
            st.backoff = st
                .backoff
                .saturating_mul(2)
                .min(Duration::from_millis(shared.cfg.retry_max_ms));
        }
        None => {
            set_connected(shared, true);
            st.backoff = Duration::from_millis(shared.cfg.retry_initial_ms);
            if spool_pending(shared) == 0 && !st.direct {
                st.direct = true;
                shared.telemetry.emit(BusEvent::SpoolDrained);
            }
        }
    }
    true
}

async fn forwarder(shared: Arc<Shared>) {
    let initial = Duration::from_millis(shared.cfg.retry_initial_ms);
    let mut st = ForwarderState {
        direct: spool_pending(&shared) == 0,
        backoff: initial,
        next_retry: Instant::now(),
    };
    set_connected(&shared, shared.inner.is_connected());
    loop {
        let notified = shared.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let closing = shared.closing.load(Ordering::Acquire);
        let drained = drain_queue(&shared, &mut st).await;
        let replayed = if closing {
            false
        } else if spool_pending(&shared) > 0 {
            replay(&shared, &mut st).await
        } else {
            false
        };
        update_queue_gauge(&shared);
        if closing {
            let empty = shared.queue.lock().items.is_empty();
            if empty || !drained {
                break;
            }
            continue;
        }
        if drained || replayed {
            continue;
        }
        let pending = spool_pending(&shared) > 0;
        if pending {
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(st.next_retry.max(Instant::now() + Duration::from_millis(1))) => {}
            }
        } else {
            notified.await;
        }
    }
    let s = shared.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let mut j = s.journal.lock();
        if let Err(e) = j.flush() {
            tracing::warn!(error = %e, "rsh-bus spool: final flush failed");
        }
    })
    .await;
}
