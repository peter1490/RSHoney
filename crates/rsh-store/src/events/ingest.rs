//! Batched, asynchronous ingestion with back-pressure.
//!
//! [`Ingester::submit`] puts an event on a bounded queue (it waits when the queue is full, so a
//! slow store slows the bus consumer instead of growing memory) and returns a [`Receipt`] that
//! resolves once the event is durably written or definitively refused: the caller acknowledges
//! the bus message only then (at-least-once end to end).
//!
//! A background task cuts batches by row count, bytes or linger time and inserts them. Retryable
//! failures are retried with exponential back-off and jitter using the same batch, hence the same
//! idempotency token, so a retry after a lost acknowledgement writes nothing twice. A batch the
//! backend refuses permanently is split in halves until the offending events are isolated.
//!
//! Memory: at most `queue_capacity` queued events plus one batch in flight, each event at most
//! `max_event_bytes` of JSON.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{Env, random_array};
use rsh_core::Event;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::config::IngestConfig;
use crate::error::StoreError;
use crate::events::{EventBatch, EventStore, PreparedEvent};
use crate::observer::{Backend, NoopObserver, StoreObserver};

/// Why an event was not written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct IngestFailure {
    /// Explanation.
    pub reason: String,
    /// `true`: the event itself is unacceptable (do not redeliver it unchanged; quarantine it).
    /// `false`: the store stayed unavailable through every retry (redeliver later).
    pub permanent: bool,
}

/// Submission error.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    /// The queue is full (`try_submit` only). The event is handed back.
    #[error("ingest queue full")]
    Full(Box<Event>),
    /// The ingester has shut down.
    #[error("ingester closed")]
    Closed,
}

/// Resolves when the event is written (`Ok`) or refused (`Err`).
#[derive(Debug)]
pub struct Receipt(oneshot::Receiver<Result<(), IngestFailure>>);

impl Receipt {
    /// Waits for the outcome.
    pub async fn wait(self) -> Result<(), IngestFailure> {
        self.0.await.unwrap_or_else(|_| {
            Err(IngestFailure {
                reason: "ingester stopped before writing the event".into(),
                permanent: false,
            })
        })
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestStats {
    /// Events accepted on the queue.
    pub submitted: u64,
    /// Events written.
    pub written: u64,
    /// Events refused as unacceptable.
    pub rejected_permanent: u64,
    /// Events given up after the retries.
    pub failed_retryable: u64,
    /// Inserts sent (including retries).
    pub inserts: u64,
    /// Retries.
    pub retries: u64,
}

#[derive(Default)]
struct Counters {
    submitted: AtomicU64,
    written: AtomicU64,
    rejected_permanent: AtomicU64,
    failed_retryable: AtomicU64,
    inserts: AtomicU64,
    retries: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> IngestStats {
        IngestStats {
            submitted: self.submitted.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
            rejected_permanent: self.rejected_permanent.load(Ordering::Relaxed),
            failed_retryable: self.failed_retryable.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
        }
    }
}

type Ack = oneshot::Sender<Result<(), IngestFailure>>;

enum Msg {
    Event(Box<Event>, Ack),
    Flush(oneshot::Sender<()>),
}

/// The batching ingester. Dropping it stops the background task after it drains the queue.
pub struct Ingester {
    tx: mpsc::Sender<Msg>,
    task: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
}

impl std::fmt::Debug for Ingester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ingester")
            .field("stats", &self.counters.snapshot())
            .finish()
    }
}

impl Ingester {
    /// Starts the background task on the current tokio runtime.
    pub fn spawn(
        store: Arc<dyn EventStore>,
        env: Arc<dyn Env>,
        cfg: IngestConfig,
        observer: Option<Arc<dyn StoreObserver>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(cfg.queue_capacity.max(1));
        let counters = Arc::new(Counters::default());
        let worker = Worker {
            store,
            env,
            cfg,
            observer: observer.unwrap_or_else(|| Arc::new(NoopObserver)),
            counters: Arc::clone(&counters),
            rx,
            buf: Vec::new(),
            buf_bytes: 0,
        };
        let task = tokio::spawn(worker.run());
        Self {
            tx,
            task: Mutex::new(Some(task)),
            counters,
        }
    }

    /// Queues an event, waiting while the queue is full.
    pub async fn submit(&self, event: Event) -> Result<Receipt, IngestError> {
        let (ack, rx) = oneshot::channel();
        self.tx
            .send(Msg::Event(Box::new(event), ack))
            .await
            .map_err(|_| IngestError::Closed)?;
        self.counters.submitted.fetch_add(1, Ordering::Relaxed);
        Ok(Receipt(rx))
    }

    /// Queues an event without waiting; hands it back when the queue is full.
    pub fn try_submit(&self, event: Event) -> Result<Receipt, IngestError> {
        let (ack, rx) = oneshot::channel();
        match self.tx.try_send(Msg::Event(Box::new(event), ack)) {
            Ok(()) => {
                self.counters.submitted.fetch_add(1, Ordering::Relaxed);
                Ok(Receipt(rx))
            }
            Err(mpsc::error::TrySendError::Full(Msg::Event(e, _))) => Err(IngestError::Full(e)),
            Err(_) => Err(IngestError::Closed),
        }
    }

    /// Writes everything queued so far and waits for it.
    pub async fn flush(&self) -> Result<(), IngestError> {
        let (done, rx) = oneshot::channel();
        self.tx
            .send(Msg::Flush(done))
            .await
            .map_err(|_| IngestError::Closed)?;
        rx.await.map_err(|_| IngestError::Closed)
    }

    /// Current counters.
    pub fn stats(&self) -> IngestStats {
        self.counters.snapshot()
    }

    /// Drains the queue, stops the task and returns the final counters.
    pub async fn shutdown(self) -> IngestStats {
        let Self { tx, task, counters } = self;
        drop(tx);
        let handle = task.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
        counters.snapshot()
    }
}

struct Worker {
    store: Arc<dyn EventStore>,
    env: Arc<dyn Env>,
    cfg: IngestConfig,
    observer: Arc<dyn StoreObserver>,
    counters: Arc<Counters>,
    rx: mpsc::Receiver<Msg>,
    buf: Vec<(PreparedEvent, Ack)>,
    buf_bytes: usize,
}

impl Worker {
    async fn run(mut self) {
        let linger = Duration::from_millis(self.cfg.linger_ms.max(1));
        loop {
            let msg = if self.buf.is_empty() {
                self.rx.recv().await
            } else {
                match tokio::time::timeout(linger, self.rx.recv()).await {
                    Ok(m) => m,
                    Err(_) => {
                        self.write_buffer().await;
                        continue;
                    }
                }
            };
            match msg {
                None => {
                    self.write_buffer().await;
                    return;
                }
                Some(Msg::Flush(done)) => {
                    self.write_buffer().await;
                    let _ = done.send(());
                }
                Some(Msg::Event(event, ack)) => {
                    match PreparedEvent::prepare(&event, self.cfg.max_event_bytes) {
                        Err(reason) => {
                            self.counters
                                .rejected_permanent
                                .fetch_add(1, Ordering::Relaxed);
                            self.observer.ingest_rejected(1, true);
                            let _ = ack.send(Err(IngestFailure {
                                reason,
                                permanent: true,
                            }));
                        }
                        Ok(p) => {
                            self.buf_bytes = self.buf_bytes.saturating_add(p.json_len);
                            self.buf.push((p, ack));
                            if self.buf.len() >= self.cfg.max_batch_rows
                                || self.buf_bytes >= self.cfg.max_batch_bytes
                            {
                                self.write_buffer().await;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn write_buffer(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        self.observer.ingest_queue_depth(self.rx.len());
        let items = std::mem::take(&mut self.buf);
        self.buf_bytes = 0;
        let (rows, acks): (Vec<PreparedEvent>, Vec<Ack>) = items.into_iter().unzip();
        let mut pending = vec![(EventBatch::new(rows), acks)];
        while let Some((batch, acks)) = pending.pop() {
            match self.insert_with_retry(&batch).await {
                Ok(()) => {
                    self.counters
                        .written
                        .fetch_add(u64::try_from(acks.len()).unwrap_or(0), Ordering::Relaxed);
                    for a in acks {
                        let _ = a.send(Ok(()));
                    }
                }
                Err(e) if !e.is_retryable() && batch.len() > 1 => {
                    // Isolate the refused event(s).
                    let mut acks = acks;
                    let right_acks = acks.split_off(acks.len() / 2);
                    let (left, right) = batch.split();
                    pending.push((right, right_acks));
                    pending.push((left, acks));
                }
                Err(e) => {
                    let permanent = !e.is_retryable();
                    let n = u64::try_from(acks.len()).unwrap_or(0);
                    if permanent {
                        self.counters
                            .rejected_permanent
                            .fetch_add(n, Ordering::Relaxed);
                    } else {
                        self.counters
                            .failed_retryable
                            .fetch_add(n, Ordering::Relaxed);
                    }
                    self.observer.ingest_rejected(n, permanent);
                    tracing::warn!(error = %e, events = n, permanent, "events not written");
                    for a in acks {
                        let _ = a.send(Err(IngestFailure {
                            reason: e.to_string(),
                            permanent,
                        }));
                    }
                }
            }
        }
    }

    async fn insert_with_retry(&self, batch: &EventBatch) -> Result<(), StoreError> {
        let mut attempt: u32 = 0;
        loop {
            attempt = attempt.saturating_add(1);
            self.counters.inserts.fetch_add(1, Ordering::Relaxed);
            match self.store.insert(batch).await {
                Ok(_) => return Ok(()),
                Err(e) if e.is_retryable() && attempt < self.cfg.max_attempts.max(1) => {
                    self.counters.retries.fetch_add(1, Ordering::Relaxed);
                    self.observer.retry(Backend::ClickHouse, "insert", attempt);
                    tokio::time::sleep(self.backoff(attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `base * 2^(attempt-1)`, capped, with up to 50 % random jitter.
    fn backoff(&self, attempt: u32) -> Duration {
        let exp = attempt.saturating_sub(1).min(20);
        let ms = self
            .cfg
            .retry_base_ms
            .saturating_mul(1u64 << exp)
            .min(self.cfg.retry_max_ms.max(1));
        let r = u64::from_le_bytes(random_array::<8>(&*self.env));
        let jitter = r % (ms / 2 + 1);
        Duration::from_millis(ms.saturating_sub(jitter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::QueryLimits;
    use crate::events::memory::MemoryEventStore;
    use crate::events::{AggregateQuery, AggregateResult, Aggregation, Filter, TimeRange};
    use rsh_base::TestEnv;
    use rsh_core::{Dataset, Timestamp};

    fn event(i: u64) -> Event {
        let mut e = Event::new(
            Timestamp::from_unix_seconds(1_767_225_600 + i64::try_from(i).unwrap()).unwrap(),
            Dataset::Connection,
        );
        e.event.id = Some(format!("evt-{i}"));
        e
    }

    #[tokio::test]
    async fn batches_and_acknowledges() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = Arc::new(MemoryEventStore::new(
            Arc::clone(&env),
            QueryLimits::default(),
            100_000,
        ));
        let cfg = IngestConfig {
            max_batch_rows: 7,
            queue_capacity: 16,
            linger_ms: 5,
            ..Default::default()
        };
        let ing = Ingester::spawn(store.clone(), env, cfg, None);
        let mut receipts = Vec::new();
        for i in 0..50 {
            receipts.push(ing.submit(event(i)).await.unwrap());
        }
        for r in receipts {
            r.wait().await.unwrap();
        }
        let stats = ing.shutdown().await;
        assert_eq!(stats.written, 50);
        assert!(stats.inserts >= 8);
        let n = store
            .aggregate(&AggregateQuery {
                range: TimeRange::new(
                    Timestamp::from_unix_seconds(1_767_225_600).unwrap(),
                    Timestamp::from_unix_seconds(1_767_225_700).unwrap(),
                ),
                filter: Filter::All,
                aggregation: Aggregation::Count,
            })
            .await
            .unwrap();
        assert_eq!(n, AggregateResult::Count(50));
    }

    #[tokio::test]
    async fn rejects_unstorable_events() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = Arc::new(MemoryEventStore::new(
            Arc::clone(&env),
            QueryLimits::default(),
            1000,
        ));
        let ing = Ingester::spawn(store, env, IngestConfig::default(), None);
        // Before 1970: DateTime arithmetic of the TTL cannot represent it.
        let old = Event::new(
            Timestamp::from_unix_seconds(-10).unwrap(),
            Dataset::Connection,
        );
        let r = ing.submit(old).await.unwrap();
        let err = r.wait().await.unwrap_err();
        assert!(err.permanent);
        ing.flush().await.unwrap();
        assert_eq!(ing.stats().rejected_permanent, 1);
    }

    #[tokio::test]
    async fn try_submit_reports_full_queue() {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = Arc::new(MemoryEventStore::new(
            Arc::clone(&env),
            QueryLimits::default(),
            1000,
        ));
        let cfg = IngestConfig {
            queue_capacity: 1,
            linger_ms: 10_000,
            max_batch_rows: 10_000,
            ..Default::default()
        };
        let ing = Ingester::spawn(store, env, cfg, None);
        let mut full = false;
        for i in 0..100 {
            if let Err(IngestError::Full(_)) = ing.try_submit(event(i)) {
                full = true;
                break;
            }
        }
        assert!(full, "a one-slot queue must fill up");
        let stats = ing.shutdown().await;
        assert_eq!(stats.written, stats.submitted);
    }
}
