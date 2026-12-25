//! [`StoreEventSink`]: events into rsh-store's event store through its batching
//! [`Ingester`].
//!
//! * `write` queues each event on the ingester (it waits while the ingester's bounded queue is
//!   full: back-pressure) and keeps the event with its receipt.
//! * `flush` (called at every checkpoint, before the checkpoint is written) asks the ingester
//!   to write what it holds and waits for every receipt. An event the store could not take
//!   because it stayed unavailable is queued again and the flush fails (the committer retries
//!   it with backoff, and nothing is acknowledged meanwhile). An event the store refuses as
//!   unacceptable is written as a `rejected_event` document instead, so it is never dropped.
//! * Idempotency: the event store deduplicates on `event.id`; an event without one is stored
//!   with the pipeline key (`evt:<id or ->:<digest of the bus payload>`) as its identifier, so
//!   a redelivered or reprocessed message is recognised whatever the event's other contents.
//! * Memory: at most `max_pending` events wait for their receipts; past that, `write` waits
//!   for the outstanding receipts before queueing more.
//! * Roll-ups: the event store keeps one row per event whatever is written, but its roll-ups
//!   count every write. An event marked as possibly written before (a replay after a crash, a
//!   redelivery) is looked up first and not written again; the row of the first write stays.
//!   When the lookup fails it is written, and counted twice until the day's roll-ups are
//!   rebuilt.
//! * Recordings: the last event of a session names the manifest of its recording
//!   (`rshoney.capture.manifest_sha256`). Its `recordings` row is written before the event is
//!   queued, and a failure fails the write, so no checkpoint passes an unregistered one.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use rsh_core::Timestamp;
use rsh_store::events::columns::KEY_COLUMN;
use rsh_store::events::{Filter, Ingester, Receipt, SearchQuery, TimeRange};
use rsh_store::jobs::{NewRecording, register_recording};
use rsh_store::state::StateStore;
use serde_json::json;
use tokio::sync::Mutex;

use super::docs::{DocKind, DocMode, DocStore};
use crate::sinks::{EventStore, SinkError, SinkPolicy, StoredEvent};
use crate::stages::sessionise::summary::capture_manifest_sha256;

/// The actor recorded on the rows of recordings.
const ACTOR: &str = "system:rsh-workers";

/// Counters of the event sink.
#[derive(Debug, Default)]
pub struct EventSinkStats {
    /// Events confirmed written.
    pub written: AtomicU64,
    /// Events queued again after the store stayed unavailable.
    pub resubmitted: AtomicU64,
    /// Events refused as unacceptable (kept as documents).
    pub rejected: AtomicU64,
    /// Events of a replay found stored and not written again.
    pub replays_skipped: AtomicU64,
    /// Lookups for replayed events that failed (those events were written).
    pub replay_lookups_failed: AtomicU64,
}

/// Events looked up in one query.
const LOOKUP_CHUNK: usize = 500;

struct Pending {
    event: StoredEvent,
    receipt: Receipt,
}

#[derive(Default)]
struct Inflight {
    pending: Vec<Pending>,
    keys: HashSet<String>,
}

/// Events into rsh-store.
pub struct StoreEventSink {
    name: String,
    policy: SinkPolicy,
    ingester: Ingester,
    docs: DocStore,
    max_pending: usize,
    recordings: Option<Arc<dyn StateStore>>,
    replay_check: Option<Arc<dyn rsh_store::events::EventStore>>,
    inflight: Mutex<Inflight>,
    stats: Arc<EventSinkStats>,
}

impl std::fmt::Debug for StoreEventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreEventSink")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The recording an event is the last of, if it names one.
fn recording_of(ev: &rsh_core::Event) -> Option<NewRecording> {
    let manifest_sha256 = capture_manifest_sha256(ev)?;
    let session_id = ev.rshoney.session.as_ref()?.id.clone()?;
    let marks_reoffers = ev
        .rshoney
        .capture
        .as_ref()
        .and_then(|c| c.extra.get("marks_reoffers"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Some(NewRecording {
        session_id,
        aggregate: ev.event.action.as_deref() == Some("datagram-summary"),
        manifest_sha256,
        last_event: ev.timestamp,
        source_ip: ev.source.as_ref().and_then(|s| s.ip),
        marks_reoffers,
    })
}

/// The identifier the event is stored under.
fn identifier(e: &StoredEvent) -> String {
    e.event
        .event
        .id
        .clone()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| e.key.clone())
}

/// The event as written: with an identifier (the pipeline key when it had none).
fn prepared(e: &StoredEvent) -> rsh_core::Event {
    let mut ev = e.event.clone();
    if ev.event.id.as_deref().is_none_or(str::is_empty) {
        ev.event.id = Some(e.key.clone());
    }
    ev
}

impl StoreEventSink {
    /// Over a running ingester; refused events go to `docs`.
    pub fn new(ingester: Ingester, docs: DocStore, max_pending: usize, policy: SinkPolicy) -> Self {
        Self {
            name: "store-events".into(),
            policy,
            ingester,
            docs,
            max_pending: max_pending.max(1),
            recordings: None,
            replay_check: None,
            inflight: Mutex::new(Inflight::default()),
            stats: Arc::new(EventSinkStats::default()),
        }
    }

    /// Registers the recordings the events name in `state`, so that retention, legal holds
    /// and erasures know which stored objects are whose.
    pub fn registering_in(mut self, state: Arc<dyn StateStore>) -> Self {
        self.recordings = Some(state);
        self
    }

    /// Looks replayed events up in `events` and does not write those it holds, so that its
    /// roll-ups count them once.
    pub fn checking_replays_in(mut self, events: Arc<dyn rsh_store::events::EventStore>) -> Self {
        self.replay_check = Some(events);
        self
    }

    /// The identifiers of the replayed events of `batch` that are stored already.
    async fn already_stored(&self, batch: &[StoredEvent]) -> HashSet<String> {
        let mut found = HashSet::new();
        let Some(store) = &self.replay_check else {
            return found;
        };
        let mut wanted: Vec<(Timestamp, String)> = batch
            .iter()
            .filter(|e| e.replayed)
            .map(|e| (e.event.timestamp, identifier(e)))
            .collect();
        wanted.sort();
        for chunk in wanted.chunks(LOOKUP_CHUNK) {
            let (Some(first), Some(last)) = (chunk.first(), chunk.last()) else {
                continue;
            };
            let to = last
                .0
                .checked_add(Duration::from_millis(1))
                .unwrap_or(last.0);
            let mut query = SearchQuery::new(
                TimeRange::new(first.0, to),
                Filter::In {
                    column: KEY_COLUMN.to_owned(),
                    values: chunk.iter().map(|(_, id)| id.clone().into()).collect(),
                },
                u32::try_from(chunk.len().saturating_mul(2)).unwrap_or(u32::MAX),
            );
            query.columns = Some(vec![KEY_COLUMN.to_owned()]);
            match store.search(&query).await {
                Ok(page) => found.extend(page.rows.into_iter().map(|r| r.key)),
                Err(error) => {
                    self.stats
                        .replay_lookups_failed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        %error,
                        events = chunk.len(),
                        "replayed events not looked up: the roll-ups may count them twice"
                    );
                }
            }
        }
        found
    }

    async fn register(&self, e: &StoredEvent) -> Result<(), SinkError> {
        let Some(state) = &self.recordings else {
            return Ok(());
        };
        let Some(new) = recording_of(&e.event) else {
            return Ok(());
        };
        register_recording(state.as_ref(), ACTOR, &new)
            .await
            .map(drop)
            .map_err(|err| SinkError(format!("recording registry: {err}")))
    }

    /// Counters.
    pub fn stats(&self) -> Arc<EventSinkStats> {
        self.stats.clone()
    }

    /// The ingester's counters.
    pub fn ingest_stats(&self) -> rsh_store::events::IngestStats {
        self.ingester.stats()
    }

    async fn submit(&self, infl: &mut Inflight, e: StoredEvent) -> Result<(), SinkError> {
        let receipt = self
            .ingester
            .submit(prepared(&e))
            .await
            .map_err(|err| SinkError(format!("event store: {err}")))?;
        infl.keys.insert(e.key.clone());
        infl.pending.push(Pending { event: e, receipt });
        Ok(())
    }

    /// Waits for every outstanding receipt. Retryable failures are queued again and reported.
    async fn settle(&self, infl: &mut Inflight) -> Result<(), SinkError> {
        let pending = std::mem::take(&mut infl.pending);
        infl.keys.clear();
        let mut again = Vec::new();
        let mut failure: Option<String> = None;
        for Pending { event, receipt } in pending {
            match receipt.wait().await {
                Ok(()) => {
                    self.stats.written.fetch_add(1, Ordering::Relaxed);
                }
                Err(f) if f.permanent => {
                    let doc = json!({
                        "key": event.key,
                        "reason": super::mapping::bounded(&f.reason, 1024),
                        "event": event.event,
                    });
                    match self
                        .docs
                        .put(
                            DocKind::RejectedEvent,
                            &event.key,
                            &event.key,
                            DocMode::Once,
                            doc,
                        )
                        .await
                    {
                        Ok(_) => {
                            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(key = %event.key, reason = %f.reason, "event refused by the event store; kept as a document");
                        }
                        Err(e) => {
                            failure = Some(format!("rejected-event document: {e}"));
                            again.push(event);
                        }
                    }
                }
                Err(f) => {
                    failure = Some(f.reason);
                    again.push(event);
                }
            }
        }
        for e in again {
            self.stats.resubmitted.fetch_add(1, Ordering::Relaxed);
            self.submit(infl, e).await?;
        }
        match failure {
            None => Ok(()),
            Some(f) => Err(SinkError(format!("event store: {f}"))),
        }
    }
}

#[async_trait]
impl EventStore for StoreEventSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> SinkPolicy {
        self.policy
    }

    async fn write(&self, batch: &[StoredEvent]) -> Result<(), SinkError> {
        let mut infl = self.inflight.lock().await;
        let stored = self.already_stored(batch).await;
        for e in batch {
            // A batch retried after an error is not queued twice.
            if infl.keys.contains(&e.key) {
                continue;
            }
            if infl.pending.len() >= self.max_pending {
                self.ingester
                    .flush()
                    .await
                    .map_err(|err| SinkError(format!("event store: {err}")))?;
                self.settle(&mut infl).await?;
            }
            // Before it is queued: a retry of this batch then does both or neither.
            self.register(e).await?;
            if e.replayed && stored.contains(&identifier(e)) {
                self.stats.replays_skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.submit(&mut infl, e.clone()).await?;
        }
        Ok(())
    }

    async fn flush(&self) -> Result<(), SinkError> {
        let mut infl = self.inflight.lock().await;
        self.ingester
            .flush()
            .await
            .map_err(|err| SinkError(format!("event store: {err}")))?;
        self.settle(&mut infl).await
    }
}
