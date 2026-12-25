//! The commit task: writes outputs in pipeline order, and at each barrier makes them durable,
//! writes the checkpoint, then settles the messages the checkpoint covers.
//!
//! Order of a commit: flush every batch and every sink → collect the lanes' snapshots → write
//! the checkpoint → settle (acknowledge, or dead-letter quarantined messages) → release the
//! in-flight permits. A crash anywhere before the settlement leaves the messages unacknowledged:
//! they are redelivered, reprocessed from the previous checkpoint's state, and their outputs
//! rewritten with the same keys. A crash after the checkpoint but before the settlement is
//! recognised through the checkpoint's done set.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use futures::StreamExt;
use parking_lot::Mutex;
use rsh_base::Env;
use rsh_core::Timestamp;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::lane::SnapshotMsg;
use super::merge::{BarrierInfo, Final};
use super::tracker::{AckTracker, DoneAction, DoneEntry};
use crate::item::{Disposition, ItemKind, WorkItem};
use crate::metrics::Metrics;
use crate::records::{Derived, DerivedRecord, QuarantineRecord, SessionPhase};
use crate::sinks::{SinkPolicy, Sinks, StoredEvent};
use crate::state::{Checkpoint, StageState, StateBackend};

/// Result of a commit, sent to the front task.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CommitDone {
    pub id: u64,
    pub ok: bool,
    pub last: bool,
}

pub(crate) struct Pending {
    pub ticket: u64,
    pub action: DoneAction,
}

pub(crate) struct Committer {
    pub sinks: Sinks,
    pub tracker: Arc<Mutex<AckTracker>>,
    pub state: Arc<dyn StateBackend>,
    pub snapshots: mpsc::Receiver<SnapshotMsg>,
    pub total_lanes: usize,
    pub done_tx: mpsc::UnboundedSender<CommitDone>,
    /// Announces committed checkpoints to the lanes (`Stage::on_checkpoint_committed`).
    pub committed_tx: tokio::sync::watch::Sender<u64>,
    pub metrics: Arc<Metrics>,
    pub env: Arc<dyn Env>,
    pub plan: Vec<String>,
    pub cancel: CancellationToken,
    pub settle_concurrency: usize,
    pub events: Vec<StoredEvent>,
    pub derived: Vec<Derived>,
    pub publish: Vec<Derived>,
    pub oldest: Option<Instant>,
    pub pending: Vec<Pending>,
    pub published_at: Vec<(SystemTime, Timestamp)>,
    pub stash: Vec<SnapshotMsg>,
}

impl Committer {
    #[allow(clippy::too_many_arguments)] // one call site, wiring only
    pub fn new(
        sinks: Sinks,
        tracker: Arc<Mutex<AckTracker>>,
        state: Arc<dyn StateBackend>,
        snapshots: mpsc::Receiver<SnapshotMsg>,
        total_lanes: usize,
        done_tx: mpsc::UnboundedSender<CommitDone>,
        committed_tx: tokio::sync::watch::Sender<u64>,
        metrics: Arc<Metrics>,
        env: Arc<dyn Env>,
        plan: Vec<String>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            sinks,
            tracker,
            state,
            snapshots,
            total_lanes,
            done_tx,
            committed_tx,
            metrics,
            env,
            plan,
            cancel,
            settle_concurrency: 64,
            events: Vec::new(),
            derived: Vec::new(),
            publish: Vec::new(),
            oldest: None,
            pending: Vec::new(),
            published_at: Vec::new(),
            stash: Vec::new(),
        }
    }

    fn min_delay(&self) -> Duration {
        let mut d = Duration::from_secs(3600);
        if let Some(s) = &self.sinks.events {
            d = d.min(s.policy().max_delay());
        }
        if let Some(s) = &self.sinks.derived {
            d = d.min(s.policy().max_delay());
        }
        if let Some(s) = &self.sinks.publisher {
            d = d.min(s.policy().max_delay());
        }
        d
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<Final>) -> Result<(), String> {
        let delay = self.min_delay();
        loop {
            let deadline = self
                .oldest
                .map(|t| tokio::time::Instant::from_std(t + delay));
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err("cancelled".into()),
                m = rx.recv() => match m {
                    None => break,
                    Some(Final::Item(it)) => self.accept(*it).await?,
                    Some(Final::Barrier(b)) => {
                        let last = b.last;
                        let ok = self.barrier(b).await?;
                        if last && ok {
                            break;
                        }
                    }
                },
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => self.flush_batches().await?,
            }
        }
        Ok(())
    }

    async fn accept(&mut self, mut item: WorkItem) -> Result<(), String> {
        let now = Timestamp::now(self.env.as_ref());
        match (&item.kind, item.disposition.clone()) {
            (ItemKind::Event, Disposition::Active) => {
                if let Some(event) = item.event.take() {
                    let event = finish_event(event, &item);
                    if let Some(p) = item.origin.as_ref().and_then(|o| o.published) {
                        self.published_at.push((p, event.timestamp));
                    }
                    self.count_event(&event, &item);
                    // A request the decoy's profile missed: counted into a miss record.
                    if let Some(miss) = crate::misses::sighting(&item.key, &event) {
                        item.derived.push(Derived::stored(
                            format!("{}/miss", item.key),
                            DerivedRecord::Miss(Box::new(miss)),
                        ));
                    }
                    self.events.push(StoredEvent {
                        key: item.key.clone(),
                        event,
                        replayed: item.replayed,
                    });
                } else {
                    // No ingest stage in the plan: nothing to store.
                    tracing::debug!(key = %item.key, "event item without a parsed event");
                }
                self.route_derived(std::mem::take(&mut item.derived), item.replayed);
                self.pending.push(Pending {
                    ticket: item.seq,
                    action: DoneAction::Ack,
                });
            }
            (ItemKind::Event, Disposition::Duplicate { .. }) => {
                self.metrics.duplicates.fetch_add(1, Ordering::Relaxed);
                self.pending.push(Pending {
                    ticket: item.seq,
                    action: DoneAction::Ack,
                });
            }
            (ItemKind::Event, Disposition::Quarantined(q)) => {
                self.metrics
                    .quarantined
                    .add(&[&q.stage, &crate::metrics::label_safe(&q.code)], 1);
                let origin = item.origin.as_ref();
                let rec = QuarantineRecord {
                    stage: q.stage.clone(),
                    code: q.code.clone(),
                    detail: q.detail.clone(),
                    subject: origin.map(|o| o.subject.clone()),
                    stream: origin.map(|o| o.stream.clone()).filter(|s| !s.is_empty()),
                    stream_sequence: origin.map(|o| o.stream_sequence),
                    producer: item.hints.producer.clone(),
                    payload_sha256: hex::encode(item.raw.sha256()),
                    payload_len: item.raw.len(),
                    at: now,
                };
                let key = format!("{}/quarantine", item.key);
                self.route_derived(
                    vec![Derived::stored(key, DerivedRecord::Quarantine(rec))],
                    item.replayed,
                );
                let detail = format!("stage={}; reason={}; {}", q.stage, q.code, q.detail);
                self.pending.push(Pending {
                    ticket: item.seq,
                    action: DoneAction::DeadLetter(detail),
                });
            }
            (ItemKind::Carrier, Disposition::Quarantined(q)) => {
                self.metrics
                    .quarantined
                    .add(&[&q.stage, &crate::metrics::label_safe(&q.code)], 1);
                tracing::warn!(key = %item.key, stage = %q.stage, code = %q.code, "carrier quarantined; its records are dropped");
            }
            (ItemKind::Carrier, _) => {
                self.route_derived(std::mem::take(&mut item.derived), item.replayed);
            }
        }
        self.mark_oldest();
        if self.batch_full() {
            self.flush_batches().await?;
        }
        Ok(())
    }

    fn count_event(&self, event: &rsh_core::Event, item: &WorkItem) {
        self.metrics.events_written.fetch_add(1, Ordering::Relaxed);
        if item
            .annotations
            .source
            .as_ref()
            .is_some_and(|s| s.collapsed)
        {
            self.metrics
                .events_collapsed
                .fetch_add(1, Ordering::Relaxed);
        }
        for f in &item.annotations.flags {
            self.metrics.flags.add(&[&f.code], 1);
        }
        {
            let r = &event.rshoney;
            if let Some(src) = r.response.as_ref().and_then(|x| x.source.as_ref()) {
                let profile = r
                    .decoy
                    .as_ref()
                    .and_then(|d| d.profile.clone())
                    .unwrap_or_else(|| "unknown".into());
                let src = serde_json::to_value(src)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "other".into());
                self.metrics
                    .responses
                    .add(&[&crate::metrics::label_safe(&profile), &src], 1);
            }
        }
    }

    fn route_derived(&mut self, records: Vec<Derived>, replayed: bool) {
        for d in records {
            if let DerivedRecord::Session(s) = &d.record
                && s.phase == SessionPhase::Closed
            {
                self.metrics.sessions_closed.fetch_add(1, Ordering::Relaxed);
                let sm = &s.summary;
                if !sm.vulns.is_empty() || !sm.techniques.is_empty() || sm.tool.is_some() {
                    self.metrics
                        .sessions_attributed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            if matches!(d.record, DerivedRecord::TokenTrip(_)) {
                self.metrics.token_trips.fetch_add(1, Ordering::Relaxed);
            }
            if d.publish && self.sinks.publisher.is_some() {
                self.publish.push(d.clone());
            }
            match d.record {
                DerivedRecord::Event(e) => {
                    let mut event = *e;
                    if event.has_clear_secret() {
                        event = event.redacted();
                    }
                    if event.event.ingested.is_none() {
                        event.event.ingested = Some(Timestamp::now(self.env.as_ref()));
                    }
                    self.events.push(StoredEvent {
                        key: d.key,
                        event,
                        replayed,
                    });
                }
                _ if self.sinks.derived.is_some() => self.derived.push(d),
                _ => {}
            }
        }
    }

    fn mark_oldest(&mut self) {
        let any = !self.events.is_empty() || !self.derived.is_empty() || !self.publish.is_empty();
        if any && self.oldest.is_none() {
            self.oldest = Some(Instant::now());
        }
    }

    fn batch_full(&self) -> bool {
        let full = |n: usize, p: Option<SinkPolicy>| p.is_some_and(|p| n >= p.max_batch.max(1));
        full(
            self.events.len(),
            self.sinks.events.as_ref().map(|s| s.policy()),
        ) || full(
            self.derived.len(),
            self.sinks.derived.as_ref().map(|s| s.policy()),
        ) || full(
            self.publish.len(),
            self.sinks.publisher.as_ref().map(|s| s.policy()),
        )
    }

    async fn retry<F, Fut>(&self, name: &str, policy: SinkPolicy, mut f: F) -> Result<(), String>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(), crate::sinks::SinkError>>,
    {
        let stats = self.metrics.sink(name);
        let mut attempt: u32 = 0;
        loop {
            let started = Instant::now();
            match f().await {
                Ok(()) => {
                    stats.latency.observe(started.elapsed());
                    stats.batches.fetch_add(1, Ordering::Relaxed);
                    stats.failing.store(false, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    stats.failures.fetch_add(1, Ordering::Relaxed);
                    stats.failing.store(true, Ordering::Relaxed);
                    if attempt == 1 || attempt.is_multiple_of(20) {
                        tracing::warn!(sink = name, attempt, error = %e, "sink write failed; retrying");
                    }
                    tokio::select! {
                        _ = self.cancel.cancelled() => return Err("cancelled".into()),
                        _ = tokio::time::sleep(policy.backoff(attempt)) => {}
                    }
                }
            }
        }
    }

    async fn flush_batches(&mut self) -> Result<(), String> {
        self.oldest = None;
        if let Some(sink) = self.sinks.events.clone() {
            let policy = sink.policy();
            let batch = std::mem::take(&mut self.events);
            let stats = self.metrics.sink(sink.name());
            for chunk in batch.chunks(policy.max_batch.max(1)) {
                stats.pending.store(chunk.len() as i64, Ordering::Relaxed);
                self.retry(sink.name(), policy, || sink.write(chunk))
                    .await?;
                stats
                    .records
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            stats.pending.store(0, Ordering::Relaxed);
        } else {
            self.events.clear();
        }
        if let Some(sink) = self.sinks.derived.clone() {
            let policy = sink.policy();
            let batch = std::mem::take(&mut self.derived);
            let stats = self.metrics.sink(sink.name());
            for chunk in batch.chunks(policy.max_batch.max(1)) {
                stats.pending.store(chunk.len() as i64, Ordering::Relaxed);
                self.retry(sink.name(), policy, || sink.write(chunk))
                    .await?;
                stats
                    .records
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            stats.pending.store(0, Ordering::Relaxed);
        } else {
            self.derived.clear();
        }
        if let Some(sink) = self.sinks.publisher.clone() {
            let policy = sink.policy();
            let batch = std::mem::take(&mut self.publish);
            let stats = self.metrics.sink(sink.name());
            for chunk in batch.chunks(policy.max_batch.max(1)) {
                stats.pending.store(chunk.len() as i64, Ordering::Relaxed);
                self.retry(sink.name(), policy, || sink.publish(chunk))
                    .await?;
                stats
                    .records
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            stats.pending.store(0, Ordering::Relaxed);
        } else {
            self.publish.clear();
        }
        let now = self.env.now();
        for (published, event_time) in self.published_at.drain(..) {
            if let Ok(d) = now.duration_since(published) {
                self.metrics.end_to_end.observe(d);
            }
            if let Ok(d) = now.duration_since(event_time.to_system_time()) {
                self.metrics.event_age.observe(d);
            }
        }
        Ok(())
    }

    async fn collect_snapshots(&mut self, id: u64) -> Result<Vec<StageState>, String> {
        let mut states = Vec::new();
        let mut got = 0usize;
        let mut error: Option<String> = None;
        // Snapshots of this barrier sent before we got here.
        let stash = std::mem::take(&mut self.stash);
        for m in stash {
            if m.barrier == id {
                got += 1;
                match m.states {
                    Ok(s) => states.extend(s),
                    Err(e) => error = Some(e),
                }
            }
        }
        while got < self.total_lanes {
            let m = self
                .snapshots
                .recv()
                .await
                .ok_or_else(|| "snapshot channel closed".to_owned())?;
            if m.barrier != id {
                // Stale (an earlier, abandoned barrier): ignore.
                continue;
            }
            got += 1;
            match m.states {
                Ok(s) => states.extend(s),
                Err(e) => error = Some(e),
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(states),
        }
    }

    /// Commits at a barrier. Returns whether the checkpoint was written.
    async fn barrier(&mut self, b: BarrierInfo) -> Result<bool, String> {
        let started = Instant::now();
        self.flush_batches().await?;
        if let Some(sink) = self.sinks.events.clone() {
            self.retry(sink.name(), sink.policy(), || sink.flush())
                .await?;
        }
        if let Some(sink) = self.sinks.derived.clone() {
            self.retry(sink.name(), sink.policy(), || sink.flush())
                .await?;
        }
        let snapshots = self.collect_snapshots(b.id).await;
        let ok = match snapshots {
            Err(e) => {
                tracing::error!(checkpoint = b.id, error = %e, "snapshot failed; checkpoint abandoned");
                false
            }
            Ok(stages) => {
                let mut pstate = self.tracker.lock().state();
                {
                    let t = self.tracker.lock();
                    for p in &self.pending {
                        if let Some(id) = t.id_of(p.ticket) {
                            pstate.done.push(DoneEntry {
                                id: id.clone(),
                                action: p.action.clone(),
                                confirmed: false,
                            });
                        }
                    }
                }
                let checkpoint = Checkpoint {
                    id: b.id,
                    created_unix_ms: Timestamp::now(self.env.as_ref()).unix_millis().max(0) as u64,
                    plan: self.plan.clone(),
                    stages,
                    pipeline: serde_json::to_vec(&pstate).unwrap_or_default(),
                };
                match self.state.commit(&checkpoint).await {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::error!(checkpoint = b.id, error = %e, "checkpoint write failed");
                        false
                    }
                }
            }
        };
        if ok {
            self.committed_tx.send_if_modified(|c| {
                let newer = b.id > *c;
                if newer {
                    *c = b.id;
                }
                newer
            });
            self.settle().await;
            self.metrics.checkpoints.fetch_add(1, Ordering::Relaxed);
            self.metrics.checkpoint_latency.observe(started.elapsed());
        } else {
            self.metrics
                .checkpoint_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        let _ = self.done_tx.send(CommitDone {
            id: b.id,
            ok,
            last: b.last,
        });
        Ok(ok)
    }

    async fn settle(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        let mut work = Vec::with_capacity(pending.len());
        {
            let mut t = self.tracker.lock();
            for p in pending {
                let id = t.id_of(p.ticket).cloned();
                if let Some((handle, entry)) = t.commit(p.ticket, p.action.clone()) {
                    work.push((id, handle, entry, p.action));
                }
            }
        }
        let committed = work.len() as u64;
        let metrics = self.metrics.clone();
        let tracker = self.tracker.clone();
        futures::stream::iter(work)
            .for_each_concurrent(self.settle_concurrency.max(1), |(id, handle, entry, action)| {
                let metrics = metrics.clone();
                let tracker = tracker.clone();
                async move {
                    let h = handle.lock().await.take();
                    let res = match (h, &action) {
                        (Some(h), DoneAction::Ack) => h.ack().await,
                        (Some(h), DoneAction::DeadLetter(d)) => {
                            let r = h.dead_letter(d).await;
                            if r.is_ok() {
                                metrics.dead_lettered.fetch_add(1, Ordering::Relaxed);
                            }
                            r
                        }
                        (None, _) => Err("handle already taken".into()),
                    };
                    match res {
                        Ok(()) => {
                            if let Some(id) = &id {
                                tracker.lock().confirm(id);
                            }
                        }
                        Err(e) => {
                            metrics.settle_failures.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(error = %e, "settlement failed; the message will be recognised when redelivered");
                        }
                    }
                    drop(entry);
                }
            })
            .await;
        self.metrics
            .committed
            .fetch_add(committed, Ordering::Relaxed);
        let in_flight = self.tracker.lock().in_flight();
        self.metrics
            .in_flight
            .store(in_flight as i64, Ordering::Relaxed);
    }
}

/// The stored form of an event: the pipeline block under `rshoney.pipeline`.
fn finish_event(mut event: rsh_core::Event, item: &WorkItem) -> rsh_core::Event {
    let a = &item.annotations;
    let mut block = serde_json::Map::new();
    // Safety net: a clear secret never reaches a sink, even when the credentials stage was
    // skipped, disabled or failed open.
    if event.has_clear_secret() {
        event = event.redacted();
        block.insert("clear_secret_redacted".into(), Value::Bool(true));
    }
    block.insert("key".into(), Value::String(item.key.clone()));
    block.insert(
        "raw_sha256".into(),
        Value::String(hex::encode(item.raw.sha256())),
    );
    block.insert("raw_len".into(), json!(item.raw.len()));
    if item.raw.is_redacted() {
        block.insert("raw_redacted".into(), Value::Bool(true));
    }
    if let Some(i) = &a.ingest {
        block.insert("producer".into(), Value::String(i.producer.clone()));
        if let Some(s) = i.producer_sequence {
            block.insert("producer_sequence".into(), json!(s));
        }
        if let Some(s) = i.clock_skew_secs {
            block.insert("clock_skew_secs".into(), json!(s));
        }
    }
    if !a.flags.is_empty() {
        block.insert(
            "flags".into(),
            serde_json::to_value(&a.flags).unwrap_or(Value::Null),
        );
    }
    if !a.skipped.is_empty() {
        block.insert("skipped".into(), json!(a.skipped));
    }
    if let Some(n) = &a.normalised
        && let Ok(v) = serde_json::to_value(n.stored_view())
        && v.as_object().is_some_and(|o| !o.is_empty())
    {
        block.insert("normalised".into(), v);
    }
    if let Some(s) = &a.source {
        let mut src = serde_json::Map::new();
        if let Some(c) = &s.class {
            src.insert(
                "class".into(),
                serde_json::to_value(c).unwrap_or(Value::Null),
            );
        }
        if let Some(k) = &s.known_scanner {
            src.insert("known_scanner".into(), Value::String(k.clone()));
        }
        src.insert("collapsed".into(), Value::Bool(s.collapsed));
        src.insert(
            "classes".into(),
            serde_json::to_value(s.context.classes).unwrap_or(Value::Null),
        );
        src.insert(
            "depth".into(),
            serde_json::to_value(s.context.depth).unwrap_or(Value::Null),
        );
        block.insert("source".into(), Value::Object(src));
    }
    if !a.fingerprints.is_empty() {
        let fps: Vec<Value> = a
            .fingerprints
            .iter()
            .map(|f| json!({ "kind": f.kind, "value": f.value }))
            .collect();
        block.insert("fingerprints".into(), Value::Array(fps));
    }
    if !a.token_trips.is_empty() {
        block.insert("token_trips".into(), json!(a.token_trips.len()));
    }
    if let Some(c) = &a.credential {
        block.insert(
            "credential".into(),
            serde_json::to_value(c).unwrap_or(Value::Null),
        );
    }
    if let Some(s) = &a.session {
        block.insert(
            "session".into(),
            serde_json::to_value(s).unwrap_or(Value::Null),
        );
    }
    if let Some(v) = &a.visit {
        block.insert("visit_id".into(), Value::String(v.visit_id.clone()));
    }
    event
        .rshoney
        .extra
        .insert("pipeline".into(), Value::Object(block));
    event
}
