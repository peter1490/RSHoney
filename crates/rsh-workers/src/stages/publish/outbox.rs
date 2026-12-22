//! The commit-aware outbox. An accepted publication is staged with a sequence number; it is
//! handed to rsh-publish's delivery engine only once a checkpoint holding the decision has
//! committed, so a crash before that commit replays the decision instead of having already
//! sent it. Delivery outcomes come back through a tracking [`DeliveryLog`]; dead letters are
//! resubmitted after a delay a bounded number of times. Every queue is bounded. The engines
//! send through a [`GatedSink`], so nothing is sent once the stage's [`Delivery`] is gone.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_publish::delivery::{DeliveryEngine, DeliveryLog, DeliveryRecord, Outcome};
use rsh_publish::indicator::IndicatorValue;
use rsh_publish::sink::ResponseClass;
use rsh_publish::{Batch, DeliveryError, DeliveryItem, Receipt, Sink};
use serde::{Deserialize, Serialize};

use super::bounded::Bounded;
use super::config::{DeliveryConfig, StateLimits};
use super::ledger::DeliveryLedger;

const MAX_MARKS: usize = 1024;
const MAX_OUTCOMES: usize = 65_536;

/// One accepted publication.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Entry {
    /// Publication id (also the delivery item id and downstream idempotency key).
    pub id: String,
    /// Destination name.
    pub dest: String,
    /// The item handed to the destination.
    pub item: DeliveryItem,
    /// Staging sequence.
    pub seq: u64,
    /// Times resubmitted after a dead letter.
    #[serde(default)]
    pub resubmits: u32,
    /// What an indicator publication would block, for the lists added after it was accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicator: Option<Indicator>,
    /// Not before this monotonic instant, ms (runtime only).
    #[serde(skip)]
    pub due_ms: u64,
}

/// The indicator of a pending publication.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Indicator {
    /// Its value.
    pub value: IndicatorValue,
    /// Its key in the publication cursor.
    pub cursor: String,
}

/// Outbox state kept in the snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct OutboxState {
    /// Next staging sequence.
    pub next_seq: u64,
    /// Accepted, commit not yet confirmed.
    pub staged: VecDeque<Entry>,
    /// Committed, waiting to be (re)submitted.
    pub committed: VecDeque<Entry>,
    /// Submitted, outcome not yet known.
    pub in_flight: BTreeMap<String, Entry>,
    /// The publication cursor: `destination|indicator key` → expiry (ms) of what was accepted.
    pub published: Bounded<String, i64>,
    /// Delivered publication ids.
    pub delivered: Bounded<String, ()>,
    /// Rate windows: destination → (window start ms, accepted in window).
    pub rate: BTreeMap<String, (i64, u64)>,
    /// Publications in flight that must not be submitted again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub withdrawn: BTreeSet<String>,
}

impl OutboxState {
    /// Empty state sized by `limits`.
    pub(super) fn new(limits: &StateLimits) -> Self {
        Self {
            next_seq: 0,
            staged: VecDeque::new(),
            committed: VecDeque::new(),
            in_flight: BTreeMap::new(),
            published: Bounded::new(limits.max_published),
            delivered: Bounded::new(limits.max_delivered),
            rate: BTreeMap::new(),
            withdrawn: BTreeSet::new(),
        }
    }

    /// Re-applies capacities after a restore.
    pub(super) fn set_limits(&mut self, limits: &StateLimits) {
        self.published.set_cap(limits.max_published);
        self.delivered.set_cap(limits.max_delivered);
    }

    /// Publications held (staged, committed or in flight).
    pub(super) fn len(&self) -> usize {
        self.staged
            .len()
            .saturating_add(self.committed.len())
            .saturating_add(self.in_flight.len())
    }

    /// Takes back the publications `forbidden` names that were not handed over yet, and keeps
    /// those in flight from being submitted again ([`OutboxState::release_withdrawn`] takes
    /// them back once their send failed). The cursors of those taken back are freed, so that
    /// they can be published once nothing forbids them.
    pub(super) fn withdraw(&mut self, forbidden: impl Fn(&Entry) -> bool) -> Vec<Entry> {
        let mut out = Vec::new();
        for queue in [&mut self.staged, &mut self.committed] {
            let mut keep = VecDeque::new();
            for e in std::mem::take(queue) {
                if forbidden(&e) {
                    out.push(e);
                } else {
                    keep.push_back(e);
                }
            }
            *queue = keep;
        }
        for e in self.in_flight.values() {
            if forbidden(e) {
                self.withdrawn.insert(e.id.clone());
            }
        }
        self.free_cursors(&out);
        out
    }

    /// The publications withdrawn while they were in flight whose send has since failed.
    fn release_withdrawn(&mut self) -> Vec<Entry> {
        let mut out = Vec::new();
        if self.withdrawn.is_empty() {
            return out;
        }
        for e in std::mem::take(&mut self.committed) {
            if self.withdrawn.remove(&e.id) {
                out.push(e);
            } else {
                self.committed.push_back(e);
            }
        }
        self.free_cursors(&out);
        out
    }

    fn free_cursors(&mut self, entries: &[Entry]) {
        for e in entries {
            if let Some(i) = &e.indicator {
                self.published.remove(&i.cursor);
            }
        }
    }

    /// Stages an accepted publication.
    pub(super) fn stage(
        &mut self,
        id: String,
        dest: String,
        item: DeliveryItem,
        indicator: Option<Indicator>,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.staged.push_back(Entry {
            id,
            dest,
            item,
            seq,
            resubmits: 0,
            indicator,
            due_ms: 0,
        });
    }

    /// After a restore: everything the snapshot held was committed with it.
    pub(super) fn restored(&mut self, delivered_elsewhere: &BTreeSet<String>) {
        let mut all: Vec<Entry> = self.staged.drain(..).collect();
        all.extend(self.committed.drain(..));
        all.extend(std::mem::take(&mut self.in_flight).into_values());
        all.sort_by_key(|e| e.seq);
        for mut e in all {
            if self.delivered.contains(&e.id) {
                continue;
            }
            if delivered_elsewhere.contains(&e.id) {
                self.delivered.insert(e.id.clone(), ());
                continue;
            }
            e.due_ms = 0;
            self.committed.push_back(e);
        }
    }
}

/// What a pump produced: publications delivered, abandoned or withdrawn since the last pump.
#[derive(Debug, Default)]
pub(super) struct Settled {
    pub delivered: Vec<Entry>,
    pub abandoned: Vec<Entry>,
    pub withdrawn: Vec<Entry>,
}

/// Forwards to the operator's delivery log and keeps the outcome of each item id.
pub(super) struct Tracker {
    inner: Arc<dyn DeliveryLog>,
    durable: Option<Arc<dyn DeliveryLedger>>,
    outcomes: Mutex<VecDeque<(String, bool)>>,
}

impl Tracker {
    pub(super) fn new(
        inner: Arc<dyn DeliveryLog>,
        durable: Option<Arc<dyn DeliveryLedger>>,
    ) -> Self {
        Self {
            inner,
            durable,
            outcomes: Mutex::new(VecDeque::new()),
        }
    }

    fn drain(&self) -> Vec<(String, bool)> {
        self.outcomes.lock().drain(..).collect()
    }

    fn delivered_ids(&self) -> BTreeSet<String> {
        self.outcomes
            .lock()
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

impl DeliveryLog for Tracker {
    fn record(&self, record: DeliveryRecord) {
        let ok = match record.outcome {
            Outcome::Delivered => Some(true),
            Outcome::DeadLettered { .. } => Some(false),
            Outcome::Retrying { .. } => None,
        };
        if ok == Some(true)
            && let Some(l) = &self.durable
        {
            l.delivered(&record.items);
        }
        if let Some(ok) = ok {
            let mut q = self.outcomes.lock();
            for id in &record.items {
                if q.len() >= MAX_OUTCOMES {
                    q.pop_front();
                }
                q.push_back((id.clone(), ok));
            }
        }
        self.inner.record(record);
    }
}

/// Whether a stage's engines may still send; shared by the [`Delivery`] and its sinks.
#[derive(Clone, Debug)]
pub(super) struct Gate(Arc<AtomicBool>);

impl Gate {
    /// An open gate.
    pub(super) fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    fn is_open(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// A destination's sink as the stage hands it to its delivery engine: it refuses to send once
/// the stage's [`Delivery`] is dropped.
///
/// The engine's workers are tasks of their own. Dropping an engine aborts them, but
/// `DeliveryEngine::shutdown` takes them out of the engine before waiting for them, so when the
/// stage is dropped while it is closing (the pipeline killed, or a drain that timed out, during
/// [`Delivery::close`]), the workers are detached rather than stopped. They would go on sending
/// everything queued while the next run, restored from the last checkpoint, submits the same
/// publications again: every one of them repeated. Behind the gate they dead-letter what they
/// still hold without sending it (the next run sends it from its restored outbox); only a send
/// already under way completes, which is the at-least-once window of a crash.
pub(super) struct GatedSink {
    inner: Arc<dyn Sink>,
    gate: Gate,
}

impl GatedSink {
    /// `inner`, sending while `gate` is open.
    pub(super) fn new(inner: Arc<dyn Sink>, gate: Gate) -> Self {
        Self { inner, gate }
    }
}

impl Sink for GatedSink {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn deliver<'a>(&'a self, batch: &'a Batch) -> BoxFuture<'a, Result<Receipt, DeliveryError>> {
        if self.gate.is_open() {
            return self.inner.deliver(batch);
        }
        Box::pin(async {
            Err(DeliveryError::permanent(
                ResponseClass::Dropped,
                "the publish stage stopped: not sent, left to the next run",
            ))
        })
    }
}

/// The running side of the outbox: engines, outcome tracking and commit marks.
pub(super) struct Delivery {
    engines: BTreeMap<String, DeliveryEngine>,
    /// Closed on drop: the engines' sinks stop sending (see [`GatedSink`]).
    gate: Gate,
    tracker: Arc<Tracker>,
    /// `(checkpoint, next_seq)`: entries staged before `next_seq` are committed once
    /// `checkpoint` is.
    marks: Mutex<VecDeque<(u64, u64)>>,
    /// The latest committed checkpoint announced by the pipeline (0: none).
    committed: AtomicU64,
    env: Arc<dyn Env>,
    cfg: DeliveryConfig,
}

fn mono_ms(env: &dyn Env) -> u64 {
    u64::try_from(env.monotonic().as_millis()).unwrap_or(u64::MAX)
}

impl Drop for Delivery {
    fn drop(&mut self) {
        // Before the engines drop (and abort the workers they still hold): workers a
        // cancelled `close` left detached stop sending too.
        self.gate.close();
    }
}

impl Delivery {
    /// `engines` must send through [`GatedSink`]s on `gate`.
    pub(super) fn new(
        engines: BTreeMap<String, DeliveryEngine>,
        gate: Gate,
        tracker: Arc<Tracker>,
        env: Arc<dyn Env>,
        cfg: DeliveryConfig,
    ) -> Self {
        Self {
            engines,
            gate,
            tracker,
            marks: Mutex::new(VecDeque::new()),
            committed: AtomicU64::new(0),
            env,
            cfg,
        }
    }

    /// Called before the snapshot of checkpoint `checkpoint`: entries staged before
    /// `next_seq` are committed once that checkpoint (or a later one) is.
    pub(super) fn mark(&self, checkpoint: u64, next_seq: u64) {
        let mut m = self.marks.lock();
        if m.len() >= MAX_MARKS {
            m.pop_front();
        }
        m.push_back((checkpoint, next_seq));
    }

    /// The pipeline committed `checkpoint` (`Stage::on_checkpoint_committed`).
    pub(super) fn committed(&self, checkpoint: u64) {
        self.committed.fetch_max(checkpoint, Ordering::SeqCst);
    }

    /// Ids delivered but not yet settled by a pump (for an accurate snapshot).
    pub(super) fn delivered_unsettled(&self) -> BTreeSet<String> {
        self.tracker.delivered_ids()
    }

    /// Whether a mark is still waiting for its checkpoint.
    pub(super) fn waiting(&self) -> bool {
        !self.marks.lock().is_empty()
    }

    fn promote(&self, st: &mut OutboxState) {
        let committed = self.committed.load(Ordering::SeqCst);
        let mut watermark = None;
        {
            let mut m = self.marks.lock();
            while let Some(&(c, seq)) = m.front() {
                if c <= committed {
                    watermark = Some(seq);
                    m.pop_front();
                } else {
                    break;
                }
            }
        }
        if let Some(w) = watermark {
            while st.staged.front().is_some_and(|e| e.seq < w) {
                if let Some(e) = st.staged.pop_front() {
                    st.committed.push_back(e);
                }
            }
        }
    }

    /// Promotes committed publications, settles outcomes and submits what is due. Never
    /// blocks: submission only enqueues into the engine's bounded lanes.
    pub(super) fn pump(&self, st: &mut OutboxState, force: bool) -> Settled {
        self.promote(st);
        let mut out = Settled::default();
        let now = mono_ms(self.env.as_ref());
        for (id, ok) in self.tracker.drain() {
            let Some(mut e) = st.in_flight.remove(&id) else {
                continue;
            };
            if ok {
                st.withdrawn.remove(&id);
                st.delivered.insert(id, ());
                out.delivered.push(e);
            } else {
                e.resubmits = e.resubmits.saturating_add(1);
                if e.resubmits > self.cfg.max_resubmits {
                    st.withdrawn.remove(&id);
                    out.abandoned.push(e);
                } else {
                    e.due_ms = now.saturating_add(self.cfg.resubmit_after_ms);
                    st.committed.push_back(e);
                }
            }
        }
        out.withdrawn = st.release_withdrawn();
        self.submit_due(st, force, now);
        out
    }

    /// Promotes what the committed checkpoints cover and submits it, without settling
    /// outcomes (called from the checkpoint hook, which cannot emit records).
    pub(super) fn promote_and_submit(&self, st: &mut OutboxState) {
        self.promote(st);
        let now = mono_ms(self.env.as_ref());
        self.submit_due(st, false, now);
    }

    fn submit_due(&self, st: &mut OutboxState, force: bool, now: u64) {
        let mut keep = VecDeque::new();
        while let Some(e) = st.committed.pop_front() {
            if st.delivered.contains(&e.id) {
                continue;
            }
            // A withdrawn one waits here for the next pump, which records it.
            if st.withdrawn.contains(&e.id)
                || (!force && e.due_ms > now)
                || st.in_flight.contains_key(&e.id)
            {
                keep.push_back(e);
                continue;
            }
            match self.engines.get(&e.dest) {
                Some(engine) => {
                    let _ = engine.submit(&e.item);
                    st.in_flight.insert(e.id.clone(), e);
                }
                None => keep.push_back(e),
            }
        }
        st.committed = keep;
    }

    /// At shutdown: waits (bounded) for the last checkpoint, submits what it committed and
    /// drains every engine within the grace period.
    pub(super) async fn close(&mut self, st: &mut OutboxState) {
        let grace = Duration::from_millis(self.cfg.drain_grace_ms);
        let deadline = tokio::time::Instant::now() + grace;
        while self.waiting() && tokio::time::Instant::now() < deadline {
            self.promote(st);
            if st.staged.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = self.pump(st, true);
        for (_, engine) in std::mem::take(&mut self.engines) {
            let _ = engine.shutdown(grace).await;
        }
        let _ = self.pump(st, true);
    }
}
