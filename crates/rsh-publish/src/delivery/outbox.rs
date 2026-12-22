//! A durable queue for destinations that are created at run time.
//!
//! [`DeliveryEngine`](super::DeliveryEngine) has one in-memory lane per destination fixed at
//! start. An [`Outbox`] instead keeps every queued delivery in an [`OutboxStore`] the caller
//! provides, so it survives a restart and can be shared by several processes:
//!
//! * **At least once.** An entry is claimed (with an expiry) before it is sent, and removed
//!   only once the receiver accepted it. A process that dies mid-send leaves a claim that runs
//!   out, and the entry is sent again with the same identifier; receivers deduplicate on it.
//! * **Retry** on transient failures with [`backoff`](super::backoff), never earlier than a
//!   `Retry-After`; permanent failures and exhausted attempts become **dead letters**, kept
//!   (bounded) until someone retries or discards them.
//! * **Circuit breaker** per destination, on this process only.
//! * One entry per destination in flight at a time **per process**, oldest first: with several
//!   processes, or after a retry, a receiver may see entries out of order. A bounded number of
//!   destinations at once, and of entries waiting for one, so that a slow or dead receiver does
//!   not hold the others back.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use super::{BreakerPolicy, DeadLetterReason, RetryPolicy, backoff};
use crate::sink::{DeliveryError, ResponseClass};
use crate::timestamp::Timestamp;

/// Longest error text kept with an entry, bytes.
const MAX_ERROR: usize = 256;

/// One queued delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// Identifier: unique, and the same across retries.
    pub id: String,
    /// Where to: a key the [`Transport`] understands.
    pub destination: String,
    /// What it reports.
    pub event: String,
    /// The body to send.
    pub body: String,
    /// Sent before the others, given up and dropped after them; only the events of
    /// [`OutboxPolicy::urgent_events`] go before it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub urgent: bool,
    /// When it was queued.
    pub created_at: Timestamp,
    /// Attempts started.
    #[serde(default)]
    pub attempts: u32,
    /// Not sent before this.
    pub next_at: Timestamp,
    /// Held by a sender until this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_until: Option<Timestamp>,
    /// Set once given up: a dead letter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead: Option<DeadLetterReason>,
    /// What went wrong last (never a secret or a URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The last HTTP status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    /// When the last attempt ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<Timestamp>,
}

impl OutboxEntry {
    /// A new entry, due at once.
    pub fn new(
        id: String,
        destination: String,
        event: String,
        body: String,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            destination,
            event,
            body,
            urgent: false,
            created_at: now,
            attempts: 0,
            next_at: now,
            claimed_until: None,
            dead: None,
            last_error: None,
            last_status: None,
            last_attempt_at: None,
        }
    }

    /// The entry, marked [`OutboxEntry::urgent`] or not.
    pub fn urgent(mut self, urgent: bool) -> Self {
        self.urgent = urgent;
        self
    }

    fn due(&self, now: Timestamp) -> bool {
        self.dead.is_none() && self.next_at <= now && self.claimed_until.is_none_or(|c| c <= now)
    }
}

/// Where queued deliveries live. Errors are descriptions; the outbox logs them and tries again
/// on its next pass.
pub trait OutboxStore: Send + Sync + 'static {
    /// Adds an entry; `false` when one with this identifier exists.
    fn insert<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Result<bool, String>>;
    /// One entry and its revision.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<(OutboxEntry, u64)>, String>>;
    /// Every entry with its revision (the store bounds how many there are).
    fn list(&self) -> BoxFuture<'_, Result<Vec<(OutboxEntry, u64)>, String>>;
    /// Replaces an entry at `revision`; `None` when it changed meanwhile.
    fn update<'a>(
        &'a self,
        entry: &'a OutboxEntry,
        revision: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, String>>;
    /// Removes an entry at `revision`; `false` when it changed meanwhile.
    fn remove<'a>(&'a self, id: &'a str, revision: u64) -> BoxFuture<'a, Result<bool, String>>;
    /// Most entries it holds, dead letters included: an insert beyond is refused. `None` when
    /// it has no bound of its own.
    fn capacity(&self) -> Option<usize> {
        None
    }
}

/// What one attempt did.
#[derive(Debug)]
pub enum Attempt {
    /// The receiver accepted it.
    Sent {
        /// HTTP status.
        status: u16,
    },
    /// Nothing is to be sent any more (the subscription is gone or switched off).
    Discard(&'static str),
    /// It failed.
    Failed(DeliveryError),
}

/// Sends one entry: finds the destination, signs, posts.
pub trait Transport: Send + Sync + 'static {
    /// One attempt.
    fn send<'a>(&'a self, entry: &'a OutboxEntry) -> BoxFuture<'a, Attempt>;
}

/// Settings of an [`Outbox`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutboxPolicy {
    /// Retry.
    pub retry: RetryPolicy,
    /// Circuit breaker.
    pub breaker: BreakerPolicy,
    /// Time allowed for one attempt, milliseconds.
    pub attempt_timeout_ms: u64,
    /// Most dead letters kept; the oldest go first.
    pub max_dead: usize,
    /// Most destinations sent to at once.
    pub concurrency: usize,
    /// Most entries sent to one destination in one pass.
    pub per_pass: usize,
    /// Most entries waiting for one destination; beyond, the oldest become dead letters, so
    /// that a receiver that is down cannot take the whole queue.
    pub max_waiting: usize,
    /// Most entries waiting in all. Beyond, the destinations with the most waiting lose their
    /// oldest, so that many receivers that are down leave room for the others.
    pub max_waiting_total: usize,
    /// Events that must not be lost among others: their deliveries are sent first, given up
    /// only when nothing else is waiting for the destination, and their dead letters are the
    /// last to be dropped.
    pub urgent_events: Vec<String>,
}

impl Default for OutboxPolicy {
    fn default() -> Self {
        Self {
            retry: RetryPolicy::default(),
            breaker: BreakerPolicy::default(),
            attempt_timeout_ms: 30_000,
            max_dead: 1_000,
            concurrency: 8,
            per_pass: 16,
            max_waiting: 500,
            max_waiting_total: 8_000,
            urgent_events: Vec::new(),
        }
    }
}

/// What a pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Accepted by their receiver.
    pub sent: usize,
    /// Failed, to be tried again.
    pub retried: usize,
    /// Given up.
    pub dead: usize,
    /// Dropped because nothing is to be sent any more.
    pub discarded: usize,
}

impl PassReport {
    fn add(&mut self, o: PassReport) {
        self.sent = self.sent.saturating_add(o.sent);
        self.retried = self.retried.saturating_add(o.retried);
        self.dead = self.dead.saturating_add(o.dead);
        self.discarded = self.discarded.saturating_add(o.discarded);
    }
}

#[derive(Clone, Copy, Default)]
struct Breaker {
    failures: u32,
    open_until: Option<Duration>,
}

/// The queue and its sender.
pub struct Outbox {
    store: Arc<dyn OutboxStore>,
    transport: Arc<dyn Transport>,
    env: Arc<dyn Env>,
    policy: OutboxPolicy,
    breakers: Mutex<BTreeMap<String, Breaker>>,
    busy: Mutex<BTreeSet<String>>,
    slots: tokio::sync::Semaphore,
    wake: Notify,
}

/// Frees a destination even when its pass is cancelled.
struct Busy {
    outbox: Arc<Outbox>,
    destination: String,
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.outbox.busy.lock().remove(&self.destination);
    }
}

/// The most each of several lists of `lengths` may keep so that together they keep no more
/// than `total`.
fn share(lengths: &[usize], total: usize) -> usize {
    let mut sorted = lengths.to_vec();
    sorted.sort_unstable();
    let mut left = total;
    let mut lists = sorted.len();
    for n in sorted {
        // What is left, evenly over the lists that are at least this long.
        let even = left.checked_div(lists).unwrap_or(usize::MAX);
        if n > even {
            return even;
        }
        left = left.saturating_sub(n);
        lists = lists.saturating_sub(1);
    }
    usize::MAX
}

fn clip(text: &str) -> String {
    crate::escape::visible(text, MAX_ERROR)
}

impl Outbox {
    /// An outbox over `store`, sending through `transport`.
    pub fn new(
        store: Arc<dyn OutboxStore>,
        transport: Arc<dyn Transport>,
        env: Arc<dyn Env>,
        policy: OutboxPolicy,
    ) -> Arc<Self> {
        let slots = tokio::sync::Semaphore::new(policy.concurrency.clamp(1, 1024));
        Arc::new(Self {
            store,
            transport,
            env,
            policy,
            breakers: Mutex::new(BTreeMap::new()),
            busy: Mutex::new(BTreeSet::new()),
            slots,
            wake: Notify::new(),
        })
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// Queues an entry and wakes the sender. `false` when it was queued already. A full store
    /// gives up something less urgent for an urgent entry.
    pub async fn enqueue(&self, entry: OutboxEntry) -> Result<bool, String> {
        let added = match self.store.insert(&entry).await {
            Ok(added) => added,
            Err(e) if self.make_room(&entry).await => {
                tracing::warn!(error = %e, "outbound queue full: made room for an urgent entry");
                self.store.insert(&entry).await?
            }
            Err(e) => return Err(e),
        };
        self.wake.notify_one();
        Ok(added)
    }

    /// Drops the oldest dead letter, or else the oldest waiting entry, that is less urgent than
    /// `entry` from a store that is full. Whether there was one.
    async fn make_room(&self, entry: &OutboxEntry) -> bool {
        let rank = self.rank(entry);
        let (Some(capacity), true) = (self.store.capacity(), rank > 0) else {
            return false;
        };
        let Ok(all) = self.store.list().await else {
            return false;
        };
        if all.len() < capacity {
            return false;
        }
        let now = self.now();
        let victim = all
            .into_iter()
            .filter(|(e, _)| self.rank(e) < rank && e.claimed_until.is_none_or(|c| c <= now))
            .min_by_key(|(e, _)| (self.rank(e), e.dead.is_none(), e.created_at));
        let Some((victim, revision)) = victim else {
            return false;
        };
        tracing::warn!(id = %victim.id, event = %victim.event, "delivery dropped for an urgent one");
        matches!(self.store.remove(&victim.id, revision).await, Ok(true))
    }

    /// Wakes the sender: something was queued by writing to the store.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    fn open(&self, destination: &str) -> bool {
        let now = self.env.monotonic();
        self.breakers
            .lock()
            .get(destination)
            .and_then(|b| b.open_until)
            .is_some_and(|until| now < until)
    }

    fn success(&self, destination: &str) {
        self.breakers.lock().remove(destination);
    }

    fn failure(&self, destination: &str) {
        let threshold = self.policy.breaker.failure_threshold;
        if threshold == 0 {
            return;
        }
        let until = self
            .env
            .monotonic()
            .saturating_add(Duration::from_millis(self.policy.breaker.open_for_ms));
        let mut all = self.breakers.lock();
        let b = all.entry(destination.to_owned()).or_default();
        b.failures = b.failures.saturating_add(1);
        if b.failures >= threshold {
            // Half-open after `until`: one failure there opens it again.
            b.open_until = Some(until);
        }
    }

    /// The due entries of every destination that is not being sent to, oldest first.
    async fn due(&self) -> Result<BTreeMap<String, Vec<(OutboxEntry, u64)>>, String> {
        let now = self.now();
        let mut waiting: BTreeMap<String, Vec<(OutboxEntry, u64)>> = BTreeMap::new();
        for (e, rev) in self.store.list().await? {
            if e.dead.is_none() {
                waiting
                    .entry(e.destination.clone())
                    .or_default()
                    .push((e, rev));
            }
        }
        self.shed(&mut waiting, now).await;
        let mut out = waiting;
        for list in out.values_mut() {
            list.retain(|(e, _)| e.due(now));
        }
        out.retain(|_, list| !list.is_empty());
        let busy = self.busy.lock();
        out.retain(|d, _| !busy.contains(d) && !self.open(d));
        drop(busy);
        for list in out.values_mut() {
            list.sort_by(|a, b| {
                let key = |e: &OutboxEntry| (Reverse(self.rank(e)), e.next_at, e.created_at);
                (key(&a.0), &a.0.id).cmp(&(key(&b.0), &b.0.id))
            });
            list.truncate(self.policy.per_pass.max(1));
        }
        Ok(out)
    }

    /// How much `e` must not be lost among others.
    fn rank(&self, e: &OutboxEntry) -> u8 {
        if self.policy.urgent_events.contains(&e.event) {
            2
        } else {
            u8::from(e.urgent)
        }
    }

    /// Dead-letters the oldest entries of every destination with more than `max_waiting`, or
    /// than its share of `max_waiting_total`.
    async fn shed(&self, waiting: &mut BTreeMap<String, Vec<(OutboxEntry, u64)>>, now: Timestamp) {
        let lengths: Vec<usize> = waiting.values().map(Vec::len).collect();
        let most = self
            .policy
            .max_waiting
            .min(share(&lengths, self.policy.max_waiting_total))
            .max(1);
        let mut shed = 0usize;
        for (destination, list) in waiting.iter_mut() {
            let excess = list.len().saturating_sub(most);
            if excess == 0 {
                continue;
            }
            list.sort_by(|a, b| {
                let key = |e: &OutboxEntry| (self.rank(e), e.created_at);
                (key(&a.0), &a.0.id).cmp(&(key(&b.0), &b.0.id))
            });
            // One being sent is left to its sender.
            let (over, kept): (Vec<_>, Vec<_>) = std::mem::take(list)
                .into_iter()
                .enumerate()
                .partition(|(i, (e, _))| *i < excess && e.claimed_until.is_none_or(|c| c <= now));
            *list = kept.into_iter().map(|(_, e)| e).collect();
            for (_, (mut entry, revision)) in over {
                entry.claimed_until = None;
                entry.dead = Some(DeadLetterReason::QueueFull);
                match self.store.update(&entry, revision).await {
                    Ok(Some(_)) => shed = shed.saturating_add(1),
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "outbound queue unavailable"),
                }
            }
            tracing::warn!(%destination, "too many deliveries waiting: the oldest were given up");
        }
        if shed > 0 {
            self.trim_dead().await;
        }
    }

    /// Starts one task per destination with due entries.
    async fn dispatch(self: &Arc<Self>, tasks: &mut JoinSet<PassReport>) -> Result<(), String> {
        for (destination, entries) in self.due().await? {
            if !self.busy.lock().insert(destination.clone()) {
                continue;
            }
            let busy = Busy {
                outbox: self.clone(),
                destination,
            };
            tasks.spawn(async move {
                let outbox = busy.outbox.clone();
                let mut report = PassReport::default();
                let Ok(_slot) = outbox.slots.acquire().await else {
                    return report;
                };
                for (entry, revision) in entries {
                    let one = outbox.send_one(entry, revision).await;
                    report.add(one);
                    // A receiver that just failed is left alone until the next pass.
                    if one.retried > 0 || outbox.open(&busy.destination) {
                        break;
                    }
                }
                report
            });
        }
        Ok(())
    }

    /// Sends everything that is due now and waits for it.
    pub async fn run_once(self: &Arc<Self>) -> Result<PassReport, String> {
        let mut tasks = JoinSet::new();
        self.dispatch(&mut tasks).await?;
        let mut report = PassReport::default();
        while let Some(r) = tasks.join_next().await {
            if let Ok(r) = r {
                report.add(r);
            }
        }
        Ok(report)
    }

    /// Sends what is queued, looking every `every` and whenever something is queued here,
    /// until `stop` resolves. Attempts in flight then are abandoned; their claims run out and
    /// they are sent again.
    pub async fn run(
        self: Arc<Self>,
        every: Duration,
        stop: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(stop);
        let mut tasks: JoinSet<PassReport> = JoinSet::new();
        loop {
            if let Err(e) = self.dispatch(&mut tasks).await {
                tracing::warn!(error = %e, "outbound queue unavailable");
            }
            tokio::select! {
                () = &mut stop => return,
                () = self.wake.notified() => {}
                () = tokio::time::sleep(every) => {}
                Some(_) = tasks.join_next() => {
                    // Look again at once: the destination may have more.
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    async fn send_one(&self, mut entry: OutboxEntry, revision: u64) -> PassReport {
        let mut report = PassReport::default();
        let timeout = Duration::from_millis(self.policy.attempt_timeout_ms.max(1));
        // Claim: another process that read the same revision cannot.
        let exhausted = entry.attempts >= self.policy.retry.max_attempts.max(1);
        entry.attempts = entry.attempts.saturating_add(1);
        entry.claimed_until = Some(self.now().saturating_add(timeout.saturating_mul(2)));
        if exhausted {
            // Every allowed attempt was started and never finished.
            entry.claimed_until = None;
            entry.dead = Some(DeadLetterReason::RetriesExhausted);
        }
        let revision = match self.store.update(&entry, revision).await {
            Ok(Some(r)) => r,
            Ok(None) => return report,
            Err(e) => {
                tracing::warn!(error = %e, "outbound queue unavailable");
                return report;
            }
        };
        if exhausted {
            report.dead = 1;
            self.trim_dead().await;
            return report;
        }
        let attempt = tokio::time::timeout(timeout, self.transport.send(&entry))
            .await
            .unwrap_or_else(|_| {
                Attempt::Failed(DeliveryError::transient(
                    ResponseClass::Timeout,
                    "the attempt timed out",
                ))
            });
        let error = match attempt {
            Attempt::Sent { status } => {
                tracing::debug!(id = %entry.id, event = %entry.event, status, "delivered");
                self.success(&entry.destination);
                report.sent = 1;
                self.finish(&entry.id, revision).await;
                return report;
            }
            Attempt::Discard(why) => {
                tracing::info!(id = %entry.id, event = %entry.event, why, "delivery discarded");
                report.discarded = 1;
                self.finish(&entry.id, revision).await;
                return report;
            }
            Attempt::Failed(e) => e,
        };
        entry.claimed_until = None;
        entry.last_error = Some(clip(error.detail()));
        entry.last_status = error.status();
        entry.last_attempt_at = Some(self.now());
        if !error.is_retryable() {
            entry.dead = Some(DeadLetterReason::Permanent);
        } else {
            self.failure(&entry.destination);
            if entry.attempts >= self.policy.retry.max_attempts.max(1) {
                entry.dead = Some(DeadLetterReason::RetriesExhausted);
            } else {
                let mut delay = backoff(&self.policy.retry, entry.attempts, self.env.as_ref());
                if let Some(after) = error.retry_after() {
                    let cap = Duration::from_millis(self.policy.retry.max_retry_after_ms);
                    delay = delay.max(after.min(cap));
                }
                entry.next_at = self.now().saturating_add(delay);
            }
        }
        if let Some(reason) = entry.dead {
            tracing::warn!(id = %entry.id, event = %entry.event, ?reason, "delivery dead-lettered");
            report.dead = 1;
        } else {
            report.retried = 1;
        }
        if let Err(e) = self.store.update(&entry, revision).await {
            tracing::warn!(error = %e, "outbound queue unavailable");
        }
        if entry.dead.is_some() {
            self.trim_dead().await;
        }
        report
    }

    async fn finish(&self, id: &str, revision: u64) {
        if let Err(e) = self.store.remove(id, revision).await {
            // The claim runs out and it is sent again: at least once.
            tracing::warn!(error = %e, "outbound queue unavailable");
        }
    }

    async fn trim_dead(&self) {
        let Ok(all) = self.store.list().await else {
            return;
        };
        let mut dead: Vec<(OutboxEntry, u64)> =
            all.into_iter().filter(|(e, _)| e.dead.is_some()).collect();
        let excess = dead.len().saturating_sub(self.policy.max_dead);
        if excess == 0 {
            return;
        }
        dead.sort_by_key(|(e, _)| (self.rank(e), e.last_attempt_at.unwrap_or(e.created_at)));
        for (e, rev) in dead.into_iter().take(excess) {
            if self.rank(&e) > 0 {
                tracing::error!(id = %e.id, event = %e.event, "urgent dead letter dropped: too many are kept");
            } else {
                tracing::warn!(id = %e.id, "oldest dead letter dropped: too many are kept");
            }
            self.finish(&e.id, rev).await;
        }
    }

    /// Queues a dead letter again, with its attempts counted afresh. `false` when there is no
    /// dead letter with this identifier.
    pub async fn retry(&self, id: &str) -> Result<bool, String> {
        let Some((mut e, rev)) = self.store.get(id).await? else {
            return Ok(false);
        };
        if e.dead.is_none() {
            return Ok(false);
        }
        e.dead = None;
        e.attempts = 0;
        e.claimed_until = None;
        e.next_at = self.now();
        let done = self.store.update(&e, rev).await?.is_some();
        self.success(&e.destination);
        self.wake.notify_one();
        Ok(done)
    }
}

impl std::fmt::Debug for Outbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbox")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
