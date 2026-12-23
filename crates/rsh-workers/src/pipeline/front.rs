//! The front task: asks the source for messages when there is room, admits them fairly,
//! dispatches them onto the first segment within the in-flight limits, and injects ticks and
//! checkpoint barriers.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rsh_base::Env;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::PipelineConfig;
use super::admission::{Admission, Queued};
use super::commit::CommitDone;
use super::merge::{BarrierInfo, Closed, Router};
use super::tracker::{AckTracker, DoneAction, Registered};
use crate::item::WorkItem;
use crate::metrics::Metrics;
use crate::source::{Fetched, Incoming, MessageId};

/// Requests to the running pipeline.
#[derive(Debug)]
pub(crate) enum Control {
    Tick(oneshot::Sender<()>),
    Checkpoint(oneshot::Sender<Result<u64, String>>),
    Drain,
}

pub(crate) type FetchResult = Result<Fetched, String>;

pub(crate) struct Front {
    pub cfg: PipelineConfig,
    pub admission: Admission,
    pub tracker: Arc<Mutex<AckTracker>>,
    pub count_sem: Arc<Semaphore>,
    pub bytes_sem: Arc<Semaphore>,
    pub bytes_total: usize,
    pub router: Option<Router>,
    pub metrics: Arc<Metrics>,
    pub env: Arc<dyn Env>,
    pub control: mpsc::Receiver<Control>,
    pub commits: mpsc::UnboundedReceiver<CommitDone>,
    pub fetch_req: Option<mpsc::Sender<usize>>,
    pub fetch_resp: mpsc::Receiver<FetchResult>,
    pub cancel: CancellationToken,
    pub next_checkpoint: u64,
    pub draining: Arc<AtomicBool>,
    /// The last fetch found nothing.
    pub source_idle: Arc<SourceIdle>,
    /// When the fetch being waited for was asked for.
    pub fetch_asked: SystemTime,
    /// The stamps still to come.
    pub bus_time: BusTime,
    /// Until this (monotonic) time messages an earlier run did not acknowledge may come back
    /// behind newer ones.
    pub restored_until: Duration,
    /// Until this (monotonic) time the bus may hold messages it will deliver again, so an
    /// idle source says nothing about what it has left.
    pub redelivery_until: Duration,
    // Runtime state.
    pub outstanding: Option<u64>,
    pub requested: Vec<oneshot::Sender<Result<u64, String>>>,
    pub waiting: Vec<oneshot::Sender<Result<u64, String>>>,
    pub last_commit: Instant,
    pub retry_after: Option<Instant>,
    pub dirty: bool,
    pub fetching: bool,
    pub source_ended: bool,
    pub final_sent: bool,
    pub final_failures: u32,
    pub fetch_backoff_until: Option<Instant>,
    pub next_tick: Option<Instant>,
    pub next_rates: Instant,
    pub reserved: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
}

impl Front {
    fn bytes_need(&self, len: usize) -> u32 {
        let n = len.max(1).min(self.bytes_total.max(1));
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    pub async fn run(mut self) -> Result<(), String> {
        let interval = Duration::from_millis(self.cfg.checkpoint_interval_ms.max(1));
        loop {
            if self.cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            self.request_fetch().await;
            self.dispatch().await.map_err(|_| "pipeline closed")?;
            self.maybe_barrier(interval)
                .await
                .map_err(|_| "pipeline closed")?;
            if self.final_sent && self.outstanding.is_none() && self.router.is_none() {
                break;
            }
            let need = self.admission.peek_len().map(|l| self.bytes_need(l));
            let need = if self.reserved.is_some() { None } else { need };
            let deadline = self.next_deadline(interval);
            let count = self.count_sem.clone();
            let bytes = self.bytes_sem.clone();
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err("cancelled".into()),
                Some(d) = self.commits.recv() => self.on_commit(d),
                Some(c) = self.control.recv() => self.on_control(c).await.map_err(|_| "pipeline closed")?,
                r = self.fetch_resp.recv(), if self.fetching => {
                    self.fetching = false;
                    self.on_fetched(r).await;
                }
                p = async move {
                    let c = count.acquire_owned().await.ok()?;
                    let b = bytes.acquire_many_owned(need.unwrap_or(1)).await.ok()?;
                    Some((c, b))
                }, if need.is_some() => {
                    self.reserved = p;
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    self.on_timer().await.map_err(|_| "pipeline closed")?;
                }
            }
        }
        // Done: closing the router lets lanes, mergers and the commit task finish.
        self.fetch_req = None;
        for q in self.admission.drain_all() {
            let h = self.tracker.lock().forget(q.ticket);
            if let Some(h) = h
                && let Some(h) = h.lock().await.take()
            {
                let _ = h.nak(Duration::ZERO).await;
            }
        }
        Ok(())
    }

    fn next_deadline(&self, interval: Duration) -> Instant {
        let now = Instant::now();
        let mut d = now + Duration::from_secs(1);
        d = d.min(self.next_rates);
        if let Some(t) = self.next_tick {
            d = d.min(t);
        }
        if self.outstanding.is_none() {
            d = d.min(self.last_commit + interval);
            if let Some(r) = self.retry_after {
                d = d.min(r);
            }
        }
        if let Some(b) = self.fetch_backoff_until {
            d = d.min(b);
        }
        d.max(now + Duration::from_millis(1))
    }

    async fn request_fetch(&mut self) {
        if self.fetching || self.source_ended || self.is_draining() || !self.admission.has_room() {
            return;
        }
        if let Some(b) = self.fetch_backoff_until {
            if Instant::now() < b {
                return;
            }
            self.fetch_backoff_until = None;
        }
        let max = self
            .cfg
            .fetch_batch
            .max(1)
            .min(self.admission.room().max(1));
        match &self.fetch_req {
            Some(tx) => {
                if tx.send(max).await.is_ok() {
                    self.fetching = true;
                    self.fetch_asked = self.env.now();
                } else {
                    self.source_ended = true;
                }
            }
            None => self.source_ended = true,
        }
    }

    async fn on_fetched(&mut self, r: Option<FetchResult>) {
        match r {
            None => self.end_of_source(),
            Some(Err(e)) => {
                self.source_idle.busy();
                tracing::warn!(error = %e, "source fetch failed; backing off");
                self.fetch_backoff_until = Some(Instant::now() + Duration::from_millis(500));
            }
            Some(Ok(Fetched::End)) => self.end_of_source(),
            Some(Ok(Fetched::Idle)) => self.source_idle.idle(self.fetch_asked),
            Some(Ok(Fetched::Messages(v))) => {
                self.source_idle.busy();
                for inc in v {
                    self.admit(inc).await;
                }
            }
        }
    }

    fn end_of_source(&mut self) {
        if !self.source_ended {
            tracing::info!("source exhausted; draining");
        }
        self.source_ended = true;
        self.draining.store(true, Ordering::SeqCst);
    }

    async fn admit(&mut self, inc: Incoming) {
        let metrics = self.metrics.clone();
        let m = &metrics;
        let len = inc.payload.len();
        m.received_bytes.fetch_add(len as u64, Ordering::Relaxed);
        m.producer_events.add(&[&inc.producer], 1);
        m.producer_bytes.add(&[&inc.producer], len as u64);
        if inc.origin.delivery_count > 1 {
            m.redeliveries.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(p) = inc.origin.published
            && let Ok(lag) = self.env.now().duration_since(p)
        {
            m.bus_lag_seconds.set(lag.as_secs_f64());
        }
        let Incoming {
            payload,
            origin,
            producer,
            id,
            settle,
        } = inc;
        let known = id.clone();
        let stamp_ms = origin.published.and_then(unix_ms);
        let put_off_here = self.bus_time.fetched(known.as_ref(), stamp_ms);
        let replayed = origin.delivery_count > 1 && !put_off_here;
        let registered = self.tracker.lock().register(id, settle);
        // Counted once the tracker holds it: whoever sees the count sees it in flight.
        m.received.fetch_add(1, Ordering::Release);
        match registered {
            Registered::Folded => {
                m.redelivered_in_flight.fetch_add(1, Ordering::Relaxed);
            }
            Registered::Done(action, handle) => {
                let r = match action {
                    DoneAction::Ack => handle.ack().await,
                    DoneAction::DeadLetter(d) => handle.dead_letter(&d).await,
                };
                if r.is_err() {
                    m.settle_failures.fetch_add(1, Ordering::Relaxed);
                }
                m.duplicates.fetch_add(1, Ordering::Relaxed);
            }
            Registered::Fresh(ticket) => {
                if let Some(reason) = self.admission.check(&producer, origin.delivery_count) {
                    m.deferred.add(&[&producer], 1);
                    tracing::debug!(producer = %producer, reason = reason.as_str(), "message deferred");
                    let h = self.tracker.lock().forget(ticket);
                    if let Some(h) = h
                        && let Some(h) = h.lock().await.take()
                    {
                        let delay = self.admission.defer_delay();
                        // The message comes back after `delay`: until then, and a little
                        // longer, an idle source still has it.
                        self.redelivery_until = self.redelivery_until.max(
                            self.env
                                .monotonic()
                                .saturating_add(delay.saturating_mul(2))
                                .saturating_add(Duration::from_secs(1)),
                        );
                        if let (Some(id), Some(ms)) = (known, stamp_ms) {
                            let wait = Duration::from_millis(self.cfg.redelivery_wait_ms);
                            let until = self.redelivery_until.saturating_add(wait);
                            self.bus_time.defer(id, ms, until, !replayed);
                        }
                        let _ = h.nak(delay).await;
                    }
                    return;
                }
                self.admission.push(Queued {
                    ticket,
                    payload,
                    origin,
                    producer,
                    stamp_ms,
                    replayed,
                });
                m.in_flight
                    .store(self.tracker.lock().in_flight() as i64, Ordering::Relaxed);
            }
        }
    }

    async fn dispatch(&mut self) -> Result<(), Closed> {
        while let Some(len) = self.admission.peek_len() {
            let need = self.bytes_need(len);
            let permits = match self.reserved.take() {
                Some((c, b)) if b.num_permits() >= need as usize => vec![c, b],
                other => {
                    drop(other);
                    let Ok(c) = self.count_sem.clone().try_acquire_owned() else {
                        break;
                    };
                    let Ok(b) = self.bytes_sem.clone().try_acquire_many_owned(need) else {
                        break;
                    };
                    vec![c, b]
                }
            };
            let floor = self.bus_floor();
            let Some(q) = self.admission.pop() else {
                break;
            };
            self.metrics
                .in_flight_bytes
                .fetch_add(len as i64, Ordering::Relaxed);
            self.tracker.lock().attach_permits(q.ticket, permits);
            let bus_floor_ms = q.stamp_ms.map(|_| floor);
            let mut item = WorkItem::from_message(
                q.ticket,
                q.payload,
                Some(q.origin),
                q.producer,
                self.env.monotonic(),
            );
            item.bus_floor_ms = bus_floor_ms;
            item.replayed = q.replayed;
            self.dirty = true;
            let router = self.router.as_mut().ok_or(Closed)?;
            router.item(item).await?;
        }
        Ok(())
    }

    async fn maybe_barrier(&mut self, interval: Duration) -> Result<(), Closed> {
        if self.outstanding.is_some() || self.router.is_none() {
            return Ok(());
        }
        let now = Instant::now();
        if self.retry_after.is_some_and(|r| now < r) {
            return Ok(());
        }
        let finishing =
            self.is_draining() && self.admission.is_empty() && !self.fetching && !self.final_sent;
        let in_flight = self.tracker.lock().in_flight();
        let pressure = in_flight.saturating_mul(2) >= self.cfg.in_flight_max.max(1)
            && now.duration_since(self.last_commit) >= Duration::from_millis(5);
        let due = self.dirty && now.duration_since(self.last_commit) >= interval;
        if !(finishing || !self.requested.is_empty() || pressure || due) {
            return Ok(());
        }
        let id = self.next_checkpoint;
        self.next_checkpoint = self.next_checkpoint.wrapping_add(1);
        let b = BarrierInfo {
            id,
            last: finishing,
        };
        if finishing {
            self.final_sent = true;
        }
        self.outstanding = Some(id);
        self.dirty = false;
        self.waiting.append(&mut self.requested);
        let router = self.router.as_mut().ok_or(Closed)?;
        router.barrier(b).await
    }

    fn on_commit(&mut self, d: CommitDone) {
        if self.outstanding == Some(d.id) {
            self.outstanding = None;
        }
        self.last_commit = Instant::now();
        let in_flight = self.tracker.lock().in_flight();
        self.metrics
            .in_flight
            .store(in_flight as i64, Ordering::Relaxed);
        self.metrics.in_flight_bytes.store(
            (self
                .bytes_total
                .saturating_sub(self.bytes_sem.available_permits())) as i64,
            Ordering::Relaxed,
        );
        if d.ok {
            self.retry_after = None;
            for w in self.waiting.drain(..) {
                let _ = w.send(Ok(d.id));
            }
            if d.last {
                // Everything is committed: close the pipeline.
                self.router = None;
            }
        } else {
            self.dirty = true;
            self.retry_after =
                Some(Instant::now() + Duration::from_millis(self.cfg.checkpoint_retry_ms));
            for w in self.waiting.drain(..) {
                let _ = w.send(Err(format!("checkpoint {} failed", d.id)));
            }
            if d.last {
                self.final_failures += 1;
                self.final_sent = false;
                if self.final_failures >= self.cfg.final_checkpoint_attempts.max(1) {
                    tracing::error!(
                        "final checkpoint failed repeatedly; stopping without it (unacknowledged messages will be redelivered)"
                    );
                    self.router = None;
                    self.final_sent = true;
                }
            }
        }
    }

    async fn on_control(&mut self, c: Control) -> Result<(), Closed> {
        match c {
            Control::Tick(done) => {
                self.tick().await?;
                let _ = done.send(());
            }
            Control::Checkpoint(w) => {
                if self.router.is_none() {
                    let _ = w.send(Err("pipeline finished".into()));
                } else {
                    self.requested.push(w);
                }
            }
            Control::Drain => {
                tracing::info!("drain requested");
                self.draining.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// The bus time everything not yet dispatched has reached; unknown (`i64::MIN`) until the
    /// messages an earlier run left unacknowledged have come back.
    fn bus_floor(&mut self) -> i64 {
        let now = self.env.monotonic();
        if now < self.restored_until {
            return i64::MIN;
        }
        self.bus_time.floor(self.admission.oldest_ms(), now)
    }

    async fn tick(&mut self) -> Result<(), Closed> {
        // Nothing may follow the final barrier: the commit task stops once it is committed, so
        // what a later tick emitted would be dropped unwritten, or fail the merger in front of
        // the commit task. Without the tick, its work is redone from the final checkpoint by
        // the next run. (A failed final checkpoint clears `final_sent` and ticks resume.)
        if self.final_sent {
            return Ok(());
        }
        let bus_floor = self.bus_floor();
        let Some(router) = self.router.as_mut() else {
            return Ok(());
        };
        let floor = tick_floor(
            (self.source_idle.holds() && self.admission.is_empty())
                .then(|| (self.env.monotonic(), self.env.now())),
            self.redelivery_until,
            bus_floor,
        );
        let seq = self.tracker.lock().ticket();
        self.dirty = true;
        router.tick(seq, floor).await
    }

    async fn on_timer(&mut self) -> Result<(), Closed> {
        let now = Instant::now();
        if self.next_tick.is_some_and(|t| now >= t) {
            self.tick().await?;
            self.next_tick = Some(now + Duration::from_millis(self.cfg.tick_interval_ms.max(1)));
        }
        if now >= self.next_rates {
            for (p, r) in self.admission.rates() {
                self.metrics.producer_rate.set(&[&p], r);
            }
            self.next_rates = now + Duration::from_secs(1);
        }
        Ok(())
    }
}

fn unix_ms(t: std::time::SystemTime) -> Option<i64> {
    let since = t.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(since.as_millis()).ok()
}

/// What is known of the stamps still to be dispatched. The bus hands out new messages in the
/// order it stored them; admission serves producers in turn and defers some, so that a
/// producer with little to deliver is ahead of one with a backlog.
#[derive(Debug)]
pub(crate) struct BusTime {
    /// Latest stamp fetched: a message not seen yet is not older.
    fetched_ms: i64,
    /// Deferred messages, oldest first, and until when each is expected back.
    deferred: BTreeSet<(i64, MessageId)>,
    due: HashMap<MessageId, Due>,
    floor_ms: i64,
}

/// A deferred message: its stamp, until when it is expected back, and whether this process
/// saw its first delivery (so no earlier run processed it).
#[derive(Debug)]
struct Due {
    stamp_ms: i64,
    until: Duration,
    first_seen_here: bool,
}

impl Default for BusTime {
    fn default() -> Self {
        Self {
            fetched_ms: i64::MIN,
            deferred: BTreeSet::new(),
            due: HashMap::new(),
            floor_ms: i64::MIN,
        }
    }
}

impl BusTime {
    /// A message came in. `true` when it is one this process deferred after seeing its
    /// first delivery.
    fn fetched(&mut self, id: Option<&MessageId>, stamp_ms: Option<i64>) -> bool {
        self.fetched_ms = self.fetched_ms.max(stamp_ms.unwrap_or(i64::MIN));
        id.is_some_and(|id| self.settled(id))
    }

    fn settled(&mut self, id: &MessageId) -> bool {
        self.due.remove(id).is_some_and(|due| {
            self.deferred.remove(&(due.stamp_ms, id.clone()));
            due.first_seen_here
        })
    }

    fn defer(&mut self, id: MessageId, stamp_ms: i64, until: Duration, first_seen_here: bool) {
        self.deferred.insert((stamp_ms, id.clone()));
        let due = Due {
            stamp_ms,
            until,
            first_seen_here,
        };
        self.due.insert(id, due);
    }

    /// The oldest stamp still to come, with `queued` the oldest at admission; never goes back.
    fn floor(&mut self, queued: Option<i64>, now: Duration) -> i64 {
        // A message that did not come back in time is gone from the bus.
        while let Some((_, id)) = self.deferred.first().cloned() {
            if self.due.get(&id).is_some_and(|due| due.until > now) {
                break;
            }
            self.deferred.pop_first();
            self.due.remove(&id);
        }
        let deferred = self.deferred.first().map(|(ms, _)| *ms);
        let oldest = [queued, deferred].into_iter().flatten().min();
        let ahead = oldest.map_or(self.fetched_ms, |ms| ms.min(self.fetched_ms));
        self.floor_ms = self.floor_ms.max(ahead);
        self.floor_ms
    }
}

/// Whether the source had nothing more to give, for as long as that can be believed.
///
/// An answer counts from when its fetch was asked for, and only for a while: after a pause of
/// the process (stopped, or the machine suspended) the answer at hand says nothing about what
/// reached the bus meanwhile, and a tick that took the present for its floor would close
/// sessions whose next messages are waiting there. A running worker asks again after each
/// answer, so what it holds is at most two waits old.
pub(crate) struct SourceIdle {
    env: Arc<dyn Env>,
    /// How long after asking an idle answer is believed.
    trust: Duration,
    /// Wall-clock microseconds at which the fetch answered `Idle` was asked for;
    /// [`SourceIdle::BUSY`] otherwise.
    asked_us: AtomicU64,
}

impl SourceIdle {
    const BUSY: u64 = u64::MAX;

    pub fn new(env: Arc<dyn Env>, fetch_wait: Duration) -> Self {
        Self {
            env,
            trust: fetch_wait
                .saturating_mul(2)
                .saturating_add(Duration::from_secs(5)),
            asked_us: AtomicU64::new(Self::BUSY),
        }
    }

    fn micros(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_micros()).ok())
            .unwrap_or(0)
    }

    fn idle(&self, asked: SystemTime) {
        self.asked_us.store(Self::micros(asked), Ordering::SeqCst);
    }

    fn busy(&self) {
        self.asked_us.store(Self::BUSY, Ordering::SeqCst);
    }

    /// The source was idle, recently enough to be believed now.
    pub fn holds(&self) -> bool {
        let asked = self.asked_us.load(Ordering::SeqCst);
        let age = Duration::from_micros(Self::micros(self.env.now()).saturating_sub(asked));
        asked != Self::BUSY && age <= self.trust
    }
}

/// The bus time every item dispatched from now on has reached: the present when the source
/// has nothing left (`idle`: the monotonic and wall clocks) and nothing is to be delivered
/// again, else the oldest stamp still to come.
fn tick_floor(
    idle: Option<(Duration, std::time::SystemTime)>,
    redelivery_until: Duration,
    bus_floor_ms: i64,
) -> i64 {
    match idle {
        Some((monotonic, now)) if monotonic >= redelivery_until => now
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .map_or(bus_floor_ms, |ms| ms.max(bus_floor_ms)),
        _ => bus_floor_ms,
    }
}

/// Runs the source on request of the front task, so that no message waits outside the tracker.
pub(crate) async fn run_fetcher(
    mut source: Box<dyn crate::source::MessageSource>,
    mut req: mpsc::Receiver<usize>,
    resp: mpsc::Sender<FetchResult>,
    wait: Duration,
) -> Result<(), String> {
    while let Some(max) = req.recv().await {
        let r = source.fetch(max, wait).await.map_err(|e| e.to_string());
        if resp.send(r).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Keeps the bus from redelivering messages that are still being worked on.
pub(crate) async fn run_heartbeat(
    tracker: Arc<Mutex<AckTracker>>,
    every: Duration,
    cancel: CancellationToken,
) -> Result<(), String> {
    use futures::StreamExt;
    let every = every.max(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(every / 2) => {}
        }
        let due = tracker.lock().due_heartbeats(every);
        futures::stream::iter(due)
            .for_each_concurrent(32, |h| async move {
                let g = h.lock().await;
                if let Some(s) = g.as_ref() {
                    let _ = s.in_progress().await;
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bus_floor_is_the_oldest_stamp_still_to_come() {
        let secs = Duration::from_secs;
        let id = |seq| MessageId {
            stream: "EVENTS".into(),
            sequence: seq,
        };
        let mut t = BusTime::default();
        assert_eq!(t.floor(None, secs(0)), i64::MIN);
        t.fetched(Some(&id(1)), Some(1_000));
        t.fetched(Some(&id(2)), Some(9_000));
        // A producer with a backlog holds it back, whatever was served before.
        assert_eq!(t.floor(Some(1_000), secs(0)), 1_000);
        // So does a deferred message, until it is back or given up.
        t.defer(id(2), 9_000, secs(40), true);
        assert!(!t.fetched(Some(&id(3)), Some(20_000)));
        assert_eq!(t.floor(Some(20_000), secs(0)), 9_000);
        // Back from a deferral this process asked for, after a first delivery it saw: no
        // earlier run processed it.
        assert!(t.fetched(Some(&id(2)), Some(9_000)));
        assert_eq!(t.floor(Some(9_000), secs(1)), 9_000);
        assert_eq!(t.floor(None, secs(1)), 20_000);
        t.defer(id(4), 21_000, secs(40), false);
        assert!(!t.fetched(Some(&id(5)), Some(30_000)));
        assert_eq!(t.floor(None, secs(39)), 21_000);
        assert_eq!(t.floor(None, secs(40)), 30_000);
        // It never goes back.
        assert_eq!(t.floor(Some(5_000), secs(41)), 30_000);
    }

    #[test]
    fn the_tick_floor_follows_the_bus_until_the_source_is_idle() {
        let at = |s: u64| UNIX_EPOCH + Duration::from_secs(s);
        let secs = Duration::from_secs;
        // Behind, or waiting for redeliveries: only what was dispatched counts.
        assert_eq!(tick_floor(None, secs(0), i64::MIN), i64::MIN);
        assert_eq!(tick_floor(None, secs(0), 5_000), 5_000);
        assert_eq!(
            tick_floor(Some((secs(29), at(100))), secs(30), 5_000),
            5_000
        );
        // Caught up: the present.
        assert_eq!(
            tick_floor(Some((secs(30), at(100))), secs(30), 5_000),
            100_000
        );
        assert_eq!(
            tick_floor(Some((secs(0), at(100))), secs(0), i64::MIN),
            100_000
        );
    }
}
