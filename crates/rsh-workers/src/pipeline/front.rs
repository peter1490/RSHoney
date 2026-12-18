//! The front task: asks the source for messages when there is room, admits them fairly,
//! dispatches them onto the first segment within the in-flight limits, and injects ticks and
//! checkpoint barriers.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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
use crate::source::{Fetched, Incoming};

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
    pub draining: Arc<std::sync::atomic::AtomicBool>,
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
                tracing::warn!(error = %e, "source fetch failed; backing off");
                self.fetch_backoff_until = Some(Instant::now() + Duration::from_millis(500));
            }
            Some(Ok(Fetched::End)) => self.end_of_source(),
            Some(Ok(Fetched::Idle)) => {}
            Some(Ok(Fetched::Messages(v))) => {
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
        let m = &self.metrics;
        let len = inc.payload.len();
        m.received.fetch_add(1, Ordering::Relaxed);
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
        let registered = self.tracker.lock().register(id, settle);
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
                        let _ = h.nak(self.admission.defer_delay()).await;
                    }
                    return;
                }
                self.admission.push(Queued {
                    ticket,
                    payload,
                    origin,
                    producer,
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
            let Some(q) = self.admission.pop() else {
                break;
            };
            self.metrics
                .in_flight_bytes
                .fetch_add(len as i64, Ordering::Relaxed);
            self.tracker.lock().attach_permits(q.ticket, permits);
            let item = WorkItem::from_message(
                q.ticket,
                q.payload,
                Some(q.origin),
                q.producer,
                self.env.monotonic(),
            );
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

    async fn tick(&mut self) -> Result<(), Closed> {
        // Nothing may follow the final barrier: the commit task stops once it is committed, so
        // what a later tick emitted would be dropped unwritten, or fail the merger in front of
        // the commit task. Without the tick, its work is redone from the final checkpoint by
        // the next run. (A failed final checkpoint clears `final_sent` and ticks resume.)
        if self.final_sent {
            return Ok(());
        }
        let Some(router) = self.router.as_mut() else {
            return Ok(());
        };
        let seq = self.tracker.lock().ticket();
        self.dirty = true;
        router.tick(seq).await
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
