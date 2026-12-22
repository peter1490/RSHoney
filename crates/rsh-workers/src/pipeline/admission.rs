//! Admission: per-producer queues served round robin, so that one farm node flooding the bus
//! cannot starve the others.
//!
//! Each producer has a bounded queue; the total is bounded in count and bytes. A message that
//! finds its producer's queue full, or its producer over its configured rate, is deferred: the
//! bus is asked to redeliver it later (negative acknowledgement with delay). On its last allowed
//! delivery a message is admitted anyway — fairness never dead-letters anything.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::item::Origin;

/// Admission settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdmissionConfig {
    /// Messages queued at admission, all producers.
    pub max_queued: usize,
    /// Bytes queued at admission, all producers.
    pub max_queued_bytes: usize,
    /// Messages queued per producer before deferral.
    pub per_producer_queue: usize,
    /// Sustained events per second per producer (0: unlimited).
    pub per_producer_rate: f64,
    /// Burst above the rate.
    pub per_producer_burst: f64,
    /// Redelivery delay asked for a deferred message, milliseconds.
    pub defer_ms: u64,
    /// The consumer's delivery limit (`max_deliveries` of its topology entry): a message on its
    /// last delivery is never deferred.
    pub max_deliveries: u32,
    /// Producers tracked for rates (least recently seen are forgotten beyond this).
    pub max_producers: usize,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_queued: 2048,
            max_queued_bytes: 64 * 1024 * 1024,
            per_producer_queue: 512,
            per_producer_rate: 0.0,
            per_producer_burst: 1000.0,
            defer_ms: 1000,
            max_deliveries: 5,
            max_producers: 4096,
        }
    }
}

/// A message waiting at admission.
#[derive(Debug)]
pub(crate) struct Queued {
    pub ticket: u64,
    pub payload: Bytes,
    pub origin: Origin,
    pub producer: String,
    /// When the bus stored it, Unix milliseconds.
    pub stamp_ms: Option<i64>,
    /// See [`WorkItem::replayed`](crate::item::WorkItem::replayed).
    pub replayed: bool,
}

struct Bucket {
    tokens: f64,
    last: Instant,
    seen: Instant,
    count_window: u64,
    window_start: Instant,
    rate: f64,
}

/// Why a message is deferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferReason {
    QueueFull,
    RateLimited,
}

impl DeferReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DeferReason::QueueFull => "queue_full",
            DeferReason::RateLimited => "rate_limited",
        }
    }
}

pub(crate) struct Admission {
    cfg: AdmissionConfig,
    queues: HashMap<String, VecDeque<Queued>>,
    rr: VecDeque<String>,
    total: usize,
    total_bytes: usize,
    /// (bus stamp, ticket) of everything queued.
    stamps: BTreeSet<(i64, u64)>,
    buckets: HashMap<String, Bucket>,
}

impl Admission {
    pub fn new(cfg: AdmissionConfig) -> Self {
        Self {
            cfg,
            queues: HashMap::new(),
            rr: VecDeque::new(),
            total: 0,
            total_bytes: 0,
            stamps: BTreeSet::new(),
            buckets: HashMap::new(),
        }
    }

    pub fn has_room(&self) -> bool {
        self.total < self.cfg.max_queued.max(1) && self.total_bytes < self.cfg.max_queued_bytes
    }

    pub fn room(&self) -> usize {
        self.cfg.max_queued.max(1).saturating_sub(self.total)
    }

    /// The oldest bus stamp queued. Producers are served in turn, so it can be much older than
    /// what [`Admission::pop`] returns next.
    pub fn oldest_ms(&self) -> Option<i64> {
        self.stamps.first().map(|(ms, _)| *ms)
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn defer_delay(&self) -> Duration {
        Duration::from_millis(self.cfg.defer_ms)
    }

    /// Whether a message from `producer` on delivery `delivery_count` must be deferred.
    pub fn check(&mut self, producer: &str, delivery_count: u32) -> Option<DeferReason> {
        let last_chance = delivery_count.saturating_add(1) >= self.cfg.max_deliveries.max(1);
        let rate_ok = self.take_token(producer);
        if last_chance {
            return None;
        }
        let queued = self.queues.get(producer).map_or(0, VecDeque::len);
        if queued >= self.cfg.per_producer_queue.max(1) {
            return Some(DeferReason::QueueFull);
        }
        if !rate_ok {
            return Some(DeferReason::RateLimited);
        }
        None
    }

    fn take_token(&mut self, producer: &str) -> bool {
        let now = Instant::now();
        if !self.buckets.contains_key(producer) && self.buckets.len() >= self.cfg.max_producers {
            // Forget the producer seen least recently.
            if let Some(old) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.seen)
                .map(|(k, _)| k.clone())
            {
                self.buckets.remove(&old);
            }
        }
        let burst = self.cfg.per_producer_burst.max(1.0);
        let b = self.buckets.entry(producer.to_owned()).or_insert(Bucket {
            tokens: burst,
            last: now,
            seen: now,
            count_window: 0,
            window_start: now,
            rate: 0.0,
        });
        b.seen = now;
        b.count_window = b.count_window.saturating_add(1);
        let window = now.duration_since(b.window_start);
        if window >= Duration::from_secs(1) {
            b.rate = b.count_window as f64 / window.as_secs_f64();
            b.count_window = 0;
            b.window_start = now;
        }
        if self.cfg.per_producer_rate <= 0.0 {
            return true;
        }
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.last = now;
        b.tokens = (b.tokens + elapsed * self.cfg.per_producer_rate).min(burst);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Current observed rates, events per second.
    pub fn rates(&self) -> Vec<(String, f64)> {
        self.buckets
            .iter()
            .map(|(k, b)| (k.clone(), b.rate))
            .collect()
    }

    pub fn push(&mut self, q: Queued) {
        self.total = self.total.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(q.payload.len());
        if let Some(ms) = q.stamp_ms {
            self.stamps.insert((ms, q.ticket));
        }
        let producer = q.producer.clone();
        let queue = self.queues.entry(producer.clone()).or_default();
        if queue.is_empty() {
            self.rr.push_back(producer);
        }
        queue.push_back(q);
    }

    /// Size of the message [`Admission::pop`] would return.
    pub fn peek_len(&self) -> Option<usize> {
        let p = self.rr.front()?;
        self.queues
            .get(p)
            .and_then(VecDeque::front)
            .map(|q| q.payload.len())
    }

    /// The next message, round robin over producers.
    pub fn pop(&mut self) -> Option<Queued> {
        let producer = self.rr.pop_front()?;
        let queue = self.queues.get_mut(&producer)?;
        let q = queue.pop_front()?;
        if queue.is_empty() {
            self.queues.remove(&producer);
        } else {
            self.rr.push_back(producer);
        }
        self.total = self.total.saturating_sub(1);
        self.total_bytes = self.total_bytes.saturating_sub(q.payload.len());
        if let Some(ms) = q.stamp_ms {
            self.stamps.remove(&(ms, q.ticket));
        }
        Some(q)
    }

    /// Drains everything (shutdown).
    pub fn drain_all(&mut self) -> Vec<Queued> {
        let mut out = Vec::with_capacity(self.total);
        while let Some(q) = self.pop() {
            out.push(q);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(t: u64, p: &str) -> Queued {
        Queued {
            ticket: t,
            payload: Bytes::from_static(b"x"),
            origin: Origin::default(),
            producer: p.to_owned(),
            stamp_ms: i64::try_from(t).ok(),
            replayed: false,
        }
    }

    #[test]
    fn round_robin_and_caps() {
        let mut a = Admission::new(AdmissionConfig {
            per_producer_queue: 2,
            ..Default::default()
        });
        for t in 0..2 {
            assert_eq!(a.check("flood", 1), None);
            a.push(q(t, "flood"));
        }
        assert_eq!(a.check("flood", 1), Some(DeferReason::QueueFull));
        // Last delivery: admitted anyway.
        assert_eq!(a.check("flood", 4), None);
        a.push(q(10, "quiet"));
        assert_eq!(a.oldest_ms(), Some(0));
        let order: Vec<u64> = std::iter::from_fn(|| a.pop().map(|q| q.ticket)).collect();
        assert_eq!(order, vec![0, 10, 1]);
        assert_eq!(a.oldest_ms(), None);
    }
}
