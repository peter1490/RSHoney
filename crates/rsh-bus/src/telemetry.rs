//! Health and metrics: counters and gauges as a snapshot struct, and typed events.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Upper bounds of the publish latency histogram buckets, in microseconds. The last bucket
/// counts everything above the last bound.
pub const LATENCY_BUCKETS_US: [u64; 10] = [
    250, 1_000, 2_500, 10_000, 25_000, 100_000, 250_000, 1_000_000, 2_500_000, 10_000_000,
];

/// Why messages were dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// The spool was full and the oldest segment was discarded.
    SpoolFullOldest,
    /// A spooled record outlived the spool's maximum age.
    Expired,
    /// A spooled record was unreadable (corruption, not a torn tail).
    Corrupt,
    /// The bus refused the message permanently (e.g. larger than the server allows).
    Rejected,
}

/// A typed event about the bus's own health.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BusEvent {
    /// The bus became reachable or unreachable, as seen by the spooling publisher.
    ConnectionChanged {
        /// New state.
        connected: bool,
    },
    /// Messages started going to the on-disk spool.
    SpoolEngaged {
        /// Error that caused it.
        reason: String,
    },
    /// Every spooled message has been delivered to the bus.
    SpoolDrained,
    /// The spool was opened and recovered after a restart.
    SpoolRecovered {
        /// Records waiting for replay.
        records: u64,
        /// Bytes of a torn final record that were cut off.
        truncated_bytes: u64,
        /// Segments that held unreadable data before their end.
        corrupt_segments: u64,
    },
    /// Messages were lost.
    Dropped {
        /// How many.
        count: u64,
        /// Why.
        reason: DropReason,
    },
    /// A caller was refused because the memory queue (and the spool) were full.
    Backpressure {
        /// Messages in the memory queue.
        queue_depth: u64,
        /// Bytes on disk in the spool.
        spool_bytes: u64,
    },
    /// A message was delivered again.
    Redelivered {
        /// Stream.
        stream: String,
        /// Consumer.
        consumer: String,
        /// Stream sequence.
        sequence: u64,
        /// Delivery count, this one included.
        delivery_count: u32,
    },
    /// A periodic copy of every metric (see `SpoolingPublisher::emit_health`).
    HealthReport(HealthSnapshot),
    /// A message was dead-lettered.
    DeadLettered {
        /// Stream.
        stream: String,
        /// Consumer.
        consumer: String,
        /// Stream sequence.
        sequence: u64,
        /// Original subject.
        subject: String,
        /// `max-deliveries` or `rejected`.
        reason: String,
        /// Whether it was published to a dead-letter subject (false: dropped, none set).
        published: bool,
    },
}

/// Receives [`BusEvent`]s. Must not block.
pub trait BusObserver: Send + Sync {
    /// Called for every event.
    fn on_event(&self, event: &BusEvent);
}

/// An observer that ignores events.
#[derive(Debug, Default)]
pub struct NoopObserver;

impl BusObserver for NoopObserver {
    fn on_event(&self, _event: &BusEvent) {}
}

/// Live counters and gauges, shared by the components of one node.
#[derive(Debug, Default)]
pub struct BusMetrics {
    connected: AtomicBool,
    queue_depth: AtomicU64,
    queue_bytes: AtomicU64,
    spool_records: AtomicU64,
    spool_bytes: AtomicU64,
    spool_segments: AtomicU64,
    submitted: AtomicU64,
    published: AtomicU64,
    publish_failures: AtomicU64,
    duplicates: AtomicU64,
    spooled: AtomicU64,
    replayed: AtomicU64,
    rejected_full: AtomicU64,
    dropped_oldest: AtomicU64,
    dropped_expired: AtomicU64,
    dropped_corrupt: AtomicU64,
    dropped_rejected: AtomicU64,
    delivered: AtomicU64,
    redeliveries: AtomicU64,
    acked: AtomicU64,
    nakked: AtomicU64,
    dead_lettered: AtomicU64,
    latency_count: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_max_us: AtomicU64,
    latency_last_us: AtomicU64,
    latency_buckets: [AtomicU64; LATENCY_BUCKETS_US.len() + 1],
}

/// Publish latency summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySnapshot {
    /// Number of successful publishes measured.
    pub count: u64,
    /// Sum of latencies, in microseconds.
    pub sum_us: u64,
    /// Largest latency seen, in microseconds.
    pub max_us: u64,
    /// Latency of the last publish, in microseconds.
    pub last_us: u64,
    /// Counts per bucket; bounds in [`LATENCY_BUCKETS_US`], last entry is overflow.
    pub buckets: Vec<u64>,
}

/// A point-in-time copy of every metric.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSnapshot {
    /// Whether the bus is reachable (as last observed by the publisher).
    pub connected: bool,
    /// Messages in the memory queue.
    pub queue_depth: u64,
    /// Bytes in the memory queue.
    pub queue_bytes: u64,
    /// Records in the spool awaiting replay.
    pub spool_records: u64,
    /// Bytes on disk used by the spool.
    pub spool_bytes: u64,
    /// Segment files in the spool.
    pub spool_segments: u64,
    /// Messages accepted from callers.
    pub submitted: u64,
    /// Messages the bus acknowledged (duplicates included).
    pub published: u64,
    /// Failed publish attempts.
    pub publish_failures: u64,
    /// Acknowledgements flagged as duplicates.
    pub duplicates: u64,
    /// Messages written to the spool.
    pub spooled: u64,
    /// Spooled messages later delivered to the bus.
    pub replayed: u64,
    /// Submissions refused because the memory queue (and spool) were full.
    pub rejected_full: u64,
    /// Spooled messages discarded because the spool was full.
    pub dropped_oldest: u64,
    /// Spooled messages discarded because they were too old.
    pub dropped_expired: u64,
    /// Spooled messages lost to corruption.
    pub dropped_corrupt: u64,
    /// Messages the bus refused permanently.
    pub dropped_rejected: u64,
    /// Messages handed to consumers (redeliveries included).
    pub delivered: u64,
    /// Deliveries with a delivery count above one.
    pub redeliveries: u64,
    /// Acknowledged deliveries.
    pub acked: u64,
    /// Negatively acknowledged deliveries.
    pub nakked: u64,
    /// Dead-lettered messages.
    pub dead_lettered: u64,
    /// Publish latency.
    pub publish_latency: LatencySnapshot,
}

fn load(a: &AtomicU64) -> u64 {
    a.load(Ordering::Relaxed)
}

fn inc(a: &AtomicU64, n: u64) {
    a.fetch_add(n, Ordering::Relaxed);
}

impl BusMetrics {
    /// New metrics, all zero, disconnected.
    pub fn new() -> Self {
        Self::default()
    }

    /// Copies every metric.
    pub fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            connected: self.connected.load(Ordering::Relaxed),
            queue_depth: load(&self.queue_depth),
            queue_bytes: load(&self.queue_bytes),
            spool_records: load(&self.spool_records),
            spool_bytes: load(&self.spool_bytes),
            spool_segments: load(&self.spool_segments),
            submitted: load(&self.submitted),
            published: load(&self.published),
            publish_failures: load(&self.publish_failures),
            duplicates: load(&self.duplicates),
            spooled: load(&self.spooled),
            replayed: load(&self.replayed),
            rejected_full: load(&self.rejected_full),
            dropped_oldest: load(&self.dropped_oldest),
            dropped_expired: load(&self.dropped_expired),
            dropped_corrupt: load(&self.dropped_corrupt),
            dropped_rejected: load(&self.dropped_rejected),
            delivered: load(&self.delivered),
            redeliveries: load(&self.redeliveries),
            acked: load(&self.acked),
            nakked: load(&self.nakked),
            dead_lettered: load(&self.dead_lettered),
            publish_latency: LatencySnapshot {
                count: load(&self.latency_count),
                sum_us: load(&self.latency_sum_us),
                max_us: load(&self.latency_max_us),
                last_us: load(&self.latency_last_us),
                buckets: self.latency_buckets.iter().map(load).collect(),
            },
        }
    }

    pub(crate) fn set_connected(&self, v: bool) -> bool {
        self.connected.swap(v, Ordering::Relaxed)
    }
    pub(crate) fn set_queue(&self, depth: u64, bytes: u64) {
        self.queue_depth.store(depth, Ordering::Relaxed);
        self.queue_bytes.store(bytes, Ordering::Relaxed);
    }
    pub(crate) fn set_spool(&self, records: u64, bytes: u64, segments: u64) {
        self.spool_records.store(records, Ordering::Relaxed);
        self.spool_bytes.store(bytes, Ordering::Relaxed);
        self.spool_segments.store(segments, Ordering::Relaxed);
    }
    pub(crate) fn add_submitted(&self) {
        inc(&self.submitted, 1);
    }
    pub(crate) fn add_published(&self, duplicate: bool, latency: Duration) {
        inc(&self.published, 1);
        if duplicate {
            inc(&self.duplicates, 1);
        }
        let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        inc(&self.latency_count, 1);
        self.latency_sum_us.fetch_add(us, Ordering::Relaxed);
        self.latency_max_us.fetch_max(us, Ordering::Relaxed);
        self.latency_last_us.store(us, Ordering::Relaxed);
        let idx = LATENCY_BUCKETS_US
            .iter()
            .position(|&b| us <= b)
            .unwrap_or(LATENCY_BUCKETS_US.len());
        if let Some(b) = self.latency_buckets.get(idx) {
            inc(b, 1);
        }
    }
    pub(crate) fn add_publish_failure(&self) {
        inc(&self.publish_failures, 1);
    }
    pub(crate) fn add_spooled(&self, n: u64) {
        inc(&self.spooled, n);
    }
    pub(crate) fn add_replayed(&self, n: u64) {
        inc(&self.replayed, n);
    }
    pub(crate) fn add_rejected_full(&self) {
        inc(&self.rejected_full, 1);
    }
    pub(crate) fn add_dropped(&self, reason: DropReason, n: u64) {
        let c = match reason {
            DropReason::SpoolFullOldest => &self.dropped_oldest,
            DropReason::Expired => &self.dropped_expired,
            DropReason::Corrupt => &self.dropped_corrupt,
            DropReason::Rejected => &self.dropped_rejected,
        };
        inc(c, n);
    }
    pub(crate) fn add_delivered(&self, redelivery: bool) {
        inc(&self.delivered, 1);
        if redelivery {
            inc(&self.redeliveries, 1);
        }
    }
    pub(crate) fn add_acked(&self) {
        inc(&self.acked, 1);
    }
    pub(crate) fn add_nakked(&self) {
        inc(&self.nakked, 1);
    }
    pub(crate) fn add_dead_lettered(&self) {
        inc(&self.dead_lettered, 1);
    }
}

/// Metrics and observer, passed to every component of a node.
#[derive(Clone)]
pub struct Telemetry {
    /// Shared metrics.
    pub metrics: Arc<BusMetrics>,
    /// Event sink.
    pub observer: Arc<dyn BusObserver>,
}

impl Telemetry {
    /// Telemetry with fresh metrics and the given observer.
    pub fn new(observer: Arc<dyn BusObserver>) -> Self {
        Self {
            metrics: Arc::new(BusMetrics::new()),
            observer,
        }
    }

    /// Emits an event to the observer and to `tracing`.
    pub fn emit(&self, event: BusEvent) {
        tracing::debug!(?event, "rsh-bus event");
        self.observer.on_event(&event);
    }
}

impl Default for Telemetry {
    fn default() -> Self {
        Self::new(Arc::new(NoopObserver))
    }
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_buckets() {
        let m = BusMetrics::new();
        m.add_published(false, Duration::from_micros(100));
        m.add_published(true, Duration::from_secs(60));
        let s = m.snapshot();
        assert_eq!(s.published, 2);
        assert_eq!(s.duplicates, 1);
        assert_eq!(s.publish_latency.buckets[0], 1);
        assert_eq!(s.publish_latency.buckets[LATENCY_BUCKETS_US.len()], 1);
        assert_eq!(s.publish_latency.max_us, 60_000_000);
        let json = serde_json::to_string(&s).expect("serialise");
        assert!(json.contains("\"published\":2"));
    }
}
