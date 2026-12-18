//! Metrics: per-stage throughput and latency, queues, lag, quarantine, sinks, enrichment, and
//! the pipeline health indicators of docs/06 §10. Rendered in the Prometheus text format and as
//! a JSON status document.
//!
//! Label values that come from data (producers, profiles) are bounded: past
//! [`MAX_LABEL_VALUES`] distinct values, new ones are counted under `other`. No metric ever
//! carries event content.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde::Serialize;

/// Most distinct values per data-derived label.
pub const MAX_LABEL_VALUES: usize = 256;

/// Latency bucket upper bounds, seconds.
pub const BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    30.0, 60.0, 300.0, 900.0, 3600.0, 86_400.0,
];

/// A histogram with fixed buckets.
#[derive(Debug)]
pub struct Histogram {
    counts: Vec<AtomicU64>,
    sum_micros: AtomicU64,
    count: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            counts: (0..=BUCKETS.len()).map(|_| AtomicU64::new(0)).collect(),
            sum_micros: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }
}

impl Histogram {
    /// Records one observation.
    pub fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        let i = BUCKETS
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(BUCKETS.len());
        if let Some(c) = self.counts.get(i) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let micros = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of observations.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Estimated quantile (upper bound of the bucket holding it), seconds.
    pub fn quantile(&self, q: f64) -> Option<f64> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let rank = ((total as f64) * q.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut seen = 0u64;
        for (i, c) in self.counts.iter().enumerate() {
            seen = seen.saturating_add(c.load(Ordering::Relaxed));
            if seen >= rank {
                return Some(BUCKETS.get(i).copied().unwrap_or(f64::INFINITY));
            }
        }
        Some(f64::INFINITY)
    }

    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let mut cum = 0u64;
        let sep = if labels.is_empty() { "" } else { "," };
        for (i, c) in self.counts.iter().enumerate() {
            cum = cum.saturating_add(c.load(Ordering::Relaxed));
            let le = BUCKETS
                .get(i)
                .map(|b| format!("{b}"))
                .unwrap_or_else(|| "+Inf".to_owned());
            let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"{le}\"}} {cum}");
        }
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        let braces = if labels.is_empty() {
            String::new()
        } else {
            format!("{{{labels}}}")
        };
        let _ = writeln!(out, "{name}_sum{braces} {sum}");
        let _ = writeln!(out, "{name}_count{braces} {}", self.count());
    }
}

/// Counters of one stage.
#[derive(Debug, Default)]
pub struct StageStats {
    /// Items processed (calls to `process`).
    pub items: AtomicU64,
    /// Failures (after which the policy applied).
    pub failures: AtomicU64,
    /// Retries.
    pub retries: AtomicU64,
    /// Budget overruns.
    pub timeouts: AtomicU64,
    /// Panics contained.
    pub panics: AtomicU64,
    /// Items skipped after a failure.
    pub skipped: AtomicU64,
    /// Items quarantined by this stage.
    pub quarantined: AtomicU64,
    /// Ticks handled.
    pub ticks: AtomicU64,
    /// Processing latency.
    pub latency: Histogram,
}

/// Counters of one sink.
#[derive(Debug, Default)]
pub struct SinkStats {
    /// Records written (accepted by the sink, duplicates included).
    pub records: AtomicU64,
    /// Batches written.
    pub batches: AtomicU64,
    /// Failed write attempts.
    pub failures: AtomicU64,
    /// Records in the batch being built.
    pub pending: AtomicI64,
    /// 1 while the last attempt failed.
    pub failing: AtomicBool,
    /// Pipeline clock (seconds since start) of the last successful write.
    pub last_success_secs: AtomicU64,
    /// Write latency.
    pub latency: Histogram,
}

/// A float gauge stored as bits.
#[derive(Debug, Default)]
pub struct FloatGauge(AtomicU64);

impl FloatGauge {
    /// Sets.
    pub fn set(&self, v: f64) {
        self.0.store(v.to_bits(), Ordering::Relaxed);
    }
    /// Reads.
    pub fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }
}

/// A bounded labelled counter family.
#[derive(Debug, Default)]
pub struct LabelledCounter(Mutex<BTreeMap<Vec<String>, u64>>);

impl LabelledCounter {
    /// Adds `n` under `labels` (bounded cardinality; overflow goes to `other`).
    pub fn add(&self, labels: &[&str], n: u64) {
        let mut m = self.0.lock();
        let key: Vec<String> = labels.iter().map(|s| (*s).to_owned()).collect();
        if !m.contains_key(&key) && m.len() >= MAX_LABEL_VALUES {
            let other: Vec<String> = labels.iter().map(|_| "other".to_owned()).collect();
            *m.entry(other).or_insert(0) += n;
            return;
        }
        let e = m.entry(key).or_insert(0);
        *e = e.saturating_add(n);
    }

    /// Value under `labels`.
    pub fn get(&self, labels: &[&str]) -> u64 {
        let key: Vec<String> = labels.iter().map(|s| (*s).to_owned()).collect();
        self.0.lock().get(&key).copied().unwrap_or(0)
    }

    /// Sum over all labels.
    pub fn total(&self) -> u64 {
        self.0.lock().values().sum()
    }

    /// Snapshot.
    pub fn snapshot(&self) -> BTreeMap<Vec<String>, u64> {
        self.0.lock().clone()
    }
}

/// A bounded labelled float gauge family.
#[derive(Debug, Default)]
pub struct LabelledGauge(Mutex<BTreeMap<Vec<String>, f64>>);

impl LabelledGauge {
    /// Sets the value under `labels`.
    pub fn set(&self, labels: &[&str], v: f64) {
        let mut m = self.0.lock();
        let key: Vec<String> = labels.iter().map(|s| (*s).to_owned()).collect();
        if !m.contains_key(&key) && m.len() >= MAX_LABEL_VALUES {
            return;
        }
        m.insert(key, v);
    }

    /// Value under `labels`.
    pub fn get(&self, labels: &[&str]) -> Option<f64> {
        let key: Vec<String> = labels.iter().map(|s| (*s).to_owned()).collect();
        self.0.lock().get(&key).copied()
    }

    /// Snapshot.
    pub fn snapshot(&self) -> BTreeMap<Vec<String>, f64> {
        self.0.lock().clone()
    }
}

/// The registry.
#[derive(Debug, Default)]
pub struct Metrics {
    stages: RwLock<BTreeMap<String, Arc<StageStats>>>,
    sinks: RwLock<BTreeMap<String, Arc<SinkStats>>>,
    /// Queue depth per `segment/lane` (input queue).
    pub queue_depth: LabelledGauge,
    /// Messages received from the source.
    pub received: AtomicU64,
    /// Bytes received.
    pub received_bytes: AtomicU64,
    /// Redeliveries of a message still in flight, recognised and folded.
    pub redelivered_in_flight: AtomicU64,
    /// Messages received with a delivery count above 1.
    pub redeliveries: AtomicU64,
    /// Messages deferred (negative acknowledgement) by producer fairness.
    pub deferred: LabelledCounter,
    /// Events received per producer.
    pub producer_events: LabelledCounter,
    /// Bytes received per producer.
    pub producer_bytes: LabelledCounter,
    /// Current rate per producer, events per second.
    pub producer_rate: LabelledGauge,
    /// Quarantined events by stage and reason code.
    pub quarantined: LabelledCounter,
    /// Dead-letter publications done.
    pub dead_lettered: AtomicU64,
    /// Settlement failures (ack or dead-letter refused by the bus).
    pub settle_failures: AtomicU64,
    /// Exact duplicates skipped.
    pub duplicates: AtomicU64,
    /// Flags raised, by code.
    pub flags: LabelledCounter,
    /// Producer sequence gaps detected, by producer.
    pub producer_gaps: LabelledCounter,
    /// Missing producer sequences that arrived later.
    pub producer_gaps_filled: LabelledCounter,
    /// Late events (after their session closed).
    pub late_events: AtomicU64,
    /// Events committed (outputs durable, bus acknowledged).
    pub committed: AtomicU64,
    /// Events currently between source and commit.
    pub in_flight: AtomicI64,
    /// Bytes currently between source and commit.
    pub in_flight_bytes: AtomicI64,
    /// Checkpoints committed.
    pub checkpoints: AtomicU64,
    /// Checkpoint failures.
    pub checkpoint_failures: AtomicU64,
    /// Checkpoint duration.
    pub checkpoint_latency: Histogram,
    /// Seconds between the bus storing a message and the pipeline reading it (last batch).
    pub bus_lag_seconds: FloatGauge,
    /// Bus publication to durable output (docs/06 §10: end-to-end delay; the farm-side part is
    /// measured by the farm).
    pub end_to_end: Histogram,
    /// Event time to durable output.
    pub event_age: Histogram,
    /// Events written (docs/06 §10 denominator).
    pub events_written: AtomicU64,
    /// Events from classes collapsed by default (research scanners, own tooling).
    pub events_collapsed: AtomicU64,
    /// Sessions closed.
    pub sessions_closed: AtomicU64,
    /// Sessions closed with any attribution (vulnerability, technique or tool).
    pub sessions_attributed: AtomicU64,
    /// Open sessions.
    pub sessions_open: AtomicI64,
    /// Responses by profile and response source (miss rate per profile).
    pub responses: LabelledCounter,
    /// Full-path enrichment lookups requested, completed, timed out, skipped (queue full).
    pub enrich_full: LabelledCounter,
    /// Enrichment update records emitted.
    pub enrich_updates: AtomicU64,
    /// Provider health (1 = breaker closed) by provider.
    pub enrich_provider_up: LabelledGauge,
    /// Honeytoken trips.
    pub token_trips: AtomicU64,
    /// Credential findings by kind.
    pub credential_findings: LabelledCounter,
    /// Custom stage counters (`stage`, `name`).
    pub stage_custom: LabelledCounter,
    /// Custom stage gauges (`stage`, `name`).
    pub stage_custom_gauge: LabelledGauge,
}

impl Metrics {
    /// A new registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// The counters of `stage` (created on first use).
    pub fn stage(&self, stage: &str) -> Arc<StageStats> {
        if let Some(s) = self.stages.read().get(stage) {
            return s.clone();
        }
        self.stages
            .write()
            .entry(stage.to_owned())
            .or_default()
            .clone()
    }

    /// The counters of `sink` (created on first use).
    pub fn sink(&self, sink: &str) -> Arc<SinkStats> {
        if let Some(s) = self.sinks.read().get(sink) {
            return s.clone();
        }
        self.sinks
            .write()
            .entry(sink.to_owned())
            .or_default()
            .clone()
    }

    /// Custom stage counter.
    pub fn stage_counter(&self, stage: &str, name: &str, n: u64) {
        self.stage_custom.add(&[stage, &label_safe(name)], n);
    }

    /// Custom stage gauge.
    pub fn stage_gauge(&self, stage: &str, name: &str, v: f64) {
        self.stage_custom_gauge.set(&[stage, &label_safe(name)], v);
    }

    /// Whether any sink's last write attempt failed.
    pub fn any_sink_failing(&self) -> bool {
        self.sinks
            .read()
            .values()
            .any(|s| s.failing.load(Ordering::Relaxed))
    }

    /// Prometheus text exposition.
    pub fn render(&self) -> String {
        let mut o = String::with_capacity(16 * 1024);
        let stages = self.stages.read().clone();
        family(
            &mut o,
            "rsh_workers_stage_items_total",
            "counter",
            "Items processed by stage.",
        );
        for (s, st) in &stages {
            line(
                &mut o,
                "rsh_workers_stage_items_total",
                &[("stage", s)],
                st.items.load(Ordering::Relaxed),
            );
        }
        for (name, help, get) in [
            (
                "rsh_workers_stage_failures_total",
                "Stage failures after retries.",
                (|s: &StageStats| s.failures.load(Ordering::Relaxed)) as fn(&StageStats) -> u64,
            ),
            ("rsh_workers_stage_retries_total", "Stage retries.", |s| {
                s.retries.load(Ordering::Relaxed)
            }),
            (
                "rsh_workers_stage_timeouts_total",
                "Stage budget overruns.",
                |s| s.timeouts.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_stage_panics_total",
                "Panics contained in stages.",
                |s| s.panics.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_stage_skipped_total",
                "Items a stage skipped after failing.",
                |s| s.skipped.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_stage_quarantined_total",
                "Items a stage quarantined.",
                |s| s.quarantined.load(Ordering::Relaxed),
            ),
            ("rsh_workers_stage_ticks_total", "Ticks handled.", |s| {
                s.ticks.load(Ordering::Relaxed)
            }),
        ] {
            family(&mut o, name, "counter", help);
            for (s, st) in &stages {
                line(&mut o, name, &[("stage", s)], get(st));
            }
        }
        family(
            &mut o,
            "rsh_workers_stage_latency_seconds",
            "histogram",
            "Stage processing time per item.",
        );
        for (s, st) in &stages {
            st.latency.render(
                &mut o,
                "rsh_workers_stage_latency_seconds",
                &format!("stage=\"{}\"", esc(s)),
            );
        }
        family(
            &mut o,
            "rsh_workers_queue_depth",
            "gauge",
            "Items waiting in a lane's input queue.",
        );
        for (k, v) in self.queue_depth.snapshot() {
            let seg = k.first().map(String::as_str).unwrap_or("");
            let lane = k.get(1).map(String::as_str).unwrap_or("");
            line_f(
                &mut o,
                "rsh_workers_queue_depth",
                &[("segment", seg), ("lane", lane)],
                v,
            );
        }
        for (name, help, v) in [
            (
                "rsh_workers_received_total",
                "Messages received.",
                self.received.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_received_bytes_total",
                "Bytes received.",
                self.received_bytes.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_redeliveries_total",
                "Messages received again (delivery count above 1).",
                self.redeliveries.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_redelivered_in_flight_total",
                "Redeliveries of messages still in flight, folded.",
                self.redelivered_in_flight.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_dead_lettered_total",
                "Messages dead-lettered on the bus.",
                self.dead_lettered.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_settle_failures_total",
                "Acknowledgements or dead-letters the bus refused.",
                self.settle_failures.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_duplicates_total",
                "Exact duplicates skipped.",
                self.duplicates.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_late_events_total",
                "Events that arrived after their session closed.",
                self.late_events.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_committed_total",
                "Events committed (outputs durable, bus acknowledged).",
                self.committed.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_checkpoints_total",
                "Checkpoints committed.",
                self.checkpoints.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_checkpoint_failures_total",
                "Checkpoints that failed.",
                self.checkpoint_failures.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_events_written_total",
                "Events written to the event store.",
                self.events_written.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_events_collapsed_total",
                "Events from source classes collapsed by default.",
                self.events_collapsed.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_sessions_closed_total",
                "Sessions closed.",
                self.sessions_closed.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_sessions_attributed_total",
                "Closed sessions with an attribution.",
                self.sessions_attributed.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_enrich_updates_total",
                "Late enrichment updates emitted.",
                self.enrich_updates.load(Ordering::Relaxed),
            ),
            (
                "rsh_workers_token_trips_total",
                "Honeytoken trips.",
                self.token_trips.load(Ordering::Relaxed),
            ),
        ] {
            family(&mut o, name, "counter", help);
            line(&mut o, name, &[], v);
        }
        for (name, help, v) in [
            (
                "rsh_workers_in_flight",
                "Events between source and commit.",
                self.in_flight.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_in_flight_bytes",
                "Bytes between source and commit.",
                self.in_flight_bytes.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_bus_lag_seconds",
                "Age of the last message read from the bus.",
                self.bus_lag_seconds.get(),
            ),
            (
                "rsh_workers_sessions_open",
                "Open sessions.",
                self.sessions_open.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_share_sessions_attributed",
                "Share of closed sessions attributed (docs/06 §10).",
                ratio(
                    self.sessions_attributed.load(Ordering::Relaxed),
                    self.sessions_closed.load(Ordering::Relaxed),
                ),
            ),
            (
                "rsh_workers_share_events_collapsed",
                "Share of events from collapsed classes (docs/06 §10).",
                ratio(
                    self.events_collapsed.load(Ordering::Relaxed),
                    self.events_written.load(Ordering::Relaxed),
                ),
            ),
        ] {
            family(&mut o, name, "gauge", help);
            line_f(&mut o, name, &[], v);
        }
        family(
            &mut o,
            "rsh_workers_end_to_end_seconds",
            "histogram",
            "Bus publication to durable output.",
        );
        self.end_to_end
            .render(&mut o, "rsh_workers_end_to_end_seconds", "");
        family(
            &mut o,
            "rsh_workers_event_age_seconds",
            "histogram",
            "Event time to durable output.",
        );
        self.event_age
            .render(&mut o, "rsh_workers_event_age_seconds", "");
        family(
            &mut o,
            "rsh_workers_checkpoint_seconds",
            "histogram",
            "Checkpoint duration.",
        );
        self.checkpoint_latency
            .render(&mut o, "rsh_workers_checkpoint_seconds", "");
        labelled(
            &mut o,
            "rsh_workers_quarantined_total",
            "Events quarantined, by stage and reason.",
            &["stage", "code"],
            &self.quarantined,
        );
        labelled(
            &mut o,
            "rsh_workers_flags_total",
            "Flags raised, by code.",
            &["code"],
            &self.flags,
        );
        labelled(
            &mut o,
            "rsh_workers_deferred_total",
            "Messages deferred by producer fairness.",
            &["producer"],
            &self.deferred,
        );
        labelled(
            &mut o,
            "rsh_workers_producer_events_total",
            "Events per producer.",
            &["producer"],
            &self.producer_events,
        );
        labelled(
            &mut o,
            "rsh_workers_producer_bytes_total",
            "Bytes per producer.",
            &["producer"],
            &self.producer_bytes,
        );
        labelled(
            &mut o,
            "rsh_workers_producer_gaps_total",
            "Producer sequence gaps.",
            &["producer"],
            &self.producer_gaps,
        );
        labelled(
            &mut o,
            "rsh_workers_producer_gaps_filled_total",
            "Missing producer sequences that arrived late.",
            &["producer"],
            &self.producer_gaps_filled,
        );
        labelled(
            &mut o,
            "rsh_workers_responses_total",
            "Responses by profile and source (miss rate per profile, docs/06 §10).",
            &["profile", "source"],
            &self.responses,
        );
        labelled(
            &mut o,
            "rsh_workers_enrich_full_total",
            "Full-path enrichment lookups by outcome.",
            &["outcome"],
            &self.enrich_full,
        );
        labelled(
            &mut o,
            "rsh_workers_credential_findings_total",
            "Credential findings by kind.",
            &["kind"],
            &self.credential_findings,
        );
        labelled(
            &mut o,
            "rsh_workers_stage_counter_total",
            "Custom stage counters.",
            &["stage", "name"],
            &self.stage_custom,
        );
        family(
            &mut o,
            "rsh_workers_producer_rate",
            "gauge",
            "Events per second per producer.",
        );
        for (k, v) in self.producer_rate.snapshot() {
            line_f(
                &mut o,
                "rsh_workers_producer_rate",
                &[("producer", k.first().map(String::as_str).unwrap_or(""))],
                v,
            );
        }
        family(
            &mut o,
            "rsh_workers_enrich_provider_up",
            "gauge",
            "1 when the provider's breaker is closed.",
        );
        for (k, v) in self.enrich_provider_up.snapshot() {
            line_f(
                &mut o,
                "rsh_workers_enrich_provider_up",
                &[("provider", k.first().map(String::as_str).unwrap_or(""))],
                v,
            );
        }
        family(
            &mut o,
            "rsh_workers_stage_gauge",
            "gauge",
            "Custom stage gauges.",
        );
        for (k, v) in self.stage_custom_gauge.snapshot() {
            let s = k.first().map(String::as_str).unwrap_or("");
            let n = k.get(1).map(String::as_str).unwrap_or("");
            line_f(
                &mut o,
                "rsh_workers_stage_gauge",
                &[("stage", s), ("name", n)],
                v,
            );
        }
        let sinks = self.sinks.read().clone();
        for (name, help, get) in [
            (
                "rsh_workers_sink_records_total",
                "Records written per sink.",
                (|s: &SinkStats| s.records.load(Ordering::Relaxed) as f64) as fn(&SinkStats) -> f64,
            ),
            (
                "rsh_workers_sink_batches_total",
                "Batches written per sink.",
                |s| s.batches.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_sink_failures_total",
                "Failed write attempts per sink.",
                |s| s.failures.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_sink_pending",
                "Records waiting in the batch.",
                |s| s.pending.load(Ordering::Relaxed) as f64,
            ),
            (
                "rsh_workers_sink_failing",
                "1 while the sink's last attempt failed.",
                |s| {
                    if s.failing.load(Ordering::Relaxed) {
                        1.0
                    } else {
                        0.0
                    }
                },
            ),
        ] {
            let kind = if name.ends_with("_total") {
                "counter"
            } else {
                "gauge"
            };
            family(&mut o, name, kind, help);
            for (s, st) in &sinks {
                line_f(&mut o, name, &[("sink", s)], get(st));
            }
        }
        family(
            &mut o,
            "rsh_workers_sink_latency_seconds",
            "histogram",
            "Sink write latency.",
        );
        for (s, st) in &sinks {
            st.latency.render(
                &mut o,
                "rsh_workers_sink_latency_seconds",
                &format!("sink=\"{}\"", esc(s)),
            );
        }
        o
    }

    /// JSON status: the same numbers, with latency percentiles.
    pub fn status(&self) -> StatusReport {
        let stages = self
            .stages
            .read()
            .iter()
            .map(|(k, s)| {
                (
                    k.clone(),
                    StageStatus {
                        items: s.items.load(Ordering::Relaxed),
                        failures: s.failures.load(Ordering::Relaxed),
                        panics: s.panics.load(Ordering::Relaxed),
                        quarantined: s.quarantined.load(Ordering::Relaxed),
                        p50_seconds: s.latency.quantile(0.5),
                        p90_seconds: s.latency.quantile(0.9),
                        p99_seconds: s.latency.quantile(0.99),
                    },
                )
            })
            .collect();
        let sinks = self
            .sinks
            .read()
            .iter()
            .map(|(k, s)| {
                (
                    k.clone(),
                    SinkStatus {
                        records: s.records.load(Ordering::Relaxed),
                        failures: s.failures.load(Ordering::Relaxed),
                        failing: s.failing.load(Ordering::Relaxed),
                        pending: s.pending.load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        StatusReport {
            received: self.received.load(Ordering::Relaxed),
            committed: self.committed.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            in_flight_bytes: self.in_flight_bytes.load(Ordering::Relaxed),
            quarantined: self.quarantined.total(),
            dead_lettered: self.dead_lettered.load(Ordering::Relaxed),
            duplicates: self.duplicates.load(Ordering::Relaxed),
            late_events: self.late_events.load(Ordering::Relaxed),
            checkpoints: self.checkpoints.load(Ordering::Relaxed),
            bus_lag_seconds: self.bus_lag_seconds.get(),
            end_to_end_p50_seconds: self.end_to_end.quantile(0.5),
            end_to_end_p99_seconds: self.end_to_end.quantile(0.99),
            share_sessions_attributed: ratio(
                self.sessions_attributed.load(Ordering::Relaxed),
                self.sessions_closed.load(Ordering::Relaxed),
            ),
            share_events_collapsed: ratio(
                self.events_collapsed.load(Ordering::Relaxed),
                self.events_written.load(Ordering::Relaxed),
            ),
            stages,
            sinks,
        }
    }
}

/// Per-stage status.
#[derive(Clone, Debug, Serialize)]
pub struct StageStatus {
    /// Items processed.
    pub items: u64,
    /// Failures.
    pub failures: u64,
    /// Panics contained.
    pub panics: u64,
    /// Items quarantined.
    pub quarantined: u64,
    /// Median latency.
    pub p50_seconds: Option<f64>,
    /// 90th percentile.
    pub p90_seconds: Option<f64>,
    /// 99th percentile.
    pub p99_seconds: Option<f64>,
}

/// Per-sink status.
#[derive(Clone, Debug, Serialize)]
pub struct SinkStatus {
    /// Records written.
    pub records: u64,
    /// Failed attempts.
    pub failures: u64,
    /// Last attempt failed.
    pub failing: bool,
    /// Records waiting.
    pub pending: i64,
}

/// The JSON status document (`GET /status`).
#[derive(Clone, Debug, Serialize)]
pub struct StatusReport {
    /// Messages received.
    pub received: u64,
    /// Events committed.
    pub committed: u64,
    /// In flight.
    pub in_flight: i64,
    /// Bytes in flight.
    pub in_flight_bytes: i64,
    /// Quarantined.
    pub quarantined: u64,
    /// Dead-lettered.
    pub dead_lettered: u64,
    /// Duplicates skipped.
    pub duplicates: u64,
    /// Late events.
    pub late_events: u64,
    /// Checkpoints.
    pub checkpoints: u64,
    /// Bus lag.
    pub bus_lag_seconds: f64,
    /// End-to-end median.
    pub end_to_end_p50_seconds: Option<f64>,
    /// End-to-end 99th percentile.
    pub end_to_end_p99_seconds: Option<f64>,
    /// docs/06 §10.
    pub share_sessions_attributed: f64,
    /// docs/06 §10.
    pub share_events_collapsed: f64,
    /// Stages.
    pub stages: BTreeMap<String, StageStatus>,
    /// Sinks.
    pub sinks: BTreeMap<String, SinkStatus>,
}

fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}

/// Makes a string safe as a metric label value: printable ASCII, at most 64 characters.
pub fn label_safe(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .take(64)
        .collect();
    if t.is_empty() { "none".to_owned() } else { t }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn family(o: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(o, "# HELP {name} {help}");
    let _ = writeln!(o, "# TYPE {name} {kind}");
}

fn labels(pairs: &[(&str, &str)]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let inner: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", esc(v)))
        .collect();
    format!("{{{}}}", inner.join(","))
}

fn line(o: &mut String, name: &str, pairs: &[(&str, &str)], v: u64) {
    let _ = writeln!(o, "{name}{} {v}", labels(pairs));
}

fn line_f(o: &mut String, name: &str, pairs: &[(&str, &str)], v: f64) {
    let v = if v.is_finite() { v } else { 0.0 };
    let _ = writeln!(o, "{name}{} {v}", labels(pairs));
}

fn labelled(o: &mut String, name: &str, help: &str, keys: &[&str], c: &LabelledCounter) {
    family(o, name, "counter", help);
    for (vals, v) in c.snapshot() {
        let pairs: Vec<(&str, &str)> = keys
            .iter()
            .zip(vals.iter())
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        line(o, name, &pairs, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_quantiles_and_render() {
        let h = Histogram::default();
        assert_eq!(h.quantile(0.5), None);
        for _ in 0..90 {
            h.observe(Duration::from_micros(800));
        }
        for _ in 0..10 {
            h.observe(Duration::from_millis(200));
        }
        assert_eq!(h.quantile(0.5), Some(0.001));
        assert_eq!(h.quantile(0.99), Some(0.25));
        let m = Metrics::new();
        m.stage("ingest").items.fetch_add(3, Ordering::Relaxed);
        m.quarantined.add(&["ingest", "oversize"], 2);
        let text = m.render();
        assert!(text.contains("rsh_workers_stage_items_total{stage=\"ingest\"} 3"));
        assert!(
            text.contains("rsh_workers_quarantined_total{stage=\"ingest\",code=\"oversize\"} 2")
        );
    }

    #[test]
    fn labels_are_bounded() {
        let c = LabelledCounter::default();
        for i in 0..(MAX_LABEL_VALUES + 10) {
            c.add(&[&format!("p{i}")], 1);
        }
        assert_eq!(c.snapshot().len(), MAX_LABEL_VALUES + 1);
        assert_eq!(c.get(&["other"]), 10);
    }
}
