//! Retry queue for provider requests skipped by a rate limit, a daily quota or an open
//! circuit.
//!
//! When a provider is not called for an address because its token bucket was empty, its
//! quota used up or its circuit open, the (provider, address) pair is queued with the
//! earliest time a call could be admitted: one token interval later for a rate limit, the
//! next UTC day for a quota, the end of the cool-down for a circuit.
//! [`crate::Enricher::retry_provider_requests`] (or the task started by
//! [`crate::Enricher::spawn_provider_retry`]) replays due entries through the normal lookup
//! path, so the answer lands in the caches for the next enrichment of that address. The
//! deny-list gate is evaluated again at replay time. The queue is bounded: when full, new
//! entries are dropped and counted.
//!
//! Retries are paced by the provider's own policy: a pass takes no more entries of a
//! provider than it would admit (tokens, quota, circuit breaker), and the rest wait without
//! being counted as attempts. Further lookups of an address already queued change nothing.
//!
//! The queue survives a restart through [`crate::Enricher::provider_retry_snapshot`] and
//! [`crate::Enricher::restore_provider_retries`]: a serialisable document holding providers
//! by name and wall-clock times. The caller decides where it is kept.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Retry queue settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetryConfig {
    /// Queue skipped requests.
    pub enabled: bool,
    /// Most (provider, address) pairs queued.
    pub capacity: usize,
    /// Times a retry of a pair may itself be refused (another lookup took the token first)
    /// before the pair is given up.
    pub max_attempts: u32,
    /// Shortest delay before a retry, milliseconds.
    pub min_delay_ms: u64,
    /// Pairs older than this are dropped, seconds.
    pub max_age_secs: u64,
    /// Most retries started per pass.
    pub batch: usize,
    /// Period of the retry task, milliseconds.
    pub interval_ms: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: 10_000,
            max_attempts: 5,
            min_delay_ms: 1_000,
            max_age_secs: 2 * 86_400,
            batch: 100,
            interval_ms: 1_000,
        }
    }
}

/// Counters of the retry queue.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryStats {
    /// Pairs waiting.
    pub queued: usize,
    /// Pairs accepted into the queue so far.
    pub enqueued: u64,
    /// Pairs refused because the queue was full.
    pub dropped: u64,
    /// Retries started.
    pub retried: u64,
    /// Pairs given up (attempts or age exhausted, or now deny-listed).
    pub gave_up: u64,
}

/// Format version of [`RetrySnapshot`].
pub const RETRY_SNAPSHOT_VERSION: u32 = 1;

/// The queue as a document that outlives the process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrySnapshot {
    /// Format version ([`RETRY_SNAPSHOT_VERSION`]).
    pub version: u32,
    /// Pairs waiting, including any being retried when the snapshot was taken.
    #[serde(default)]
    pub pending: Vec<PendingRetry>,
}

/// One queued (provider, address) pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRetry {
    /// Provider name (the order of providers may change between runs).
    pub provider: String,
    /// Address to look up.
    pub ip: IpAddr,
    /// Retries refused so far.
    pub attempts: u32,
    /// When the pair was first skipped, Unix milliseconds.
    pub first_skipped_ms: u64,
    /// Earliest time to retry it, Unix milliseconds.
    pub not_before_ms: u64,
}

/// What [`crate::Enricher::restore_provider_retries`] did with a snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryRestore {
    /// Pairs queued.
    pub restored: usize,
    /// Pairs older than `max_age_secs`.
    pub expired: usize,
    /// Pairs of a provider that is not configured or not enabled.
    pub unknown_provider: usize,
    /// Pairs already queued (the queue's own entry is kept).
    pub duplicate: usize,
    /// Pairs that did not fit in `capacity`, or all of them when the queue is disabled.
    pub refused: usize,
}

#[derive(Clone, Debug)]
struct Entry {
    attempts: u32,
    /// Monotonic time at which this process first knew the pair.
    first: Duration,
    /// Age it already had then (restored entries).
    carried: Duration,
    not_before: Duration,
    in_flight: bool,
}

impl Entry {
    fn age(&self, now: Duration) -> Duration {
        now.saturating_sub(self.first).saturating_add(self.carried)
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The queue, keyed by (provider index, address); times are `Env::monotonic`.
#[derive(Debug, Default)]
pub(crate) struct RetryQueue {
    entries: BTreeMap<(usize, IpAddr), Entry>,
    order: BTreeSet<(Duration, usize, IpAddr)>,
    stats: RetryStats,
}

impl RetryQueue {
    /// Queues a pair skipped at `now`, retryable at `not_before`; when the skip is that of
    /// the pair's own retry, counts the attempt and reschedules it.
    pub(crate) fn skipped(
        &mut self,
        cfg: &RetryConfig,
        key: (usize, IpAddr),
        now: Duration,
        not_before: Duration,
    ) {
        if !cfg.enabled {
            return;
        }
        let not_before =
            not_before.max(now.saturating_add(Duration::from_millis(cfg.min_delay_ms)));
        if let Some(e) = self.entries.get_mut(&key) {
            // Another lookup of a pair already waiting is not an attempt to retry it.
            if !e.in_flight {
                return;
            }
            e.attempts = e.attempts.saturating_add(1);
            e.in_flight = false;
            let too_old = e.age(now) > Duration::from_secs(cfg.max_age_secs);
            if e.attempts >= cfg.max_attempts.max(1) || too_old {
                self.entries.remove(&key);
                self.stats.gave_up = self.stats.gave_up.saturating_add(1);
                return;
            }
            e.not_before = not_before;
            self.order.insert((not_before, key.0, key.1));
            return;
        }
        if self.entries.len() >= cfg.capacity {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return;
        }
        self.entries.insert(
            key,
            Entry {
                attempts: 0,
                first: now,
                carried: Duration::ZERO,
                not_before,
                in_flight: false,
            },
        );
        self.order.insert((not_before, key.0, key.1));
        self.stats.enqueued = self.stats.enqueued.saturating_add(1);
    }

    /// Takes up to `batch` pairs due at `now`, marking them in flight; `budget` holds how
    /// many calls each provider would admit, and pairs beyond it stay queued untouched.
    /// Pairs past their age are dropped.
    pub(crate) fn take_due(
        &mut self,
        cfg: &RetryConfig,
        now: Duration,
        budget: &mut [u64],
    ) -> Vec<(usize, IpAddr)> {
        let max_age = Duration::from_secs(cfg.max_age_secs);
        let mut out = Vec::new();
        let mut expired = Vec::new();
        for &(at, idx, ip) in &self.order {
            if at > now || out.len() >= cfg.batch.max(1) {
                break;
            }
            let Some(e) = self.entries.get(&(idx, ip)) else {
                continue;
            };
            if e.age(now) > max_age {
                expired.push((at, idx, ip));
                continue;
            }
            if let Some(left) = budget.get_mut(idx)
                && *left > 0
            {
                *left = left.saturating_sub(1);
                out.push((at, idx, ip));
            }
        }
        for (at, idx, ip) in expired {
            self.order.remove(&(at, idx, ip));
            self.entries.remove(&(idx, ip));
            self.stats.gave_up = self.stats.gave_up.saturating_add(1);
        }
        out.into_iter()
            .map(|(at, idx, ip)| {
                self.order.remove(&(at, idx, ip));
                if let Some(e) = self.entries.get_mut(&(idx, ip)) {
                    e.in_flight = true;
                }
                self.stats.retried = self.stats.retried.saturating_add(1);
                (idx, ip)
            })
            .collect()
    }

    /// The retry of `key` was refused without being counted (for instance the circuit
    /// opened meanwhile): put it back.
    pub(crate) fn release(&mut self, cfg: &RetryConfig, key: (usize, IpAddr), now: Duration) {
        if let Some(e) = self.entries.get_mut(&key)
            && e.in_flight
        {
            e.in_flight = false;
            e.not_before = now.saturating_add(Duration::from_millis(cfg.min_delay_ms));
            self.order.insert((e.not_before, key.0, key.1));
        }
    }

    /// The queue with `names` for the provider indices and wall-clock times.
    pub(crate) fn snapshot(&self, names: &[&str], now: Duration, unix: Duration) -> RetrySnapshot {
        let pending = self
            .entries
            .iter()
            .filter_map(|(&(idx, ip), e)| {
                Some(PendingRetry {
                    provider: (*names.get(idx)?).to_owned(),
                    ip,
                    attempts: e.attempts,
                    first_skipped_ms: millis(unix.saturating_sub(e.age(now))),
                    not_before_ms: millis(unix.saturating_add(e.not_before.saturating_sub(now))),
                })
            })
            .collect();
        RetrySnapshot {
            version: RETRY_SNAPSHOT_VERSION,
            pending,
        }
    }

    /// Queues the pairs of a snapshot. `index` maps a provider name to its place.
    pub(crate) fn restore(
        &mut self,
        cfg: &RetryConfig,
        snapshot: &RetrySnapshot,
        index: impl Fn(&str) -> Option<usize>,
        now: Duration,
        unix: Duration,
    ) -> RetryRestore {
        let mut report = RetryRestore::default();
        let max_age = Duration::from_secs(cfg.max_age_secs);
        for p in &snapshot.pending {
            if !cfg.enabled {
                report.refused = report.refused.saturating_add(1);
                continue;
            }
            let Some(idx) = index(&p.provider) else {
                report.unknown_provider = report.unknown_provider.saturating_add(1);
                continue;
            };
            // A clock that went back gives an age of zero, never a negative one.
            let carried = unix.saturating_sub(Duration::from_millis(p.first_skipped_ms));
            if carried > max_age {
                report.expired = report.expired.saturating_add(1);
                continue;
            }
            let key = (idx, p.ip);
            if self.entries.contains_key(&key) {
                report.duplicate = report.duplicate.saturating_add(1);
                continue;
            }
            if self.entries.len() >= cfg.capacity {
                report.refused = report.refused.saturating_add(1);
                continue;
            }
            // No wait is longer than the age at which the pair would be dropped anyway.
            let wait = Duration::from_millis(p.not_before_ms)
                .saturating_sub(unix)
                .min(max_age);
            let not_before = now.saturating_add(wait);
            self.entries.insert(
                key,
                Entry {
                    attempts: p.attempts.min(cfg.max_attempts.saturating_sub(1)),
                    first: now,
                    carried,
                    not_before,
                    in_flight: false,
                },
            );
            self.order.insert((not_before, key.0, key.1));
            report.restored = report.restored.saturating_add(1);
        }
        report
    }

    /// The retry of `key` ended without being skipped again (answered, failed or gated).
    pub(crate) fn done(&mut self, key: (usize, IpAddr), gave_up: bool) {
        if let Some(e) = self.entries.get(&key)
            && e.in_flight
        {
            self.entries.remove(&key);
            if gave_up {
                self.stats.gave_up = self.stats.gave_up.saturating_add(1);
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn stats(&self) -> RetryStats {
        RetryStats {
            queued: self.entries.len(),
            ..self.stats.clone()
        }
    }
}
