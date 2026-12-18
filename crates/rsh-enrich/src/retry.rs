//! Retry queue for provider requests skipped by a rate limit or a daily quota.
//!
//! When a provider is not called for an address because its token bucket was empty or its
//! quota used up, the (provider, address) pair is queued with the earliest time a call could
//! be admitted: one token interval later for a rate limit, the next UTC day for a quota.
//! [`crate::Enricher::retry_provider_requests`] (or the task started by
//! [`crate::Enricher::spawn_provider_retry`]) replays due entries through the normal lookup
//! path, so the answer lands in the caches for the next enrichment of that address. The
//! deny-list gate is evaluated again at replay time. The queue is bounded: when full, new
//! entries are dropped and counted.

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
    /// Attempts per pair before it is given up.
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

#[derive(Clone, Debug)]
struct Entry {
    attempts: u32,
    first: Duration,
    not_before: Duration,
    in_flight: bool,
}

/// The queue, keyed by (provider index, address); times are `Env::monotonic`.
#[derive(Debug, Default)]
pub(crate) struct RetryQueue {
    entries: BTreeMap<(usize, IpAddr), Entry>,
    order: BTreeSet<(Duration, usize, IpAddr)>,
    stats: RetryStats,
}

impl RetryQueue {
    /// Queues (or reschedules) a pair skipped at `now`, retryable at `not_before`.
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
            self.order.remove(&(e.not_before, key.0, key.1));
            e.attempts = e.attempts.saturating_add(1);
            e.in_flight = false;
            let too_old = now.saturating_sub(e.first) > Duration::from_secs(cfg.max_age_secs);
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
                not_before,
                in_flight: false,
            },
        );
        self.order.insert((not_before, key.0, key.1));
        self.stats.enqueued = self.stats.enqueued.saturating_add(1);
    }

    /// Takes up to `batch` pairs due at `now`, marking them in flight. Pairs past their age
    /// are dropped.
    pub(crate) fn take_due(&mut self, cfg: &RetryConfig, now: Duration) -> Vec<(usize, IpAddr)> {
        let mut out = Vec::new();
        while out.len() < cfg.batch.max(1) {
            let Some(&(at, idx, ip)) = self.order.first() else {
                break;
            };
            if at > now {
                break;
            }
            self.order.remove(&(at, idx, ip));
            let key = (idx, ip);
            let Some(e) = self.entries.get_mut(&key) else {
                continue;
            };
            if now.saturating_sub(e.first) > Duration::from_secs(cfg.max_age_secs) {
                self.entries.remove(&key);
                self.stats.gave_up = self.stats.gave_up.saturating_add(1);
                continue;
            }
            e.in_flight = true;
            self.stats.retried = self.stats.retried.saturating_add(1);
            out.push(key);
        }
        out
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
