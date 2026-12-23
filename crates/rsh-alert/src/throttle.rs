//! Per-destination rate limiting and digests.
//!
//! A destination may declare a `rate_limit` (at most `max` notifications per `per`, in fixed
//! windows opened by the first notification or in any sliding period) and a `digest` schedule (notifications below a
//! severity are held and released together every `every`). Withheld notifications are never
//! lost silently: they are folded into a [`Digest`] (one item per alert, bounded by
//! `max_items`, the rest counted) released on [`crate::Engine::tick`], or counted as dropped
//! when the destination asks for `overflow: drop`.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::alert::{Alert, NotifyReason, RoutedAlert, Severity};
use crate::error::LoadIssue;
use crate::route::DestinationSpec;
use crate::time::{Millis, Timestamp};

/// Largest `max_items` accepted for a digest.
pub const MAX_DIGEST_ITEMS: usize = 1_000;
/// Largest `max` accepted for a sliding rate limit (each delivery is remembered).
pub const MAX_SLIDING: u32 = 10_000;

/// Which periods a rate limit counts in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateWindow {
    /// Consecutive windows, each opened by the first notification after the previous one
    /// ended: up to `2 × max` can pass around the boundary of two windows.
    #[default]
    Fixed,
    /// Any period of length `per`: never more than `max` in it.
    Sliding,
}

/// What happens to notifications beyond a rate limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Overflow {
    /// Folded into a digest released when the rate-limit window ends (or at the next
    /// scheduled digest when the destination has one).
    #[default]
    Digest,
    /// Dropped and counted.
    Drop,
}

/// At most `max` notifications per `per` for one destination.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSpec {
    /// Notifications allowed per window (at least 1).
    pub max: u32,
    /// Window length (at least 1s).
    pub per: Millis,
    /// `fixed` (default) or `sliding`.
    #[serde(default)]
    pub window: RateWindow,
    /// What happens beyond the limit (default `digest`).
    #[serde(default)]
    pub overflow: Overflow,
    /// Alerts at or above this severity are never rate limited (default: `critical`;
    /// `null`: none exempt).
    #[serde(default = "default_exempt")]
    pub exempt_min_severity: Option<Severity>,
}

// An `Option`, because `null` in a document means something else than leaving the field out.
#[allow(clippy::unnecessary_wraps)]
fn default_exempt() -> Option<Severity> {
    Some(Severity::Critical)
}

fn default_max_items() -> usize {
    100
}

/// A digest schedule for one destination.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestSpec {
    /// Release held notifications this long after the first one was held (at least 1m).
    pub every: Millis,
    /// Alerts at or above this severity are delivered immediately (subject to the rate
    /// limit). Default: everything goes into the digest.
    #[serde(default)]
    pub immediate_min_severity: Option<Severity>,
    /// Alerts listed per digest (1 to 1000, default 100), the most severe first; the others
    /// are counted in [`Digest::omitted`]. Critical alerts are listed beyond this, up to
    /// 1000.
    #[serde(default = "default_max_items")]
    pub max_items: usize,
}

/// Why a digest was held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestReason {
    /// The destination's digest schedule.
    Scheduled,
    /// The destination's rate limit overflowed.
    RateLimited,
}

/// One alert in a digest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DigestItem {
    /// The alert as of its latest withheld notification.
    pub alert: Alert,
    /// Withheld notifications for this alert, per reason.
    pub reasons: BTreeMap<NotifyReason, u64>,
    /// Processing time of the first withheld notification.
    pub first_at: Timestamp,
    /// Processing time of the latest withheld notification.
    pub last_at: Timestamp,
}

/// Notifications withheld from one destination and released together.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Digest {
    /// Destination name.
    pub destination: String,
    /// Why the notifications were held.
    pub reason: DigestReason,
    /// When the first notification was held.
    pub from: Timestamp,
    /// When the digest was released.
    pub to: Timestamp,
    /// One item per alert, the most severe first, then in the order they were listed.
    pub items: Vec<DigestItem>,
    /// Alerts not listed because `max_items` was reached.
    pub omitted: u64,
    /// Notifications folded into the digest (listed or not).
    pub total: u64,
    /// Notifications folded, per severity.
    pub by_severity: BTreeMap<Severity, u64>,
}

/// Delivery counters for one destination.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationStats {
    /// Notifications delivered individually.
    pub delivered: u64,
    /// Notifications beyond the rate limit.
    pub rate_limited: u64,
    /// Notifications folded into a digest.
    pub digested: u64,
    /// Notifications dropped (`overflow: drop`).
    pub dropped: u64,
    /// Digests released.
    pub digests: u64,
    /// Alerts left out of a digest because it was full.
    pub omitted: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Buffer {
    opened_at: Timestamp,
    reason: DigestReason,
    items: Vec<DigestItem>,
    omitted_ids: u64,
    total: u64,
    by_severity: BTreeMap<Severity, u64>,
    /// Identifiers of alerts already counted as omitted (bounded by the cap below).
    #[serde(default)]
    omitted_seen: Vec<String>,
}

/// Omitted alert identifiers remembered per buffer (to count each omitted alert once).
const MAX_OMITTED_SEEN: usize = 10_000;

impl Buffer {
    fn new(now: Timestamp, reason: DigestReason) -> Self {
        Self {
            opened_at: now,
            reason,
            items: Vec::new(),
            omitted_ids: 0,
            total: 0,
            by_severity: BTreeMap::new(),
            omitted_seen: Vec::new(),
        }
    }

    /// Folds a withheld notification. Returns true when its alert could not be listed.
    fn add(&mut self, r: RoutedAlert, max_items: usize, now: Timestamp) -> bool {
        self.total = self.total.saturating_add(1);
        *self.by_severity.entry(r.alert.severity).or_insert(0) += 1;
        if let Some(item) = self.items.iter_mut().find(|i| i.alert.id == r.alert.id) {
            *item.reasons.entry(r.reason).or_insert(0) += 1;
            item.last_at = now;
            item.alert = r.alert;
            return false;
        }
        let mut unlisted = false;
        if self.items.len() >= max_items.clamp(1, MAX_DIGEST_ITEMS) {
            // The least severe one listed, the latest of them, gives way to a more severe one.
            let lowest = self
                .items
                .iter()
                .enumerate()
                .min_by_key(|(i, item)| (item.alert.severity, std::cmp::Reverse(*i)))
                .map(|(i, item)| (i, item.alert.severity));
            match lowest {
                Some((i, severity)) if severity < r.alert.severity => {
                    let gone = self.items.remove(i);
                    unlisted = self.omit(gone.alert.id);
                }
                // A critical alert is never left out for one as severe.
                _ if r.alert.severity == Severity::Critical
                    && self.items.len() < MAX_DIGEST_ITEMS => {}
                _ => return self.omit(r.alert.id),
            }
        }
        // Listed now, so no longer among the omitted.
        if let Some(i) = self.omitted_seen.iter().position(|id| *id == r.alert.id) {
            self.omitted_seen.swap_remove(i);
            self.omitted_ids = self.omitted_ids.saturating_sub(1);
        }
        let mut reasons = BTreeMap::new();
        reasons.insert(r.reason, 1);
        self.items.push(DigestItem {
            alert: r.alert,
            reasons,
            first_at: now,
            last_at: now,
        });
        unlisted
    }

    /// Counts an alert that is not listed; true the first time.
    fn omit(&mut self, id: String) -> bool {
        if self.omitted_seen.contains(&id) {
            return false;
        }
        self.omitted_ids = self.omitted_ids.saturating_add(1);
        if self.omitted_seen.len() < MAX_OMITTED_SEEN {
            self.omitted_seen.push(id);
        }
        true
    }

    fn release(mut self, destination: &str, now: Timestamp) -> Digest {
        // A stable sort: equals stay in the order they were listed.
        self.items
            .sort_by_key(|item| std::cmp::Reverse(item.alert.severity));
        Digest {
            destination: destination.to_owned(),
            reason: self.reason,
            from: self.opened_at,
            to: now,
            items: self.items,
            omitted: self.omitted_ids,
            total: self.total,
            by_severity: self.by_severity,
        }
    }
}

/// Throttle state of one destination.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct DestState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    window_start: Option<Timestamp>,
    #[serde(default)]
    sent: u32,
    /// Times of the deliveries a sliding limit still counts.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    recent: VecDeque<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    buffer: Option<Buffer>,
    #[serde(default)]
    pub stats: DestinationStats,
}

impl DestState {
    /// Counts one delivery against `limit`, unless the limit is reached.
    fn take(&mut self, limit: &RateLimitSpec, now: Timestamp) -> bool {
        match limit.window {
            RateWindow::Fixed => {
                if self.window_start.is_none_or(|ws| now >= ws.plus(limit.per)) {
                    self.window_start = Some(now);
                    self.sent = 0;
                }
                if self.sent >= limit.max {
                    return false;
                }
                self.sent = self.sent.saturating_add(1);
            }
            RateWindow::Sliding => {
                while self
                    .recent
                    .front()
                    .is_some_and(|sent| now >= sent.plus(limit.per))
                {
                    self.recent.pop_front();
                }
                if self.recent.len() >= usize::try_from(limit.max).unwrap_or(usize::MAX) {
                    return false;
                }
                self.recent.push_back(now);
            }
        }
        true
    }

    fn hold(&mut self, r: RoutedAlert, reason: DigestReason, max_items: usize, now: Timestamp) {
        let b = self.buffer.get_or_insert_with(|| Buffer::new(now, reason));
        self.stats.digested = self.stats.digested.saturating_add(1);
        if b.add(r, max_items, now) {
            self.stats.omitted = self.stats.omitted.saturating_add(1);
        }
    }
}

/// Throttle state of every destination.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Throttle {
    pub dests: BTreeMap<String, DestState>,
}

/// Validates the throttle part of a destination.
pub(crate) fn validate(spec: &DestinationSpec, loc: &str) -> Result<(), LoadIssue> {
    if let Some(rl) = &spec.rate_limit {
        if rl.max == 0 {
            return Err(LoadIssue::new(
                format!("{loc}.rate_limit.max"),
                "must be at least 1",
            ));
        }
        if rl.per.0 < 1_000 {
            return Err(LoadIssue::new(
                format!("{loc}.rate_limit.per"),
                "must be at least 1s",
            ));
        }
        if rl.window == RateWindow::Sliding && rl.max > MAX_SLIDING {
            return Err(LoadIssue::new(
                format!("{loc}.rate_limit.max"),
                format!("a sliding limit counts at most {MAX_SLIDING}"),
            ));
        }
    }
    if let Some(d) = &spec.digest {
        if d.every.0 < 60_000 {
            return Err(LoadIssue::new(
                format!("{loc}.digest.every"),
                "must be at least 1m",
            ));
        }
        if d.max_items == 0 || d.max_items > MAX_DIGEST_ITEMS {
            return Err(LoadIssue::new(
                format!("{loc}.digest.max_items"),
                format!("must be between 1 and {MAX_DIGEST_ITEMS}"),
            ));
        }
    }
    Ok(())
}

fn max_items(spec: &DestinationSpec) -> usize {
    spec.digest
        .as_ref()
        .map_or_else(default_max_items, |d| d.max_items)
}

impl Throttle {
    /// Applies each destination's digest schedule and rate limit to `routes`; returns the
    /// routes to deliver now. `spec` finds a destination by name.
    pub fn admit<'a>(
        &mut self,
        routes: Vec<RoutedAlert>,
        spec: impl Fn(&str) -> Option<&'a DestinationSpec>,
        now: Timestamp,
    ) -> Vec<RoutedAlert> {
        let mut out = Vec::with_capacity(routes.len());
        for r in routes {
            let Some(d) = spec(&r.destination) else {
                out.push(r);
                continue;
            };
            if d.digest.is_none() && d.rate_limit.is_none() {
                out.push(r);
                continue;
            }
            let st = self.dests.entry(d.name.clone()).or_default();
            let sev = r.alert.severity;
            if let Some(dg) = &d.digest
                && dg.immediate_min_severity.is_none_or(|m| sev < m)
            {
                st.hold(r, DigestReason::Scheduled, dg.max_items, now);
                continue;
            }
            if let Some(rl) = &d.rate_limit
                && rl.exempt_min_severity.is_none_or(|m| sev < m)
                && !st.take(rl, now)
            {
                st.stats.rate_limited = st.stats.rate_limited.saturating_add(1);
                match rl.overflow {
                    Overflow::Digest => {
                        let reason = if d.digest.is_some() {
                            DigestReason::Scheduled
                        } else {
                            DigestReason::RateLimited
                        };
                        st.hold(r, reason, max_items(d), now);
                    }
                    Overflow::Drop => {
                        st.stats.dropped = st.stats.dropped.saturating_add(1);
                    }
                }
                continue;
            }
            st.stats.delivered = st.stats.delivered.saturating_add(1);
            out.push(r);
        }
        out
    }

    /// Releases the digests that are due at `now`. A buffer whose destination no longer
    /// exists (configuration change) is released at once.
    pub fn flush_due<'a>(
        &mut self,
        spec: impl Fn(&str) -> Option<&'a DestinationSpec>,
        now: Timestamp,
    ) -> Vec<Digest> {
        let mut out = Vec::new();
        for (name, st) in self.dests.iter_mut() {
            let Some(b) = &st.buffer else {
                continue;
            };
            let due = match spec(name) {
                Some(d) => match (&d.digest, &d.rate_limit) {
                    (Some(dg), _) => now >= b.opened_at.plus(dg.every),
                    (None, Some(rl)) => match rl.window {
                        RateWindow::Fixed => {
                            st.window_start.is_none_or(|ws| now >= ws.plus(rl.per))
                        }
                        // One digest per period: releasing as soon as a slot frees would
                        // make digests as frequent as the notifications they stand for.
                        RateWindow::Sliding => now >= b.opened_at.plus(rl.per),
                    },
                    (None, None) => true,
                },
                None => true,
            };
            if due && let Some(b) = st.buffer.take() {
                st.stats.digests = st.stats.digests.saturating_add(1);
                out.push(b.release(name, now));
            }
        }
        out
    }

    /// Releases what is held for one destination.
    pub fn flush_destination(&mut self, name: &str, now: Timestamp) -> Option<Digest> {
        let st = self.dests.get_mut(name)?;
        let buffer = st.buffer.take()?;
        st.stats.digests = st.stats.digests.saturating_add(1);
        Some(buffer.release(name, now))
    }

    /// Releases every held digest now.
    pub fn flush_all(&mut self, now: Timestamp) -> Vec<Digest> {
        let mut out = Vec::new();
        for (name, st) in self.dests.iter_mut() {
            if let Some(b) = st.buffer.take() {
                st.stats.digests = st.stats.digests.saturating_add(1);
                out.push(b.release(name, now));
            }
        }
        out
    }

    /// Notifications currently held, per destination.
    pub fn held(&self) -> BTreeMap<String, u64> {
        self.dests
            .iter()
            .filter_map(|(n, s)| s.buffer.as_ref().map(|b| (n.clone(), b.total)))
            .collect()
    }
}
