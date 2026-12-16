//! Per-source window aggregation of datagram telemetry for the directory datagram services
//! (CLDAP, Kerberos over UDP), and the node's amplification bound.
//!
//! Per source and window the first event of each kind is published and repeats are
//! counted; a summary closes the window; a global token bucket caps what is published;
//! credential attempts are always published (the engines' own rate budgets bound them).
//!
//! The SNMP and IKE services aggregate with [`super::datagram`] instead, which also caps
//! credential attempts per source and samples overflow sources: their engines are sans-IO
//! drivers whose replies are folded by the node, and their summaries carry those samples.
//! The two are kept apart because their summaries are different published shapes.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rsh_base::ConnInfo;
use rsh_core::Timestamp;
use rsh_core::event::{ActorBlock, Event, Payload, SessionBlock};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::Emitter;
use crate::services::DecoyContext;
use crate::shared::text::as_u64;

/// The largest total reply to one datagram of `request_len` bytes that stays inside the
/// node's amplification guard whatever was sent before: `ratio × request_len`, without the
/// guard's allowance, so that every source stays within `ratio × bytes received` (the guard
/// counts replies and timer sends against `allowance + ratio × received`).
pub fn node_reply_bound(ctx: &DecoyContext<'_>, request_len: usize) -> usize {
    reply_bound(
        ctx.shared.config.limits.datagram.amplification_ratio,
        request_len,
    )
}

/// See [`node_reply_bound`].
pub fn reply_bound(ratio: f64, request_len: usize) -> usize {
    let ratio = if ratio.is_finite() {
        ratio.max(0.0)
    } else {
        0.0
    };
    #[allow(clippy::cast_precision_loss)]
    let bound = ratio * (request_len as f64);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    if bound >= usize::MAX as f64 {
        usize::MAX
    } else {
        bound as usize
    }
}

/// Node-side aggregation of a datagram service's telemetry (descriptor section
/// `node.events`): per source and window, the first event of each kind is published and
/// repeats are counted; a summary closes the window; a global token bucket caps what is
/// published. Credential attempts are always published (the engines' own rate budgets bound
/// how many a flood can cause).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AggregationSettings {
    /// Window length, in milliseconds, counted from a source's first datagram.
    pub window_ms: u64,
    /// Sources with an open window; the oldest window is closed early to make room.
    pub max_sources: usize,
    /// Distinct event kinds counted per window (and first occurrences published).
    pub max_kinds_per_source: usize,
    /// Events published at once (token bucket burst), all sources together.
    pub burst: u32,
    /// Sustained events per second, all sources together.
    pub per_sec: u32,
}

impl Default for AggregationSettings {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_sources: 1_024,
            max_kinds_per_source: 32,
            burst: 200,
            per_sec: 50,
        }
    }
}

impl AggregationSettings {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms == 0
            || self.max_sources == 0
            || self.max_kinds_per_source == 0
            || self.burst == 0
        {
            return Err(
                "node.events: window_ms, max_sources, max_kinds_per_source and burst must be positive"
                    .into(),
            );
        }
        Ok(())
    }
}

/// A closed window, published as the `aggregate` of a summary event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WindowSummary {
    /// The source (absent for the overflow summary of evicted windows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// First source port seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// Decoy address of the first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<SocketAddr>,
    /// Node session of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Actor key of the window's first datagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Window start (first datagram).
    pub start: Timestamp,
    /// Last datagram.
    pub end: Timestamp,
    /// Datagrams received.
    pub datagrams: u64,
    /// Their bytes.
    pub bytes_in: u64,
    /// Datagrams sent back.
    pub replies: u64,
    /// Their bytes.
    pub bytes_out: u64,
    /// Items by kind.
    pub counts: BTreeMap<String, u64>,
    /// Items whose kind did not fit in the table.
    pub other_kinds: u64,
    /// Events published during the window.
    pub published: u64,
    /// Repeats of a kind already published (counted only).
    pub repeats: u64,
    /// Items not published because the event budget was spent.
    pub suppressed: u64,
}

struct Window {
    opened: Duration,
    seen: HashSet<u64>,
    summary: WindowSummary,
}

struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Duration,
}

impl Bucket {
    fn new(cap: u32, per_sec: u32, now: Duration) -> Self {
        Self {
            tokens: f64::from(cap),
            cap: f64::from(cap),
            rate: f64::from(per_sec),
            last: now,
        }
    }

    fn take(&mut self, now: Duration) -> bool {
        let dt = now.saturating_sub(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Per-source, per-window aggregation of datagram telemetry with a global budget.
pub struct Aggregator {
    settings: AggregationSettings,
    windows: HashMap<IpAddr, Window>,
    order: VecDeque<IpAddr>,
    closed: Vec<WindowSummary>,
    budget: Bucket,
    hasher: RandomState,
    published: u64,
    suppressed: u64,
}

impl std::fmt::Debug for Aggregator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aggregator")
            .field("windows", &self.windows.len())
            .field("published", &self.published)
            .field("suppressed", &self.suppressed)
            .finish_non_exhaustive()
    }
}

/// Aggregation counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AggregatorStats {
    /// Open windows.
    pub windows: usize,
    /// Events published (items and summaries).
    pub published: u64,
    /// Items and summaries not published because the budget was spent.
    pub suppressed: u64,
}

impl Aggregator {
    /// An aggregator starting at monotonic time `now`.
    pub fn new(settings: AggregationSettings, now: Duration) -> Self {
        let budget = Bucket::new(settings.burst, settings.per_sec, now);
        Self {
            settings,
            windows: HashMap::new(),
            order: VecDeque::new(),
            closed: Vec::new(),
            budget,
            hasher: RandomState::new(),
            published: 0,
            suppressed: 0,
        }
    }

    /// Counters.
    pub fn stats(&self) -> AggregatorStats {
        AggregatorStats {
            windows: self.windows.len(),
            published: self.published,
            suppressed: self.suppressed,
        }
    }

    fn close(&mut self, ip: IpAddr) {
        if let Some(w) = self.windows.remove(&ip) {
            self.closed.push(w.summary);
        }
    }

    /// Records one datagram of `conn`'s peer and the replies sent to it.
    pub fn datagram(
        &mut self,
        now: Duration,
        wall: Timestamp,
        conn: &ConnInfo,
        actor: Option<&str>,
        bytes_in: usize,
        replies: &[bytes::Bytes],
    ) {
        let ip = conn.peer.ip();
        if !self.windows.contains_key(&ip) {
            while self.windows.len() >= self.settings.max_sources.max(1) {
                match self.order.pop_front() {
                    Some(old) => self.close(old),
                    None => break,
                }
            }
            self.windows.insert(
                ip,
                Window {
                    opened: now,
                    seen: HashSet::new(),
                    summary: WindowSummary {
                        source: Some(ip),
                        source_port: Some(conn.peer.port()),
                        local: Some(conn.local),
                        session_id: Some(conn.session_id.clone()),
                        actor: actor.map(str::to_owned),
                        start: wall,
                        end: wall,
                        datagrams: 0,
                        bytes_in: 0,
                        replies: 0,
                        bytes_out: 0,
                        counts: BTreeMap::new(),
                        other_kinds: 0,
                        published: 0,
                        repeats: 0,
                        suppressed: 0,
                    },
                },
            );
            self.order.push_back(ip);
        }
        if let Some(w) = self.windows.get_mut(&ip) {
            let s = &mut w.summary;
            s.datagrams = s.datagrams.saturating_add(1);
            s.bytes_in = s.bytes_in.saturating_add(as_u64(bytes_in));
            s.replies = s.replies.saturating_add(as_u64(replies.len()));
            s.bytes_out = s
                .bytes_out
                .saturating_add(replies.iter().map(|r| as_u64(r.len())).sum());
            s.end = wall;
        }
    }

    /// Offers one event of kind `category` from `source` (`dedup` says what makes two the
    /// same; hashed in memory, never published). Returns whether to publish it now. `always`
    /// publishes regardless of repeats and budget (credential attempts).
    pub fn offer(
        &mut self,
        now: Duration,
        source: IpAddr,
        category: &str,
        dedup: &str,
        always: bool,
    ) -> bool {
        let hash = self.hasher.hash_one(dedup);
        let max_kinds = self.settings.max_kinds_per_source;
        let category: String = category.chars().take(96).collect();
        let Some(w) = self.windows.get_mut(&source) else {
            if always {
                self.published = self.published.saturating_add(1);
                return true;
            }
            let ok = self.budget.take(now);
            if ok {
                self.published = self.published.saturating_add(1);
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
            }
            return ok;
        };
        let s = &mut w.summary;
        if let Some(c) = s.counts.get_mut(&category) {
            *c = c.saturating_add(1);
        } else if s.counts.len() < max_kinds.saturating_mul(2) {
            s.counts.insert(category, 1);
        } else {
            s.other_kinds = s.other_kinds.saturating_add(1);
        }
        if always {
            s.published = s.published.saturating_add(1);
            self.published = self.published.saturating_add(1);
            return true;
        }
        let first = if w.seen.contains(&hash) {
            false
        } else if w.seen.len() < max_kinds {
            w.seen.insert(hash);
            true
        } else {
            false
        };
        if !first {
            s.repeats = s.repeats.saturating_add(1);
            return false;
        }
        if !self.budget.take(now) {
            s.suppressed = s.suppressed.saturating_add(1);
            self.suppressed = self.suppressed.saturating_add(1);
            return false;
        }
        s.published = s.published.saturating_add(1);
        self.published = self.published.saturating_add(1);
        true
    }

    /// Closes the windows that ended by `now` (and those evicted earlier) and returns the
    /// summaries worth publishing (more than one datagram, or something not published),
    /// within the budget.
    pub fn close_due(&mut self, now: Duration) -> Vec<WindowSummary> {
        let len = Duration::from_millis(self.settings.window_ms.max(1));
        loop {
            let due = match self.order.front().and_then(|ip| self.windows.get(ip)) {
                Some(w) => w.opened.saturating_add(len) <= now,
                None => {
                    // A stale order entry (window already closed by eviction).
                    if self.order.front().is_some() {
                        self.order.pop_front();
                        continue;
                    }
                    false
                }
            };
            if !due {
                break;
            }
            if let Some(ip) = self.order.pop_front() {
                self.close(ip);
            }
        }
        let mut out = Vec::new();
        for s in std::mem::take(&mut self.closed) {
            let needed = s.datagrams > 1 || s.repeats > 0 || s.suppressed > 0 || s.other_kinds > 0;
            if !needed {
                continue;
            }
            if self.budget.take(now) {
                self.published = self.published.saturating_add(1);
                out.push(s);
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
            }
        }
        out
    }

    /// Closes every window (shutdown) and returns what [`Self::close_due`] would.
    pub fn close_all(&mut self, now: Duration) -> Vec<WindowSummary> {
        while let Some(ip) = self.order.pop_front() {
            self.close(ip);
        }
        self.close_due(now)
    }
}

/// Re-stamps an event built with another connection's emitter for `summary`'s source.
pub fn restamp(e: &mut Event, summary: &WindowSummary) {
    let Some(source) = summary.source else {
        e.source = None;
        e.rshoney.session = None;
        e.rshoney.actor = None;
        return;
    };
    let src = e.source.get_or_insert_with(Default::default);
    src.ip = Some(source);
    src.port = summary.source_port;
    if let Some(l) = summary.local {
        let dst = e.destination.get_or_insert_with(Default::default);
        dst.ip = Some(l.ip());
        dst.port = Some(l.port());
    }
    e.network_mut().network_type = Some(if source.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned());
    e.rshoney.session = summary.session_id.as_ref().map(|s| SessionBlock {
        id: Some(s.clone()),
        ..SessionBlock::default()
    });
    e.rshoney.actor = summary.actor.as_ref().map(|a| {
        let mut block = ActorBlock::default();
        block
            .extra
            .insert("key".to_owned(), Value::String(a.clone()));
        block
    });
}

/// The summary event of a closed window: `payload` carries the aggregate; it is stamped for
/// the window's source.
pub fn summary_event(emitter: &Emitter, payload: Payload, summary: &WindowSummary) -> Event {
    let mut e = emitter.event(payload);
    e.event.action = Some("datagram-summary".into());
    e.event.start = Some(summary.start);
    e.event.end = Some(summary.end);
    e.event.duration = summary
        .end
        .duration_since(summary.start)
        .and_then(|d| u64::try_from(d.as_nanos()).ok());
    restamp(&mut e, summary);
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_bound_is_the_ratio_without_allowance() {
        assert_eq!(reply_bound(12.0, 100), 1200);
        assert_eq!(reply_bound(0.0, 100), 0);
        assert_eq!(reply_bound(f64::NAN, 100), 0);
        assert_eq!(reply_bound(1.5, 3), 4);
    }

    #[test]
    fn aggregation_publishes_first_of_a_kind_and_always_credentials() {
        let mut a = Aggregator::new(
            AggregationSettings {
                window_ms: 1_000,
                max_sources: 2,
                max_kinds_per_source: 2,
                burst: 3,
                per_sec: 0,
            },
            Duration::ZERO,
        );
        let conn = ConnInfo {
            peer: SocketAddr::from(([203, 0, 113, 1], 1000)),
            local: SocketAddr::from(([192, 0, 2, 10], 389)),
            transport: rsh_base::Transport::Udp,
            decoy_id: "d".into(),
            session_id: "s".into(),
            tls: None,
        };
        let wall =
            Timestamp::from_unix_seconds(1_767_225_600).unwrap_or_else(|| panic!("timestamp"));
        let t = Duration::from_millis(1);
        let ip = conn.peer.ip();
        a.datagram(t, wall, &conn, None, 50, &[]);
        assert!(a.offer(t, ip, "q", "q1", false));
        assert!(!a.offer(t, ip, "q", "q1", false), "repeat");
        assert!(a.offer(t, ip, "q", "q2", false));
        assert!(!a.offer(t, ip, "q", "q3", false), "kinds exhausted");
        for _ in 0..10 {
            assert!(a.offer(t, ip, "credential", "c", true));
        }
        a.datagram(t, wall, &conn, None, 50, &[bytes::Bytes::from_static(b"r")]);
        let s = a.close_due(Duration::from_secs(5));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].datagrams, 2);
        assert_eq!(s[0].replies, 1);
        assert_eq!(s[0].counts.get("credential"), Some(&10));
        assert_eq!(a.stats().windows, 0);
    }
}
