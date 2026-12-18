//! The node's datagram path: budgets, the reflection and amplification guard, and the
//! aggregation of the node's own per-datagram sessions.
//!
//! * [`InFlight`] caps datagrams handled at once per surface and per source, on top of the
//!   node-wide datagram budget (`limits.max_datagrams_in_flight`). Datagrams never take a
//!   stream session slot, and they reach the node on a channel of their own, so a datagram
//!   flood cannot starve the decoy's stream surfaces, nor a stream flood its datagrams.
//! * [`PeerGuard`] remembers, per source address, the bytes received and sent and which
//!   (decoy, decoy address, peer address) pairs sent a datagram recently. A reply or a timer
//!   send leaves only while `bytes sent ≤ allowance + ratio × bytes received`; a timer send
//!   (`ServiceInstance::tick`) goes only to a pair that sent that decoy address a datagram
//!   within `peer_window_ms`, through the reply path of that datagram. Nothing an attacker
//!   sends can make the node send to an address that did not first send to it.
//! * [`DatagramTelemetry`] decides, per datagram, whether it is a session of its own (open and
//!   close events, its own recording), joins its source's aggregate session (recorded
//!   together, one summary at the end of the window), or joins the surface's overflow
//!   session when the global budget is spent. Memory is bounded by `events.max_sources`
//!   windows plus one overflow session per surface.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::ConnInfo;
use rsh_core::Timestamp;
use rsh_recorder::{SessionHandle, SessionRecorder};

use crate::config::{DatagramEventLimits, DatagramLimits};
use crate::events::Emitter;
use crate::frontend::DatagramReply;

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------------------------
// Token bucket
// ---------------------------------------------------------------------------------------------

/// A token bucket on the node's monotonic clock.
#[derive(Debug, Clone)]
pub struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Duration,
}

impl Bucket {
    /// A full bucket of `cap` tokens refilled at `per_sec` tokens per second.
    pub fn new(cap: u32, per_sec: u32, now: Duration) -> Self {
        Self {
            tokens: f64::from(cap),
            cap: f64::from(cap),
            rate: f64::from(per_sec),
            last: now,
        }
    }

    /// Takes one token if there is one.
    pub fn take(&mut self, now: Duration) -> bool {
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

// ---------------------------------------------------------------------------------------------
// In-flight budget
// ---------------------------------------------------------------------------------------------

/// Why a datagram was not handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InFlightRefusal {
    /// Too many datagrams in flight on this surface.
    Surface,
    /// Too many datagrams in flight from this source.
    Source,
}

#[derive(Debug, Default)]
struct InFlightCounts {
    surface: HashMap<(String, SocketAddr), usize>,
    source: HashMap<IpAddr, usize>,
}

/// Per-surface and per-source caps on datagrams handled at once.
#[derive(Debug)]
pub struct InFlight {
    per_surface: usize,
    per_source: usize,
    counts: Mutex<InFlightCounts>,
}

/// A datagram's place in the in-flight budget; released on drop.
#[derive(Debug)]
pub struct InFlightPermit {
    owner: Arc<InFlight>,
    surface: (String, SocketAddr),
    source: IpAddr,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let mut c = self.owner.counts.lock();
        if let Some(n) = c.surface.get_mut(&self.surface) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.surface.remove(&self.surface);
            }
        }
        if let Some(n) = c.source.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.source.remove(&self.source);
            }
        }
    }
}

impl InFlight {
    /// Caps from the configuration.
    pub fn new(limits: &DatagramLimits) -> Arc<Self> {
        Arc::new(Self {
            per_surface: limits.max_in_flight_per_surface.max(1),
            per_source: limits.max_in_flight_per_source.max(1),
            counts: Mutex::new(InFlightCounts::default()),
        })
    }

    /// Takes a place for one datagram from `source` to `local` on `decoy`. Entries exist
    /// only while datagrams are in flight, so memory follows the node-wide datagram budget.
    pub fn admit(
        self: &Arc<Self>,
        decoy: &str,
        local: SocketAddr,
        source: IpAddr,
    ) -> Result<InFlightPermit, InFlightRefusal> {
        let surface = (decoy.to_owned(), local);
        let mut c = self.counts.lock();
        if c.source.get(&source).copied().unwrap_or(0) >= self.per_source {
            return Err(InFlightRefusal::Source);
        }
        if c.surface.get(&surface).copied().unwrap_or(0) >= self.per_surface {
            return Err(InFlightRefusal::Surface);
        }
        let n = c.surface.entry(surface.clone()).or_insert(0);
        *n = n.saturating_add(1);
        let n = c.source.entry(source).or_insert(0);
        *n = n.saturating_add(1);
        Ok(InFlightPermit {
            owner: self.clone(),
            surface,
            source,
        })
    }

    /// Datagrams in flight (all surfaces).
    pub fn in_flight(&self) -> usize {
        self.counts.lock().surface.values().sum()
    }
}

// ---------------------------------------------------------------------------------------------
// Peer guard
// ---------------------------------------------------------------------------------------------

/// Why the guard refused a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardRefusal {
    /// The peer did not send this decoy address a datagram within the window (or was
    /// forgotten to make room).
    NotRecent,
    /// The send would exceed the amplification ratio.
    Amplification,
}

struct Pair {
    decoy: String,
    local: SocketAddr,
    peer: SocketAddr,
    last_in: Duration,
    reply: Arc<dyn DatagramReply>,
}

struct PeerEntry {
    seq: u64,
    bytes_in: u64,
    bytes_out: u64,
    last_in: Duration,
    pairs: Vec<Pair>,
}

#[derive(Default)]
struct GuardState {
    peers: HashMap<IpAddr, PeerEntry>,
    order: VecDeque<(IpAddr, u64)>,
    seq: u64,
    last_sweep: Duration,
}

/// What the guard holds, for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardStats {
    /// Source addresses remembered.
    pub peers: usize,
    /// Pairs remembered, all sources together.
    pub pairs: usize,
}

/// The reflection and amplification guard of the datagram path.
pub struct PeerGuard {
    window: Duration,
    max_peers: usize,
    max_pairs: usize,
    ratio: f64,
    allowance: u64,
    state: Mutex<GuardState>,
}

impl std::fmt::Debug for PeerGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerGuard")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl PeerGuard {
    /// A guard from the configuration.
    pub fn new(limits: &DatagramLimits) -> Self {
        Self {
            window: Duration::from_millis(limits.peer_window_ms.max(1)),
            max_peers: limits.max_peers.max(1),
            max_pairs: limits.max_pairs_per_peer.max(1),
            ratio: if limits.amplification_ratio.is_finite() {
                limits.amplification_ratio.max(0.0)
            } else {
                0.0
            },
            allowance: limits.amplification_allowance_bytes,
            state: Mutex::new(GuardState::default()),
        }
    }

    /// Sizes.
    pub fn stats(&self) -> GuardStats {
        let st = self.state.lock();
        GuardStats {
            peers: st.peers.len(),
            pairs: st.peers.values().map(|p| p.pairs.len()).sum(),
        }
    }

    fn allowed(&self, e: &PeerEntry, len: u64) -> bool {
        #[allow(clippy::cast_precision_loss)]
        let earned = (e.bytes_in as f64) * self.ratio;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let earned = if earned >= u64::MAX as f64 {
            u64::MAX
        } else {
            earned as u64
        };
        e.bytes_out.saturating_add(len) <= self.allowance.saturating_add(earned)
    }

    /// Notes a datagram of `len` bytes from `peer` to decoy address `local` of `decoy`, and
    /// its reply path.
    pub fn inbound(
        &self,
        now: Duration,
        decoy: &str,
        local: SocketAddr,
        peer: SocketAddr,
        len: usize,
        reply: &Arc<dyn DatagramReply>,
    ) {
        let ip = peer.ip();
        let mut st = self.state.lock();
        let st = &mut *st;
        if !st.peers.contains_key(&ip) {
            while st.peers.len() >= self.max_peers {
                match st.order.pop_front() {
                    Some((old, seq)) => {
                        if st.peers.get(&old).is_some_and(|e| e.seq == seq) {
                            st.peers.remove(&old);
                        }
                    }
                    None => break,
                }
            }
            st.seq = st.seq.wrapping_add(1);
            let seq = st.seq;
            st.peers.insert(
                ip,
                PeerEntry {
                    seq,
                    bytes_in: 0,
                    bytes_out: 0,
                    last_in: now,
                    pairs: Vec::new(),
                },
            );
            st.order.push_back((ip, seq));
            // Stale order entries (peers removed by a sweep) are dropped when the queue grows
            // well past the table.
            if st.order.len() > self.max_peers.saturating_mul(2).saturating_add(16) {
                let peers = &st.peers;
                st.order
                    .retain(|(ip, seq)| peers.get(ip).is_some_and(|e| e.seq == *seq));
            }
        }
        let Some(e) = st.peers.get_mut(&ip) else {
            return;
        };
        e.bytes_in = e.bytes_in.saturating_add(as_u64(len));
        e.last_in = now;
        if let Some(p) = e
            .pairs
            .iter_mut()
            .find(|p| p.peer == peer && p.local == local && p.decoy == decoy)
        {
            p.last_in = now;
            p.reply = reply.clone();
            return;
        }
        if e.pairs.len() >= self.max_pairs
            && let Some((i, _)) = e.pairs.iter().enumerate().min_by_key(|(_, p)| p.last_in)
        {
            e.pairs.swap_remove(i);
        }
        e.pairs.push(Pair {
            decoy: decoy.to_owned(),
            local,
            peer,
            last_in: now,
            reply: reply.clone(),
        });
    }

    /// Whether a reply of `len` bytes may go to `peer` (and counts it when it may).
    pub fn reply(&self, peer: SocketAddr, len: usize) -> Result<(), GuardRefusal> {
        let mut st = self.state.lock();
        let Some(e) = st.peers.get_mut(&peer.ip()) else {
            return Err(GuardRefusal::NotRecent);
        };
        let len = as_u64(len);
        if !self.allowed(e, len) {
            return Err(GuardRefusal::Amplification);
        }
        e.bytes_out = e.bytes_out.saturating_add(len);
        Ok(())
    }

    /// Whether an unsolicited datagram of `len` bytes may go from decoy address `local` of
    /// `decoy` to `peer`; when it may, counts it and returns the reply path to use.
    pub fn unsolicited(
        &self,
        now: Duration,
        decoy: &str,
        local: SocketAddr,
        peer: SocketAddr,
        len: usize,
    ) -> Result<Arc<dyn DatagramReply>, GuardRefusal> {
        let mut st = self.state.lock();
        let Some(e) = st.peers.get_mut(&peer.ip()) else {
            return Err(GuardRefusal::NotRecent);
        };
        let window = self.window;
        let Some(reply) = e
            .pairs
            .iter()
            .find(|p| {
                p.peer == peer
                    && p.local == local
                    && p.decoy == decoy
                    && p.last_in.saturating_add(window) > now
            })
            .map(|p| p.reply.clone())
        else {
            return Err(GuardRefusal::NotRecent);
        };
        let len = as_u64(len);
        if !self.allowed(e, len) {
            return Err(GuardRefusal::Amplification);
        }
        e.bytes_out = e.bytes_out.saturating_add(len);
        Ok(reply)
    }

    /// Forgets sources and pairs silent for longer than the window. Cheap when called often:
    /// a full pass runs at most every eighth of the window.
    pub fn sweep(&self, now: Duration) {
        let mut st = self.state.lock();
        let every = (self.window / 8).max(Duration::from_millis(50));
        if now.saturating_sub(st.last_sweep) < every && st.last_sweep != Duration::ZERO {
            return;
        }
        st.last_sweep = now;
        let window = self.window;
        st.peers.retain(|_, e| {
            e.pairs.retain(|p| p.last_in.saturating_add(window) > now);
            e.last_in.saturating_add(window) > now
        });
        let peers = &st.peers;
        let keep: VecDeque<(IpAddr, u64)> = st
            .order
            .iter()
            .filter(|(ip, seq)| peers.get(ip).is_some_and(|e| e.seq == *seq))
            .copied()
            .collect();
        st.order = keep;
    }
}

// ---------------------------------------------------------------------------------------------
// Aggregation of the node's datagram sessions
// ---------------------------------------------------------------------------------------------

/// A session several datagrams share: the datagrams of one source on one surface after its
/// first `full_per_source` in a window, or every datagram of a surface the budget had no
/// room for (overflow).
pub struct AggSession {
    /// The session's connection (first datagram's peer; the session id every datagram of
    /// the aggregate carries).
    pub conn: ConnInfo,
    /// Emitter for the summary.
    pub emitter: Arc<Emitter>,
    /// Recording shared by the aggregate's datagrams.
    pub handle: SessionHandle,
    recorder: Mutex<Option<SessionRecorder>>,
    /// Engine name.
    pub engine: &'static str,
    /// Whether this is a surface's overflow session (several sources).
    pub overflow: bool,
    /// Wall-clock start.
    pub started_wall: Timestamp,
    /// Monotonic start.
    pub started: Duration,
    /// Datagrams received.
    pub datagrams: AtomicU64,
    /// Their bytes.
    pub bytes_in: AtomicU64,
    /// Replies sent.
    pub replies: AtomicU64,
    /// Their bytes.
    pub bytes_out: AtomicU64,
    /// Unsolicited datagrams (timer sends) sent.
    pub unsolicited: AtomicU64,
    /// Their bytes.
    pub unsolicited_bytes: AtomicU64,
    /// Sends refused by the guard.
    pub refused_sends: AtomicU64,
    /// Datagrams whose service panicked or timed out.
    pub failures: AtomicU64,
    sources: Mutex<(u64, Vec<IpAddr>)>,
}

impl std::fmt::Debug for AggSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AggSession")
            .field("session", &self.conn.session_id)
            .field("overflow", &self.overflow)
            .finish_non_exhaustive()
    }
}

/// Sample size of the sources listed in an overflow summary.
const MAX_SAMPLE_SOURCES: usize = 8;

impl AggSession {
    /// A new aggregate over a started recording.
    pub fn new(
        conn: ConnInfo,
        emitter: Arc<Emitter>,
        recorder: SessionRecorder,
        engine: &'static str,
        overflow: bool,
        started_wall: Timestamp,
        started: Duration,
    ) -> Self {
        Self {
            conn,
            emitter,
            handle: recorder.handle(),
            recorder: Mutex::new(Some(recorder)),
            engine,
            overflow,
            started_wall,
            started,
            datagrams: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            replies: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            unsolicited: AtomicU64::new(0),
            unsolicited_bytes: AtomicU64::new(0),
            refused_sends: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            sources: Mutex::new((0, Vec::new())),
        }
    }

    /// Notes a source (overflow sessions list a sample).
    pub fn source(&self, ip: IpAddr) {
        let mut s = self.sources.lock();
        if s.1.contains(&ip) {
            return;
        }
        s.0 = s.0.saturating_add(1);
        if s.1.len() < MAX_SAMPLE_SOURCES {
            s.1.push(ip);
        }
    }

    /// Takes the recording to finish it (once).
    pub fn take_recorder(&self) -> Option<SessionRecorder> {
        self.recorder.lock().take()
    }

    /// The `aggregate` value of the summary.
    pub fn summary(&self, end: Timestamp) -> serde_json::Value {
        let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let (sources, sample) = self.sources.lock().clone();
        serde_json::json!({
            "kind": if self.overflow { "overflow" } else { "source" },
            "start": self.started_wall,
            "end": end,
            "datagrams": l(&self.datagrams),
            "bytes_in": l(&self.bytes_in),
            "replies": l(&self.replies),
            "bytes_out": l(&self.bytes_out),
            "unsolicited": l(&self.unsolicited),
            "unsolicited_bytes": l(&self.unsolicited_bytes),
            "refused_sends": l(&self.refused_sends),
            "failures": l(&self.failures),
            "sources": sources,
            "sample_sources": sample,
        })
    }
}

/// How the node handles one datagram's telemetry.
#[derive(Debug)]
pub enum Placement {
    /// A session of its own (open and close events, its own recording).
    Full,
    /// Part of an aggregate session.
    Aggregate(Arc<AggSession>),
}

type WindowKey = (String, SocketAddr, IpAddr);

struct Window {
    seq: u64,
    opened: Duration,
    full: u32,
    agg: Option<Arc<AggSession>>,
}

#[derive(Default)]
struct TelemetryState {
    windows: HashMap<WindowKey, Window>,
    order: VecDeque<(WindowKey, u64)>,
    overflow: HashMap<(String, SocketAddr), Arc<AggSession>>,
    closing: Vec<Arc<AggSession>>,
    seq: u64,
}

/// What [`DatagramTelemetry`] holds, for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TelemetryStats {
    /// Open source windows.
    pub windows: usize,
    /// Open aggregate sessions (source and overflow).
    pub open_aggregates: usize,
    /// Aggregates closed, waiting for their last datagram to finish.
    pub closing: usize,
}

/// Decides how each datagram's telemetry is handled and keeps the aggregate sessions.
pub struct DatagramTelemetry {
    settings: DatagramEventLimits,
    state: Mutex<TelemetryState>,
    bucket: Mutex<Bucket>,
}

impl std::fmt::Debug for DatagramTelemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramTelemetry")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// How long a closed aggregate waits for datagrams still being handled before it is
/// finished anyway.
const CLOSING_GRACE: Duration = Duration::from_secs(10);

impl DatagramTelemetry {
    /// Telemetry from the configuration.
    pub fn new(settings: DatagramEventLimits, now: Duration) -> Self {
        let bucket = Bucket::new(settings.burst.max(1), settings.per_sec, now);
        Self {
            settings,
            state: Mutex::new(TelemetryState::default()),
            bucket: Mutex::new(bucket),
        }
    }

    /// Sizes.
    pub fn stats(&self) -> TelemetryStats {
        let st = self.state.lock();
        TelemetryStats {
            windows: st.windows.len(),
            open_aggregates: st.windows.values().filter(|w| w.agg.is_some()).count()
                + st.overflow.len(),
            closing: st.closing.len(),
        }
    }

    fn window_len(&self) -> Duration {
        Duration::from_millis(self.settings.window_ms.max(1))
    }

    fn evict_front(st: &mut TelemetryState) {
        if let Some((key, seq)) = st.order.pop_front()
            && st.windows.get(&key).is_some_and(|w| w.seq == seq)
            && let Some(w) = st.windows.remove(&key)
            && let Some(a) = w.agg
        {
            st.closing.push(a);
        }
    }

    fn window<'a>(
        &self,
        st: &'a mut TelemetryState,
        now: Duration,
        key: &WindowKey,
    ) -> Option<&'a mut Window> {
        if !st.windows.contains_key(key) {
            while st.windows.len() >= self.settings.max_sources.max(1) && !st.order.is_empty() {
                Self::evict_front(st);
            }
            st.seq = st.seq.wrapping_add(1);
            let seq = st.seq;
            st.windows.insert(
                key.clone(),
                Window {
                    seq,
                    opened: now,
                    full: 0,
                    agg: None,
                },
            );
            st.order.push_back((key.clone(), seq));
        }
        st.windows.get_mut(key)
    }

    /// Places one inbound datagram. `make(overflow)` starts an aggregate session when one is
    /// needed (called under the lock; it must not block).
    pub fn place(
        &self,
        now: Duration,
        decoy: &str,
        local: SocketAddr,
        peer: SocketAddr,
        make: impl FnOnce(bool) -> Option<Arc<AggSession>>,
    ) -> Placement {
        let key: WindowKey = (decoy.to_owned(), local, peer.ip());
        let full_per_source = self.settings.full_per_source;
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut bucket = self.bucket.lock();
        let Some(w) = self.window(st, now, &key) else {
            return Placement::Full;
        };
        if let Some(a) = &w.agg {
            return Placement::Aggregate(a.clone());
        }
        if w.full < full_per_source && bucket.take(now) {
            w.full = w.full.saturating_add(1);
            return Placement::Full;
        }
        if bucket.take(now) {
            return match make(false) {
                Some(a) => {
                    w.agg = Some(a.clone());
                    Placement::Aggregate(a)
                }
                None => Placement::Full,
            };
        }
        match Self::overflow(st, decoy, local, make) {
            Some(a) => Placement::Aggregate(a),
            None => Placement::Full,
        }
    }

    /// The aggregate an unsolicited datagram to `peer` is recorded in (its source's, or the
    /// surface's overflow).
    pub fn place_unsolicited(
        &self,
        now: Duration,
        decoy: &str,
        local: SocketAddr,
        peer: SocketAddr,
        make: impl FnOnce(bool) -> Option<Arc<AggSession>>,
    ) -> Option<Arc<AggSession>> {
        let key: WindowKey = (decoy.to_owned(), local, peer.ip());
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut bucket = self.bucket.lock();
        if let Some(w) = st.windows.get_mut(&key) {
            if let Some(a) = &w.agg {
                return Some(a.clone());
            }
            if bucket.take(now) {
                let a = make(false)?;
                w.agg = Some(a.clone());
                return Some(a);
            }
        }
        Self::overflow(st, decoy, local, make)
    }

    fn overflow(
        st: &mut TelemetryState,
        decoy: &str,
        local: SocketAddr,
        make: impl FnOnce(bool) -> Option<Arc<AggSession>>,
    ) -> Option<Arc<AggSession>> {
        let key = (decoy.to_owned(), local);
        if let Some(a) = st.overflow.get(&key) {
            return Some(a.clone());
        }
        let a = make(true)?;
        st.overflow.insert(key, a.clone());
        Some(a)
    }

    /// Closes the windows and overflow sessions that ended by `now` and returns the
    /// aggregates ready to be finished (closed and no longer used by a datagram being
    /// handled, or closed for longer than a grace period). `all` closes everything
    /// (shutdown).
    pub fn due(&self, now: Duration, all: bool) -> Vec<Arc<AggSession>> {
        let len = self.window_len();
        let mut st = self.state.lock();
        let st = &mut *st;
        loop {
            let due = match st.order.front() {
                Some((key, seq)) => match st.windows.get(key) {
                    Some(w) if w.seq == *seq => all || w.opened.saturating_add(len) <= now,
                    _ => true,
                },
                None => false,
            };
            if !due {
                break;
            }
            Self::evict_front(st);
        }
        let overflow_due: Vec<(String, SocketAddr)> = st
            .overflow
            .iter()
            .filter(|(_, a)| all || a.started.saturating_add(len) <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in overflow_due {
            if let Some(a) = st.overflow.remove(&k) {
                st.closing.push(a);
            }
        }
        let mut ready = Vec::new();
        let mut waiting = Vec::new();
        for a in std::mem::take(&mut st.closing) {
            let idle = Arc::strong_count(&a) == 1;
            let late = a.started.saturating_add(len).saturating_add(CLOSING_GRACE) <= now;
            if idle || late || all {
                ready.push(a);
            } else {
                waiting.push(a);
            }
        }
        st.closing = waiting;
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::BoxFuture;

    struct NoReply;
    impl DatagramReply for NoReply {
        fn send(
            &self,
            _peer: SocketAddr,
            _payload: bytes::Bytes,
        ) -> BoxFuture<'_, std::io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn limits() -> DatagramLimits {
        DatagramLimits {
            peer_window_ms: 1_000,
            max_peers: 4,
            max_pairs_per_peer: 2,
            amplification_ratio: 2.0,
            amplification_allowance_bytes: 100,
            ..DatagramLimits::default()
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    #[test]
    fn unsolicited_sends_need_a_recent_datagram_to_that_instance() {
        let g = PeerGuard::new(&limits());
        let reply: Arc<dyn DatagramReply> = Arc::new(NoReply);
        let local = addr("192.0.2.10:500");
        let peer = addr("198.51.100.7:4500");
        let ms = Duration::from_millis;
        // Nobody sent anything: refused.
        assert_eq!(
            g.unsolicited(ms(1), "d1", local, peer, 10).err(),
            Some(GuardRefusal::NotRecent)
        );
        g.inbound(ms(10), "d1", local, peer, 50, &reply);
        assert!(g.unsolicited(ms(20), "d1", local, peer, 10).is_ok());
        // Another decoy, another decoy address, another peer port: refused.
        assert!(g.unsolicited(ms(20), "d2", local, peer, 10).is_err());
        assert!(
            g.unsolicited(ms(20), "d1", addr("192.0.2.10:501"), peer, 10)
                .is_err()
        );
        assert!(
            g.unsolicited(ms(20), "d1", local, addr("198.51.100.7:4501"), 10)
                .is_err()
        );
        // After the window: refused.
        assert_eq!(
            g.unsolicited(ms(1_011), "d1", local, peer, 10).err(),
            Some(GuardRefusal::NotRecent)
        );
    }

    #[test]
    fn replies_and_timer_sends_share_the_amplification_ratio() {
        let g = PeerGuard::new(&limits());
        let reply: Arc<dyn DatagramReply> = Arc::new(NoReply);
        let local = addr("192.0.2.10:161");
        let peer = addr("198.51.100.8:1000");
        let ms = Duration::from_millis;
        g.inbound(ms(1), "d", local, peer, 50, &reply);
        // allowance 100 + 2 × 50 = 200 bytes.
        assert!(g.reply(peer, 150).is_ok());
        assert!(g.unsolicited(ms(2), "d", local, peer, 50).is_ok());
        assert_eq!(g.reply(peer, 1).err(), Some(GuardRefusal::Amplification));
        assert_eq!(
            g.unsolicited(ms(3), "d", local, peer, 1).err(),
            Some(GuardRefusal::Amplification)
        );
        g.inbound(ms(4), "d", local, peer, 10, &reply);
        assert!(g.reply(peer, 20).is_ok());
        assert!(g.reply(peer, 1).is_err());
    }

    #[test]
    fn the_guard_is_bounded() {
        let g = PeerGuard::new(&limits());
        let reply: Arc<dyn DatagramReply> = Arc::new(NoReply);
        let local = addr("192.0.2.10:161");
        for i in 0..100u16 {
            let peer = SocketAddr::from(([198, 51, (i >> 8) as u8, (i & 0xff) as u8], 1000 + i));
            g.inbound(
                Duration::from_millis(u64::from(i)),
                "d",
                local,
                peer,
                10,
                &reply,
            );
            for p in 0..5u16 {
                let peer = SocketAddr::from(([198, 51, 100, 1], 2000 + p));
                g.inbound(
                    Duration::from_millis(u64::from(i)),
                    "d",
                    local,
                    peer,
                    10,
                    &reply,
                );
            }
        }
        let s = g.stats();
        assert!(s.peers <= 4, "{s:?}");
        assert!(s.pairs <= 8, "{s:?}");
        g.sweep(Duration::from_secs(60));
        assert_eq!(g.stats(), GuardStats::default());
    }

    #[test]
    fn in_flight_caps_per_surface_and_source() {
        let f = InFlight::new(&DatagramLimits {
            max_in_flight_per_surface: 2,
            max_in_flight_per_source: 1,
            ..DatagramLimits::default()
        });
        let l = addr("192.0.2.1:161");
        let a = f.admit(
            "d",
            l,
            "198.51.100.1".parse().unwrap_or(IpAddr::from([0; 4])),
        );
        assert!(a.is_ok());
        assert_eq!(
            f.admit(
                "d",
                l,
                "198.51.100.1".parse().unwrap_or(IpAddr::from([0; 4]))
            )
            .err(),
            Some(InFlightRefusal::Source)
        );
        let b = f.admit(
            "d",
            l,
            "198.51.100.2".parse().unwrap_or(IpAddr::from([0; 4])),
        );
        assert!(b.is_ok());
        assert_eq!(
            f.admit(
                "d",
                l,
                "198.51.100.3".parse().unwrap_or(IpAddr::from([0; 4]))
            )
            .err(),
            Some(InFlightRefusal::Surface)
        );
        // Another surface of the same decoy is not affected.
        assert!(
            f.admit(
                "d",
                addr("192.0.2.1:500"),
                "198.51.100.3".parse().unwrap_or(IpAddr::from([0; 4]))
            )
            .is_ok()
        );
        drop(a);
        drop(b);
        assert_eq!(f.in_flight(), 0);
    }

    proptest::proptest! {
        /// Arbitrary interleavings of inbound datagrams, replies, timer sends and sweeps from
        /// arbitrary peers: never a panic; a small guard stays within its bounds; a guard that
        /// never forgets (long window, room for every peer) never lets the bytes sent to a
        /// source exceed allowance + ratio × bytes received from it, nor sends to a source
        /// that never sent.
        #[test]
        fn the_guard_holds_its_bounds_and_ratio(
            ops in proptest::collection::vec(
                (0u8..4, 0u8..12, 0u16..4, 0u32..5_000, 0u64..3_000),
                1..400,
            ),
        ) {
            let small = limits();
            let big = DatagramLimits {
                peer_window_ms: u64::MAX / 4,
                max_peers: 64,
                max_pairs_per_peer: 16,
                ..limits()
            };
            let gs = PeerGuard::new(&small);
            let gb = PeerGuard::new(&big);
            let reply: Arc<dyn DatagramReply> = Arc::new(NoReply);
            let mut now = Duration::ZERO;
            let mut sent: std::collections::HashMap<std::net::IpAddr, u64> = Default::default();
            let mut received: std::collections::HashMap<std::net::IpAddr, u64> = Default::default();
            for (op, host, port, len, step) in ops {
                now = now.saturating_add(Duration::from_millis(step));
                let peer = SocketAddr::from(([198, 51, 100, host], 4000 + port));
                let local = SocketAddr::from(([192, 0, 2, 10], 500 + port % 2));
                let len = len as usize;
                for (g, track) in [(&gs, false), (&gb, true)] {
                    match op {
                        0 => {
                            g.inbound(now, "d1", local, peer, len, &reply);
                            if track {
                                *received.entry(peer.ip()).or_default() += len as u64;
                            }
                        }
                        1 => {
                            if g.reply(peer, len).is_ok() && track {
                                *sent.entry(peer.ip()).or_default() += len as u64;
                            }
                        }
                        2 => {
                            if g.unsolicited(now, "d1", local, peer, len).is_ok() && track {
                                *sent.entry(peer.ip()).or_default() += len as u64;
                            }
                        }
                        _ => g.sweep(now),
                    }
                }
                let st = gs.stats();
                proptest::prop_assert!(st.peers <= small.max_peers);
                proptest::prop_assert!(st.pairs <= small.max_peers * small.max_pairs_per_peer);
            }
            for (ip, out) in &sent {
                let inb = received.get(ip).copied().unwrap_or(0);
                proptest::prop_assert!(inb > 0, "{ip} was sent to without sending");
                #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let bound = big.amplification_allowance_bytes
                    + (big.amplification_ratio * inb as f64) as u64;
                proptest::prop_assert!(*out <= bound, "{ip}: {out} > {bound}");
            }
        }
    }
}
