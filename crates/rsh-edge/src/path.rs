//! Carrying full-size inner packets, and the start-up path probe.
//!
//! # The requirement
//!
//! The farm's network stack advertises the emulated product's segment size (an MSS of 1 460
//! for a 1 500-byte MTU on almost every product). It cannot be lowered to make room for
//! tunnel overhead without changing the decoy's fingerprint, so the tunnel must carry
//! 1 500-byte inner packets. Overhead per packet:
//!
//! | | IPv4 outer | IPv6 outer |
//! |---|---|---|
//! | WireGuard transport header + tag | 32 | 32 |
//! | UDP | 8 | 8 |
//! | IP | 20 | 40 |
//! | **outer datagram for a 1 500-byte inner packet** | **1 560** | **1 580** |
//!
//! # Strategy, in order of preference
//!
//! 1. **A path that carries the full outer size unfragmented** (jumbo-capable provider
//!    network, cloud VPC with 9 001-byte MTU, a private link). Outer datagrams are sent with
//!    DF set, so a later shrink of the path is noticed instead of silently fragmenting.
//! 2. **Outer IP fragmentation**, when the path has a standard 1 500-byte MTU: the outer
//!    datagram is sent without DF and the sensor's kernel splits it in two; the farm's kernel
//!    reassembles. Invisible to the attacker (it happens on the sensor–farm leg only), costs
//!    one extra packet per full-size inner packet, and needs a path that passes fragments.
//!    Allowed by default (`allow_outer_fragmentation`).
//! 3. **Neither**: the path cannot carry the requirement. The node is reported
//!    [`PathVerdict::Insufficient`] with the largest inner size that did pass, and (with
//!    `on_insufficient: refuse`, the default) is not used.
//!
//! Lowering the inner MTU, clamping MSS, or reassembling attacker fragments are all refused
//! by design: each changes what the attacker observes.
//!
//! # The probe
//!
//! After a tunnel comes up the sensor sends control-envelope probes of exact sizes through
//! it ([`crate::frame::Kind::ProbeRequest`]); the hub answers each with a reply of the same
//! size, so both directions carry the full size. First the required size with DF; if that
//! fails, the required size without DF; then a binary search with DF for the largest size
//! that passes unfragmented, for the report.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::frame::ENVELOPE_OVERHEAD;
use crate::tunnel::WG_DATA_OVERHEAD;

/// UDP header.
pub const UDP_HEADER: usize = 8;

/// Address family of the outer (tunnel) path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OuterFamily {
    V4,
    V6,
}

impl OuterFamily {
    /// Outer IP header size.
    pub fn ip_header(self) -> usize {
        match self {
            OuterFamily::V4 => 20,
            OuterFamily::V6 => 40,
        }
    }

    /// Family of a socket address.
    pub fn of(addr: &std::net::SocketAddr) -> Self {
        if addr.is_ipv4() {
            OuterFamily::V4
        } else {
            OuterFamily::V6
        }
    }
}

/// Bytes added around an inner packet on the outer path.
pub fn tunnel_overhead(family: OuterFamily) -> usize {
    WG_DATA_OVERHEAD + UDP_HEADER + family.ip_header()
}

/// Size of the outer IP datagram carrying `inner` bytes.
pub fn outer_datagram_len(inner: usize, family: OuterFamily) -> usize {
    inner.saturating_add(tunnel_overhead(family))
}

/// Largest inner packet a path MTU of `path_mtu` carries unfragmented.
pub fn max_inner_for(path_mtu: usize, family: OuterFamily) -> usize {
    path_mtu.saturating_sub(tunnel_overhead(family))
}

/// Whether outer datagrams carry the DF bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DfMode {
    /// DF set: never fragmented on the way; failures are visible.
    Set,
    /// DF clear: the kernel fragments oversize datagrams.
    Clear,
}

/// What to do with a node whose path cannot carry the requirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsufficientAction {
    /// Do not send traffic to that node (default).
    Refuse,
    /// Use it anyway; inner packets above its capacity are dropped and counted.
    Degrade,
}

/// Path requirements and probe settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PathConfig {
    /// Inner packet size that must be carried (the emulated products' MTU).
    pub required_inner_mtu: u16,
    /// Accept outer IP fragmentation when the path cannot carry the full size unfragmented.
    pub allow_outer_fragmentation: bool,
    /// What to do with a node whose path is insufficient.
    pub on_insufficient: InsufficientAction,
    /// Wait for each probe reply.
    pub probe_timeout_ms: u32,
    /// Attempts per probe size before declaring it failed.
    pub probe_attempts: u8,
    /// Smallest size the search tries.
    pub search_floor: u16,
    /// Skip the probe entirely and assume this verdict (for paths known out of band).
    pub assume: Option<PathVerdict>,
    /// Probe the path again this many seconds after each verdict, while the tunnel is up
    /// (0: no periodic probe). A new probe also runs when a tunnel reconnects, when the hub
    /// reports that the sensor roamed, and [`INSUFFICIENT_RETRY`] after a node is found
    /// insufficient, whatever this says. The previous verdict stays in
    /// force while a new probe runs. Ignored with `assume`.
    pub reprobe_interval_s: u32,
}

/// Least time between the start of a probe and a new one asked for because the path changed
/// (a roam reported by the hub). A request inside this time is kept and served at its end.
pub const EVENT_REPROBE_SPACING: Duration = Duration::from_secs(30);

/// A node found insufficient is probed again this long after the verdict, whatever
/// `reprobe_interval_s` says: packets lost while a probe ran look like a path too small, and
/// the node would otherwise stay refused until the sensor restarts.
pub const INSUFFICIENT_RETRY: Duration = Duration::from_secs(300);

/// Bounds of `reprobe_interval_s` when it is not 0: one minute to one week.
pub const REPROBE_INTERVAL_RANGE: std::ops::RangeInclusive<u32> = 60..=604_800;

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            required_inner_mtu: 1500,
            allow_outer_fragmentation: true,
            on_insufficient: InsufficientAction::Refuse,
            probe_timeout_ms: 1000,
            probe_attempts: 3,
            search_floor: 576,
            assume: None,
            reprobe_interval_s: 0,
        }
    }
}

/// Outcome of the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathVerdict {
    /// Full-size inner packets pass with DF set.
    Unfragmented,
    /// Full-size inner packets pass only with outer fragmentation (and that is allowed).
    Fragmented,
    /// The requirement cannot be met.
    Insufficient,
}

impl PathVerdict {
    /// Steady-state DF mode for this verdict.
    pub fn df_mode(self) -> DfMode {
        match self {
            PathVerdict::Unfragmented => DfMode::Set,
            PathVerdict::Fragmented | PathVerdict::Insufficient => DfMode::Clear,
        }
    }
}

/// The report emitted when the probe finishes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathReport {
    pub node: String,
    pub family: OuterFamily,
    pub required_inner: usize,
    /// Outer datagram size the requirement implies on this family.
    pub required_outer: usize,
    /// Largest inner size seen to pass with DF set (`None`: not even the floor passed).
    pub max_unfragmented_inner: Option<usize>,
    /// Whether the required size passed without DF (`None`: not tested).
    pub fragmented_ok: Option<bool>,
    pub verdict: PathVerdict,
    /// Human-readable explanation, for operators.
    pub message: String,
}

/// A probe the caller must send now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeSend {
    pub id: u32,
    /// Total inner (envelope) length.
    pub inner_len: usize,
    pub df: DfMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    FullDf,
    Fragmented,
    Search { lo: usize, hi: usize },
    Done,
}

/// The probe state machine for one node.
#[derive(Clone, Debug)]
pub struct PathProbe {
    node: String,
    cfg: PathConfig,
    family: OuterFamily,
    phase: Phase,
    attempt: u8,
    outstanding: Option<(ProbeSend, Duration)>,
    next_id: u32,
    max_ok_df: Option<usize>,
    frag_ok: Option<bool>,
    report: Option<PathReport>,
}

impl PathProbe {
    /// A probe towards `node`. `first_id` should be random (from `Env`) so that a delayed
    /// reply to an earlier run is not confused with this one.
    pub fn new(node: &str, cfg: PathConfig, family: OuterFamily, first_id: u32) -> Self {
        let mut p = Self {
            node: node.to_owned(),
            family,
            phase: Phase::FullDf,
            attempt: 0,
            outstanding: None,
            next_id: first_id,
            max_ok_df: None,
            frag_ok: None,
            report: None,
            cfg,
        };
        if let Some(v) = p.cfg.assume {
            p.phase = Phase::Done;
            p.report = Some(p.build_report(v, "assumed by configuration; not probed"));
        }
        p
    }

    fn required(&self) -> usize {
        usize::from(self.cfg.required_inner_mtu)
    }

    fn floor(&self) -> usize {
        usize::from(self.cfg.search_floor).max(ENVELOPE_OVERHEAD + 6)
    }

    /// The final report, once the probe finished.
    pub fn report(&self) -> Option<&PathReport> {
        self.report.as_ref()
    }

    /// True when finished.
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// The verdict known so far: available as soon as the full-size tests are done, before
    /// the detailed search.
    pub fn verdict(&self) -> Option<PathVerdict> {
        if let Some(r) = &self.report {
            return Some(r.verdict);
        }
        if self.max_ok_df.is_some_and(|m| m >= self.required()) {
            return Some(PathVerdict::Unfragmented);
        }
        match self.frag_ok {
            Some(true) if self.cfg.allow_outer_fragmentation => Some(PathVerdict::Fragmented),
            Some(_) => Some(PathVerdict::Insufficient),
            None => None,
        }
    }

    fn current(&self) -> Option<(usize, DfMode)> {
        match self.phase {
            Phase::FullDf => Some((self.required(), DfMode::Set)),
            Phase::Fragmented => Some((self.required(), DfMode::Clear)),
            Phase::Search { lo, hi } => Some((lo + (hi - lo).div_ceil(2), DfMode::Set)),
            Phase::Done => None,
        }
    }

    /// Returns the probe to send now, if any: the next size, or a retransmission after a
    /// timeout. Call on every tick.
    pub fn poll(&mut self, now: Duration) -> Option<ProbeSend> {
        let timeout = Duration::from_millis(u64::from(self.cfg.probe_timeout_ms.max(1)));
        if let Some((_, sent)) = self.outstanding {
            if now.saturating_sub(sent) < timeout {
                return None;
            }
            self.outstanding = None;
            if self.attempt >= self.cfg.probe_attempts.max(1) {
                self.advance(false);
            }
        }
        let (inner_len, df) = self.current()?;
        self.attempt = self.attempt.saturating_add(1);
        let send = ProbeSend {
            id: self.next_id,
            inner_len,
            df,
        };
        self.next_id = self.next_id.wrapping_add(1);
        self.outstanding = Some((send, now));
        Some(send)
    }

    /// The local send failed because the datagram exceeds the local interface MTU (EMSGSIZE):
    /// the size fails at once.
    pub fn on_send_too_large(&mut self, id: u32) {
        if self.outstanding.is_some_and(|(s, _)| s.id == id) {
            self.outstanding = None;
            self.advance(false);
        }
    }

    /// A probe reply arrived: `received_len` is what the hub got, `reply_len` the size of the
    /// reply envelope. Returns true when it matched the outstanding probe.
    pub fn on_reply(&mut self, id: u32, received_len: usize, reply_len: usize) -> bool {
        let Some((sent, _)) = self.outstanding else {
            return false;
        };
        if sent.id != id {
            return false;
        }
        self.outstanding = None;
        let ok = received_len == sent.inner_len && reply_len == sent.inner_len;
        self.advance(ok);
        true
    }

    fn advance(&mut self, ok: bool) {
        self.attempt = 0;
        let required = self.required();
        match self.phase {
            Phase::FullDf => {
                if ok {
                    self.max_ok_df = Some(required);
                    self.finish();
                } else {
                    self.phase = Phase::Fragmented;
                }
            }
            Phase::Fragmented => {
                self.frag_ok = Some(ok);
                let floor = self.floor();
                if required > floor {
                    self.phase = Phase::Search {
                        lo: floor.saturating_sub(1),
                        hi: required - 1,
                    };
                } else {
                    self.finish();
                }
            }
            Phase::Search { lo, hi } => {
                let mid = lo + (hi - lo).div_ceil(2);
                let (lo, hi) = if ok {
                    self.max_ok_df = Some(mid);
                    (mid, hi)
                } else {
                    (lo, mid - 1)
                };
                if lo >= hi {
                    self.finish();
                } else {
                    self.phase = Phase::Search { lo, hi };
                }
            }
            Phase::Done => {}
        }
    }

    fn finish(&mut self) {
        self.phase = Phase::Done;
        let verdict = self.verdict().unwrap_or(PathVerdict::Insufficient);
        let required = self.required();
        let msg = match verdict {
            PathVerdict::Unfragmented => format!(
                "path carries {}-byte inner packets unfragmented ({}-byte outer datagrams over {:?})",
                required,
                outer_datagram_len(required, self.family),
                self.family
            ),
            PathVerdict::Fragmented => format!(
                "path carries at most {} inner bytes unfragmented; {}-byte inner packets travel as \
                 fragmented {}-byte outer datagrams (allowed by allow_outer_fragmentation)",
                self.max_ok_df
                    .map_or_else(|| "no".to_owned(), |m| m.to_string()),
                required,
                outer_datagram_len(required, self.family)
            ),
            PathVerdict::Insufficient => format!(
                "path CANNOT carry {}-byte inner packets: largest unfragmented inner size {}, \
                 fragmented delivery {}; needs an outer path MTU of {} or working outer \
                 fragmentation{}",
                required,
                self.max_ok_df
                    .map_or_else(|| "none".to_owned(), |m| m.to_string()),
                match self.frag_ok {
                    Some(true) => "works but is disallowed by configuration",
                    Some(false) => "fails",
                    None => "untested",
                },
                outer_datagram_len(required, self.family),
                if self.cfg.allow_outer_fragmentation {
                    ""
                } else {
                    " (allow_outer_fragmentation is false)"
                }
            ),
        };
        self.report = Some(self.build_report(verdict, &msg));
    }

    fn build_report(&self, verdict: PathVerdict, msg: &str) -> PathReport {
        let required = self.required();
        PathReport {
            node: self.node.clone(),
            family: self.family,
            required_inner: required,
            required_outer: outer_datagram_len(required, self.family),
            max_unfragmented_inner: self.max_ok_df,
            fragmented_ok: self.frag_ok,
            verdict,
            message: msg.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulates a path: `mtu` for the outer datagram, `frags` whether fragments pass.
    fn run(mtu: usize, frags: bool, cfg: PathConfig) -> PathReport {
        let family = OuterFamily::V4;
        let mut p = PathProbe::new("farm-a", cfg, family, 100);
        let mut now = Duration::ZERO;
        for _ in 0..500 {
            if let Some(s) = p.poll(now) {
                let outer = outer_datagram_len(s.inner_len, family);
                let passes = outer <= mtu || (s.df == DfMode::Clear && frags);
                if passes {
                    assert!(p.on_reply(s.id, s.inner_len, s.inner_len));
                }
            }
            if let Some(r) = p.report() {
                return r.clone();
            }
            now += Duration::from_millis(400);
        }
        panic!("probe did not finish");
    }

    #[test]
    fn overhead_table() {
        assert_eq!(outer_datagram_len(1500, OuterFamily::V4), 1560);
        assert_eq!(outer_datagram_len(1500, OuterFamily::V6), 1580);
        assert_eq!(max_inner_for(1500, OuterFamily::V4), 1440);
        assert_eq!(max_inner_for(9001, OuterFamily::V6), 8921);
    }

    #[test]
    fn jumbo_path_is_unfragmented() {
        let r = run(9001, true, PathConfig::default());
        assert_eq!(r.verdict, PathVerdict::Unfragmented);
        assert_eq!(r.max_unfragmented_inner, Some(1500));
        assert_eq!(r.verdict.df_mode(), DfMode::Set);
    }

    #[test]
    fn standard_path_needs_fragmentation_and_finds_the_exact_limit() {
        let r = run(1500, true, PathConfig::default());
        assert_eq!(r.verdict, PathVerdict::Fragmented);
        assert_eq!(r.max_unfragmented_inner, Some(1440));
        assert_eq!(r.fragmented_ok, Some(true));
        assert_eq!(r.verdict.df_mode(), DfMode::Clear);
    }

    #[test]
    fn insufficient_path_is_reported_clearly() {
        let r = run(1400, false, PathConfig::default());
        assert_eq!(r.verdict, PathVerdict::Insufficient);
        assert_eq!(r.max_unfragmented_inner, Some(1340));
        assert!(
            r.message.contains("CANNOT carry 1500-byte inner packets"),
            "{}",
            r.message
        );
        assert!(r.message.contains("1560"), "{}", r.message);
        // Fragmentation works but is not allowed.
        let cfg = PathConfig {
            allow_outer_fragmentation: false,
            ..PathConfig::default()
        };
        let r = run(1500, true, cfg);
        assert_eq!(r.verdict, PathVerdict::Insufficient);
        assert!(r.message.contains("disallowed"), "{}", r.message);
    }

    #[test]
    fn nothing_passes() {
        let r = run(100, false, PathConfig::default());
        assert_eq!(r.verdict, PathVerdict::Insufficient);
        assert_eq!(r.max_unfragmented_inner, None);
    }

    #[test]
    fn stale_or_short_replies_do_not_count() {
        let mut p = PathProbe::new("n", PathConfig::default(), OuterFamily::V6, 7);
        let s = p.poll(Duration::ZERO).expect("probe");
        assert!(!p.on_reply(s.id.wrapping_add(1), s.inner_len, s.inner_len));
        // Truncated on the way back: fails this size.
        assert!(p.on_reply(s.id, s.inner_len, s.inner_len - 1));
        assert_eq!(p.verdict(), None);
        let s2 = p.poll(Duration::ZERO).expect("probe");
        assert_eq!(s2.df, DfMode::Clear);
        p.on_send_too_large(s2.id);
        assert_eq!(p.verdict(), Some(PathVerdict::Insufficient));
    }

    #[test]
    fn assumed_verdict_skips_probing() {
        let cfg = PathConfig {
            assume: Some(PathVerdict::Unfragmented),
            ..PathConfig::default()
        };
        let mut p = PathProbe::new("n", cfg, OuterFamily::V4, 1);
        assert!(p.is_done());
        assert_eq!(p.poll(Duration::ZERO), None);
        assert_eq!(p.verdict(), Some(PathVerdict::Unfragmented));
    }
}
