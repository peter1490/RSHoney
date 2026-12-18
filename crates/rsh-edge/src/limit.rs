//! Rate caps: token buckets, a bounded per-source table, and the reply backstop.
//!
//! All arithmetic is integer, saturating, and driven by a caller-supplied monotonic time, so
//! behaviour is deterministic in tests and a flood cannot overflow anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// A token bucket: `rate` tokens per second, at most `burst` stored.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    rate: u64,
    burst: u64,
    /// Stored tokens × 10⁹ (sub-token precision without floats).
    nano_tokens: u128,
    last: Duration,
}

impl TokenBucket {
    /// A full bucket at time `now`. A `rate` of 0 means "no tokens ever" (everything is
    /// refused once the burst is spent).
    pub fn new(rate: u64, burst: u64, now: Duration) -> Self {
        Self {
            rate,
            burst,
            nano_tokens: u128::from(burst) * NANOS_PER_SEC,
            last: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let elapsed = now.saturating_sub(self.last).as_nanos();
        self.last = self.last.max(now);
        let add = elapsed.saturating_mul(u128::from(self.rate));
        let cap = u128::from(self.burst) * NANOS_PER_SEC;
        self.nano_tokens = self.nano_tokens.saturating_add(add).min(cap);
    }

    /// Takes `n` tokens if available.
    pub fn try_take(&mut self, now: Duration, n: u64) -> bool {
        self.refill(now);
        let need = u128::from(n) * NANOS_PER_SEC;
        if self.nano_tokens >= need {
            self.nano_tokens -= need;
            true
        } else {
            false
        }
    }

    /// Whole tokens currently available.
    pub fn available(&mut self, now: Duration) -> u64 {
        self.refill(now);
        u64::try_from(self.nano_tokens / NANOS_PER_SEC).unwrap_or(u64::MAX)
    }
}

/// What happens to a source that exceeds its cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CapAction {
    /// Drop the packets over the cap; the source continues at the capped rate.
    Drop,
    /// Drop the packet and every packet of that source for `secs` seconds.
    Block { secs: u32 },
}

/// Per-source and global capture caps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureCaps {
    /// Packets per second per source.
    pub per_source_pps: u64,
    /// Burst per source.
    pub per_source_burst: u64,
    /// IPv4 sources are grouped by this prefix length (32 = per address).
    pub ipv4_source_prefix: u8,
    /// IPv6 sources are grouped by this prefix length (64 by default: an attacker usually
    /// controls a whole /64).
    pub ipv6_source_prefix: u8,
    /// Most source entries kept; beyond this, new sources share one overflow bucket.
    pub source_table_size: usize,
    /// Entries idle for this long are evicted.
    pub source_idle_secs: u32,
    /// Packets per second, all sources together.
    pub global_pps: u64,
    /// Global burst.
    pub global_burst: u64,
    /// What happens at a per-source cap.
    pub on_source_cap: CapAction,
}

impl Default for CaptureCaps {
    fn default() -> Self {
        Self {
            per_source_pps: 2_000,
            per_source_burst: 4_000,
            ipv4_source_prefix: 32,
            ipv6_source_prefix: 64,
            source_table_size: 65_536,
            source_idle_secs: 120,
            global_pps: 50_000,
            global_burst: 100_000,
            on_source_cap: CapAction::Drop,
        }
    }
}

/// Global caps on what the sensor sends out (replies built by the farm): a backstop against
/// the sensor being used for reflection or amplification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReplyCaps {
    pub pps: u64,
    pub burst: u64,
    pub bytes_per_sec: u64,
    pub byte_burst: u64,
}

impl Default for ReplyCaps {
    fn default() -> Self {
        Self {
            pps: 20_000,
            burst: 40_000,
            bytes_per_sec: 25_000_000,
            byte_burst: 50_000_000,
        }
    }
}

/// Outcome of a capture-side admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// The source exceeded its cap. `first` is true the first time in a reporting window.
    SourceCap {
        first: bool,
    },
    /// The source is blocked after exceeding its cap.
    SourceBlocked,
    /// The global cap is reached. `first` as above.
    GlobalCap {
        first: bool,
    },
}

/// A source key: the source address truncated to the configured prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4(u32),
    V6(u128),
    /// Shared by all sources that arrive while the table is full.
    Overflow,
}

impl SourceKey {
    /// Key of `ip` under the prefix lengths of `caps`.
    pub fn of(ip: IpAddr, caps: &CaptureCaps) -> Self {
        match ip {
            IpAddr::V4(a) => {
                let len = u32::from(caps.ipv4_source_prefix.min(32));
                let v = u32::from(a);
                let masked = if len == 0 {
                    0
                } else {
                    v & (u32::MAX << (32 - len))
                };
                SourceKey::V4(masked)
            }
            IpAddr::V6(a) => {
                let len = u32::from(caps.ipv6_source_prefix.min(128));
                let v = u128::from(a);
                let masked = if len == 0 {
                    0
                } else {
                    v & (u128::MAX << (128 - len))
                };
                SourceKey::V6(masked)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct SourceEntry {
    bucket: TokenBucket,
    blocked_until: Option<Duration>,
    last_seen: Duration,
    last_report: Option<Duration>,
}

/// How often a cap event may be reported for the same scope.
pub const CAP_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Capture-side limiter: global bucket plus a bounded per-source table.
#[derive(Clone, Debug)]
pub struct CaptureLimiter {
    caps: CaptureCaps,
    global: TokenBucket,
    global_last_report: Option<Duration>,
    sources: HashMap<SourceKey, SourceEntry>,
}

impl CaptureLimiter {
    /// A limiter with full buckets at `now`.
    pub fn new(caps: CaptureCaps, now: Duration) -> Self {
        Self {
            global: TokenBucket::new(caps.global_pps, caps.global_burst, now),
            global_last_report: None,
            sources: HashMap::new(),
            caps,
        }
    }

    /// The caps in force.
    pub fn caps(&self) -> &CaptureCaps {
        &self.caps
    }

    /// Number of tracked sources (bounded by `source_table_size` + 1).
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Admission of one packet from `src` at `now`.
    pub fn admit(&mut self, src: IpAddr, now: Duration) -> Admission {
        let mut key = SourceKey::of(src, &self.caps);
        if !self.sources.contains_key(&key) && self.sources.len() >= self.caps.source_table_size {
            key = SourceKey::Overflow;
        }
        let caps = &self.caps;
        let entry = self.sources.entry(key).or_insert_with(|| SourceEntry {
            bucket: TokenBucket::new(caps.per_source_pps, caps.per_source_burst, now),
            blocked_until: None,
            last_seen: now,
            last_report: None,
        });
        entry.last_seen = now;
        if let Some(until) = entry.blocked_until {
            if now < until {
                return Admission::SourceBlocked;
            }
            entry.blocked_until = None;
        }
        if !entry.bucket.try_take(now, 1) {
            if let CapAction::Block { secs } = caps.on_source_cap {
                entry.blocked_until =
                    Some(now.saturating_add(Duration::from_secs(u64::from(secs))));
            }
            let first = entry
                .last_report
                .is_none_or(|t| now.saturating_sub(t) >= CAP_REPORT_INTERVAL);
            if first {
                entry.last_report = Some(now);
            }
            return Admission::SourceCap { first };
        }
        if !self.global.try_take(now, 1) {
            let first = self
                .global_last_report
                .is_none_or(|t| now.saturating_sub(t) >= CAP_REPORT_INTERVAL);
            if first {
                self.global_last_report = Some(now);
            }
            return Admission::GlobalCap { first };
        }
        Admission::Admit
    }

    /// Evicts entries idle longer than `source_idle_secs`. Call periodically.
    pub fn sweep(&mut self, now: Duration) {
        let idle = Duration::from_secs(u64::from(self.caps.source_idle_secs));
        self.sources.retain(|_, e| {
            now.saturating_sub(e.last_seen) < idle || e.blocked_until.is_some_and(|u| now < u)
        });
    }
}

/// Reply-side limiter: packets and bytes.
#[derive(Clone, Debug)]
pub struct ReplyLimiter {
    packets: TokenBucket,
    bytes: TokenBucket,
    last_report: Option<Duration>,
}

impl ReplyLimiter {
    /// Full buckets at `now`.
    pub fn new(caps: &ReplyCaps, now: Duration) -> Self {
        Self {
            packets: TokenBucket::new(caps.pps, caps.burst, now),
            bytes: TokenBucket::new(caps.bytes_per_sec, caps.byte_burst, now),
            last_report: None,
        }
    }

    /// Admits a reply of `len` bytes. `Err(first)` when capped.
    pub fn admit(&mut self, len: usize, now: Duration) -> Result<(), bool> {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        if self.packets.available(now) >= 1 && self.bytes.available(now) >= len {
            // Both checked first so that a refused reply consumes nothing.
            let _ = self.packets.try_take(now, 1);
            let _ = self.bytes.try_take(now, len);
            return Ok(());
        }
        let first = self
            .last_report
            .is_none_or(|t| now.saturating_sub(t) >= CAP_REPORT_INTERVAL);
        if first {
            self.last_report = Some(now);
        }
        Err(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn bucket_refills_and_caps() {
        let mut b = TokenBucket::new(10, 5, s(0));
        for _ in 0..5 {
            assert!(b.try_take(s(0), 1));
        }
        assert!(!b.try_take(s(0), 1));
        assert!(b.try_take(Duration::from_millis(100), 1));
        assert!(!b.try_take(Duration::from_millis(100), 1));
        assert_eq!(b.available(s(100)), 5);
        // Time going backwards never adds tokens nor panics.
        assert!(b.try_take(s(1), 5));
        assert!(!b.try_take(s(0), 1));
        // Huge elapsed times saturate.
        let mut b = TokenBucket::new(u64::MAX, u64::MAX, s(0));
        assert!(b.try_take(Duration::MAX, u64::MAX));
    }

    #[test]
    fn per_source_and_global_caps() {
        let caps = CaptureCaps {
            per_source_pps: 1,
            per_source_burst: 2,
            global_pps: 1,
            global_burst: 3,
            ..CaptureCaps::default()
        };
        let mut l = CaptureLimiter::new(caps, s(0));
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        assert_eq!(l.admit(a, s(0)), Admission::Admit);
        assert_eq!(l.admit(a, s(0)), Admission::Admit);
        assert_eq!(l.admit(a, s(0)), Admission::SourceCap { first: true });
        assert_eq!(l.admit(a, s(0)), Admission::SourceCap { first: false });
        assert_eq!(l.admit(b, s(0)), Admission::Admit);
        assert_eq!(l.admit(b, s(0)), Admission::GlobalCap { first: true });
    }

    #[test]
    fn block_action_blocks_for_the_configured_time() {
        let caps = CaptureCaps {
            per_source_pps: 1,
            per_source_burst: 1,
            on_source_cap: CapAction::Block { secs: 5 },
            ..CaptureCaps::default()
        };
        let mut l = CaptureLimiter::new(caps, s(0));
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(l.admit(a, s(0)), Admission::Admit);
        assert!(matches!(l.admit(a, s(0)), Admission::SourceCap { .. }));
        assert_eq!(l.admit(a, s(3)), Admission::SourceBlocked);
        assert_eq!(l.admit(a, s(6)), Admission::Admit);
    }

    #[test]
    fn table_is_bounded_and_ipv6_grouped_by_prefix() {
        let caps = CaptureCaps {
            source_table_size: 4,
            ..CaptureCaps::default()
        };
        let mut l = CaptureLimiter::new(caps, s(0));
        for i in 0..1000u32 {
            let _ = l.admit(IpAddr::V4(Ipv4Addr::from(0xcb00_7100 + i)), s(0));
        }
        assert_eq!(l.tracked_sources(), 5); // 4 + overflow
        l.sweep(s(1000));
        assert_eq!(l.tracked_sources(), 0);
        let caps = CaptureCaps::default();
        let a: IpAddr = "2001:db8:1:2::1".parse().expect("ip");
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().expect("ip");
        assert_eq!(SourceKey::of(a, &caps), SourceKey::of(b, &caps));
    }

    #[test]
    fn reply_cap_counts_packets_and_bytes() {
        let caps = ReplyCaps {
            pps: 100,
            burst: 100,
            bytes_per_sec: 1000,
            byte_burst: 1500,
        };
        let mut r = ReplyLimiter::new(&caps, s(0));
        assert!(r.admit(1500, s(0)).is_ok());
        assert_eq!(r.admit(1, s(0)), Err(true));
        assert_eq!(r.admit(1, s(0)), Err(false));
        assert!(r.admit(900, s(1)).is_ok());
    }
}
