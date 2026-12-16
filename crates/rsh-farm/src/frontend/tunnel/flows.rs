//! The tunnel's reflection guard: which remote addresses the node may send to, through which
//! sensor, and how much before the remote has proved it is real.
//!
//! Sans-IO and bounded. An entry exists only for a remote address that sent a packet to a
//! decoy address through an authenticated sensor ([`FlowTable::inbound`]). Every packet the
//! userspace stack wants to send is checked by [`FlowTable::egress`]:
//!
//! * the destination must have sent to that decoy address within `idle`, and the packet goes
//!   to the sensor that carried it (never an address taken from anything else);
//! * packets a spoofed source could trigger without completing a TCP handshake — SYN-ACKs and
//!   their retransmissions, resets, ICMP, UDP — count against an amplification budget: bytes
//!   out ≤ `allowance + ratio × bytes in` for that remote address. Segments of established
//!   TCP connections are not limited when the address's stack persona draws unpredictable
//!   initial sequence numbers (the remote acknowledged a number a spoofer does not see).
//! * When the persona's initial sequence numbers are predictable ([`predictable_isn`]: a
//!   counter, a constant, a small random increment), someone who sampled one from a
//!   connection of their own can complete a handshake blind from a spoofed address. Then an
//!   acknowledged ISN proves nothing, and every packet to that remote — established segments
//!   included — counts against the same budget for as long as the flow lives.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_netstack::persona::IsnSpec;

/// Why the initial sequence numbers of `spec` are predictable to someone who can sample
/// them from connections of their own, or `None` when they are not. `min_bits`: the next
/// number must take at least 2^`min_bits` equally likely values (given the previous one) to
/// count as unpredictable.
///
/// Decided from the persona's description of the generator, never from its name:
///
/// * `random` (uniform per connection) and `hashed_clock` (RFC 6528: a keyed hash of the
///   4-tuple, the key drawn per host and never sent) are unpredictable;
/// * `counter` and `constant` are predictable whatever their parameters (the next value is
///   the previous one plus a known step and clock);
/// * `random_increment` is predictable when its increments take fewer than 2^`min_bits`
///   values.
pub fn predictable_isn(spec: &IsnSpec, min_bits: u32) -> Option<String> {
    match spec {
        IsnSpec::Random | IsnSpec::HashedClock { .. } => None,
        IsnSpec::Counter { step, clock_hz } => Some(format!(
            "a counter advanced by {step} per connection and {clock_hz} per second"
        )),
        IsnSpec::Constant { .. } => Some("a constant".to_owned()),
        IsnSpec::RandomIncrement {
            min,
            max,
            multiple_of,
        } => {
            let span = u64::from(max.saturating_sub(*min));
            let choices = (span / u64::from((*multiple_of).max(1))).saturating_add(1);
            let needed = 1u64.checked_shl(min_bits.min(63)).unwrap_or(u64::MAX);
            (choices < needed).then(|| {
                format!("a counter advanced by one of {choices} increments per connection")
            })
        }
    }
}

/// Bounds of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowLimits {
    /// Remote addresses tracked.
    pub max_sources: usize,
    /// Decoy addresses tracked per remote address (the oldest is replaced).
    pub max_pairs_per_source: usize,
    /// A remote address that sent nothing for this long is forgotten; until then the node may
    /// answer it.
    pub idle: Duration,
    /// Unverified bytes out per byte in.
    pub amplification_ratio: u64,
    /// Unverified bytes out allowed before any ratio applies.
    pub allowance_bytes: u64,
    /// Least interval between two sweeps of idle entries.
    pub sweep_every: Duration,
}

/// Why an inbound packet was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowRefusal {
    /// The table is full of active remote addresses.
    TableFull,
}

/// Why an outgoing packet was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressRefusal {
    /// The destination did not send to that decoy address through a sensor recently.
    NoFlow,
    /// It would exceed the amplification budget.
    Amplification,
}

#[derive(Debug)]
struct Pair {
    local: IpAddr,
    sensor: Arc<str>,
    last_in: Duration,
}

#[derive(Debug)]
struct Source {
    bytes_in: u64,
    unverified_out: u64,
    last_in: Duration,
    pairs: Vec<Pair>,
}

/// Sizes, for metrics and memory-bound tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowStats {
    /// Remote addresses tracked.
    pub sources: usize,
    /// (remote, decoy address) pairs tracked.
    pub pairs: usize,
}

/// The table.
#[derive(Debug)]
pub struct FlowTable {
    limits: FlowLimits,
    sources: HashMap<IpAddr, Source>,
    last_sweep: Option<Duration>,
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

impl FlowTable {
    /// An empty table.
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            limits,
            sources: HashMap::new(),
            last_sweep: None,
        }
    }

    /// The bounds.
    pub fn limits(&self) -> &FlowLimits {
        &self.limits
    }

    /// Sizes.
    pub fn stats(&self) -> FlowStats {
        FlowStats {
            sources: self.sources.len(),
            pairs: self.sources.values().map(|s| s.pairs.len()).sum(),
        }
    }

    /// Notes a packet of `len` bytes from `remote` to decoy address `local`, carried by
    /// `sensor`.
    pub fn inbound(
        &mut self,
        now: Duration,
        remote: IpAddr,
        local: IpAddr,
        sensor: &Arc<str>,
        len: usize,
    ) -> Result<(), FlowRefusal> {
        if !self.sources.contains_key(&remote) && self.sources.len() >= self.limits.max_sources {
            self.sweep(now);
            if self.sources.len() >= self.limits.max_sources {
                return Err(FlowRefusal::TableFull);
            }
        }
        let max_pairs = self.limits.max_pairs_per_source.max(1);
        let src = self.sources.entry(remote).or_insert_with(|| Source {
            bytes_in: 0,
            unverified_out: 0,
            last_in: now,
            pairs: Vec::new(),
        });
        src.bytes_in = src.bytes_in.saturating_add(len_u64(len));
        src.last_in = now;
        if let Some(p) = src.pairs.iter_mut().find(|p| p.local == local) {
            p.last_in = now;
            if *p.sensor != **sensor {
                p.sensor = sensor.clone();
            }
            return Ok(());
        }
        if src.pairs.len() >= max_pairs {
            // Replace the pair silent for the longest time.
            if let Some(i) = src
                .pairs
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_in)
                .map(|(i, _)| i)
            {
                src.pairs.swap_remove(i);
            }
        }
        src.pairs.push(Pair {
            local,
            sensor: sensor.clone(),
            last_in: now,
        });
        Ok(())
    }

    /// Checks a packet of `len` bytes from decoy address `local` to `remote`; `unverified`
    /// when a spoofed source could have triggered it, or when `local`'s initial sequence
    /// numbers are predictable (see the module documentation). Returns the sensor to send it
    /// through.
    pub fn egress(
        &mut self,
        now: Duration,
        remote: IpAddr,
        local: IpAddr,
        len: usize,
        unverified: bool,
    ) -> Result<Arc<str>, EgressRefusal> {
        let idle = self.limits.idle;
        let Some(src) = self.sources.get_mut(&remote) else {
            return Err(EgressRefusal::NoFlow);
        };
        let Some(pair) = src.pairs.iter().find(|p| p.local == local) else {
            return Err(EgressRefusal::NoFlow);
        };
        if now.saturating_sub(pair.last_in) > idle {
            return Err(EgressRefusal::NoFlow);
        }
        let sensor = pair.sensor.clone();
        if unverified {
            let budget = self
                .limits
                .allowance_bytes
                .saturating_add(self.limits.amplification_ratio.saturating_mul(src.bytes_in));
            let after = src.unverified_out.saturating_add(len_u64(len));
            if after > budget {
                return Err(EgressRefusal::Amplification);
            }
            src.unverified_out = after;
        }
        Ok(sensor)
    }

    /// Forgets every pair carried by `sensor` (revoked or removed): the node stops answering
    /// through it at once. Returns the number of pairs removed.
    pub fn forget_sensor(&mut self, sensor: &str) -> usize {
        let mut removed = 0usize;
        self.sources.retain(|_, s| {
            let before = s.pairs.len();
            s.pairs.retain(|p| &*p.sensor != sensor);
            removed = removed.saturating_add(before.saturating_sub(s.pairs.len()));
            !s.pairs.is_empty()
        });
        removed
    }

    /// Forgets pairs towards decoy address `local` (no longer served).
    pub fn forget_local(&mut self, local: IpAddr) {
        self.sources.retain(|_, s| {
            s.pairs.retain(|p| p.local != local);
            !s.pairs.is_empty()
        });
    }

    /// Removes idle entries, at most once per `sweep_every`.
    pub fn sweep(&mut self, now: Duration) {
        if self
            .last_sweep
            .is_some_and(|t| now.saturating_sub(t) < self.limits.sweep_every)
        {
            return;
        }
        self.last_sweep = Some(now);
        let idle = self.limits.idle;
        self.sources
            .retain(|_, s| now.saturating_sub(s.last_in) <= idle);
    }
}

// -------------------------------------------------------------------------------------------
// Packet helpers
// -------------------------------------------------------------------------------------------

/// Source and destination of a raw IP packet, when its header is long enough to hold them.
pub fn ip_addrs(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 => {
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some((IpAddr::from(src), IpAddr::from(dst)))
        }
        6 => {
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some((IpAddr::from(src), IpAddr::from(dst)))
        }
        _ => None,
    }
}

/// Destination port of an IPv4 TCP segment that carries its TCP header (not a later
/// fragment).
pub fn tcp_dst_port(packet: &[u8]) -> Option<u16> {
    if packet.first()? >> 4 != 4 || *packet.get(9)? != 6 {
        return None;
    }
    let frag = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1fff;
    if frag != 0 {
        return None;
    }
    let ihl = usize::from(packet.first()? & 0x0f).checked_mul(4)?;
    let p = packet.get(ihl.checked_add(2)?..ihl.checked_add(4)?)?;
    Some(u16::from_be_bytes([*p.first()?, *p.get(1)?]))
}

/// IP protocol number and, for TCP, the flags byte, of an IPv4 packet.
fn ipv4_proto_flags(packet: &[u8]) -> Option<(u8, Option<u8>)> {
    let ihl = usize::from(packet.first()? & 0x0f).checked_mul(4)?;
    let proto = *packet.get(9)?;
    let flags = if proto == 6 {
        packet.get(ihl.checked_add(13)?).copied()
    } else {
        None
    };
    Some((proto, flags))
}

/// Whether a packet the stack sends could have been triggered by a spoofed source: anything
/// but a TCP segment without SYN or RST (the segments of established connections).
pub fn unverified(packet: &[u8]) -> bool {
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    if packet.first().map(|b| b >> 4) != Some(4) {
        return true;
    }
    match ipv4_proto_flags(packet) {
        Some((6, Some(flags))) => flags & (SYN | RST) != 0,
        _ => true,
    }
}

/// Whether `ip` can never be the source of a packet the node answers: unspecified, loopback,
/// multicast, broadcast, link-local.
pub fn martian_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_link_local()
                || a.octets().first() == Some(&0)
        }
        IpAddr::V6(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (a.segments().first().copied().unwrap_or(0) & 0xffc0) == 0xfe80
        }
    }
}

// -------------------------------------------------------------------------------------------
// Rate buckets
// -------------------------------------------------------------------------------------------

/// An integer token bucket (packets per second with a burst).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    milli: u64,
    last: Duration,
}

impl Bucket {
    /// A full bucket.
    pub fn full(burst: u64, now: Duration) -> Self {
        Self {
            milli: burst.saturating_mul(1000),
            last: now,
        }
    }

    /// Takes one token, refilling at `per_sec` up to `burst`.
    pub fn take(&mut self, now: Duration, per_sec: u64, burst: u64) -> bool {
        let elapsed_ms =
            u64::try_from(now.saturating_sub(self.last).as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            self.milli = self
                .milli
                .saturating_add(elapsed_ms.saturating_mul(per_sec))
                .min(burst.saturating_mul(1000));
            self.last = now;
        }
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> FlowLimits {
        FlowLimits {
            max_sources: 4,
            max_pairs_per_source: 2,
            idle: Duration::from_secs(10),
            amplification_ratio: 3,
            allowance_bytes: 100,
            sweep_every: Duration::from_secs(1),
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    fn decoy(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[test]
    fn only_remotes_that_sent_first_are_answered_through_their_sensor() {
        let mut t = FlowTable::new(limits());
        let s: Arc<str> = Arc::from("edge-a");
        let now = Duration::from_secs(100);
        assert_eq!(
            t.egress(now, ip(1), decoy(1), 40, false),
            Err(EgressRefusal::NoFlow)
        );
        t.inbound(now, ip(1), decoy(1), &s, 60).unwrap_or(());
        assert_eq!(
            t.egress(now, ip(1), decoy(1), 40, false).as_deref(),
            Ok("edge-a")
        );
        // Another decoy address of the same remote: not contacted, not answered.
        assert_eq!(
            t.egress(now, ip(1), decoy(2), 40, false),
            Err(EgressRefusal::NoFlow)
        );
        // Too old.
        let later = now + Duration::from_secs(11);
        assert_eq!(
            t.egress(later, ip(1), decoy(1), 40, false),
            Err(EgressRefusal::NoFlow)
        );
    }

    #[test]
    fn unverified_bytes_stay_within_the_ratio() {
        let mut t = FlowTable::new(limits());
        let s: Arc<str> = Arc::from("edge-a");
        let now = Duration::from_secs(1);
        t.inbound(now, ip(1), decoy(1), &s, 40).unwrap_or(());
        // Budget: 100 + 3 × 40 = 220.
        assert!(t.egress(now, ip(1), decoy(1), 200, true).is_ok());
        assert_eq!(
            t.egress(now, ip(1), decoy(1), 40, true),
            Err(EgressRefusal::Amplification)
        );
        // Established segments are not counted.
        assert!(t.egress(now, ip(1), decoy(1), 1500, false).is_ok());
        t.inbound(now, ip(1), decoy(1), &s, 40).unwrap_or(());
        assert!(t.egress(now, ip(1), decoy(1), 100, true).is_ok());
    }

    #[test]
    fn the_table_is_bounded_and_sweeps_idle_sources() {
        let mut t = FlowTable::new(limits());
        let s: Arc<str> = Arc::from("edge-a");
        let now = Duration::from_secs(1);
        for i in 0..4 {
            assert!(t.inbound(now, ip(i), decoy(1), &s, 1).is_ok());
        }
        assert_eq!(
            t.inbound(now, ip(9), decoy(1), &s, 1),
            Err(FlowRefusal::TableFull)
        );
        // Pairs per source are bounded too.
        for d in 0..5 {
            assert!(t.inbound(now, ip(0), decoy(d), &s, 1).is_ok());
        }
        assert_eq!(t.stats().sources, 4);
        assert!(t.stats().pairs <= 4 * 2);
        let later = now + Duration::from_secs(20);
        assert!(t.inbound(later, ip(9), decoy(1), &s, 1).is_ok());
        assert_eq!(t.stats().sources, 1);
    }

    #[test]
    fn a_revoked_sensor_loses_its_flows() {
        let mut t = FlowTable::new(limits());
        let a: Arc<str> = Arc::from("edge-a");
        let b: Arc<str> = Arc::from("edge-b");
        let now = Duration::from_secs(1);
        t.inbound(now, ip(1), decoy(1), &a, 1).unwrap_or(());
        t.inbound(now, ip(2), decoy(2), &b, 1).unwrap_or(());
        assert_eq!(t.forget_sensor("edge-a"), 1);
        assert!(t.egress(now, ip(1), decoy(1), 1, false).is_err());
        assert!(t.egress(now, ip(2), decoy(2), 1, false).is_ok());
    }

    #[test]
    fn isn_predictability_comes_from_the_generator() {
        assert_eq!(predictable_isn(&IsnSpec::Random, 24), None);
        assert_eq!(
            predictable_isn(&IsnSpec::HashedClock { clock_hz: 250_000 }, 24),
            None
        );
        for spec in [
            IsnSpec::Counter {
                step: 64_000,
                clock_hz: 0,
            },
            IsnSpec::Counter {
                step: 0x9e37_79b9,
                clock_hz: 250_000,
            },
            IsnSpec::Constant { value: 7 },
        ] {
            assert!(predictable_isn(&spec, 24).is_some(), "{spec:?}");
            assert!(predictable_isn(&spec, 0).is_some(), "{spec:?}");
        }
        // 2^16 increments: guessable; 2^32 - 1: not.
        let small = IsnSpec::RandomIncrement {
            min: 1,
            max: 65_536,
            multiple_of: 1,
        };
        assert!(predictable_isn(&small, 24).is_some_and(|r| r.contains("65536 increments")));
        assert_eq!(predictable_isn(&small, 16), None);
        let coarse = IsnSpec::RandomIncrement {
            min: 0,
            max: u32::MAX,
            multiple_of: 64_000,
        };
        assert!(predictable_isn(&coarse, 24).is_some());
        let wide = IsnSpec::RandomIncrement {
            min: 0,
            max: u32::MAX,
            multiple_of: 1,
        };
        assert_eq!(predictable_isn(&wide, 24), None);
        assert_eq!(predictable_isn(&wide, 32), None);
        // A degenerate range (min above max) is one choice.
        let flat = IsnSpec::RandomIncrement {
            min: 9,
            max: 3,
            multiple_of: 0,
        };
        assert!(predictable_isn(&flat, 1).is_some());
    }

    #[test]
    fn packet_helpers() {
        let mut p = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0];
        p.extend_from_slice(&[198, 51, 100, 1, 203, 0, 113, 7]);
        p.extend_from_slice(&[0u8; 20]);
        assert_eq!(ip_addrs(&p), Some((decoy(1), ip(7))));
        p[20 + 13] = 0x12; // SYN-ACK
        assert!(unverified(&p));
        p[20 + 13] = 0x10; // ACK
        assert!(!unverified(&p));
        p[20 + 13] = 0x14; // RST-ACK
        assert!(unverified(&p));
        p[9] = 17;
        assert!(unverified(&p));
        assert_eq!(ip_addrs(&[0x45, 0, 0]), None);
        assert_eq!(ip_addrs(&[]), None);
        assert!(unverified(&[]));
        assert!(martian_source(IpAddr::from([127, 0, 0, 1])));
        assert!(martian_source(IpAddr::from([224, 0, 0, 1])));
        assert!(!martian_source(ip(1)));
    }

    #[test]
    fn buckets_refill_and_cap() {
        let mut b = Bucket::full(2, Duration::ZERO);
        assert!(b.take(Duration::ZERO, 10, 2));
        assert!(b.take(Duration::ZERO, 10, 2));
        assert!(!b.take(Duration::ZERO, 10, 2));
        assert!(b.take(Duration::from_millis(100), 10, 2));
        assert!(!b.take(Duration::from_millis(100), 10, 2));
        assert!(b.take(Duration::from_secs(100), 10, 2));
        assert!(b.take(Duration::from_secs(100), 10, 2));
        assert!(!b.take(Duration::from_secs(100), 10, 2));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        #[test]
        fn packet_helpers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..128)) {
            let _ = ip_addrs(&bytes);
            let _ = unverified(&bytes);
            let _ = tcp_dst_port(&bytes);
            if let Some((s, d)) = ip_addrs(&bytes) {
                let _ = martian_source(s);
                let _ = martian_source(d);
            }
        }

        /// Whatever arrives in whatever order, the table stays within its bounds and never
        /// lets out a packet to a remote that did not send first, nor more unverified bytes
        /// than the budget.
        #[test]
        fn the_table_keeps_its_promises(
            ops in proptest::collection::vec(
                (proptest::prelude::any::<bool>(), 0u8..8, 0u8..4, 0usize..3000, proptest::prelude::any::<bool>(), 0u64..10_000),
                0..200,
            )
        ) {
            // Idle longer than the whole run (≤ 2000 s): no entry is swept, so each remote's
            // budget is exactly allowance + ratio × its bytes in.
            let mut t = FlowTable::new(FlowLimits { idle: Duration::from_secs(3600), ..limits() });
            let sensor: Arc<str> = Arc::from("edge-a");
            let mut now = Duration::from_secs(1);
            let mut sent_in: std::collections::HashMap<IpAddr, u64> = Default::default();
            let mut unverified_out: std::collections::HashMap<IpAddr, u64> = Default::default();
            for (inbound, r, l, len, unv, step) in ops {
                now = now.saturating_add(Duration::from_millis(step));
                let (remote, local) = (ip(r), decoy(l));
                if inbound {
                    if t.inbound(now, remote, local, &sensor, len).is_ok() {
                        *sent_in.entry(remote).or_default() += len as u64;
                    }
                } else if t.egress(now, remote, local, len, unv).is_ok() {
                    proptest::prop_assert!(sent_in.contains_key(&remote));
                    if unv {
                        *unverified_out.entry(remote).or_default() += len as u64;
                    }
                }
                let st = t.stats();
                proptest::prop_assert!(st.sources <= 4);
                proptest::prop_assert!(st.pairs <= 8);
            }
            for (remote, out) in unverified_out {
                let budget = 100 + 3 * sent_in.get(&remote).copied().unwrap_or(0);
                proptest::prop_assert!(out <= budget, "{remote}: {out} > {budget}");
            }
        }
    }
}
