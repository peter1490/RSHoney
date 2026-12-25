//! Value generators driven by the persona: randomness pool, IP identifiers, initial sequence
//! numbers, timestamp clocks and rate limiters.

use std::hash::Hasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use siphasher::sip::SipHasher24;

use crate::persona::{IpIdMode, IsnSpec, RateLimit, RateScope, TimestampClock, TsOffset};

/// Buffered randomness drawn from [`Env`], so that per-packet values do not each cost a call
/// into the operating system's generator.
pub(crate) struct Rng {
    env: Arc<dyn Env>,
    buf: [u8; 256],
    pos: usize,
}

impl Rng {
    pub(crate) fn new(env: Arc<dyn Env>) -> Self {
        Rng {
            env,
            buf: [0; 256],
            pos: 256,
        }
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            if self.pos >= self.buf.len() {
                self.env.fill_random(&mut self.buf);
                self.pos = 0;
            }
            *b = self.buf[self.pos];
            self.pos += 1;
        }
    }

    pub(crate) fn u16(&mut self) -> u16 {
        let mut b = [0; 2];
        self.fill(&mut b);
        u16::from_le_bytes(b)
    }

    pub(crate) fn u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill(&mut b);
        u32::from_le_bytes(b)
    }

    pub(crate) fn u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }

    /// Uniform-ish value in `0..n` (`n` > 0); bias is below 2^-32.
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        let r = u128::from(self.u64());
        u64::try_from((r * u128::from(n)) >> 64).unwrap_or(0)
    }

    pub(crate) fn key(&mut self) -> (u64, u64) {
        (self.u64(), self.u64())
    }
}

/// Keyed hash of an address pair (and optional ports).
pub(crate) fn keyed_hash(key: (u64, u64), parts: &[&[u8]]) -> u64 {
    let mut h = SipHasher24::new_with_keys(key.0, key.1);
    for p in parts {
        h.write(p);
    }
    h.finish()
}

pub(crate) fn ip_bytes(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}

/// `ticks = elapsed * hz`, wrapped to 32 bits.
pub(crate) fn ticks(elapsed: Duration, hz: u32) -> u32 {
    let t = elapsed.as_nanos().wrapping_mul(u128::from(hz)) / 1_000_000_000;
    // Truncation to 32 bits is the wrap-around of the on-the-wire counter.
    (t & 0xffff_ffff) as u32
}

fn bucket(key: (u64, u64), parts: &[&[u8]], len: usize) -> usize {
    let len = u64::try_from(len).unwrap_or(1).max(1);
    usize::try_from(keyed_hash(key, parts) % len).unwrap_or(0)
}

/// State of one IP ID generator.
pub(crate) enum IpIdGen {
    Zero,
    Constant(u16),
    Counter {
        next: u16,
        step: u16,
        swap: bool,
    },
    PerDestination {
        step: u16,
        buckets: Vec<u16>,
        key: (u64, u64),
    },
    Random,
    RandomIncrement {
        cur: u16,
        max: u16,
    },
    Echo,
    PerDestinationTicks {
        hz: u32,
        /// Counter and the time it was last used.
        buckets: Vec<(u16, Option<Duration>)>,
        key: (u64, u64),
    },
    PerFlow {
        step: u16,
        buckets: Vec<u16>,
        key: (u64, u64),
    },
}

impl IpIdGen {
    pub(crate) fn new(mode: &IpIdMode, rng: &mut Rng) -> Self {
        match mode {
            IpIdMode::Zero => IpIdGen::Zero,
            IpIdMode::Constant { value } => IpIdGen::Constant(*value),
            IpIdMode::Incremental { step, start } => IpIdGen::Counter {
                next: start.unwrap_or_else(|| rng.u16()),
                step: *step,
                swap: false,
            },
            IpIdMode::IncrementalHostOrder { step, start } => IpIdGen::Counter {
                next: start.unwrap_or_else(|| rng.u16()),
                step: *step,
                swap: true,
            },
            IpIdMode::PerDestination { step, buckets } => {
                let n = usize::from(*buckets).clamp(1, 16_384);
                let buckets = (0..n).map(|_| rng.u16()).collect();
                IpIdGen::PerDestination {
                    step: *step,
                    buckets,
                    key: rng.key(),
                }
            }
            IpIdMode::Random => IpIdGen::Random,
            IpIdMode::RandomIncrement { max } => IpIdGen::RandomIncrement {
                cur: rng.u16(),
                max: (*max).max(1),
            },
            IpIdMode::Echo => IpIdGen::Echo,
            IpIdMode::PerDestinationTicks { hz, buckets } => {
                let n = usize::from(*buckets).clamp(1, 16_384);
                IpIdGen::PerDestinationTicks {
                    hz: *hz,
                    buckets: (0..n).map(|_| (rng.u16(), None)).collect(),
                    key: rng.key(),
                }
            }
            IpIdMode::PerFlow { step, buckets } => {
                let n = usize::from(*buckets).clamp(1, 16_384);
                IpIdGen::PerFlow {
                    step: *step,
                    buckets: (0..n).map(|_| rng.u16()).collect(),
                    key: rng.key(),
                }
            }
        }
    }

    /// Next identifier for a packet to `dst` sent at `now`, answering a packet whose IP ID
    /// was `request`; `ports` are the first four bytes of a TCP or UDP header (else empty).
    pub(crate) fn next(
        &mut self,
        rng: &mut Rng,
        now: Duration,
        dst: IpAddr,
        ports: &[u8],
        request: Option<u16>,
    ) -> u16 {
        match self {
            IpIdGen::Zero => 0,
            IpIdGen::Constant(v) => *v,
            IpIdGen::Counter { next, step, swap } => {
                let v = *next;
                *next = next.wrapping_add(*step);
                if *swap { v.swap_bytes() } else { v }
            }
            IpIdGen::PerDestination { step, buckets, key } => {
                let len = u64::try_from(buckets.len()).unwrap_or(1).max(1);
                let h = keyed_hash(*key, &[&ip_bytes(dst)]) % len;
                let idx = usize::try_from(h).unwrap_or(0);
                match buckets.get_mut(idx) {
                    Some(slot) => {
                        let v = *slot;
                        *slot = slot.wrapping_add(*step);
                        v
                    }
                    None => 0,
                }
            }
            IpIdGen::Random => rng.u16(),
            IpIdGen::RandomIncrement { cur, max } => {
                let inc = u16::try_from(rng.below(u64::from(*max))).unwrap_or(0);
                *cur = cur.wrapping_add(inc).wrapping_add(1);
                *cur
            }
            IpIdGen::Echo => request.unwrap_or(0),
            IpIdGen::PerDestinationTicks { hz, buckets, key } => {
                let i = bucket(*key, &[&ip_bytes(dst)], buckets.len());
                let Some((counter, used)) = buckets.get_mut(i) else {
                    return 0;
                };
                // Bounded: a counter left alone for long may move anywhere.
                let idle = used.map_or(u32::MAX, |t| ticks(now.saturating_sub(t), *hz));
                let jump = rng.below(u64::from(idle.min(u32::from(u16::MAX))));
                *used = Some(now);
                let v = counter.wrapping_add(u16::try_from(jump).unwrap_or(0));
                *counter = v.wrapping_add(1);
                v
            }
            IpIdGen::PerFlow { step, buckets, key } => {
                let i = bucket(*key, &[&ip_bytes(dst), ports], buckets.len());
                let Some(slot) = buckets.get_mut(i) else {
                    return 0;
                };
                let v = *slot;
                *slot = slot.wrapping_add(*step);
                v
            }
        }
    }
}

/// Initial sequence number generator of one host.
pub(crate) struct IsnGen {
    spec: IsnSpec,
    key: (u64, u64),
    counter: u32,
}

impl IsnGen {
    pub(crate) fn new(spec: &IsnSpec, rng: &mut Rng) -> Self {
        IsnGen {
            spec: spec.clone(),
            key: rng.key(),
            counter: rng.u32(),
        }
    }

    /// The spec this generator follows.
    pub(crate) fn spec(&self) -> &IsnSpec {
        &self.spec
    }

    pub(crate) fn next(
        &mut self,
        rng: &mut Rng,
        now: Duration,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> u32 {
        match &self.spec {
            IsnSpec::Random => rng.u32(),
            IsnSpec::HashedClock { clock_hz } => {
                let h = keyed_hash(
                    self.key,
                    &[
                        &ip_bytes(local.ip()),
                        &local.port().to_be_bytes(),
                        &ip_bytes(remote.ip()),
                        &remote.port().to_be_bytes(),
                    ],
                );
                let h32 = (h & 0xffff_ffff) as u32;
                h32.wrapping_add(ticks(now, *clock_hz))
            }
            IsnSpec::Counter { step, clock_hz } => {
                self.counter = self.counter.wrapping_add(*step);
                self.counter.wrapping_add(ticks(now, *clock_hz))
            }
            IsnSpec::RandomIncrement {
                min,
                max,
                multiple_of,
            } => {
                let span = u64::from(max.saturating_sub(*min)).saturating_add(1);
                let r = u32::try_from(rng.below(span)).unwrap_or(0);
                let mut inc = min.saturating_add(r);
                let m = (*multiple_of).max(1);
                inc -= inc % m;
                self.counter = self.counter.wrapping_add(inc);
                self.counter
            }
            IsnSpec::Constant { value } => *value,
        }
    }
}

/// Timestamp-option clock of one host.
#[derive(Clone)]
pub(crate) struct TsClock {
    hz: u32,
    mode: TsOffset,
    host_offset: u32,
    key: (u64, u64),
    uptime_at_origin: Duration,
}

impl TsClock {
    pub(crate) fn new(spec: &TimestampClock, uptime_at_origin: Duration, rng: &mut Rng) -> Self {
        TsClock {
            hz: spec.hz,
            mode: spec.offset,
            host_offset: rng.u32(),
            key: rng.key(),
            uptime_at_origin,
        }
    }

    /// Offset to use for a new connection (or a stateless reply) between `local` and `remote`.
    pub(crate) fn offset(&self, rng: &mut Rng, local: IpAddr, remote: IpAddr) -> u32 {
        match self.mode {
            TsOffset::Uptime => 0,
            TsOffset::RandomPerHost => self.host_offset,
            TsOffset::RandomPerPeer => {
                let h = keyed_hash(self.key, &[&ip_bytes(local), &ip_bytes(remote)]);
                (h & 0xffff_ffff) as u32
            }
            TsOffset::RandomPerConnection => rng.u32(),
        }
    }

    /// True when this clock was built from `spec` (state can be kept across a persona change).
    pub(crate) fn same_spec(&self, spec: &TimestampClock) -> bool {
        self.hz == spec.hz && self.mode == spec.offset
    }

    /// TSval at `now` with `offset`.
    pub(crate) fn value(&self, now: Duration, offset: u32) -> u32 {
        if self.hz == 0 {
            return 0;
        }
        ticks(self.uptime_at_origin.saturating_add(now), self.hz).wrapping_add(offset)
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    milli_tokens: u64,
    last: Option<Duration>,
}

/// Token-bucket limiter, global or per destination (hashed, bounded).
pub(crate) struct RateLimiter {
    spec: RateLimit,
    buckets: Vec<Bucket>,
    key: (u64, u64),
}

impl RateLimiter {
    pub(crate) fn new(spec: RateLimit, table_size: usize, rng: &mut Rng) -> Self {
        let n = match spec.scope {
            RateScope::Global => 1,
            RateScope::PerDestination => table_size.clamp(1, 1 << 16),
        };
        let full = u64::from(spec.burst).saturating_mul(1000);
        RateLimiter {
            spec,
            buckets: vec![
                Bucket {
                    milli_tokens: full,
                    last: None,
                };
                n
            ],
            key: rng.key(),
        }
    }

    /// The spec this limiter follows.
    pub(crate) fn spec(&self) -> RateLimit {
        self.spec
    }

    /// Takes a token for `dst` if one is available.
    pub(crate) fn allow(&mut self, now: Duration, dst: IpAddr) -> bool {
        let len = u64::try_from(self.buckets.len()).unwrap_or(1).max(1);
        let idx = if len == 1 {
            0
        } else {
            usize::try_from(keyed_hash(self.key, &[&ip_bytes(dst)]) % len).unwrap_or(0)
        };
        let cap = u64::from(self.spec.burst).saturating_mul(1000);
        let rate = u64::from(self.spec.per_second);
        let Some(b) = self.buckets.get_mut(idx) else {
            return false;
        };
        if let Some(last) = b.last {
            let ms = u64::try_from(now.saturating_sub(last).as_millis()).unwrap_or(u64::MAX);
            b.milli_tokens = b
                .milli_tokens
                .saturating_add(ms.saturating_mul(rate))
                .min(cap);
        }
        b.last = Some(now);
        if b.milli_tokens >= 1000 {
            b.milli_tokens -= 1000;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use std::net::Ipv4Addr;

    fn rng() -> Rng {
        Rng::new(Arc::new(TestEnv::default()))
    }

    #[test]
    fn counters_and_modes() {
        let mut r = rng();
        let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut g = IpIdGen::new(
            &IpIdMode::Incremental {
                step: 1,
                start: Some(10),
            },
            &mut r,
        );
        assert_eq!(g.next(&mut r, Duration::ZERO, dst, &[], None), 10);
        assert_eq!(g.next(&mut r, Duration::ZERO, dst, &[], None), 11);
        let mut g = IpIdGen::new(
            &IpIdMode::IncrementalHostOrder {
                step: 1,
                start: Some(1),
            },
            &mut r,
        );
        assert_eq!(g.next(&mut r, Duration::ZERO, dst, &[], None), 0x0100);
        assert_eq!(g.next(&mut r, Duration::ZERO, dst, &[], None), 0x0200);
        let mut g = IpIdGen::new(&IpIdMode::Echo, &mut r);
        assert_eq!(g.next(&mut r, Duration::ZERO, dst, &[], Some(77)), 77);
        let mut g = IpIdGen::new(
            &IpIdMode::PerDestination {
                step: 1,
                buckets: 64,
            },
            &mut r,
        );
        let a = g.next(&mut r, Duration::ZERO, dst, &[], None);
        assert_eq!(
            g.next(&mut r, Duration::ZERO, dst, &[], None),
            a.wrapping_add(1)
        );
    }

    #[test]
    fn isn_patterns() {
        let mut r = rng();
        let l: SocketAddr = "192.0.2.1:80".parse().expect("addr");
        let p: SocketAddr = "198.51.100.1:4000".parse().expect("addr");
        let mut g = IsnGen::new(
            &IsnSpec::Counter {
                step: 64000,
                clock_hz: 0,
            },
            &mut r,
        );
        let a = g.next(&mut r, Duration::ZERO, l, p);
        let b = g.next(&mut r, Duration::ZERO, l, p);
        assert_eq!(b.wrapping_sub(a), 64000);
        let mut g = IsnGen::new(&IsnSpec::HashedClock { clock_hz: 250_000 }, &mut r);
        let a = g.next(&mut r, Duration::ZERO, l, p);
        let b = g.next(&mut r, Duration::from_millis(100), l, p);
        assert_eq!(b.wrapping_sub(a), 25_000);
    }

    #[test]
    fn ts_clock_follows_uptime() {
        let mut r = rng();
        let c = TsClock::new(
            &TimestampClock {
                hz: 1000,
                offset: TsOffset::Uptime,
            },
            Duration::from_secs(3600),
            &mut r,
        );
        assert_eq!(c.value(Duration::from_millis(250), 0), 3_600_250);
    }

    #[test]
    fn rate_limiter_refills() {
        let mut r = rng();
        let mut l = RateLimiter::new(
            RateLimit {
                burst: 2,
                per_second: 1,
                scope: RateScope::Global,
            },
            16,
            &mut r,
        );
        let d = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(l.allow(Duration::ZERO, d));
        assert!(l.allow(Duration::ZERO, d));
        assert!(!l.allow(Duration::ZERO, d));
        assert!(!l.allow(Duration::from_millis(500), d));
        assert!(l.allow(Duration::from_millis(1000), d));
    }
}
