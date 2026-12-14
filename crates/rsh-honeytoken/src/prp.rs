//! Keyed pseudo-random permutation over an arbitrary integer domain `[0, n)`.
//!
//! A ten-round alternating Feistel network over `[0, 2^b)` (with `b` the bit length of
//! `n - 1`) whose round function is HMAC-SHA-256 under a per-key sub-key, tweaked by the
//! carrier's domain. Cycle walking restricts it to `[0, n)`; because `n > 2^(b-1)`, the
//! expected number of walks is below two. This is the classic construction behind FF1-style
//! format-preserving encryption; it lets a token be uniformly distributed over every string
//! its format allows, so no character position is biased.

use hmac::Mac;
use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::keys::{HmacSha256, update_fields};

/// Feistel rounds (even, so the halves end where they started).
const ROUNDS: u8 = 10;
/// Upper bound on cycle-walking steps. The probability of reaching it for a legitimate
/// value is below 2^-128; for attacker values it simply means "not a token".
const MAX_WALK: usize = 128;

/// A permutation instance bound to one key, one tweak and one domain size.
pub(crate) struct Prp {
    mac: HmacSha256,
    n: BigUint,
    bits: u64,
    u: u64,
    v: u64,
}

impl Prp {
    /// `None` when the domain is too small for a Feistel network (fewer than four values).
    pub(crate) fn new(key: &HmacSha256, tweak: &[&[u8]], n: &BigUint) -> Option<Self> {
        if n < &BigUint::from(4u8) {
            return None;
        }
        let bits = (n - 1u8).bits();
        let u = bits / 2;
        let v = bits - u;
        let mut mac = key.clone();
        update_fields(&mut mac, tweak);
        update_fields(&mut mac, &[&n.to_bytes_be()]);
        Some(Self {
            mac,
            n: n.clone(),
            bits,
            u,
            v,
        })
    }

    fn round(&self, round: u8, input: &BigUint, in_bits: u64, out_bits: u64) -> BigUint {
        let mut m = self.mac.clone();
        m.update(&[round]);
        m.update(&in_bits.to_be_bytes());
        m.update(&fixed_width(input, in_bits));
        let out_len = usize::try_from(out_bits.div_ceil(8)).unwrap_or(usize::MAX);
        let mut bytes = Vec::with_capacity(out_len.saturating_add(32));
        let mut counter: u32 = 0;
        while bytes.len() < out_len {
            let mut c = m.clone();
            c.update(&counter.to_be_bytes());
            bytes.extend_from_slice(c.finalize().into_bytes().as_slice());
            counter = counter.wrapping_add(1);
        }
        bytes.truncate(out_len);
        BigUint::from_bytes_be(&bytes) & mask(out_bits)
    }

    fn feistel(&self, x: &BigUint, forward: bool) -> BigUint {
        let mut a = x >> self.v;
        let mut b = x & mask(self.v);
        let (mut au, mut bv) = (self.u, self.v);
        if forward {
            for r in 0..ROUNDS {
                let f = self.round(r, &b, bv, au);
                let c = a ^ f;
                a = b;
                b = c;
                std::mem::swap(&mut au, &mut bv);
            }
        } else {
            for r in (0..ROUNDS).rev() {
                let prev_b = a;
                let prev_a = b ^ self.round(r, &prev_b, au, bv);
                a = prev_a;
                b = prev_b;
                std::mem::swap(&mut au, &mut bv);
            }
        }
        (a << self.v) | b
    }

    /// Enciphers `x < n`. `None` if `x` is out of range or the walk bound is hit.
    pub(crate) fn encrypt(&self, x: &BigUint) -> Option<BigUint> {
        self.walk(x, true)
    }

    /// Deciphers `y < n`. `None` if `y` is out of range or the walk bound is hit.
    pub(crate) fn decrypt(&self, y: &BigUint) -> Option<BigUint> {
        self.walk(y, false)
    }

    fn walk(&self, x: &BigUint, forward: bool) -> Option<BigUint> {
        if x >= &self.n || self.bits < 2 {
            return None;
        }
        let mut cur = x.clone();
        for _ in 0..MAX_WALK {
            cur = self.feistel(&cur, forward);
            if cur < self.n {
                return Some(cur);
            }
        }
        None
    }
}

/// `2^bits - 1`.
pub(crate) fn mask(bits: u64) -> BigUint {
    if bits == 0 {
        return BigUint::zero();
    }
    (BigUint::one() << bits) - 1u8
}

/// Big-endian encoding of `v` on exactly `ceil(bits / 8)` bytes (`v < 2^bits`).
pub(crate) fn fixed_width(v: &BigUint, bits: u64) -> Vec<u8> {
    let len = usize::try_from(bits.div_ceil(8)).unwrap_or(0);
    let raw = v.to_bytes_be();
    if v.is_zero() {
        return vec![0; len];
    }
    if raw.len() >= len {
        let start = raw.len() - len;
        return raw.get(start..).map(<[u8]>::to_vec).unwrap_or_default();
    }
    let mut out = vec![0u8; len - raw.len()];
    out.extend_from_slice(&raw);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::new_mac;

    fn prp(n: u64) -> Prp {
        let key = new_mac(b"test key").unwrap();
        Prp::new(&key, &[b"tweak"], &BigUint::from(n)).unwrap()
    }

    #[test]
    fn is_a_permutation_on_small_odd_domains() {
        for n in [4u64, 5, 7, 100, 1000, 1023, 1025] {
            let p = prp(n);
            let mut seen = vec![false; n as usize];
            for x in 0..n {
                let y = p.encrypt(&BigUint::from(x)).unwrap();
                let yi: usize = y.to_u64_digits().first().copied().unwrap_or(0) as usize;
                assert!(yi < n as usize);
                assert!(!seen[yi], "collision for n={n}");
                seen[yi] = true;
                assert_eq!(p.decrypt(&y).unwrap(), BigUint::from(x));
            }
        }
    }

    #[test]
    fn rejects_out_of_range() {
        let p = prp(1000);
        assert!(p.encrypt(&BigUint::from(1000u32)).is_none());
        assert!(p.decrypt(&BigUint::from(5000u32)).is_none());
        let key = new_mac(b"k").unwrap();
        assert!(Prp::new(&key, &[], &BigUint::from(3u8)).is_none());
    }

    #[test]
    fn large_domain_round_trip() {
        let key = new_mac(b"k").unwrap();
        let n = (BigUint::one() << 300u32) - 12345u32;
        let p = Prp::new(&key, &[b"t"], &n).unwrap();
        let x = BigUint::from(987654321u64) << 200u32;
        let y = p.encrypt(&x).unwrap();
        assert_ne!(x, y);
        assert_eq!(p.decrypt(&y).unwrap(), x);
    }

    #[test]
    fn fixed_width_pads_and_truncates() {
        assert_eq!(fixed_width(&BigUint::from(1u8), 16), vec![0, 1]);
        assert_eq!(fixed_width(&BigUint::zero(), 9), vec![0, 0]);
        assert_eq!(fixed_width(&BigUint::from(0x0102_0304u32), 16), vec![3, 4]);
    }
}
