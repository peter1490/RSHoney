//! Deterministic RSA keys whose modulus carries a value in its top bits.
//!
//! The modulus `n` of a `bits`-bit key has its top two bits set (as every key from a
//! generator that sets the top two bits of both primes does), followed by the 256 bits of the
//! carrier. Construction: `T = (0b11 ‖ carrier) · 2^(bits − 258)`; a prime `p` is drawn in the
//! upper half of `(T / 2^k, 2^k)` (`k = bits / 2`), then `q` is the first prime from
//! `⌈T / p⌉` with `gcd(e, q − 1) = 1`. `p·q − T < p · gap ≪ 2^(bits − 258)`, so the top 258
//! bits of `n` are those of `T`, and both primes have exactly `k` bits with their top two bits
//! set. The public key alone is therefore enough to verify the carrier: a honey key that an
//! attacker converts, re-wraps or offers for SSH authentication still identifies itself.
//!
//! Randomness comes from the kind's deterministic filler, so re-minting gives the same key.
//! Prime testing is trial division followed by Miller–Rabin with fixed small bases, which is
//! sound for random (non-adversarial) candidates. All of this runs on platform-generated
//! values only; attacker input is only ever compared to a modulus prefix.

use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroize;

use crate::kinds::der;

/// Public exponent.
pub(crate) const PUBLIC_EXPONENT: u32 = 65_537;
/// Bits of the modulus prefix fixed by the construction: `0b11` and a 256-bit carrier.
pub(crate) const PREFIX_BITS: u32 = 258;
/// Carrier bits in the modulus.
pub(crate) const CARRIER_BITS: u32 = 256;
/// Most prime candidates examined per prime.
const MAX_CANDIDATES: usize = 200_000;
/// Most `p` draws per key.
const MAX_DRAWS: u32 = 64;

/// Small primes for trial division (all odd primes below 2000).
fn small_primes() -> &'static [u32] {
    use std::sync::OnceLock;
    static PRIMES: OnceLock<Vec<u32>> = OnceLock::new();
    PRIMES.get_or_init(|| {
        let mut out = Vec::new();
        let mut n = 3u32;
        while n < 2000 {
            if out
                .iter()
                .take_while(|p| **p * **p <= n)
                .all(|p| !n.is_multiple_of(*p))
            {
                out.push(n);
            }
            n += 2;
        }
        out
    })
}

fn rem_u32(n: &BigUint, m: u32) -> u32 {
    let r = n % m;
    r.iter_u32_digits().next().unwrap_or(0)
}

/// Miller–Rabin with fixed bases (random candidates only).
fn is_probable_prime(n: &BigUint) -> bool {
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    for &p in small_primes() {
        if *n == BigUint::from(p) {
            return true;
        }
        if rem_u32(n, p) == 0 {
            return false;
        }
    }
    if !n.bit(0) {
        return false;
    }
    let n1 = n - 1u32;
    let s = n1.trailing_zeros().unwrap_or(0);
    let d = &n1 >> s;
    'bases: for base in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let mut x = BigUint::from(base).modpow(&d, n);
        if x.is_one() || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n1 {
                continue 'bases;
            }
            if x.is_one() {
                return false;
            }
        }
        return false;
    }
    true
}

/// First prime `≥ start` and `< limit` with `(p − 1) mod e ≠ 0`, within the candidate budget.
fn next_prime(start: &BigUint, limit: &BigUint) -> Option<BigUint> {
    let mut c = start.clone();
    if !c.bit(0) {
        c += 1u32;
    }
    for _ in 0..MAX_CANDIDATES {
        if c >= *limit {
            return None;
        }
        if rem_u32(&c, PUBLIC_EXPONENT) != 1 && is_probable_prime(&c) {
            return Some(c);
        }
        c += 2u32;
    }
    None
}

/// An RSA private key (all CRT components).
#[derive(Clone)]
pub(crate) struct RsaKey {
    pub(crate) n: BigUint,
    pub(crate) e: BigUint,
    pub(crate) d: BigUint,
    pub(crate) p: BigUint,
    pub(crate) q: BigUint,
    pub(crate) dp: BigUint,
    pub(crate) dq: BigUint,
    pub(crate) qinv: BigUint,
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaKey")
            .field("bits", &self.n.bits())
            .finish_non_exhaustive()
    }
}

/// Hash of a PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    fn digest_info(self, msg: &[u8]) -> Vec<u8> {
        // DigestInfo DER prefixes (RFC 8017 §9.2, note 1).
        let (prefix, digest): (&[u8], Vec<u8>) = match self {
            RsaHash::Sha256 => (
                &[
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
                ],
                Sha256::digest(msg).to_vec(),
            ),
            RsaHash::Sha384 => (
                &[
                    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
                ],
                Sha384::digest(msg).to_vec(),
            ),
            RsaHash::Sha512 => (
                &[
                    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
                ],
                Sha512::digest(msg).to_vec(),
            ),
        };
        let mut out = prefix.to_vec();
        out.extend_from_slice(&digest);
        out
    }
}

/// The 258-bit modulus prefix for `carrier`.
pub(crate) fn prefix_for(carrier: &BigUint) -> BigUint {
    (BigUint::from(3u32) << CARRIER_BITS) | carrier
}

/// The carrier embedded in modulus `n` of a `bits`-bit key, if `n` has the construction's shape.
pub(crate) fn carrier_of(n: &BigUint, bits: u32) -> Option<BigUint> {
    if n.bits() != u64::from(bits) {
        return None;
    }
    let top = n >> (bits.checked_sub(PREFIX_BITS)?);
    if (&top >> CARRIER_BITS) != BigUint::from(3u32) {
        return None;
    }
    let mask = (BigUint::one() << CARRIER_BITS) - 1u32;
    Some(top & mask)
}

impl RsaKey {
    /// Builds a `bits`-bit key whose modulus starts with `prefix` (258 bits, top two set).
    /// `random(i, len)` returns `len` deterministic bytes for draw `i`.
    pub(crate) fn with_prefix(
        bits: u32,
        prefix: &BigUint,
        random: &mut dyn FnMut(u32, usize) -> Vec<u8>,
    ) -> Option<Self> {
        if !bits.is_multiple_of(16) || bits < 1024 || prefix.bits() != u64::from(PREFIX_BITS) {
            return None;
        }
        let k = bits / 2;
        let shift = bits.checked_sub(PREFIX_BITS)?;
        let t = prefix << shift;
        let limit = BigUint::one() << k;
        let low = (&t >> k) + 1u32;
        if low >= limit {
            return None;
        }
        let start = &low + ((&limit - &low) >> 1u32);
        let span = &limit - &start;
        if span.is_zero() {
            return None;
        }
        let e = BigUint::from(PUBLIC_EXPONENT);
        let byte_len = usize::try_from(k / 8 + 8).ok()?;
        for draw in 0..MAX_DRAWS {
            let mut bytes = random(draw, byte_len);
            let r = BigUint::from_bytes_be(&bytes) % &span;
            bytes.zeroize();
            let Some(p) = next_prime(&(&start + r), &limit) else {
                continue;
            };
            let q0 = t.div_ceil(&p);
            let Some(q) = next_prime(&q0, &limit) else {
                continue;
            };
            if p == q || q.bits() != u64::from(k) || p.bits() != u64::from(k) {
                continue;
            }
            let n = &p * &q;
            if (&n >> shift) != *prefix {
                continue;
            }
            let (p, q) = if p > q { (p, q) } else { (q, p) };
            let p1 = &p - 1u32;
            let q1 = &q - 1u32;
            let lambda = p1.lcm(&q1);
            let Some(d) = e.modinv(&lambda) else {
                continue;
            };
            let Some(qinv) = q.modinv(&p) else {
                continue;
            };
            let dp = &d % &p1;
            let dq = &d % &q1;
            return Some(Self {
                n,
                e: e.clone(),
                d,
                p,
                q,
                dp,
                dq,
                qinv,
            });
        }
        None
    }

    /// PKCS#1 `RSAPrivateKey` DER.
    pub(crate) fn pkcs1_der(&self) -> Vec<u8> {
        let parts = [
            der::integer_u32(0),
            der::integer(&self.n),
            der::integer(&self.e),
            der::integer(&self.d),
            der::integer(&self.p),
            der::integer(&self.q),
            der::integer(&self.dp),
            der::integer(&self.dq),
            der::integer(&self.qinv),
        ];
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        der::sequence(&refs)
    }

    /// PKCS#8 `PrivateKeyInfo` DER wrapping the PKCS#1 key.
    pub(crate) fn pkcs8_der(&self) -> Vec<u8> {
        let alg = der::sequence(&[
            &der::oid(der::OID_RSA_ENCRYPTION),
            &der::tlv(der::TAG_NULL, &[]),
        ]);
        der::sequence(&[
            &der::integer_u32(0),
            &alg,
            &der::tlv(der::TAG_OCTET_STRING, &self.pkcs1_der()),
        ])
    }

    /// `SubjectPublicKeyInfo` DER.
    pub(crate) fn spki_der(&self) -> Vec<u8> {
        let alg = der::sequence(&[
            &der::oid(der::OID_RSA_ENCRYPTION),
            &der::tlv(der::TAG_NULL, &[]),
        ]);
        let pkcs1 = der::sequence(&[&der::integer(&self.n), &der::integer(&self.e)]);
        der::sequence(&[&alg, &der::bit_string(&pkcs1)])
    }

    /// SSH public-key blob (`ssh-rsa`, e, n).
    pub(crate) fn ssh_public_blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        der::ssh_string(&mut out, b"ssh-rsa");
        der::ssh_mpint(&mut out, &self.e);
        der::ssh_mpint(&mut out, &self.n);
        out
    }

    /// The key-specific part of an OpenSSH private section.
    pub(crate) fn ssh_private_fields(&self, out: &mut Vec<u8>) {
        der::ssh_string(out, b"ssh-rsa");
        der::ssh_mpint(out, &self.n);
        der::ssh_mpint(out, &self.e);
        der::ssh_mpint(out, &self.d);
        der::ssh_mpint(out, &self.qinv);
        der::ssh_mpint(out, &self.p);
        der::ssh_mpint(out, &self.q);
    }

    /// RSASSA-PKCS1-v1_5 signature of `msg` (RFC 8017 §8.2), computed with the CRT.
    pub(crate) fn sign_pkcs1v15(&self, hash: RsaHash, msg: &[u8]) -> Option<Vec<u8>> {
        let k = usize::try_from(self.n.bits().div_ceil(8)).ok()?;
        let t = hash.digest_info(msg);
        let ps_len = k.checked_sub(t.len().checked_add(3)?)?;
        if ps_len < 8 {
            return None;
        }
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x01);
        em.extend(std::iter::repeat_n(0xffu8, ps_len));
        em.push(0x00);
        em.extend_from_slice(&t);
        let m = BigUint::from_bytes_be(&em);
        let m1 = m.modpow(&self.dp, &self.p);
        let m2 = m.modpow(&self.dq, &self.q);
        let diff = if m1 >= m2 {
            &m1 - &m2
        } else {
            (&m1 + &self.p) - (&m2 % &self.p)
        };
        let h = (&self.qinv * diff) % &self.p;
        let s = m2 + h * &self.q;
        let bytes = s.to_bytes_be();
        let mut out = vec![0u8; k.checked_sub(bytes.len())?];
        out.extend_from_slice(&bytes);
        Some(out)
    }
}
