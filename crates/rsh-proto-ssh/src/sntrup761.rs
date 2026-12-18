//! Streamlined NTRU Prime `sntrup761`, encapsulation only: the server side of the SSH
//! `sntrup761x25519-sha512` key exchange. A port of the public-domain reference implementation
//! (SUPERCOP 20201130, as vendored in OpenSSH's `sntrup761.c`, by D. J. Bernstein, C. Chuengsatiansup,
//! T. Lange and C. van Vredendaal), with the same encodings and hashes. Key generation and
//! decapsulation are not needed by a server and only exist in the tests.
//!
//! Every input is the client's public key: decoding reduces each value into range and never
//! fails, as in the reference.

use rsh_base::Env;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// Polynomial degree.
const P: usize = 761;
/// Modulus.
const Q: i32 = 4591;
/// `(Q - 1) / 2`.
const Q12: i32 = 2295;
/// Weight of the short polynomials.
const W: usize = 286;

/// Encoded public key length.
pub(crate) const PUBLIC_KEY_BYTES: usize = 1158;
/// Encoded small polynomial length.
const SMALL_BYTES: usize = 191;
/// Rounded polynomial length.
const ROUNDED_BYTES: usize = 1007;
/// Hash output length (first half of SHA-512).
const HASH_BYTES: usize = 32;
/// Ciphertext length.
pub(crate) const CIPHERTEXT_BYTES: usize = ROUNDED_BYTES + HASH_BYTES;

/// `x` reduced to `[-Q12, Q12]`.
fn fq_freeze(x: i32) -> i16 {
    i16::try_from((x + Q12).rem_euclid(Q) - Q12).unwrap_or(0)
}

/// `x` reduced to `{-1, 0, 1}`.
fn f3_freeze(x: i32) -> i8 {
    i8::try_from((x + 1).rem_euclid(3) - 1).unwrap_or(0)
}

/// `SHA-512(b || input)`, first 32 bytes.
fn hash_prefix(b: u8, parts: &[&[u8]]) -> [u8; HASH_BYTES] {
    let mut h = Sha512::new();
    h.update([b]);
    for p in parts {
        h.update(p);
    }
    let full = h.finalize();
    let mut out = [0u8; HASH_BYTES];
    for (o, i) in out.iter_mut().zip(full.iter()) {
        *o = *i;
    }
    out
}

/// Mixed-radix encoding of `r` (each `r[i] < m[i]`), the reference's `Encode`.
fn encode(out: &mut Vec<u8>, r: &[u32], m: &[u32]) {
    match r.len() {
        0 => {}
        1 => {
            let (mut r, mut m) = (
                r.first().copied().unwrap_or(0),
                m.first().copied().unwrap_or(1),
            );
            while m > 1 {
                out.push((r & 0xff) as u8);
                r >>= 8;
                m = (m + 255) >> 8;
            }
        }
        len => {
            let mut r2 = Vec::with_capacity(len.div_ceil(2));
            let mut m2 = Vec::with_capacity(len.div_ceil(2));
            for (rp, mp) in r.chunks(2).zip(m.chunks(2)) {
                match (rp, mp) {
                    ([r0, r1], [m0, m1]) => {
                        let mut rr = r0 + r1 * m0;
                        let mut mm = m1 * m0;
                        while mm >= 16_384 {
                            out.push((rr & 0xff) as u8);
                            rr >>= 8;
                            mm = (mm + 255) >> 8;
                        }
                        r2.push(rr);
                        m2.push(mm);
                    }
                    ([r0], [m0]) => {
                        r2.push(*r0);
                        m2.push(*m0);
                    }
                    _ => {}
                }
            }
            encode(out, &r2, &m2);
        }
    }
}

/// Decoding of [`encode`], the reference's `Decode`: reads from `s` at `*pos`, returns one
/// value below `m[i]` per modulus whatever the bytes.
fn decode(s: &[u8], pos: &mut usize, m: &[u32]) -> Vec<u32> {
    let byte = |i: usize| u32::from(s.get(i).copied().unwrap_or(0));
    match m.len() {
        0 => Vec::new(),
        1 => {
            let m0 = m.first().copied().unwrap_or(1).max(1);
            let v = if m0 == 1 {
                0
            } else if m0 <= 256 {
                byte(*pos) % m0
            } else {
                (byte(*pos) + (byte(pos.saturating_add(1)) << 8)) % m0
            };
            vec![v]
        }
        len => {
            let half = len.div_ceil(2);
            let mut m2 = Vec::with_capacity(half);
            let mut bottom = Vec::with_capacity(len / 2);
            for mp in m.chunks(2) {
                match mp {
                    [m0, m1] => {
                        let mm = m0 * m1;
                        if mm > 256 * 16_383 {
                            bottom
                                .push((65_536u32, byte(*pos) + 256 * byte(pos.saturating_add(1))));
                            *pos = pos.saturating_add(2);
                            m2.push((((mm + 255) >> 8) + 255) >> 8);
                        } else if mm >= 16_384 {
                            bottom.push((256, byte(*pos)));
                            *pos = pos.saturating_add(1);
                            m2.push((mm + 255) >> 8);
                        } else {
                            bottom.push((1, 0));
                            m2.push(mm);
                        }
                    }
                    [m0] => m2.push(*m0),
                    _ => {}
                }
            }
            let r2 = decode(s, pos, &m2);
            let mut out = Vec::with_capacity(len);
            for (k, mp) in m.chunks(2).enumerate() {
                let top = r2.get(k).copied().unwrap_or(0);
                match (mp, bottom.get(k)) {
                    ([m0, m1], Some((t, b))) => {
                        let r = b + t * top;
                        let (m0, m1) = ((*m0).max(1), (*m1).max(1));
                        out.push(r % m0);
                        out.push((r / m0) % m1);
                    }
                    ([_], _) => out.push(top),
                    _ => {}
                }
            }
            out
        }
    }
}

/// Public key bytes to a polynomial in `R/q`.
fn rq_decode(pk: &[u8]) -> [i16; P] {
    let m = [Q as u32; P];
    let mut pos = 0;
    let r = decode(pk, &mut pos, &m);
    let mut out = [0i16; P];
    for (o, v) in out.iter_mut().zip(r) {
        *o = i16::try_from(i64::from(v) - i64::from(Q12)).unwrap_or(0);
    }
    out
}

/// Encoding of a polynomial whose coefficients are multiples of 3 in `[-Q12, Q12]`.
fn rounded_encode(r: &[i16; P]) -> Vec<u8> {
    let vals: Vec<u32> = r
        .iter()
        .map(|c| u32::try_from(((i32::from(*c) + Q12) * 10_923) >> 15).unwrap_or(0))
        .collect();
    let m = [(Q as u32).div_ceil(3); P];
    let mut out = Vec::with_capacity(ROUNDED_BYTES);
    encode(&mut out, &vals, &m);
    out
}

/// Encoding of a polynomial with coefficients in `{-1, 0, 1}`.
fn small_encode(f: &[i8; P]) -> [u8; SMALL_BYTES] {
    let mut out = [0u8; SMALL_BYTES];
    for (o, c) in out.iter_mut().zip(f.chunks(4)) {
        let mut x = 0u8;
        for (k, v) in c.iter().enumerate() {
            x |= (((*v + 1) as u8) & 3) << (2 * k);
        }
        *o = x;
    }
    out
}

/// `f * g` in `R/q` (`x^761 = x + 1`), `g` small.
fn rq_mult_small(f: &[i16; P], g: &[i8; P]) -> [i16; P] {
    let mut fg = [0i32; 2 * P - 1];
    for (i, gi) in g.iter().enumerate() {
        if *gi == 0 {
            continue;
        }
        let gi = i32::from(*gi);
        for (acc, fj) in fg.iter_mut().skip(i).zip(f.iter()) {
            *acc += i32::from(*fj) * gi;
        }
    }
    // Fold x^(P+k) = x^(k+1) + x^k, from the top (targets are always below P).
    for i in (P..2 * P - 1).rev() {
        let top = fg.get(i).copied().unwrap_or(0);
        if let Some(v) = fg.get_mut(i - P) {
            *v += top;
        }
        if let Some(v) = fg.get_mut(i - P + 1) {
            *v += top;
        }
    }
    let mut out = [0i16; P];
    for (o, v) in out.iter_mut().zip(fg.iter()) {
        *o = fq_freeze(*v);
    }
    out
}

/// A random short polynomial: exactly `W` coefficients ±1, the rest 0.
fn short_random(env: &dyn Env) -> Zeroizing<[i8; P]> {
    let mut bytes = Zeroizing::new([0u8; 4 * P]);
    env.fill_random(bytes.as_mut());
    let mut l = Zeroizing::new([0u32; P]);
    for (i, (v, b)) in l.iter_mut().zip(bytes.chunks_exact(4)).enumerate() {
        let x = u32::from_le_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0),
        ]);
        *v = if i < W { x & !1 } else { (x & !3) | 1 };
    }
    l.sort_unstable();
    let mut out = Zeroizing::new([0i8; P]);
    for (o, v) in out.iter_mut().zip(l.iter()) {
        *o = (v & 3) as i8 - 1;
    }
    out
}

/// Encapsulation for `r`: `(ciphertext, session key)`.
fn encapsulate_with(r: &[i8; P], pk: &[u8]) -> (Vec<u8>, Zeroizing<[u8; HASH_BYTES]>) {
    let cache = hash_prefix(4, &[pk]);
    let r_enc = Zeroizing::new(small_encode(r));
    let h = rq_decode(pk);
    let hr = rq_mult_small(&h, r);
    let mut rounded = [0i16; P];
    for (o, a) in rounded.iter_mut().zip(hr.iter()) {
        *o = a - i16::from(f3_freeze(i32::from(*a)));
    }
    let mut c = rounded_encode(&rounded);
    let inner = Zeroizing::new(hash_prefix(3, &[r_enc.as_slice()]));
    let confirm = hash_prefix(2, &[inner.as_slice(), &cache]);
    c.extend_from_slice(&confirm);
    debug_assert_eq!(c.len(), CIPHERTEXT_BYTES);
    let k = Zeroizing::new(hash_prefix(1, &[inner.as_slice(), &c]));
    (c, k)
}

/// Encapsulates a fresh secret to the client's public key: `(ciphertext, session key)`, or
/// `None` if the key does not have the right length.
pub(crate) fn encapsulate(
    pk: &[u8],
    env: &dyn Env,
) -> Option<(Vec<u8>, Zeroizing<[u8; HASH_BYTES]>)> {
    if pk.len() != PUBLIC_KEY_BYTES {
        return None;
    }
    let r = short_random(env);
    Some(encapsulate_with(&r, pk))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn small_decode(s: &[u8]) -> [i8; P] {
        let mut f = [0i8; P];
        for (i, v) in f.iter_mut().enumerate() {
            *v = ((s[i / 4] >> (2 * (i % 4))) & 3) as i8 - 1;
        }
        f
    }

    fn rounded_decode(s: &[u8]) -> [i16; P] {
        let m = [(Q as u32).div_ceil(3); P];
        let mut pos = 0;
        let r = decode(s, &mut pos, &m);
        let mut out = [0i16; P];
        for (o, v) in out.iter_mut().zip(r) {
            *o = (v as i32 * 3 - Q12) as i16;
        }
        out
    }

    /// `f * g` in `R/3`, both small (test-only, for decryption).
    fn r3_mult(f: &[i8; P], g: &[i8; P]) -> [i8; P] {
        let mut fg = [0i32; 2 * P - 1];
        for i in 0..P {
            for j in 0..P {
                fg[i + j] += i32::from(f[j]) * i32::from(g[i]);
            }
        }
        for i in (P..2 * P - 1).rev() {
            fg[i - P] += fg[i];
            fg[i - P + 1] += fg[i];
        }
        std::array::from_fn(|i| f3_freeze(fg[i]))
    }

    /// The reference's `Decrypt`, to recover the encapsulated input of a known answer.
    fn decrypt(c: &[i16; P], f: &[i8; P], ginv: &[i8; P]) -> [i8; P] {
        let cf = rq_mult_small(c, f);
        let e: [i8; P] =
            std::array::from_fn(|i| f3_freeze(i32::from(fq_freeze(3 * i32::from(cf[i])))));
        r3_mult(&e, ginv)
    }

    #[test]
    fn known_answer_vector_0_reencapsulates_exactly() {
        let sk = unhex(include_str!("../tests/fixtures/sntrup761-kat0/sk.hex"));
        let ct = unhex(include_str!("../tests/fixtures/sntrup761-kat0/ct.hex"));
        let ss = unhex(include_str!("../tests/fixtures/sntrup761-kat0/ss.hex"));
        assert_eq!((sk.len(), ct.len(), ss.len()), (1763, CIPHERTEXT_BYTES, 32));
        let f = small_decode(&sk[..SMALL_BYTES]);
        let ginv = small_decode(&sk[SMALL_BYTES..2 * SMALL_BYTES]);
        let pk = &sk[2 * SMALL_BYTES..2 * SMALL_BYTES + PUBLIC_KEY_BYTES];
        let c = rounded_decode(&ct[..ROUNDED_BYTES]);
        let r = decrypt(&c, &f, &ginv);
        assert_eq!(
            r.iter().filter(|v| **v != 0).count(),
            W,
            "weight of the decrypted input"
        );
        let (ct2, k) = encapsulate_with(&r, pk);
        assert_eq!(ct2, ct, "ciphertext");
        assert_eq!(k.as_slice(), ss.as_slice(), "session key");
    }

    #[test]
    fn encode_decode_round_trip() {
        let env = rsh_base::TestEnv::new(0, 3);
        let mut b = [0u8; 2 * P];
        env.fill_random(&mut b);
        let vals: Vec<u32> = b
            .chunks(2)
            .map(|c| u32::from(u16::from_le_bytes([c[0], c[1]])) % Q as u32)
            .collect();
        let m = [Q as u32; P];
        let mut out = Vec::new();
        encode(&mut out, &vals, &m);
        assert_eq!(out.len(), PUBLIC_KEY_BYTES);
        let mut pos = 0;
        assert_eq!(decode(&out, &mut pos, &m), vals);
    }

    #[test]
    fn short_polynomials_have_weight_w() {
        let env = rsh_base::TestEnv::new(0, 5);
        for _ in 0..4 {
            let r = short_random(&env);
            assert_eq!(r.iter().filter(|v| **v != 0).count(), W);
            assert!(r.iter().all(|v| (-1..=1).contains(v)));
        }
    }

    #[test]
    fn any_public_key_bytes_are_accepted_without_panic() {
        let env = rsh_base::TestEnv::new(0, 9);
        for fill in [0x00u8, 0xff, 0x5a] {
            let pk = vec![fill; PUBLIC_KEY_BYTES];
            let (c, _) = encapsulate(&pk, &env).expect("length");
            assert_eq!(c.len(), CIPHERTEXT_BYTES);
        }
        assert!(encapsulate(&[0u8; 10], &env).is_none());
    }
}
