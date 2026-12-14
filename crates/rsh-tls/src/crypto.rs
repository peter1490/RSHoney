//! Hashes, HMAC, the TLS PRFs, the TLS 1.3 key schedule primitives and randomness adapters.
//!
//! All primitives come from RustCrypto crates; this module only composes them the way the
//! TLS RFCs specify.

use std::convert::Infallible;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac as _};
use md5::Md5;
use rsh_base::Env;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Hash functions used by TLS 1.0–1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    /// MD5 and SHA-1 concatenated (TLS 1.0/1.1 handshake hash and RSA signatures).
    Md5Sha1,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub(crate) fn output_len(self) -> usize {
        match self {
            HashAlg::Md5Sha1 => 36,
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Md5Sha1 => {
                let mut out = Md5::digest(data).to_vec();
                out.extend_from_slice(&Sha1::digest(data));
                out
            }
            HashAlg::Sha1 => Sha1::digest(data).to_vec(),
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// HMAC keyed hash. `Md5Sha1` is not an HMAC function; it maps to HMAC-MD5 so that the TLS
/// 1.0 PRF can be written with this helper.
pub(crate) fn hmac(alg: HashAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    macro_rules! run {
        ($h:ty) => {{
            // HMAC accepts keys of any length; the error branch is unreachable in practice.
            match <Hmac<$h> as KeyInit>::new_from_slice(key) {
                Ok(mut m) => {
                    for p in parts {
                        m.update(p);
                    }
                    m.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            }
        }};
    }
    match alg {
        HashAlg::Md5Sha1 => run!(Md5),
        HashAlg::Sha1 => run!(Sha1),
        HashAlg::Sha256 => run!(Sha256),
        HashAlg::Sha384 => run!(Sha384),
        HashAlg::Sha512 => run!(Sha512),
    }
}

/// `P_hash` of RFC 5246 §5.
fn p_hash(alg: HashAlg, secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.saturating_add(64));
    let mut a = hmac(alg, secret, &[seed]);
    while out.len() < len {
        let block = hmac(alg, secret, &[&a, seed]);
        if block.is_empty() {
            break;
        }
        out.extend_from_slice(&block);
        a = hmac(alg, secret, &[&a]);
    }
    out.truncate(len);
    out
}

/// The TLS 1.2 PRF with the suite's hash.
pub(crate) fn prf12(alg: HashAlg, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut s = Vec::with_capacity(label.len().saturating_add(seed.len()));
    s.extend_from_slice(label);
    s.extend_from_slice(seed);
    p_hash(alg, secret, &s, len)
}

/// The TLS 1.0/1.1 PRF: `P_MD5(S1) XOR P_SHA1(S2)`.
pub(crate) fn prf10(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let half = secret.len().div_ceil(2);
    let s1 = secret.get(..half).unwrap_or(&[]);
    let s2 = secret
        .get(secret.len().saturating_sub(half)..)
        .unwrap_or(&[]);
    let mut s = Vec::with_capacity(label.len().saturating_add(seed.len()));
    s.extend_from_slice(label);
    s.extend_from_slice(seed);
    let mut md5 = p_hash(HashAlg::Md5Sha1, s1, &s, len);
    let sha = p_hash(HashAlg::Sha1, s2, &s, len);
    for (a, b) in md5.iter_mut().zip(sha.iter()) {
        *a ^= *b;
    }
    md5
}

/// The PRF for `version` (`prf_hash` is ignored below TLS 1.2).
pub(crate) fn prf(
    version: u16,
    prf_hash: HashAlg,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    len: usize,
) -> Vec<u8> {
    if version >= 0x0303 {
        prf12(prf_hash, secret, label, seed, len)
    } else {
        prf10(secret, label, seed, len)
    }
}

/// HKDF-Extract (RFC 5869).
pub(crate) fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros;
    let salt = if salt.is_empty() {
        zeros = vec![0u8; alg.output_len()];
        &zeros[..]
    } else {
        salt
    };
    hmac(alg, salt, &[ikm])
}

/// HKDF-Expand (RFC 5869). Returns fewer bytes than asked only if `len` exceeds 255 blocks.
pub(crate) fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.saturating_add(64));
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        t = hmac(alg, prk, &[&t, info, &[counter]]);
        if t.is_empty() {
            break;
        }
        out.extend_from_slice(&t);
        match counter.checked_add(1) {
            Some(c) => counter = c,
            None => break,
        }
    }
    out.truncate(len);
    out
}

/// HKDF-Expand-Label of RFC 8446 §7.1.
pub(crate) fn hkdf_expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let full_label_len = 6usize.saturating_add(label.len());
    let mut info = Vec::with_capacity(
        4usize
            .saturating_add(full_label_len)
            .saturating_add(context.len()),
    );
    info.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    info.push(u8::try_from(full_label_len).unwrap_or(u8::MAX));
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).unwrap_or(u8::MAX));
    info.extend_from_slice(context);
    hkdf_expand(alg, secret, &info, len)
}

/// Derive-Secret of RFC 8446 §7.1, given the transcript hash.
pub(crate) fn derive_secret(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    hkdf_expand_label(alg, secret, label, transcript_hash, alg.output_len())
}

/// Constant-time equality.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Adapts [`Env`] to the `rand_core` traits expected by RustCrypto.
pub(crate) struct EnvRng<'a>(pub &'a dyn Env);

impl rand_core::TryRng for EnvRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.fill_random(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.fill_random(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill_random(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for EnvRng<'_> {}

/// A small AES-128-CTR generator seeded from [`Env`] when a handshake completes. The record
/// layer uses it for per-record IVs and padding after the handshake, when the borrowed
/// environment is no longer available. Deterministic under a deterministic environment.
pub(crate) struct Drbg {
    cipher: aes::Aes128,
    counter: u128,
}

impl Drbg {
    pub(crate) fn from_env(env: &dyn Env) -> Self {
        let mut key = [0u8; 16];
        env.fill_random(&mut key);
        let mut ctr = [0u8; 16];
        env.fill_random(&mut ctr);
        Self {
            cipher: aes::Aes128::new(&key.into()),
            counter: u128::from_be_bytes(ctr),
        }
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            let mut block = self.counter.to_be_bytes().into();
            self.cipher.encrypt_block(&mut block);
            self.counter = self.counter.wrapping_add(1);
            let bytes: [u8; 16] = block.into();
            for (d, s) in chunk.iter_mut().zip(bytes.iter()) {
                *d = *s;
            }
        }
    }
}

impl std::fmt::Debug for Drbg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Drbg")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 Appendix A.1.
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap_or_default();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap_or_default();
        let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
        assert_eq!(
            hex::encode(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 42);
        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let mac = hmac(
            HashAlg::Sha256,
            b"Jefe",
            &[b"what do ya want ", b"for nothing?"],
        );
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn drbg_is_deterministic_per_seed() {
        let a = rsh_base::TestEnv::new(0, 7);
        let b = rsh_base::TestEnv::new(0, 7);
        let mut x = [0u8; 40];
        let mut y = [0u8; 40];
        Drbg::from_env(&a).fill(&mut x);
        Drbg::from_env(&b).fill(&mut y);
        assert_eq!(x, y);
        assert_ne!(x, [0u8; 40]);
    }
}
