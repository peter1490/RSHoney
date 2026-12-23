//! Key exchange: ephemeral ECDH (X25519, X448, P-256, P-384, P-521), finite-field
//! Diffie–Hellman (the RFC 7919 groups and explicit TLS ≤ 1.2 parameters) and the ML-KEM
//! hybrid groups of TLS 1.3
//! (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).
//!
//! Group facts here (share layouts, lengths, primes) are registry and specification
//! constants. Which group a server picks, and when, is decided by the persona.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use rsh_base::Env;

use crate::ffdhe;

pub(crate) const GROUP_P256: u16 = 23;
pub(crate) const GROUP_P384: u16 = 24;
pub(crate) const GROUP_P521: u16 = 25;
pub(crate) const GROUP_X25519: u16 = 29;
pub(crate) const GROUP_X448: u16 = 30;
pub(crate) const GROUP_FFDHE2048: u16 = 256;
pub(crate) const GROUP_FFDHE3072: u16 = 257;
pub(crate) const GROUP_FFDHE4096: u16 = 258;
pub(crate) const GROUP_FFDHE6144: u16 = 259;
pub(crate) const GROUP_FFDHE8192: u16 = 260;
pub(crate) const GROUP_SECP256R1_MLKEM768: u16 = 0x11eb;
pub(crate) const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub(crate) const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ed;

/// Elliptic-curve groups: TLS ≤ 1.2 ECDHE and TLS 1.3.
pub(crate) const EC_GROUPS: &[u16] =
    &[GROUP_X25519, GROUP_P256, GROUP_P384, GROUP_X448, GROUP_P521];

/// RFC 7919 groups: TLS ≤ 1.2 DHE (when negotiated) and TLS 1.3.
pub(crate) const FFDHE_GROUPS: &[u16] = &[
    GROUP_FFDHE2048,
    GROUP_FFDHE3072,
    GROUP_FFDHE4096,
    GROUP_FFDHE6144,
    GROUP_FFDHE8192,
];

/// Every group this engine can perform key exchange on, in documentation order.
pub(crate) const IMPLEMENTED_GROUPS: &[u16] = &[
    GROUP_X25519,
    GROUP_P256,
    GROUP_P384,
    GROUP_X448,
    GROUP_P521,
    GROUP_X25519_MLKEM768,
    GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1_MLKEM1024,
    GROUP_FFDHE2048,
    GROUP_FFDHE3072,
    GROUP_FFDHE4096,
    GROUP_FFDHE6144,
    GROUP_FFDHE8192,
];

/// True if this engine can perform key exchange on `group` in some protocol version.
pub(crate) fn is_implemented(group: u16) -> bool {
    IMPLEMENTED_GROUPS.contains(&group)
}

/// True for the groups a TLS ≤ 1.2 ECDHE suite can use.
pub(crate) fn is_ec(group: u16) -> bool {
    EC_GROUPS.contains(&group)
}

/// True for an RFC 7919 group this engine implements.
pub(crate) fn is_ffdhe(group: u16) -> bool {
    FFDHE_GROUPS.contains(&group)
}

/// True for the code points RFC 7919 §5 reserves for finite-field groups (256–511), whether
/// or not this engine implements them.
pub(crate) fn in_ffdhe_range(group: u16) -> bool {
    (256..=511).contains(&group)
}

/// Failure of a key exchange with the peer's share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KxError;

enum Secret {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
    X448([u8; X448_LEN]),
}

/// One ephemeral elliptic-curve key pair (the server sends its share first in TLS ≤ 1.2).
pub(crate) struct Ephemeral {
    pub group: u16,
    secret: Secret,
    /// Public share in TLS encoding (raw X25519 or X448 bytes, or an uncompressed SEC1
    /// point).
    pub public: Vec<u8>,
}

impl std::fmt::Debug for Ephemeral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ephemeral")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl Ephemeral {
    /// Generates a key pair on an elliptic-curve `group`, or `None` for any other group.
    pub(crate) fn generate(group: u16, env: &dyn Env) -> Option<Self> {
        match group {
            GROUP_X25519 => {
                let mut b = [0u8; 32];
                env.fill_random(&mut b);
                let s = x25519_dalek::StaticSecret::from(b);
                let public = x25519_dalek::PublicKey::from(&s).as_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::X25519(s),
                    public,
                })
            }
            GROUP_P256 => {
                use p256::elliptic_curve::Generate;
                let s = p256::SecretKey::generate_from_rng(&mut crate::crypto::EnvRng(env));
                let public = s.public_key().to_sec1_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::P256(s),
                    public,
                })
            }
            GROUP_P384 => {
                use p384::elliptic_curve::Generate;
                let s = p384::SecretKey::generate_from_rng(&mut crate::crypto::EnvRng(env));
                let public = s.public_key().to_sec1_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::P384(s),
                    public,
                })
            }
            GROUP_P521 => {
                use p521::elliptic_curve::Generate;
                let s = p521::SecretKey::generate_from_rng(&mut crate::crypto::EnvRng(env));
                let public = s.public_key().to_sec1_bytes().to_vec();
                Some(Self {
                    group,
                    secret: Secret::P521(s),
                    public,
                })
            }
            GROUP_X448 => {
                let mut scalar = [0u8; X448_LEN];
                env.fill_random(&mut scalar);
                // The function clamps the scalar (RFC 7748 §5).
                let public = x448::x448_unchecked(scalar, x448::X448_BASEPOINT_BYTES).to_vec();
                Some(Self {
                    group,
                    secret: Secret::X448(scalar),
                    public,
                })
            }
            _ => None,
        }
    }

    /// Computes the shared secret with the peer's share. Rejects malformed points, compressed
    /// points (TLS requires the uncompressed form) and the all-zero X25519 or X448 output.
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, KxError> {
        match &self.secret {
            Secret::X25519(s) => {
                let bytes: [u8; 32] = peer.try_into().map_err(|_| KxError)?;
                let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(bytes));
                if !shared.was_contributory() {
                    return Err(KxError);
                }
                Ok(shared.as_bytes().to_vec())
            }
            Secret::P256(s) => {
                if peer.len() != 65 || peer.first() != Some(&4) {
                    return Err(KxError);
                }
                let pk = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| KxError)?;
                Ok(s.diffie_hellman(&pk).raw_secret_bytes().to_vec())
            }
            Secret::P384(s) => {
                if peer.len() != 97 || peer.first() != Some(&4) {
                    return Err(KxError);
                }
                let pk = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| KxError)?;
                Ok(s.diffie_hellman(&pk).raw_secret_bytes().to_vec())
            }
            Secret::P521(s) => {
                if peer.len() != P521_LEN || peer.first() != Some(&4) {
                    return Err(KxError);
                }
                let pk = p521::PublicKey::from_sec1_bytes(peer).map_err(|_| KxError)?;
                Ok(s.diffie_hellman(&pk).raw_secret_bytes().to_vec())
            }
            Secret::X448(scalar) => {
                let point: [u8; X448_LEN] = peer.try_into().map_err(|_| KxError)?;
                let shared = x448::x448_unchecked(*scalar, point);
                // RFC 7748 §6.2: a small-order point gives the all-zero output.
                if shared.iter().all(|b| *b == 0) {
                    return Err(KxError);
                }
                Ok(shared.to_vec())
            }
        }
    }
}

/// Largest finite-field prime accepted, in bits (also the largest RFC 7919 group).
pub(crate) const MAX_DH_BITS: usize = 8192;
/// Smallest explicit finite-field prime accepted, in bits.
pub(crate) const MIN_DH_BITS: usize = 512;

/// Finite-field Diffie–Hellman parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DhParams {
    /// Prime, big-endian, without leading zero bytes.
    pub p: Vec<u8>,
    /// Generator, big-endian, without leading zero bytes.
    pub g: Vec<u8>,
    /// The RFC 7919 group these parameters are, when they are one.
    pub group: Option<u16>,
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let skip = b.iter().take_while(|x| **x == 0).count();
    b.get(skip..).unwrap_or(&[])
}

impl DhParams {
    /// The parameters of an RFC 7919 group.
    pub(crate) fn named(group: u16) -> Option<Self> {
        let hex_p = match group {
            GROUP_FFDHE2048 => ffdhe::FFDHE2048_P,
            GROUP_FFDHE3072 => ffdhe::FFDHE3072_P,
            GROUP_FFDHE4096 => ffdhe::FFDHE4096_P,
            GROUP_FFDHE6144 => ffdhe::FFDHE6144_P,
            GROUP_FFDHE8192 => ffdhe::FFDHE8192_P,
            _ => return None,
        };
        let p = hex::decode(hex_p).ok()?;
        Some(Self {
            p,
            g: vec![2],
            group: Some(group),
        })
    }

    /// Explicit parameters, checked for shape: an odd prime candidate of
    /// [`MIN_DH_BITS`]..=[`MAX_DH_BITS`] bits and a generator in `2..p-1`. Primality is the
    /// persona author's responsibility (the values come from a reference capture).
    pub(crate) fn explicit(p: &[u8], g: &[u8]) -> Result<Self, &'static str> {
        let p = strip_zeros(p).to_vec();
        let g = strip_zeros(g).to_vec();
        let bits = bit_len(&p);
        if !(MIN_DH_BITS..=MAX_DH_BITS).contains(&bits) {
            return Err("prime must have 512 to 8192 bits");
        }
        if p.last().is_none_or(|b| b & 1 == 0) {
            return Err("prime must be odd");
        }
        let params = Self { p, g, group: None };
        let precision = params.precision();
        let gv =
            BoxedUint::from_be_slice(&params.g, precision).map_err(|_| "generator too long")?;
        let pv = BoxedUint::from_be_slice(&params.p, precision).map_err(|_| "prime too long")?;
        let one = BoxedUint::from_be_slice(&[1], precision).map_err(|_| "precision")?;
        if gv <= one || gv >= pv.wrapping_sub(&one) {
            return Err("generator must be within 2..p-1");
        }
        Ok(params)
    }

    /// Length of the prime in bytes.
    pub(crate) fn p_len(&self) -> usize {
        self.p.len()
    }

    /// Length of the prime in bits.
    pub(crate) fn bits(&self) -> usize {
        bit_len(&self.p)
    }

    fn precision(&self) -> u32 {
        let bits = self
            .p
            .len()
            .saturating_mul(8)
            .div_ceil(64)
            .saturating_mul(64);
        u32::try_from(bits.max(64)).unwrap_or(u32::MAX)
    }

    /// Default private-exponent length: at least twice the strength estimate RFC 7919 §5.2
    /// gives for a group of this size. Not observable on the wire (only in timing).
    pub(crate) fn default_exponent_bits(&self) -> usize {
        match self.bits() {
            0..=2048 => 225,
            2049..=3072 => 275,
            3073..=4096 => 325,
            4097..=6144 => 375,
            _ => 400,
        }
    }

    /// `base^exp mod p`, big-endian, left-padded to the length of `p`.
    fn pow(&self, base: &[u8], exp: &[u8]) -> Result<Vec<u8>, KxError> {
        let precision = self.precision();
        let p = BoxedUint::from_be_slice(&self.p, precision).map_err(|_| KxError)?;
        let odd = Odd::new(p).into_option().ok_or(KxError)?;
        let params = BoxedMontyParams::new_vartime(odd);
        let b = BoxedUint::from_be_slice(base, precision).map_err(|_| KxError)?;
        let exp_bits = u32::try_from(exp.len().saturating_mul(8).div_ceil(64).saturating_mul(64))
            .map_err(|_| KxError)?
            .max(64);
        let x = BoxedUint::from_be_slice(exp, exp_bits).map_err(|_| KxError)?;
        let out = BoxedMontyForm::new(b, &params).pow(&x).retrieve();
        let bytes = out.to_be_bytes();
        let skip = bytes.len().saturating_sub(self.p_len());
        let tail = bytes.get(skip..).ok_or(KxError)?;
        let mut padded = vec![0u8; self.p_len().saturating_sub(tail.len())];
        padded.extend_from_slice(tail);
        Ok(padded)
    }

    /// Checks a peer public value `1 < y < p-1` (RFC 7919 §5.1). `y` may carry leading zeros.
    fn check_public(&self, y: &[u8]) -> Result<(), KxError> {
        let y = strip_zeros(y);
        if y.len() > self.p_len() {
            return Err(KxError);
        }
        let precision = self.precision();
        let yv = BoxedUint::from_be_slice(y, precision).map_err(|_| KxError)?;
        let pv = BoxedUint::from_be_slice(&self.p, precision).map_err(|_| KxError)?;
        let one = BoxedUint::from_be_slice(&[1], precision).map_err(|_| KxError)?;
        if yv <= one || yv >= pv.wrapping_sub(&one) {
            return Err(KxError);
        }
        Ok(())
    }
}

fn bit_len(be: &[u8]) -> usize {
    let be = strip_zeros(be);
    let Some(top) = be.first() else {
        return 0;
    };
    let top_bits = 8usize.saturating_sub(usize::try_from(top.leading_zeros()).unwrap_or(8));
    be.len()
        .saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(top_bits)
}

/// An ephemeral finite-field key pair.
pub(crate) struct DhKey {
    pub params: DhParams,
    x: Vec<u8>,
    /// `g^x mod p`, left-padded to the length of `p`.
    pub public: Vec<u8>,
}

impl std::fmt::Debug for DhKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DhKey")
            .field("bits", &self.params.bits())
            .finish_non_exhaustive()
    }
}

impl DhKey {
    /// Generates a private exponent of exactly `exponent_bits` bits (capped below the size of
    /// `p`; 0 selects [`DhParams::default_exponent_bits`]) and the public value.
    pub(crate) fn generate(
        params: DhParams,
        exponent_bits: usize,
        env: &dyn Env,
    ) -> Result<Self, KxError> {
        let wanted = if exponent_bits == 0 {
            params.default_exponent_bits()
        } else {
            exponent_bits
        };
        let bits = wanted.clamp(2, params.bits().saturating_sub(1).max(2));
        let len = bits.div_ceil(8);
        let mut x = vec![0u8; len];
        env.fill_random(&mut x);
        let excess = len.saturating_mul(8).saturating_sub(bits);
        if let Some(first) = x.first_mut() {
            *first &= 0xffu8
                .checked_shr(u32::try_from(excess).unwrap_or(8))
                .unwrap_or(0);
            // Top bit set: the exponent has exactly `bits` bits and is at least 2.
            let top = 7u32.saturating_sub(u32::try_from(excess).unwrap_or(7));
            *first |= 1u8.checked_shl(top).unwrap_or(0);
        }
        let public = params.pow(&params.g, &x)?;
        Ok(Self { params, x, public })
    }

    /// The shared secret `y^x mod p` with the peer's public value, left-padded to the length
    /// of `p` (TLS 1.3, RFC 8446 §7.4.1). TLS ≤ 1.2 strips the leading zeros itself.
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, KxError> {
        self.params.check_public(peer)?;
        let z = self.params.pow(strip_zeros(peer), &self.x)?;
        if z.iter().all(|b| *b == 0) {
            return Err(KxError);
        }
        Ok(z)
    }
}

/// The TLS ≤ 1.2 premaster secret from a finite-field shared secret: leading zero bytes are
/// stripped (RFC 5246 §8.1.2).
pub(crate) fn strip_premaster(z: &[u8]) -> Vec<u8> {
    strip_zeros(z).to_vec()
}

/// A finite-field public value as sent in a TLS ≤ 1.2 `ServerKeyExchange`: padded to the
/// length of `p`, or minimal (at least one byte).
pub(crate) fn dh_public_encoding(public: &[u8], padded: bool) -> Vec<u8> {
    if padded {
        return public.to_vec();
    }
    let s = strip_zeros(public);
    if s.is_empty() { vec![0] } else { s.to_vec() }
}

const X25519_LEN: usize = 32;
const P256_LEN: usize = 65;
const P384_LEN: usize = 97;
const P521_LEN: usize = 133;
const X448_LEN: usize = 56;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM1024_EK_LEN: usize = 1568;

/// Server side of a TLS 1.3 key exchange: from the client's `key_share` for `group`, the
/// server's share and the shared secret. `ffdhe_exponent_bits` applies to finite-field groups
/// (0: default).
///
/// Hybrid layouts (draft-ietf-tls-ecdhe-mlkem): `X25519MLKEM768` puts the ML-KEM part first
/// in both shares and in the secret; `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` put the
/// ECDH part first.
pub(crate) fn respond13(
    group: u16,
    peer: &[u8],
    ffdhe_exponent_bits: usize,
    env: &dyn Env,
) -> Result<(Vec<u8>, Vec<u8>), KxError> {
    match group {
        GROUP_X25519 | GROUP_P256 | GROUP_P384 | GROUP_X448 | GROUP_P521 => {
            let eph = Ephemeral::generate(group, env).ok_or(KxError)?;
            let shared = eph.agree(peer)?;
            Ok((eph.public, shared))
        }
        GROUP_FFDHE2048 | GROUP_FFDHE3072 | GROUP_FFDHE4096 | GROUP_FFDHE6144 | GROUP_FFDHE8192 => {
            let params = DhParams::named(group).ok_or(KxError)?;
            if peer.len() != params.p_len() {
                return Err(KxError);
            }
            let key = DhKey::generate(params, ffdhe_exponent_bits, env)?;
            let shared = key.agree(peer)?;
            Ok((key.public, shared))
        }
        GROUP_X25519_MLKEM768 => {
            if peer.len() != MLKEM768_EK_LEN.saturating_add(X25519_LEN) {
                return Err(KxError);
            }
            let (ek, classical) = peer.split_at(MLKEM768_EK_LEN);
            let (ct, k) = mlkem768_encapsulate(ek, env)?;
            let eph = Ephemeral::generate(GROUP_X25519, env).ok_or(KxError)?;
            let ecdh = eph.agree(classical)?;
            let mut public = ct;
            public.extend_from_slice(&eph.public);
            let mut shared = k;
            shared.extend_from_slice(&ecdh);
            Ok((public, shared))
        }
        GROUP_SECP256R1_MLKEM768 => {
            if peer.len() != P256_LEN.saturating_add(MLKEM768_EK_LEN) {
                return Err(KxError);
            }
            let (classical, ek) = peer.split_at(P256_LEN);
            let eph = Ephemeral::generate(GROUP_P256, env).ok_or(KxError)?;
            let ecdh = eph.agree(classical)?;
            let (ct, k) = mlkem768_encapsulate(ek, env)?;
            let mut public = eph.public;
            public.extend_from_slice(&ct);
            let mut shared = ecdh;
            shared.extend_from_slice(&k);
            Ok((public, shared))
        }
        GROUP_SECP384R1_MLKEM1024 => {
            if peer.len() != P384_LEN.saturating_add(MLKEM1024_EK_LEN) {
                return Err(KxError);
            }
            let (classical, ek) = peer.split_at(P384_LEN);
            let eph = Ephemeral::generate(GROUP_P384, env).ok_or(KxError)?;
            let ecdh = eph.agree(classical)?;
            let (ct, k) = mlkem1024_encapsulate(ek, env)?;
            let mut public = eph.public;
            public.extend_from_slice(&ct);
            let mut shared = ecdh;
            shared.extend_from_slice(&k);
            Ok((public, shared))
        }
        _ => Err(KxError),
    }
}

/// ML-KEM-768 encapsulation against the client's key: (ciphertext, shared key). The key is
/// rejected unless it passes FIPS 203's encapsulation-key check.
fn mlkem768_encapsulate(ek: &[u8], env: &dyn Env) -> Result<(Vec<u8>, Vec<u8>), KxError> {
    use ml_kem::Encapsulate;
    let key = ml_kem::array::Array::try_from(ek).map_err(|_| KxError)?;
    let ek = ml_kem::EncapsulationKey768::new(&key).map_err(|_| KxError)?;
    let (ct, k) = ek.encapsulate_with_rng(&mut crate::crypto::EnvRng(env));
    Ok((ct.as_slice().to_vec(), k.as_slice().to_vec()))
}

/// ML-KEM-1024 encapsulation against the client's key.
fn mlkem1024_encapsulate(ek: &[u8], env: &dyn Env) -> Result<(Vec<u8>, Vec<u8>), KxError> {
    use ml_kem::Encapsulate;
    let key = ml_kem::array::Array::try_from(ek).map_err(|_| KxError)?;
    let ek = ml_kem::EncapsulationKey1024::new(&key).map_err(|_| KxError)?;
    let (ct, k) = ek.encapsulate_with_rng(&mut crate::crypto::EnvRng(env));
    Ok((ct.as_slice().to_vec(), k.as_slice().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_value_is_padded_or_minimal() {
        assert_eq!(dh_public_encoding(&[0, 0, 1, 0], true), [0, 0, 1, 0]);
        assert_eq!(dh_public_encoding(&[0, 0, 1, 0], false), [1, 0]);
        assert_eq!(dh_public_encoding(&[0, 0], false), [0]);
    }

    #[test]
    fn every_group_agrees_with_itself() {
        let env = rsh_base::TestEnv::default();
        for g in EC_GROUPS {
            let a = Ephemeral::generate(*g, &env).expect("implemented");
            let b = Ephemeral::generate(*g, &env).expect("implemented");
            let s1 = a.agree(&b.public).expect("valid point");
            let s2 = b.agree(&a.public).expect("valid point");
            assert_eq!(s1, s2);
        }
    }

    /// RFC 7748 §6.2.
    #[test]
    fn x448_matches_the_rfc_vectors() {
        let key = |hex_key: &str| <[u8; X448_LEN]>::try_from(hex::decode(hex_key).expect("hex"));
        let alice = key("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
             d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b")
        .expect("length");
        let bob_public = key("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
             27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609")
        .expect("length");
        let alice_public = key("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
             22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0")
        .expect("length");
        assert_eq!(
            x448::x448_unchecked(alice, x448::X448_BASEPOINT_BYTES),
            alice_public
        );
        let ours = Ephemeral {
            group: GROUP_X448,
            secret: Secret::X448(alice),
            public: alice_public.to_vec(),
        };
        assert_eq!(
            hex::encode(ours.agree(&bob_public).expect("point")),
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
             b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
        );
    }

    /// RFC 7748 §5.2, the first X448 vector: a scalar and a point that are not a key pair.
    #[test]
    fn x448_multiplies_an_arbitrary_point() {
        let bytes = |h: &str| <[u8; X448_LEN]>::try_from(hex::decode(h).expect("hex")).expect("56");
        let scalar = bytes(
            "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121\
             700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
        );
        let point = bytes(
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9\
             814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
        );
        assert_eq!(
            x448::x448_unchecked(scalar, point),
            bytes(
                "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f\
                 e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"
            )
        );
    }

    #[test]
    fn small_order_and_misshapen_points_are_refused() {
        let env = rsh_base::TestEnv::default();
        let x = Ephemeral::generate(GROUP_X448, &env).expect("implemented");
        assert!(x.agree(&[0u8; X448_LEN]).is_err());
        assert!(x.agree(&[1u8; X448_LEN - 1]).is_err());
        let p = Ephemeral::generate(GROUP_P521, &env).expect("implemented");
        assert_eq!(p.public.len(), P521_LEN);
        assert!(p.agree(&[4u8; P521_LEN]).is_err());
        let mut compressed = p.public.clone();
        compressed.truncate(67);
        compressed[0] = 2;
        assert!(p.agree(&compressed).is_err());
    }

    #[test]
    fn rejects_garbage_points() {
        let env = rsh_base::TestEnv::default();
        let a = Ephemeral::generate(GROUP_P256, &env).expect("implemented");
        assert!(a.agree(&[4u8; 65]).is_err());
        assert!(a.agree(&[]).is_err());
        let x = Ephemeral::generate(GROUP_X25519, &env).expect("implemented");
        assert!(x.agree(&[0u8; 32]).is_err());
        assert!(x.agree(&[1u8; 31]).is_err());
    }
}
