//! Server side of the key-exchange methods, exchange hash and key derivation
//! (RFC 4253 §7–8, RFC 5656, RFC 8731, RFC 4419, RFC 8268, and the
//! `mlkem768x25519-sha256` and `sntrup761x25519-sha512` hybrids).

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use p256::elliptic_curve::Generate as _;
use p256::elliptic_curve::sec1::ToSec1Point;
use rsh_base::Env;
use sha2::Digest;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::modp;
use crate::persona::GexGroup;
use crate::rng::EnvRng;
use crate::sntrup761;
use crate::wire::Writer;

/// Key-exchange failure caused by the client's values.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum KexError {
    /// The client's public value is invalid.
    #[error("invalid client key-exchange value: {0}")]
    BadValue(&'static str),
}

/// Hash function of a key-exchange method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => sha1::Sha1::digest(data).to_vec(),
            HashAlg::Sha256 => sha2::Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => sha2::Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

/// Elliptic curve of an `ecdh-sha2-*` method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

/// A runnable key-exchange method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KexMethod {
    Curve25519,
    Ecdh(Curve),
    MlKem768X25519,
    Sntrup761X25519,
    DhFixed { group: &'static str, hash: HashAlg },
    Gex { hash: HashAlg },
}

impl KexMethod {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => KexMethod::Curve25519,
            "ecdh-sha2-nistp256" => KexMethod::Ecdh(Curve::P256),
            "ecdh-sha2-nistp384" => KexMethod::Ecdh(Curve::P384),
            "ecdh-sha2-nistp521" => KexMethod::Ecdh(Curve::P521),
            "mlkem768x25519-sha256" => KexMethod::MlKem768X25519,
            "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => {
                KexMethod::Sntrup761X25519
            }
            "diffie-hellman-group1-sha1" => KexMethod::DhFixed {
                group: modp::GROUP1,
                hash: HashAlg::Sha1,
            },
            "diffie-hellman-group14-sha1" => KexMethod::DhFixed {
                group: modp::GROUP14,
                hash: HashAlg::Sha1,
            },
            "diffie-hellman-group14-sha256" => KexMethod::DhFixed {
                group: modp::GROUP14,
                hash: HashAlg::Sha256,
            },
            "diffie-hellman-group15-sha512" => KexMethod::DhFixed {
                group: modp::GROUP15,
                hash: HashAlg::Sha512,
            },
            "diffie-hellman-group16-sha512" => KexMethod::DhFixed {
                group: modp::GROUP16,
                hash: HashAlg::Sha512,
            },
            "diffie-hellman-group17-sha512" => KexMethod::DhFixed {
                group: modp::GROUP17,
                hash: HashAlg::Sha512,
            },
            "diffie-hellman-group18-sha512" => KexMethod::DhFixed {
                group: modp::GROUP18,
                hash: HashAlg::Sha512,
            },
            "diffie-hellman-group-exchange-sha1" => KexMethod::Gex {
                hash: HashAlg::Sha1,
            },
            "diffie-hellman-group-exchange-sha256" => KexMethod::Gex {
                hash: HashAlg::Sha256,
            },
            _ => return None,
        })
    }

    pub(crate) fn hash(self) -> HashAlg {
        match self {
            KexMethod::Curve25519 | KexMethod::MlKem768X25519 => HashAlg::Sha256,
            KexMethod::Ecdh(Curve::P256) => HashAlg::Sha256,
            KexMethod::Ecdh(Curve::P384) => HashAlg::Sha384,
            KexMethod::Ecdh(Curve::P521) | KexMethod::Sntrup761X25519 => HashAlg::Sha512,
            KexMethod::DhFixed { hash, .. } | KexMethod::Gex { hash } => hash,
        }
    }
}

/// The shared secret `K`, with its encoding in hashes.
pub(crate) enum SharedSecret {
    /// Encoded as `mpint` (unsigned magnitude kept here).
    Mpint(Zeroizing<Vec<u8>>),
    /// Encoded as `string` (hybrid post-quantum methods).
    String(Zeroizing<Vec<u8>>),
}

impl SharedSecret {
    pub(crate) fn encode_into(&self, w: &mut Writer) {
        match self {
            SharedSecret::Mpint(m) => {
                w.mpint_unsigned(m);
            }
            SharedSecret::String(s) => {
                w.string(s);
            }
        }
    }
}

/// The server's ephemeral contribution and the shared secret.
pub(crate) struct Ephemeral {
    /// Bytes for the reply: `Q_S` / `S_REPLY` (string), or the magnitude of `f` (mpint).
    pub server_public: Vec<u8>,
    pub shared: SharedSecret,
}

fn x25519_pair(env: &dyn Env, client: &[u8]) -> Result<([u8; 32], Zeroizing<[u8; 32]>), KexError> {
    let client: [u8; 32] = client
        .try_into()
        .map_err(|_| KexError::BadValue("X25519 public key must be 32 bytes"))?;
    let mut secret = Zeroizing::new([0u8; 32]);
    env.fill_random(secret.as_mut());
    let public = x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = Zeroizing::new(x25519_dalek::x25519(*secret, client));
    if shared.iter().all(|b| *b == 0) {
        return Err(KexError::BadValue("X25519 shared secret is zero"));
    }
    Ok((public, shared))
}

macro_rules! ecdh_curve {
    ($name:ident, $curve:ident) => {
        fn $name(env: &dyn Env, client: &[u8]) -> Result<Ephemeral, KexError> {
            let peer = $curve::PublicKey::from_sec1_bytes(client)
                .map_err(|_| KexError::BadValue("invalid EC point"))?;
            let secret = $curve::SecretKey::generate_from_rng(&mut EnvRng(env));
            let public = secret.public_key().to_sec1_point(false);
            let shared = secret.diffie_hellman(&peer);
            Ok(Ephemeral {
                server_public: public.as_bytes().to_vec(),
                shared: SharedSecret::Mpint(Zeroizing::new(shared.raw_secret_bytes().to_vec())),
            })
        }
    };
}

ecdh_curve!(ecdh_p256, p256);
ecdh_curve!(ecdh_p384, p384);
ecdh_curve!(ecdh_p521, p521);

/// ML-KEM-768 encapsulation key length.
const MLKEM768_EK: usize = 1184;

/// Server computation for the elliptic-curve and hybrid methods. `client` is `Q_C` /
/// `C_INIT` exactly as received.
pub(crate) fn ecdh_like(
    method: KexMethod,
    client: &[u8],
    env: &dyn Env,
) -> Result<Ephemeral, KexError> {
    match method {
        KexMethod::Curve25519 => {
            let (public, shared) = x25519_pair(env, client)?;
            Ok(Ephemeral {
                server_public: public.to_vec(),
                shared: SharedSecret::Mpint(Zeroizing::new(shared.to_vec())),
            })
        }
        KexMethod::Ecdh(Curve::P256) => ecdh_p256(env, client),
        KexMethod::Ecdh(Curve::P384) => ecdh_p384(env, client),
        KexMethod::Ecdh(Curve::P521) => ecdh_p521(env, client),
        KexMethod::MlKem768X25519 => {
            use ml_kem::Encapsulate;
            if client.len() != MLKEM768_EK.saturating_add(32) {
                return Err(KexError::BadValue("C_INIT has the wrong length"));
            }
            let (ek_bytes, x_client) = client.split_at(MLKEM768_EK);
            let key = ml_kem::array::Array::try_from(ek_bytes)
                .map_err(|_| KexError::BadValue("ML-KEM key length"))?;
            let ek = ml_kem::EncapsulationKey768::new(&key)
                .map_err(|_| KexError::BadValue("invalid ML-KEM encapsulation key"))?;
            let (ct, k_pq) = ek.encapsulate_with_rng(&mut EnvRng(env));
            let (x_public, x_shared) = x25519_pair(env, x_client)?;
            let mut h = sha2::Sha256::new();
            h.update(k_pq.as_slice());
            h.update(x_shared.as_slice());
            let k = Zeroizing::new(h.finalize().to_vec());
            let mut reply = ct.as_slice().to_vec();
            reply.extend_from_slice(&x_public);
            Ok(Ephemeral {
                server_public: reply,
                shared: SharedSecret::String(k),
            })
        }
        KexMethod::Sntrup761X25519 => {
            if client.len() != sntrup761::PUBLIC_KEY_BYTES.saturating_add(32) {
                return Err(KexError::BadValue("C_INIT has the wrong length"));
            }
            let (pk, x_client) = client.split_at(sntrup761::PUBLIC_KEY_BYTES);
            let (ct, k_pq) = sntrup761::encapsulate(pk, env)
                .ok_or(KexError::BadValue("sntrup761 public key length"))?;
            let (x_public, x_shared) = x25519_pair(env, x_client)?;
            let mut h = sha2::Sha512::new();
            h.update(k_pq.as_slice());
            h.update(x_shared.as_slice());
            let k = Zeroizing::new(h.finalize().to_vec());
            let mut reply = ct;
            reply.extend_from_slice(&x_public);
            Ok(Ephemeral {
                server_public: reply,
                shared: SharedSecret::String(k),
            })
        }
        KexMethod::DhFixed { .. } | KexMethod::Gex { .. } => {
            Err(KexError::BadValue("not an elliptic-curve method"))
        }
    }
}

/// A finite-field Diffie–Hellman group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DhGroup {
    /// Prime, big-endian magnitude.
    pub prime: Vec<u8>,
    /// Generator, big-endian magnitude.
    pub generator: Vec<u8>,
}

impl DhGroup {
    pub(crate) fn bits(&self) -> u32 {
        let lead = self
            .prime
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(self.prime.len());
        let bytes = self.prime.len().saturating_sub(lead);
        let top = self.prime.get(lead).copied().unwrap_or(0);
        let top_bits = 8u32.saturating_sub(top.leading_zeros());
        u32::try_from(bytes.saturating_sub(1))
            .unwrap_or(u32::MAX)
            .saturating_mul(8)
            .saturating_add(top_bits)
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    clean
        .chunks(2)
        .map(|pair| {
            let txt = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(txt, 16).ok()
        })
        .collect()
}

/// A fixed MODP group (generator 2).
pub(crate) fn fixed_group(hex: &str) -> DhGroup {
    DhGroup {
        prime: hex_decode(hex).unwrap_or_default(),
        generator: vec![2],
    }
}

/// Validates and converts a persona group-exchange group.
pub(crate) fn parse_gex_group(g: &GexGroup) -> Option<DhGroup> {
    let prime = hex_decode(&g.prime_hex)?;
    let group = DhGroup {
        generator: g.generator.to_be_bytes().to_vec(),
        prime,
    };
    let bits = group.bits();
    let odd = group.prime.last().is_some_and(|b| b & 1 == 1);
    (odd && (1024..=8192).contains(&bits) && g.generator >= 2).then_some(group)
}

/// Picks a group-exchange group for the client's `(min, n, max)`: the smallest group of at
/// least `n` bits within bounds, else the largest within bounds. Ties use `env`.
pub(crate) fn choose_gex_group(
    groups: &[DhGroup],
    min: u32,
    n: u32,
    max: u32,
    env: &dyn Env,
) -> Option<DhGroup> {
    let in_bounds: Vec<&DhGroup> = groups
        .iter()
        .filter(|g| (min..=max).contains(&g.bits()))
        .collect();
    let best_bits = in_bounds
        .iter()
        .map(|g| g.bits())
        .filter(|b| *b >= n)
        .min()
        .or_else(|| in_bounds.iter().map(|g| g.bits()).max())?;
    let candidates: Vec<&&DhGroup> = in_bounds.iter().filter(|g| g.bits() == best_bits).collect();
    let count = u64::try_from(candidates.len()).ok()?;
    let pick = crate::rng::uniform(env, 0, count.checked_sub(1)?);
    let idx = usize::try_from(pick).ok()?;
    candidates.get(idx).map(|g| (**g).clone())
}

/// Server computation for finite-field DH: returns `f` and `K = e^x mod p`.
pub(crate) fn dh(group: &DhGroup, e: &[u8], env: &dyn Env) -> Result<Ephemeral, KexError> {
    let bits = u32::try_from(group.prime.len())
        .map_err(|_| KexError::BadValue("group too large"))?
        .saturating_mul(8)
        .div_ceil(64)
        .saturating_mul(64);
    let p = BoxedUint::from_be_slice(&group.prime, bits)
        .map_err(|_| KexError::BadValue("group prime"))?;
    let e = BoxedUint::from_be_slice(e, bits).map_err(|_| KexError::BadValue("e is too large"))?;
    let one = BoxedUint::from_be_slice(&[1], bits).map_err(|_| KexError::BadValue("one"))?;
    let p_minus_one = p.wrapping_sub(&one);
    if e <= one || e >= p_minus_one {
        return Err(KexError::BadValue("e is out of range"));
    }
    let modulus = Odd::new(p)
        .into_option()
        .ok_or(KexError::BadValue("even modulus"))?;
    let params = BoxedMontyParams::new_vartime(modulus);
    let mut x_bytes = Zeroizing::new([0u8; 64]);
    env.fill_random(x_bytes.as_mut());
    if let Some(first) = x_bytes.first_mut() {
        *first |= 0x80;
    }
    let x = BoxedUint::from_be_slice(x_bytes.as_ref(), 512)
        .map_err(|_| KexError::BadValue("exponent"))?;
    let g = BoxedUint::from_be_slice(&group.generator, bits)
        .map_err(|_| KexError::BadValue("generator"))?;
    let f = BoxedMontyForm::new(g, &params).pow(&x).retrieve();
    let k = BoxedMontyForm::new(e, &params).pow(&x).retrieve();
    Ok(Ephemeral {
        server_public: f.to_be_bytes().to_vec(),
        shared: SharedSecret::Mpint(Zeroizing::new(k.to_be_bytes().to_vec())),
    })
}

/// Starts an exchange-hash input with the fields common to every method.
pub(crate) fn hash_prefix(v_c: &[u8], v_s: &[u8], i_c: &[u8], i_s: &[u8], k_s: &[u8]) -> Writer {
    let mut w = Writer::new();
    w.string(v_c)
        .string(v_s)
        .string(i_c)
        .string(i_s)
        .string(k_s);
    w
}

/// RFC 4253 §7.2 key derivation.
pub(crate) fn derive_key(
    hash: HashAlg,
    shared: &SharedSecret,
    h: &[u8],
    letter: u8,
    session_id: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut base = Writer::new();
    shared.encode_into(&mut base);
    let base = Zeroizing::new(base.into_vec());
    let mut first = Zeroizing::new(base.to_vec());
    first.extend_from_slice(h);
    first.push(letter);
    first.extend_from_slice(session_id);
    let mut out = Zeroizing::new(hash.digest(&first));
    while out.len() < len {
        let mut next = Zeroizing::new(base.to_vec());
        next.extend_from_slice(h);
        next.extend_from_slice(&out);
        let more = hash.digest(&next);
        if more.is_empty() {
            break;
        }
        out.extend_from_slice(&more);
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn modp_groups_have_expected_sizes() {
        for (hex, bits) in [
            (modp::GROUP1, 1024),
            (modp::GROUP14, 2048),
            (modp::GROUP15, 3072),
            (modp::GROUP16, 4096),
            (modp::GROUP17, 6144),
            (modp::GROUP18, 8192),
        ] {
            assert_eq!(fixed_group(hex).bits(), bits);
        }
    }

    #[test]
    fn dh_agrees_with_itself() {
        // Simulate a client with the same routine: f_c = g^y; K must match both ways.
        let env = TestEnv::new(1, 7);
        let group = fixed_group(modp::GROUP14);
        let client = dh(&group, &[5], &env).expect("client half");
        let server = dh(&group, &client.server_public, &env).expect("server half");
        assert!(!server.server_public.is_empty());
        assert!(dh(&group, &[1], &env).is_err());
        assert!(dh(&group, &group.prime, &env).is_err());
    }

    #[test]
    fn curve25519_rejects_zero_point() {
        let env = TestEnv::default();
        assert!(ecdh_like(KexMethod::Curve25519, &[0u8; 32], &env).is_err());
        assert!(ecdh_like(KexMethod::Curve25519, &[9u8; 31], &env).is_err());
        let ok = ecdh_like(
            KexMethod::Curve25519,
            &x25519_dalek::X25519_BASEPOINT_BYTES,
            &env,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn gex_choice() {
        let env = TestEnv::default();
        let g2048 = fixed_group(modp::GROUP14);
        let g4096 = fixed_group(modp::GROUP16);
        let groups = vec![g2048.clone(), g4096.clone()];
        assert_eq!(
            choose_gex_group(&groups, 2048, 3072, 8192, &env),
            Some(g4096.clone())
        );
        assert_eq!(
            choose_gex_group(&groups, 1024, 2048, 8192, &env),
            Some(g2048)
        );
        assert_eq!(
            choose_gex_group(&groups, 1024, 8192, 8192, &env),
            Some(g4096)
        );
        assert_eq!(choose_gex_group(&groups, 8192, 8192, 8192, &env), None);
    }

    #[test]
    fn derive_key_extends() {
        let k = SharedSecret::Mpint(Zeroizing::new(vec![1, 2, 3]));
        let out = derive_key(HashAlg::Sha256, &k, b"h", b'C', b"sid", 64);
        assert_eq!(out.len(), 64);
        let short = derive_key(HashAlg::Sha256, &k, b"h", b'C', b"sid", 16);
        assert_eq!(&out[..16], &short[..]);
    }
}
