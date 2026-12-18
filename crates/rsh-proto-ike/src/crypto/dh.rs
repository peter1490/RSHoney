//! Diffie-Hellman groups: MODP (RFC 2409, RFC 3526), ECP (RFC 5903), Brainpool P-256 and
//! P-384 (RFC 6954, same encoding as RFC 5903) and Curve25519 (RFC 8031).
//!
//! The MODP primes were generated from the RFC formula
//! `p = 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + k)` and checked to be safe primes;
//! the shared groups also match the independent copy in `rsh-proto-ssh`.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use p256::elliptic_curve::Generate as _;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{CryptoError, EnvRng};

/// A Diffie-Hellman group this crate can compute, by IANA transform identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DhGroup {
    Modp768,
    Modp1024,
    Modp1536,
    Modp2048,
    Modp3072,
    Modp4096,
    Modp6144,
    Modp8192,
    Ecp256,
    Ecp384,
    Ecp521,
    Curve25519,
    /// brainpoolP256r1 (group 28).
    Brainpool256,
    /// brainpoolP384r1 (group 29).
    Brainpool384,
}

impl DhGroup {
    /// The group for an IANA "Transform Type 4" / IKEv1 "Group Description" value.
    pub fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            1 => Self::Modp768,
            2 => Self::Modp1024,
            5 => Self::Modp1536,
            14 => Self::Modp2048,
            15 => Self::Modp3072,
            16 => Self::Modp4096,
            17 => Self::Modp6144,
            18 => Self::Modp8192,
            19 => Self::Ecp256,
            20 => Self::Ecp384,
            21 => Self::Ecp521,
            28 => Self::Brainpool256,
            29 => Self::Brainpool384,
            31 => Self::Curve25519,
            _ => return None,
        })
    }

    /// IANA identifier.
    pub fn id(self) -> u16 {
        match self {
            Self::Modp768 => 1,
            Self::Modp1024 => 2,
            Self::Modp1536 => 5,
            Self::Modp2048 => 14,
            Self::Modp3072 => 15,
            Self::Modp4096 => 16,
            Self::Modp6144 => 17,
            Self::Modp8192 => 18,
            Self::Ecp256 => 19,
            Self::Ecp384 => 20,
            Self::Ecp521 => 21,
            Self::Brainpool256 => 28,
            Self::Brainpool384 => 29,
            Self::Curve25519 => 31,
        }
    }

    fn prime_hex(self) -> Option<&'static str> {
        Some(match self {
            Self::Modp768 => MODP768,
            Self::Modp1024 => MODP1024,
            Self::Modp1536 => MODP1536,
            Self::Modp2048 => MODP2048,
            Self::Modp3072 => MODP3072,
            Self::Modp4096 => MODP4096,
            Self::Modp6144 => MODP6144,
            Self::Modp8192 => MODP8192,
            _ => return None,
        })
    }

    /// Length of the key exchange data on the wire.
    pub fn public_len(self) -> usize {
        match self {
            Self::Ecp256 | Self::Brainpool256 => 64,
            Self::Ecp384 | Self::Brainpool384 => 96,
            Self::Ecp521 => 132,
            Self::Curve25519 => 32,
            modp => modp.prime_hex().map(|h| h.len() / 2).unwrap_or(0),
        }
    }

    /// Whether IKEv1 defines this group (Curve25519 is IKEv2 only, RFC 8031).
    pub fn defined_for_ikev1(self) -> bool {
        self != Self::Curve25519
    }
}

/// An ephemeral key pair.
pub struct KeyPair {
    pub group: DhGroup,
    secret: Zeroizing<Vec<u8>>,
    /// Key exchange data as sent on the wire.
    pub public: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("group", &self.group)
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

fn modp_params(group: DhGroup) -> Result<(BoxedMontyParams, u32, BoxedUint), CryptoError> {
    let hex = group.prime_hex().ok_or(CryptoError::Unsupported("group"))?;
    let bytes = hex::decode(hex).map_err(|_| CryptoError::Unsupported("group prime"))?;
    let bits = u32::try_from(bytes.len())
        .map_err(|_| CryptoError::Unsupported("group"))?
        .saturating_mul(8);
    let p = BoxedUint::from_be_slice(&bytes, bits).map_err(|_| CryptoError::Invalid("prime"))?;
    let odd = Odd::new(p.clone())
        .into_option()
        .ok_or(CryptoError::Invalid("prime"))?;
    Ok((BoxedMontyParams::new_vartime(odd), bits, p))
}

fn modp_pow(group: DhGroup, base: &[u8], exp: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (params, bits, p) = modp_params(group)?;
    let b = BoxedUint::from_be_slice(base, bits).map_err(|_| CryptoError::Invalid("value"))?;
    let one = BoxedUint::from_be_slice(&[1], bits).map_err(|_| CryptoError::Invalid("one"))?;
    let p_minus_one = p.wrapping_sub(&one);
    if b <= one || b >= p_minus_one {
        return Err(CryptoError::Invalid("public value out of range"));
    }
    let exp_bits = u32::try_from(exp.len())
        .map_err(|_| CryptoError::Invalid("exponent"))?
        .saturating_mul(8)
        .div_ceil(64)
        .saturating_mul(64);
    let x = BoxedUint::from_be_slice(exp, exp_bits).map_err(|_| CryptoError::Invalid("exp"))?;
    let out = BoxedMontyForm::new(b, &params).pow(&x).retrieve();
    // Big-endian, padded to the length of the modulus (RFC 7296 §2.14).
    Ok(out.to_be_bytes().to_vec())
}

macro_rules! ecp {
    ($curve:ident, $secret:expr, $peer:expr) => {{
        let secret = $curve::SecretKey::from_slice($secret)
            .map_err(|_| CryptoError::Invalid("EC secret"))?;
        match $peer {
            None => {
                let point = secret.public_key().to_sec1_point(false);
                Ok(point.as_bytes().get(1..).unwrap_or(&[]).to_vec())
            }
            Some(peer) => {
                let mut sec1 = Vec::with_capacity(peer.len().saturating_add(1));
                sec1.push(4u8);
                sec1.extend_from_slice(peer);
                let pk = $curve::PublicKey::from_sec1_bytes(&sec1)
                    .map_err(|_| CryptoError::Invalid("EC point"))?;
                let shared =
                    $curve::ecdh::diffie_hellman(secret.to_nonzero_scalar(), pk.as_affine());
                Ok(shared.raw_secret_bytes().to_vec())
            }
        }
    }};
}

/// ECDH on a curve without an `ecdh` module: the x coordinate of `secret * peer`.
macro_rules! ecp_generic {
    ($curve:ty, $secret:expr, $peer:expr) => {{
        use bp256::elliptic_curve::point::AffineCoordinates as _;
        type Sk = bp256::elliptic_curve::SecretKey<$curve>;
        type Pk = bp256::elliptic_curve::PublicKey<$curve>;
        let secret = Sk::from_slice($secret).map_err(|_| CryptoError::Invalid("EC secret"))?;
        match $peer {
            None => {
                let point = secret.public_key().to_sec1_point(false);
                Ok(point.as_bytes().get(1..).unwrap_or(&[]).to_vec())
            }
            Some(peer) => {
                let mut sec1 = Vec::with_capacity(peer.len().saturating_add(1));
                sec1.push(4u8);
                sec1.extend_from_slice(peer);
                let pk =
                    Pk::from_sec1_bytes(&sec1).map_err(|_| CryptoError::Invalid("EC point"))?;
                let shared = (pk.to_projective() * *secret.to_nonzero_scalar()).to_affine();
                Ok(shared.x().to_vec())
            }
        }
    }};
}

fn ecp_op(group: DhGroup, secret: &[u8], peer: Option<&[u8]>) -> Result<Vec<u8>, CryptoError> {
    if let Some(p) = peer
        && p.len() != group.public_len()
    {
        return Err(CryptoError::Invalid("key exchange data length"));
    }
    match group {
        DhGroup::Ecp256 => ecp!(p256, secret, peer),
        DhGroup::Ecp384 => ecp!(p384, secret, peer),
        DhGroup::Ecp521 => ecp!(p521, secret, peer),
        DhGroup::Brainpool256 => ecp_generic!(bp256::BrainpoolP256r1, secret, peer),
        DhGroup::Brainpool384 => ecp_generic!(bp384::BrainpoolP384r1, secret, peer),
        _ => Err(CryptoError::Unsupported("group")),
    }
}

fn x25519_op(secret: &[u8], peer: Option<&[u8]>) -> Result<Vec<u8>, CryptoError> {
    let s: [u8; 32] = secret
        .try_into()
        .map_err(|_| CryptoError::Invalid("X25519 secret"))?;
    let u: [u8; 32] = match peer {
        None => x25519_dalek::X25519_BASEPOINT_BYTES,
        Some(p) => p
            .try_into()
            .map_err(|_| CryptoError::Invalid("key exchange data length"))?,
    };
    let out = x25519_dalek::x25519(s, u);
    if peer.is_some() && out.iter().all(|b| *b == 0) {
        return Err(CryptoError::Invalid("X25519 shared secret is zero"));
    }
    Ok(out.to_vec())
}

/// Public value for a given secret (deterministic; used for known-answer tests and by
/// [`generate`]).
pub fn public_from_secret(group: DhGroup, secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match group {
        DhGroup::Ecp256
        | DhGroup::Ecp384
        | DhGroup::Ecp521
        | DhGroup::Brainpool256
        | DhGroup::Brainpool384 => ecp_op(group, secret, None),
        DhGroup::Curve25519 => x25519_op(secret, None),
        modp => modp_generator_pow(modp, secret),
    }
}

fn modp_generator_pow(group: DhGroup, secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (params, bits, _) = modp_params(group)?;
    let g = BoxedUint::from_be_slice(&[2], bits).map_err(|_| CryptoError::Invalid("g"))?;
    let exp_bits = u32::try_from(secret.len())
        .map_err(|_| CryptoError::Invalid("exponent"))?
        .saturating_mul(8)
        .div_ceil(64)
        .saturating_mul(64);
    let x = BoxedUint::from_be_slice(secret, exp_bits).map_err(|_| CryptoError::Invalid("x"))?;
    Ok(BoxedMontyForm::new(g, &params)
        .pow(&x)
        .retrieve()
        .to_be_bytes()
        .to_vec())
}

/// Shared secret for `secret` and the peer's key exchange data. MODP results are padded to
/// the modulus length; ECP results are the x coordinate (RFC 5903 §7).
pub fn shared_from_secret(
    group: DhGroup,
    secret: &[u8],
    peer_public: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let out = match group {
        DhGroup::Ecp256
        | DhGroup::Ecp384
        | DhGroup::Ecp521
        | DhGroup::Brainpool256
        | DhGroup::Brainpool384 => ecp_op(group, secret, Some(peer_public))?,
        DhGroup::Curve25519 => x25519_op(secret, Some(peer_public))?,
        modp => {
            if peer_public.len() != modp.public_len() {
                return Err(CryptoError::Invalid("key exchange data length"));
            }
            modp_pow(modp, peer_public, secret)?
        }
    };
    Ok(Zeroizing::new(out))
}

/// Generates an ephemeral key pair with randomness from `env`.
pub fn generate(group: DhGroup, env: &dyn Env) -> Result<KeyPair, CryptoError> {
    let secret = match group {
        DhGroup::Ecp256 => p256::SecretKey::generate_from_rng(&mut EnvRng(env))
            .to_bytes()
            .to_vec(),
        DhGroup::Ecp384 => p384::SecretKey::generate_from_rng(&mut EnvRng(env))
            .to_bytes()
            .to_vec(),
        DhGroup::Ecp521 => p521::SecretKey::generate_from_rng(&mut EnvRng(env))
            .to_bytes()
            .to_vec(),
        DhGroup::Brainpool256 => {
            bp256::elliptic_curve::SecretKey::<bp256::BrainpoolP256r1>::generate_from_rng(
                &mut EnvRng(env),
            )
            .to_bytes()
            .to_vec()
        }
        DhGroup::Brainpool384 => {
            bp384::elliptic_curve::SecretKey::<bp384::BrainpoolP384r1>::generate_from_rng(
                &mut EnvRng(env),
            )
            .to_bytes()
            .to_vec()
        }
        DhGroup::Curve25519 => {
            let mut s = vec![0u8; 32];
            env.fill_random(&mut s);
            s
        }
        _ => {
            // 512-bit exponent with the top bit set: below every supported modulus.
            let mut s = vec![0u8; 64];
            env.fill_random(&mut s);
            if let Some(first) = s.first_mut() {
                *first |= 0x80;
            }
            s
        }
    };
    let secret = Zeroizing::new(secret);
    let public = public_from_secret(group, &secret)?;
    Ok(KeyPair {
        group,
        secret,
        public,
    })
}

impl KeyPair {
    /// Shared secret with the peer's key exchange data.
    pub fn agree(&self, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        shared_from_secret(self.group, &self.secret, peer_public)
    }
}

const MODP768: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF",
);
const MODP1024: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
);
const MODP1536: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF",
);
const MODP2048: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);
const MODP3072: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const MODP4096: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
);
const MODP6144: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026",
    "C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE",
    "B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B",
    "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC",
    "F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E",
    "59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA",
    "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76",
    "F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468",
    "043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DCC4024FFFFFFFFFFFFFFFF",
);
const MODP8192: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026",
    "C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE",
    "B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B",
    "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC",
    "F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E",
    "59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA",
    "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76",
    "F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468",
    "043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4",
    "38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED",
    "2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652D",
    "E3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B",
    "4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A6",
    "6D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851D",
    "F9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92",
    "4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA",
    "9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF",
);
