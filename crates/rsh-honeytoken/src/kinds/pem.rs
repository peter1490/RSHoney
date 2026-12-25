//! Private-key blobs that parse but belong to nobody.
//!
//! * **Ed25519** (PKCS#8 per RFC 8410, or OpenSSH `openssh-key-v1`): any 32-byte string is a
//!   valid private key, so the whole seed is the carrier (a 255-bit envelope with a ≥ 175-bit
//!   tag). The public key is derived from it, so it cannot carry anything; it is listed as an
//!   exact value (SSH public blob, base64) for the active set.
//! * **RSA** (PKCS#1, PKCS#8 or OpenSSH): the carrier sits in the top bits of the modulus (see
//!   [`crate::kinds::rsa`]), so the private key, the public key, an SSH public-key offer and
//!   an `authorized_keys` line all verify without a registry.
//! * **ECDSA P-256, P-384, P-521** (SEC 1 `EC PRIVATE KEY`, PKCS#8 or OpenSSH): the private
//!   scalar `d − 1` is the carrier; the public point is listed as an exact value.
//!
//! **Encrypted OpenSSH keys.** With a `passphrase`, an OpenSSH key is written as `ssh-keygen`
//! writes one (`aes256-ctr`, `bcrypt`, 24 rounds unless `kdf_rounds` says otherwise). The
//! extractor opens such a key with that passphrase, if it is sealed with those rounds or with
//! the 16 or 24 that `ssh-keygen` writes by itself. Each derivation costs tens of
//! milliseconds and the input chooses how many keys it holds, so the scanner counts them per
//! window and over time ([`crate::scanner::Scanner::with_sealed_key_budget`]).
//! Re-encrypted under another passphrase, an RSA key is still recognised by its modulus,
//! which stays in clear; the public half of the other kinds carries nothing and needs the
//! active set.
//!
//! Recognition: the kind's extractor looks for fixed DER / SSH-wire prefixes in any byte
//! layer (raw binary, or the scanner's base64-decoded layers), parses PEM armour spanning
//! several lines, and treats a decoded layer of exactly the key's size (a JWK member) as a
//! candidate. Every search is bounded ([`MAX_MATCHES`], [`MAX_ARMOR`]).

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{HoneytokenError, Result};
use crate::kind::{
    Allowance, AssembleContext, Assembled, Carrier, CarrierDomain, Extracted, TokenKind,
    check_ident,
};
use crate::kinds::der::{self, PemBlock};
use crate::kinds::rsa::{self, RsaKey};
use crate::prp::fixed_width;
use crate::types::{ExactValue, KindClass, Transformation};

/// DER prefix of an Ed25519 PKCS#8 v1 `PrivateKeyInfo` (RFC 8410 §7), before the 32-byte seed.
pub(crate) const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// SSH-wire prefix of an Ed25519 key in an OpenSSH private section (type, then the 32-byte
/// public key string header).
const ED25519_SSH_PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
/// `openssh-key-v1` magic.
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
/// Orders of the P-256, P-384 and P-521 groups (FIPS 186-4), in hexadecimal.
const P256_ORDER: &[u8] = b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_ORDER: &[u8] = b"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
581a0db248b0a77aecec196accc52973";
const P521_ORDER: &[u8] = b"01ff\
fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa\
51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
/// What `ssh-keygen` (OpenSSH 9.6) writes: bcrypt rounds, cipher and KDF names.
const OPENSSH_ROUNDS: u32 = 24;
const OPENSSH_CIPHER: &[u8] = b"aes256-ctr";
const OPENSSH_KDF: &[u8] = b"bcrypt";
/// Most bcrypt rounds accepted, in a descriptor and in a key being opened.
const MAX_ROUNDS: u32 = 64;
/// What `ssh-keygen` writes by itself: 16 rounds up to OpenSSH 9.2 (Debian 12), 24 in 9.6
/// and 10.0. A stolen key sealed again with the same passphrase carries one of these.
const KEYGEN_ROUNDS: [u32; 2] = [16, 24];
/// Key derivations of one call of [`TokenKind::extract`], which has no allowance of its own.
const UNTOLD_DERIVATIONS: u32 = 4;
/// Derived keys remembered.
const KDF_CACHE: usize = 8;
/// Largest public key and encrypted section examined.
const MAX_SSH_FIELD: usize = 64 * 1024;
/// Most matches examined per layer and pattern.
const MAX_MATCHES: usize = 256;
/// Largest PEM block examined.
const MAX_ARMOR: usize = 64 * 1024;
/// RSA keys kept for re-minting.
const RSA_CACHE: usize = 8;

/// Key algorithm and encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateKeyAlgorithm {
    /// Ed25519, PKCS#8 v1, PEM label `PRIVATE KEY`.
    Ed25519Pkcs8,
    /// Ed25519, OpenSSH `openssh-key-v1` (unencrypted), PEM label `OPENSSH PRIVATE KEY`.
    Ed25519Openssh,
    /// RSA, PKCS#1 `RSAPrivateKey`, PEM label `RSA PRIVATE KEY`.
    RsaPkcs1,
    /// RSA, PKCS#8, PEM label `PRIVATE KEY`.
    RsaPkcs8,
    /// RSA, OpenSSH `openssh-key-v1` (unencrypted).
    RsaOpenssh,
    /// ECDSA P-256, SEC 1 `ECPrivateKey` with curve parameters and public key, PEM label
    /// `EC PRIVATE KEY`.
    EcdsaP256Sec1,
    /// ECDSA P-256, PKCS#8, PEM label `PRIVATE KEY`.
    EcdsaP256Pkcs8,
    /// ECDSA P-256, OpenSSH `openssh-key-v1` (unencrypted).
    EcdsaP256Openssh,
    /// ECDSA P-384, SEC 1 `ECPrivateKey`.
    EcdsaP384Sec1,
    /// ECDSA P-384, PKCS#8.
    EcdsaP384Pkcs8,
    /// ECDSA P-384, OpenSSH `openssh-key-v1`.
    EcdsaP384Openssh,
    /// ECDSA P-521, SEC 1 `ECPrivateKey`.
    EcdsaP521Sec1,
    /// ECDSA P-521, PKCS#8.
    EcdsaP521Pkcs8,
    /// ECDSA P-521, OpenSSH `openssh-key-v1`.
    EcdsaP521Openssh,
}

/// A NIST curve of the ECDSA kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// Octets of a scalar and of each coordinate.
    pub(crate) fn size(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    fn order(self) -> BigUint {
        let text = match self {
            Self::P256 => P256_ORDER,
            Self::P384 => P384_ORDER,
            Self::P521 => P521_ORDER,
        };
        // Constants: always a number.
        BigUint::parse_bytes(text, 16).unwrap_or_default()
    }

    /// The SSH name of the curve.
    fn ssh_name(self) -> &'static str {
        match self {
            Self::P256 => "nistp256",
            Self::P384 => "nistp384",
            Self::P521 => "nistp521",
        }
    }

    fn key_type(self) -> &'static str {
        match self {
            Self::P256 => "ecdsa-sha2-nistp256",
            Self::P384 => "ecdsa-sha2-nistp384",
            Self::P521 => "ecdsa-sha2-nistp521",
        }
    }

    /// Encoded object identifier of the curve.
    fn oid(self) -> &'static [u8] {
        match self {
            Self::P256 => der::OID_PRIME256V1,
            // 1.3.132.0.34 and 1.3.132.0.35.
            Self::P384 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
            Self::P521 => &[0x2b, 0x81, 0x04, 0x00, 0x23],
        }
    }

    /// Uncompressed SEC 1 public point of scalar `d`; `None` if `d` is out of range.
    pub(crate) fn public(self, d: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::P256 => {
                use p256::elliptic_curve::sec1::ToSec1Point;
                let sk = p256::SecretKey::from_slice(d).ok()?;
                Some(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
            }
            Self::P384 => {
                use p384::elliptic_curve::sec1::ToSec1Point;
                let sk = p384::SecretKey::from_slice(d).ok()?;
                Some(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
            }
            Self::P521 => {
                use p521::elliptic_curve::sec1::ToSec1Point;
                let sk = p521::SecretKey::from_slice(d).ok()?;
                Some(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
            }
        }
    }

    /// The SSH-wire curve name and point header that precede a public point.
    fn ssh_prefix(self) -> Vec<u8> {
        let mut out = Vec::new();
        der::ssh_string(&mut out, self.ssh_name().as_bytes());
        der::ssh_u32(&mut out, u32::try_from(2 * self.size() + 1).unwrap_or(0));
        out.push(0x04);
        out
    }

    /// `ECPrivateKey` version 1 followed by the header of the private-key OCTET STRING.
    fn der_prefix(self) -> [u8; 5] {
        [
            0x02,
            0x01,
            0x01,
            0x04,
            u8::try_from(self.size()).unwrap_or(0),
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Ed25519,
    Rsa,
    Ec(Curve),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Pkcs1,
    Pkcs8,
    Sec1,
    Openssh,
}

impl PrivateKeyAlgorithm {
    fn family(self) -> Family {
        match self {
            Self::Ed25519Pkcs8 | Self::Ed25519Openssh => Family::Ed25519,
            Self::RsaPkcs1 | Self::RsaPkcs8 | Self::RsaOpenssh => Family::Rsa,
            Self::EcdsaP256Sec1 | Self::EcdsaP256Pkcs8 | Self::EcdsaP256Openssh => {
                Family::Ec(Curve::P256)
            }
            Self::EcdsaP384Sec1 | Self::EcdsaP384Pkcs8 | Self::EcdsaP384Openssh => {
                Family::Ec(Curve::P384)
            }
            Self::EcdsaP521Sec1 | Self::EcdsaP521Pkcs8 | Self::EcdsaP521Openssh => {
                Family::Ec(Curve::P521)
            }
        }
    }

    fn encoding(self) -> Encoding {
        match self {
            Self::RsaPkcs1 => Encoding::Pkcs1,
            Self::Ed25519Pkcs8
            | Self::RsaPkcs8
            | Self::EcdsaP256Pkcs8
            | Self::EcdsaP384Pkcs8
            | Self::EcdsaP521Pkcs8 => Encoding::Pkcs8,
            Self::EcdsaP256Sec1 | Self::EcdsaP384Sec1 | Self::EcdsaP521Sec1 => Encoding::Sec1,
            Self::Ed25519Openssh
            | Self::RsaOpenssh
            | Self::EcdsaP256Openssh
            | Self::EcdsaP384Openssh
            | Self::EcdsaP521Openssh => Encoding::Openssh,
        }
    }

    fn label(self) -> &'static str {
        match self.encoding() {
            Encoding::Pkcs1 => "RSA PRIVATE KEY",
            Encoding::Pkcs8 => "PRIVATE KEY",
            Encoding::Sec1 => "EC PRIVATE KEY",
            Encoding::Openssh => "OPENSSH PRIVATE KEY",
        }
    }
}

/// Descriptor of a private-key kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateKeySpec {
    /// Kind id.
    pub id: String,
    /// Algorithm.
    pub algorithm: PrivateKeyAlgorithm,
    /// PEM line width (default 64 as OpenSSL writes it; 70 for OpenSSH keys, as
    /// `ssh-keygen` writes them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_width: Option<usize>,
    /// RSA modulus size: 2048, 3072 or 4096 (default 2048). Part of the carrier domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
    /// Comment of an OpenSSH key (`ssh-keygen` writes `user@host`); default empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Passphrase that encrypts an OpenSSH key; without one the key is in clear. It is the
    /// decoy's, so the descriptor holding it is a secret of the deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// bcrypt rounds of an encrypted key (default 24, as `ssh-keygen` writes it; 1 to 64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_rounds: Option<u32>,
}

impl PrivateKeySpec {
    /// A descriptor with default line width, size and comment.
    pub fn new(id: &str, algorithm: PrivateKeyAlgorithm) -> Self {
        Self {
            id: id.to_owned(),
            algorithm,
            line_width: None,
            bits: None,
            comment: None,
            passphrase: None,
            kdf_rounds: None,
        }
    }
}

/// The private-key kind.
#[derive(Debug)]
pub struct PrivateKeyKind {
    spec: PrivateKeySpec,
    carriers: Vec<Carrier>,
    bits: u32,
    rsa_cache: Mutex<Vec<(BigUint, Arc<RsaKey>)>>,
    /// Key material derived from the passphrase, by salt and rounds.
    kdf_cache: Mutex<Vec<DerivedKey>>,
}

/// Salt, rounds and the 48 octets of key and initial vector derived with them.
type DerivedKey = (Vec<u8>, u32, Zeroizing<[u8; 48]>);

/// Ed25519 public key of `seed`.
fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// `ECPrivateKey` (SEC 1 §C.4): version, d, optional curve OID, public point.
pub(crate) fn ec_sec1_der(curve: Curve, d: &[u8], public: &[u8], with_params: bool) -> Vec<u8> {
    let version = der::integer_u32(1);
    let key = der::tlv(der::TAG_OCTET_STRING, d);
    let params = der::context(0, &der::oid(curve.oid()));
    let public = der::context(1, &der::bit_string(public));
    if with_params {
        der::sequence(&[&version, &key, &params, &public])
    } else {
        der::sequence(&[&version, &key, &public])
    }
}

/// PKCS#8 `PrivateKeyInfo` of an EC key.
pub(crate) fn ec_pkcs8_der(curve: Curve, d: &[u8], public: &[u8]) -> Vec<u8> {
    let alg = der::sequence(&[&der::oid(der::OID_EC_PUBLIC_KEY), &der::oid(curve.oid())]);
    der::sequence(&[
        &der::integer_u32(0),
        &alg,
        &der::tlv(der::TAG_OCTET_STRING, &ec_sec1_der(curve, d, public, false)),
    ])
}

/// `SubjectPublicKeyInfo` of an EC point.
pub(crate) fn ec_spki_der(curve: Curve, public: &[u8]) -> Vec<u8> {
    let alg = der::sequence(&[&der::oid(der::OID_EC_PUBLIC_KEY), &der::oid(curve.oid())]);
    der::sequence(&[&alg, &der::bit_string(public)])
}

/// AES-256-CTR with the key and initial vector of `derived`, in place.
fn apply_keystream(derived: &[u8; 48], data: &mut [u8]) -> bool {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let (key, iv) = derived.split_at(32);
    let Ok(mut cipher) = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv) else {
        return false;
    };
    cipher.try_apply_keystream(data).is_ok()
}

/// The 48 octets of key and initial vector of an encrypted key.
fn bcrypt_key(passphrase: &str, salt: &[u8], rounds: u32) -> Option<Zeroizing<[u8; 48]>> {
    let mut out = Zeroizing::new([0u8; 48]);
    bcrypt_pbkdf::bcrypt_pbkdf(passphrase, salt, rounds, out.as_mut_slice()).ok()?;
    Some(out)
}

/// What encrypts an `openssh-key-v1` blob.
struct Seal {
    salt: Vec<u8>,
    rounds: u32,
    derived: Zeroizing<[u8; 48]>,
}

/// An `openssh-key-v1` blob, in clear or encrypted by `seal`.
fn openssh_blob(
    public_blob: &[u8],
    private_fields: &[u8],
    comment: &str,
    checkint: u32,
    seal: Option<&Seal>,
) -> Option<Vec<u8>> {
    let mut out = OPENSSH_MAGIC.to_vec();
    match seal {
        None => {
            der::ssh_string(&mut out, b"none");
            der::ssh_string(&mut out, b"none");
            der::ssh_string(&mut out, b"");
        }
        Some(seal) => {
            der::ssh_string(&mut out, OPENSSH_CIPHER);
            der::ssh_string(&mut out, OPENSSH_KDF);
            let mut options = Vec::new();
            der::ssh_string(&mut options, &seal.salt);
            der::ssh_u32(&mut options, seal.rounds);
            der::ssh_string(&mut out, &options);
        }
    }
    der::ssh_u32(&mut out, 1);
    der::ssh_string(&mut out, public_blob);
    let mut section = Vec::new();
    der::ssh_u32(&mut section, checkint);
    der::ssh_u32(&mut section, checkint);
    section.extend_from_slice(private_fields);
    der::ssh_string(&mut section, comment.as_bytes());
    // Padded to the cipher's block, or to eight without one.
    let block = if seal.is_some() { 16 } else { 8 };
    let mut pad = 1u8;
    while section.len() % block != 0 {
        section.push(pad);
        pad = pad.wrapping_add(1);
    }
    if let Some(seal) = seal
        && !apply_keystream(&seal.derived, &mut section)
    {
        return None;
    }
    der::ssh_string(&mut out, &section);
    Some(out)
}

/// An encrypted `openssh-key-v1` blob as far as it can be read without the passphrase.
struct Sealed<'a> {
    public: &'a [u8],
    salt: &'a [u8],
    rounds: u32,
    section: &'a [u8],
    /// Where the blob ends.
    end: usize,
}

fn sealed(bytes: &[u8], start: usize) -> Option<Sealed<'_>> {
    let at = start.checked_add(OPENSSH_MAGIC.len())?;
    let (cipher, at) = der::read_string(bytes, at, 32)?;
    let (kdf, at) = der::read_string(bytes, at, 32)?;
    if cipher != OPENSSH_CIPHER || kdf != OPENSSH_KDF {
        return None;
    }
    let (options, at) = der::read_string(bytes, at, 128)?;
    let (salt, after) = der::read_string(options, 0, 64)?;
    let rounds = der::read_u32(options, after)?;
    if der::read_u32(bytes, at)? != 1 || !(1..=MAX_ROUNDS).contains(&rounds) {
        return None;
    }
    let (public, at) = der::read_string(bytes, at.checked_add(4)?, MAX_SSH_FIELD)?;
    let (section, end) = der::read_string(bytes, at, MAX_SSH_FIELD)?;
    (!section.is_empty() && section.len().is_multiple_of(16)).then_some(Sealed {
        public,
        salt,
        rounds,
        section,
        end,
    })
}

impl PrivateKeyKind {
    /// Validates the descriptor.
    pub fn new(spec: &PrivateKeySpec) -> Result<Self> {
        check_ident("kind id", &spec.id)?;
        let err = |m: &str| {
            Err(HoneytokenError::Descriptor(format!(
                "private key `{}`: {m}",
                spec.id
            )))
        };
        if spec
            .line_width
            .is_some_and(|w| !(4..=1024).contains(&w) || w % 4 != 0)
        {
            return err("PEM line width must be a multiple of 4 in 4..=1024");
        }
        let family = spec.algorithm.family();
        let bits = spec.bits.unwrap_or(2048);
        if spec.bits.is_some() && family != Family::Rsa {
            return err("`bits` applies to RSA keys only");
        }
        if !matches!(bits, 2048 | 3072 | 4096) {
            return err("RSA size must be 2048, 3072 or 4096 bits");
        }
        if spec.comment.is_some() && spec.algorithm.encoding() != Encoding::Openssh {
            return err("`comment` applies to OpenSSH keys only");
        }
        if spec.comment.as_ref().is_some_and(|c| c.len() > 1024) {
            return err("comment longer than 1024 bytes");
        }
        if spec.passphrase.is_some() && spec.algorithm.encoding() != Encoding::Openssh {
            return err("`passphrase` applies to OpenSSH keys only");
        }
        if spec
            .passphrase
            .as_ref()
            .is_some_and(|p| p.is_empty() || p.len() > 1024)
        {
            return err("passphrase must be 1 to 1024 bytes");
        }
        if spec.kdf_rounds.is_some() && spec.passphrase.is_none() {
            return err("`kdf_rounds` applies to encrypted keys only");
        }
        if spec
            .kdf_rounds
            .is_some_and(|r| !(1..=MAX_ROUNDS).contains(&r))
        {
            return err("`kdf_rounds` must be 1 to 64");
        }
        let size = match family {
            Family::Ed25519 => BigUint::one() << 256u32,
            Family::Rsa => BigUint::one() << rsa::CARRIER_BITS,
            Family::Ec(curve) => curve.order() - 1u32,
        };
        Ok(Self {
            spec: spec.clone(),
            carriers: vec![Carrier {
                role: "key".into(),
                domain: CarrierDomain::Integer(size),
                tier: None,
                free_text: false,
            }],
            bits,
            rsa_cache: Mutex::new(Vec::new()),
            kdf_cache: Mutex::new(Vec::new()),
        })
    }

    fn width(&self) -> usize {
        let default = if self.spec.algorithm.encoding() == Encoding::Openssh {
            70
        } else {
            64
        };
        self.spec.line_width.unwrap_or(default)
    }

    fn comment(&self) -> &str {
        self.spec.comment.as_deref().unwrap_or("")
    }

    fn rsa_key(&self, value: &BigUint, ctx: &AssembleContext<'_>) -> Result<Arc<RsaKey>> {
        if let Ok(cache) = self.rsa_cache.lock()
            && let Some((_, k)) = cache.iter().find(|(v, _)| v == value)
        {
            return Ok(k.clone());
        }
        let prefix = rsa::prefix_for(value);
        let mut random = |i: u32, len: usize| ctx.filler(&format!("rsa-prime-{i}"), len);
        let key = RsaKey::with_prefix(self.bits, &prefix, &mut random).ok_or_else(|| {
            HoneytokenError::Assemble {
                kind: self.spec.id.clone(),
                reason: "no RSA key found for this carrier within the search budget".into(),
            }
        })?;
        let key = Arc::new(key);
        if let Ok(mut cache) = self.rsa_cache.lock() {
            if cache.len() >= RSA_CACHE {
                cache.remove(0);
            }
            cache.push((value.clone(), key.clone()));
        }
        Ok(key)
    }

    /// The OpenSSH form of a key, encrypted if the descriptor has a passphrase. The salt is
    /// derived like the rest of the token, so minting again gives the same text.
    fn openssh(
        &self,
        public_blob: &[u8],
        private_fields: &[u8],
        ctx: &AssembleContext<'_>,
    ) -> Result<Vec<u8>> {
        let fail = || HoneytokenError::Assemble {
            kind: self.spec.id.clone(),
            reason: "the OpenSSH key could not be encrypted".into(),
        };
        let seal = match &self.spec.passphrase {
            None => None,
            Some(passphrase) => {
                let salt = ctx.filler("openssh-kdf-salt", 16);
                let rounds = self.spec.kdf_rounds.unwrap_or(OPENSSH_ROUNDS);
                let derived = bcrypt_key(passphrase, &salt, rounds).ok_or_else(fail)?;
                Some(Seal {
                    salt,
                    rounds,
                    derived,
                })
            }
        };
        openssh_blob(
            public_blob,
            private_fields,
            self.comment(),
            Self::checkint(ctx),
            seal.as_ref(),
        )
        .ok_or_else(fail)
    }

    fn checkint(ctx: &AssembleContext<'_>) -> u32 {
        let b = ctx.filler("openssh-checkint", 4);
        u32::from_be_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0),
        ])
    }

    /// The PEM labels whose bodies may hold this kind's material.
    fn armour_labels(&self) -> &'static [&'static str] {
        match self.spec.algorithm.family() {
            Family::Ed25519 => &["PRIVATE KEY", "OPENSSH PRIVATE KEY"],
            Family::Rsa => &[
                "RSA PRIVATE KEY",
                "PRIVATE KEY",
                "PUBLIC KEY",
                "RSA PUBLIC KEY",
                "OPENSSH PRIVATE KEY",
                "CERTIFICATE",
            ],
            Family::Ec(_) => &["EC PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY"],
        }
    }

    fn push(
        out: &mut Vec<Extracted>,
        value: BigUint,
        start: usize,
        end: usize,
        span: Option<(usize, usize)>,
        transforms: &[Transformation],
    ) {
        let (s, e) = span.unwrap_or((start, end));
        out.push(Extracted {
            carrier: 0,
            value,
            start: s,
            end: e,
            transformations: transforms.to_vec(),
        });
    }

    /// Finds candidates in raw bytes (DER, SSH wire, or a bare key-sized layer).
    fn find_raw(
        &self,
        bytes: &[u8],
        out: &mut Vec<Extracted>,
        span: Option<(usize, usize)>,
        outer: Option<Transformation>,
    ) {
        let tr = |t: Transformation| -> Vec<Transformation> {
            match outer {
                Some(o) => vec![o],
                None => vec![t],
            }
        };
        match self.spec.algorithm.family() {
            Family::Ed25519 => {
                for start in der::find_all(bytes, &ED25519_PKCS8_PREFIX, MAX_MATCHES) {
                    let s = start.saturating_add(ED25519_PKCS8_PREFIX.len());
                    if let Some(seed) = bytes.get(s..s.saturating_add(32)) {
                        let v = BigUint::from_bytes_be(seed);
                        Self::push(out, v, start, s + 32, span, &tr(Transformation::Der));
                    }
                }
                for start in der::find_all(bytes, ED25519_SSH_PREFIX, MAX_MATCHES) {
                    // Private section: type, public (32), then the 64-byte seed ‖ public.
                    let pub_at = start.saturating_add(ED25519_SSH_PREFIX.len());
                    let priv_hdr = pub_at.saturating_add(32);
                    if der::read_u32(bytes, priv_hdr) != Some(64) {
                        continue;
                    }
                    let s = priv_hdr.saturating_add(4);
                    if let Some(seed) = bytes.get(s..s.saturating_add(32)) {
                        let v = BigUint::from_bytes_be(seed);
                        Self::push(out, v, start, s + 64, span, &tr(Transformation::SshWire));
                    }
                }
                if bytes.len() == 32 {
                    let v = BigUint::from_bytes_be(bytes);
                    Self::push(out, v, 0, 32, span, &tr(Transformation::Der));
                }
            }
            Family::Rsa => {
                let len = usize::try_from(self.bits / 8).unwrap_or(0);
                let enc = u16::try_from(len.saturating_add(1))
                    .unwrap_or(0)
                    .to_be_bytes();
                let der_hdr = [der::TAG_INTEGER, 0x82, enc[0], enc[1], 0x00];
                let ssh_hdr = [0x00, 0x00, enc[0], enc[1], 0x00];
                for (hdr, t) in [
                    (&der_hdr, Transformation::Der),
                    (&ssh_hdr, Transformation::SshWire),
                ] {
                    for start in der::find_all(bytes, hdr, MAX_MATCHES) {
                        let s = start.saturating_add(hdr.len());
                        let Some(m) = bytes.get(s..s.saturating_add(len)) else {
                            continue;
                        };
                        let n = BigUint::from_bytes_be(m);
                        if let Some(v) = rsa::carrier_of(&n, self.bits) {
                            Self::push(out, v, start, s + len, span, &tr(t));
                        }
                    }
                }
                if bytes.len() == len {
                    let n = BigUint::from_bytes_be(bytes);
                    if let Some(v) = rsa::carrier_of(&n, self.bits) {
                        Self::push(out, v, 0, len, span, &tr(Transformation::Der));
                    }
                }
            }
            Family::Ec(curve) => {
                let order = curve.order();
                let size = curve.size();
                let mut take = |d: &[u8], start: usize, end: usize, t: Transformation| {
                    let d = BigUint::from_bytes_be(d);
                    if d.is_zero() || d >= order {
                        return;
                    }
                    Self::push(out, d - 1u32, start, end, span, &tr(t));
                };
                let prefix = curve.der_prefix();
                for start in der::find_all(bytes, &prefix, MAX_MATCHES) {
                    let s = start.saturating_add(prefix.len());
                    if let Some(d) = bytes.get(s..s.saturating_add(size)) {
                        take(d, start, s + size, Transformation::Der);
                    }
                }
                let prefix = curve.ssh_prefix();
                for start in der::find_all(bytes, &prefix, MAX_MATCHES) {
                    let after_point = start.saturating_add(prefix.len()).saturating_add(2 * size);
                    // In the public section the point is followed by the next string's length,
                    // in the private section by the mpint `d`.
                    let Some((content, end)) = der::read_string(bytes, after_point, size + 1)
                    else {
                        continue;
                    };
                    // A scalar that opens with zero octets makes a shorter number (half of
                    // the P-521 scalars do).
                    if content.len() + 8 < size {
                        continue;
                    }
                    if let Some(mag) = der::mpint_magnitude(content)
                        && mag.len() <= size
                    {
                        take(mag, start, end, Transformation::SshWire);
                    }
                }
                if bytes.len() == size {
                    take(bytes, 0, size, Transformation::Der);
                }
            }
        }
    }

    /// The SSH name a public key of this kind starts with.
    fn key_type(&self) -> &'static str {
        match self.spec.algorithm.family() {
            Family::Ed25519 => "ssh-ed25519",
            Family::Rsa => "ssh-rsa",
            Family::Ec(curve) => curve.key_type(),
        }
    }

    /// Whether a key sealed with `rounds` can be one of this kind's: the rounds its
    /// descriptor writes, or those `ssh-keygen` writes by itself.
    fn sealed_with(&self, rounds: u32) -> bool {
        rounds == self.spec.kdf_rounds.unwrap_or(OPENSSH_ROUNDS) || KEYGEN_ROUNDS.contains(&rounds)
    }

    /// The derived key for `salt`, from the cache or computed if `allowance` lasts.
    fn derived(
        &self,
        passphrase: &str,
        salt: &[u8],
        rounds: u32,
        allowance: &mut Allowance<'_>,
    ) -> Option<Zeroizing<[u8; 48]>> {
        if let Ok(cache) = self.kdf_cache.lock()
            && let Some((_, _, key)) = cache.iter().find(|(s, r, _)| s == salt && *r == rounds)
        {
            return Some(key.clone());
        }
        if !allowance.derivation(u64::from(rounds)) {
            return None;
        }
        let key = bcrypt_key(passphrase, salt, rounds)?;
        if let Ok(mut cache) = self.kdf_cache.lock() {
            if cache.len() >= KDF_CACHE {
                cache.remove(0);
            }
            cache.push((salt.to_vec(), rounds, key.clone()));
        }
        Some(key)
    }

    /// Opens the encrypted OpenSSH keys of `bytes` with this kind's passphrase and looks for
    /// the carrier inside.
    fn find_sealed(
        &self,
        bytes: &[u8],
        out: &mut Vec<Extracted>,
        span: Option<(usize, usize)>,
        outer: Transformation,
        allowance: &mut Allowance<'_>,
    ) {
        let Some(passphrase) = &self.spec.passphrase else {
            return;
        };
        let mut wanted = Vec::new();
        der::ssh_string(&mut wanted, self.key_type().as_bytes());
        for start in der::find_all(bytes, OPENSSH_MAGIC, MAX_MATCHES) {
            // Another kind of key, or one that was not sealed as these are, is not worth a
            // derivation.
            let Some(blob) = sealed(bytes, start)
                .filter(|b| b.public.starts_with(&wanted) && self.sealed_with(b.rounds))
            else {
                continue;
            };
            let Some(key) = self.derived(passphrase, blob.salt, blob.rounds, allowance) else {
                continue;
            };
            let mut section = Zeroizing::new(blob.section.to_vec());
            // The two check integers are equal only under the right key.
            if apply_keystream(&key, &mut section)
                && der::read_u32(&section, 0).is_some()
                && der::read_u32(&section, 0) == der::read_u32(&section, 4)
            {
                let span = span.unwrap_or((start, blob.end));
                self.find_raw(&section, out, Some(span), Some(outer));
            }
        }
    }
}

impl TokenKind for PrivateKeyKind {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn class(&self) -> KindClass {
        KindClass::PrivateKey
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let fail = |reason: &str| HoneytokenError::Assemble {
            kind: self.spec.id.clone(),
            reason: reason.to_owned(),
        };
        let value = ctx
            .value("key")
            .ok_or_else(|| fail("missing key carrier"))?;
        let algorithm = self.spec.algorithm;
        let (der_bytes, public_blob) = match algorithm.family() {
            Family::Ed25519 => {
                let seed: [u8; 32] = fixed_width(value, 256)
                    .try_into()
                    .map_err(|_| fail("seed width"))?;
                let public = ed25519_public(&seed);
                let mut blob = Vec::new();
                der::ssh_string(&mut blob, b"ssh-ed25519");
                der::ssh_string(&mut blob, &public);
                let body = if algorithm.encoding() == Encoding::Openssh {
                    let mut fields = Vec::new();
                    der::ssh_string(&mut fields, b"ssh-ed25519");
                    der::ssh_string(&mut fields, &public);
                    let mut both = seed.to_vec();
                    both.extend_from_slice(&public);
                    der::ssh_string(&mut fields, &both);
                    self.openssh(&blob, &fields, ctx)?
                } else {
                    let mut d = ED25519_PKCS8_PREFIX.to_vec();
                    d.extend_from_slice(&seed);
                    d
                };
                (body, blob)
            }
            Family::Rsa => {
                let key = self.rsa_key(value, ctx)?;
                let blob = key.ssh_public_blob();
                let body = match algorithm.encoding() {
                    Encoding::Pkcs1 => key.pkcs1_der(),
                    Encoding::Openssh => {
                        let mut fields = Vec::new();
                        key.ssh_private_fields(&mut fields);
                        self.openssh(&blob, &fields, ctx)?
                    }
                    _ => key.pkcs8_der(),
                };
                (body, blob)
            }
            Family::Ec(curve) => {
                let bits = u64::try_from(8 * curve.size()).map_err(|_| fail("scalar width"))?;
                let d = fixed_width(&(value + 1u32), bits);
                let public = curve
                    .public(&d)
                    .ok_or_else(|| fail("EC scalar out of range"))?;
                let mut blob = Vec::new();
                der::ssh_string(&mut blob, curve.key_type().as_bytes());
                der::ssh_string(&mut blob, curve.ssh_name().as_bytes());
                der::ssh_string(&mut blob, &public);
                let body = match algorithm.encoding() {
                    Encoding::Sec1 => ec_sec1_der(curve, &d, &public, true),
                    Encoding::Openssh => {
                        let mut fields = blob.clone();
                        der::ssh_mpint(&mut fields, &BigUint::from_bytes_be(&d));
                        self.openssh(&blob, &fields, ctx)?
                    }
                    _ => ec_pkcs8_der(curve, &d, &public),
                };
                (body, blob)
            }
        };
        let value = der::pem(algorithm.label(), &der_bytes, self.width());
        Ok(Assembled {
            value,
            extra_exact: vec![ExactValue {
                role: Some("public_key".into()),
                value: STANDARD.encode(&public_blob),
                case_insensitive: false,
            }],
        })
    }

    fn has_extractor(&self) -> bool {
        true
    }

    fn extract(&self, layer: &[u8], out: &mut Vec<Extracted>) {
        let mut allowance = Allowance::new(UNTOLD_DERIVATIONS, &|_| true);
        self.extract_within(layer, out, &mut allowance);
    }

    fn extract_within(
        &self,
        layer: &[u8],
        out: &mut Vec<Extracted>,
        allowance: &mut Allowance<'_>,
    ) {
        self.find_raw(layer, out, None, None);
        self.find_sealed(layer, out, None, Transformation::SshWire, allowance);
        for label in self.armour_labels() {
            let blocks: Vec<PemBlock> = der::pem_blocks(layer, label, MAX_MATCHES, MAX_ARMOR);
            for b in blocks {
                self.find_raw(
                    &b.der,
                    out,
                    Some((b.start, b.end)),
                    Some(Transformation::PemArmor),
                );
                self.find_sealed(
                    &b.der,
                    out,
                    Some((b.start, b.end)),
                    Transformation::PemArmor,
                    allowance,
                );
            }
        }
        out.truncate(MAX_MATCHES.saturating_mul(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each constant is the order of its group: `n - 1` is a key and `n` is not.
    #[test]
    fn curve_orders_are_the_orders() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let n = curve.order();
            let bits = u64::try_from(8 * curve.size()).unwrap();
            assert!(
                curve.public(&fixed_width(&(&n - 1u32), bits)).is_some(),
                "{curve:?}"
            );
            assert!(curve.public(&fixed_width(&n, bits)).is_none(), "{curve:?}");
        }
    }
}
