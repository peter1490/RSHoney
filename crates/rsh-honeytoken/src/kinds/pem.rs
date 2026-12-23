//! Private-key blobs that parse but belong to nobody.
//!
//! * **Ed25519** (PKCS#8 per RFC 8410, or OpenSSH `openssh-key-v1`): any 32-byte string is a
//!   valid private key, so the whole seed is the carrier (a 255-bit envelope with a ≥ 175-bit
//!   tag). The public key is derived from it, so it cannot carry anything; it is listed as an
//!   exact value (SSH public blob, base64) for the active set.
//! * **RSA** (PKCS#1, PKCS#8 or OpenSSH): the carrier sits in the top bits of the modulus (see
//!   [`crate::kinds::rsa`]), so the private key, the public key, an SSH public-key offer and
//!   an `authorized_keys` line all verify without a registry.
//! * **ECDSA P-256** (SEC 1 `EC PRIVATE KEY`, PKCS#8 or OpenSSH): the private scalar `d − 1` is
//!   the carrier; the public point is listed as an exact value.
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

use crate::error::{HoneytokenError, Result};
use crate::kind::{
    AssembleContext, Assembled, Carrier, CarrierDomain, Extracted, TokenKind, check_ident,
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
/// `ECPrivateKey` version 1 followed by the 32-byte private-key OCTET STRING header.
const P256_DER_PREFIX: [u8; 5] = [0x02, 0x01, 0x01, 0x04, 0x20];
/// SSH-wire curve name and point header of a P-256 key.
const P256_SSH_PREFIX: &[u8] = b"\x00\x00\x00\x08nistp256\x00\x00\x00\x41\x04";
/// `openssh-key-v1` magic.
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
/// Order of the P-256 group.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Ed25519,
    Rsa,
    P256,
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
            Self::EcdsaP256Sec1 | Self::EcdsaP256Pkcs8 | Self::EcdsaP256Openssh => Family::P256,
        }
    }

    fn encoding(self) -> Encoding {
        match self {
            Self::RsaPkcs1 => Encoding::Pkcs1,
            Self::Ed25519Pkcs8 | Self::RsaPkcs8 | Self::EcdsaP256Pkcs8 => Encoding::Pkcs8,
            Self::EcdsaP256Sec1 => Encoding::Sec1,
            Self::Ed25519Openssh | Self::RsaOpenssh | Self::EcdsaP256Openssh => Encoding::Openssh,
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
}

fn p256_order() -> BigUint {
    BigUint::from_bytes_be(&P256_ORDER)
}

/// Ed25519 public key of `seed`.
fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Uncompressed SEC 1 public point of P-256 scalar `d` (32 bytes).
pub(crate) fn p256_public(d: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let sk = p256::SecretKey::from_slice(d).ok()?;
    Some(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
}

/// `ECPrivateKey` (SEC 1 §C.4) for P-256: version, d, optional curve OID, public point.
pub(crate) fn p256_sec1_der(d: &[u8], public: &[u8], with_params: bool) -> Vec<u8> {
    let version = der::integer_u32(1);
    let key = der::tlv(der::TAG_OCTET_STRING, d);
    let params = der::context(0, &der::oid(der::OID_PRIME256V1));
    let public = der::context(1, &der::bit_string(public));
    if with_params {
        der::sequence(&[&version, &key, &params, &public])
    } else {
        der::sequence(&[&version, &key, &public])
    }
}

/// PKCS#8 `PrivateKeyInfo` for P-256.
pub(crate) fn p256_pkcs8_der(d: &[u8], public: &[u8]) -> Vec<u8> {
    let alg = der::sequence(&[
        &der::oid(der::OID_EC_PUBLIC_KEY),
        &der::oid(der::OID_PRIME256V1),
    ]);
    der::sequence(&[
        &der::integer_u32(0),
        &alg,
        &der::tlv(der::TAG_OCTET_STRING, &p256_sec1_der(d, public, false)),
    ])
}

/// `SubjectPublicKeyInfo` for a P-256 point.
pub(crate) fn p256_spki_der(public: &[u8]) -> Vec<u8> {
    let alg = der::sequence(&[
        &der::oid(der::OID_EC_PUBLIC_KEY),
        &der::oid(der::OID_PRIME256V1),
    ]);
    der::sequence(&[&alg, &der::bit_string(public)])
}

/// An unencrypted `openssh-key-v1` blob.
fn openssh_blob(
    public_blob: &[u8],
    private_fields: &[u8],
    comment: &str,
    checkint: u32,
) -> Vec<u8> {
    let mut out = OPENSSH_MAGIC.to_vec();
    der::ssh_string(&mut out, b"none");
    der::ssh_string(&mut out, b"none");
    der::ssh_string(&mut out, b"");
    der::ssh_u32(&mut out, 1);
    der::ssh_string(&mut out, public_blob);
    let mut section = Vec::new();
    der::ssh_u32(&mut section, checkint);
    der::ssh_u32(&mut section, checkint);
    section.extend_from_slice(private_fields);
    der::ssh_string(&mut section, comment.as_bytes());
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad = pad.wrapping_add(1);
    }
    der::ssh_string(&mut out, &section);
    out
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
        let size = match family {
            Family::Ed25519 => BigUint::one() << 256u32,
            Family::Rsa => BigUint::one() << rsa::CARRIER_BITS,
            Family::P256 => p256_order() - 1u32,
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
            Family::P256 => &["EC PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY"],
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
            Family::P256 => {
                let order = p256_order();
                let mut take = |d: &[u8], start: usize, end: usize, t: Transformation| {
                    let d = BigUint::from_bytes_be(d);
                    if d.is_zero() || d >= order {
                        return;
                    }
                    Self::push(out, d - 1u32, start, end, span, &tr(t));
                };
                for start in der::find_all(bytes, &P256_DER_PREFIX, MAX_MATCHES) {
                    let s = start.saturating_add(P256_DER_PREFIX.len());
                    if let Some(d) = bytes.get(s..s.saturating_add(32)) {
                        take(d, start, s + 32, Transformation::Der);
                    }
                }
                for start in der::find_all(bytes, P256_SSH_PREFIX, MAX_MATCHES) {
                    let after_point = start
                        .saturating_add(P256_SSH_PREFIX.len())
                        .saturating_add(64);
                    // In the public section the point is followed by the next string's length,
                    // in the private section by the mpint `d` (32 or 33 bytes).
                    let Some((content, end)) = der::read_string(bytes, after_point, 33) else {
                        continue;
                    };
                    if content.len() < 32 {
                        continue;
                    }
                    if let Some(mag) = der::mpint_magnitude(content)
                        && mag.len() <= 32
                    {
                        take(mag, start, end, Transformation::SshWire);
                    }
                }
                if bytes.len() == 32 {
                    take(bytes, 0, 32, Transformation::Der);
                }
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
                    openssh_blob(&blob, &fields, self.comment(), Self::checkint(ctx))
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
                        openssh_blob(&blob, &fields, self.comment(), Self::checkint(ctx))
                    }
                    _ => key.pkcs8_der(),
                };
                (body, blob)
            }
            Family::P256 => {
                let d = fixed_width(&(value + 1u32), 256);
                let public = p256_public(&d).ok_or_else(|| fail("P-256 scalar out of range"))?;
                let mut blob = Vec::new();
                der::ssh_string(&mut blob, b"ecdsa-sha2-nistp256");
                der::ssh_string(&mut blob, b"nistp256");
                der::ssh_string(&mut blob, &public);
                let body = match algorithm.encoding() {
                    Encoding::Sec1 => p256_sec1_der(&d, &public, true),
                    Encoding::Openssh => {
                        let mut fields = Vec::new();
                        der::ssh_string(&mut fields, b"ecdsa-sha2-nistp256");
                        der::ssh_string(&mut fields, b"nistp256");
                        der::ssh_string(&mut fields, &public);
                        der::ssh_mpint(&mut fields, &BigUint::from_bytes_be(&d));
                        openssh_blob(&blob, &fields, self.comment(), Self::checkint(ctx))
                    }
                    _ => p256_pkcs8_der(&d, &public),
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
        self.find_raw(layer, out, None, None);
        for label in self.armour_labels() {
            let blocks: Vec<PemBlock> = der::pem_blocks(layer, label, MAX_MATCHES, MAX_ARMOR);
            for b in blocks {
                self.find_raw(
                    &b.der,
                    out,
                    Some((b.start, b.end)),
                    Some(Transformation::PemArmor),
                );
            }
        }
        out.truncate(MAX_MATCHES.saturating_mul(4));
    }
}
