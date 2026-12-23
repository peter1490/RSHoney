//! JSON web tokens signed with a decoy key: HS256/384/512, RS256/384/512 (RSASSA-PKCS1-v1_5),
//! ES256/ES384 (ECDSA, deterministic nonces per RFC 6979) and EdDSA over Ed25519 (RFC 8037).
//!
//! The envelope lives in the `jti` claim (any text format the product uses for it); header
//! and claims, their order and literal values come from the descriptor. Recognition needs no
//! JWT-specific code: the scanner base64url-decodes the payload segment and finds the `jti`
//! carrier in the JSON. `iat`/`nbf` fall at a deterministic offset inside the placement's
//! issue week and `exp = iat + lifetime`, so re-minting gives the same token.
//!
//! Asymmetric signing keys are derived from the platform key (per kind and key id); the decoy
//! application gets them from `Minter::decoy_key_pair`.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::envelope::{SECONDS_PER_WEEK, Tier};
use crate::error::{HoneytokenError, Result};
use crate::kind::{
    AssembleContext, Assembled, Carrier, CarrierDomain, DecoyKeyPair, TokenKind, check_ident,
};
use crate::kinds::der;
use crate::kinds::pem::{ED25519_PKCS8_PREFIX, p256_pkcs8_der, p256_public, p256_spki_der};
use crate::kinds::rsa::{self, RsaHash, RsaKey};
use crate::spec::FormatSpec;
use crate::types::KindClass;

/// Label of the derived signing key (see `Minter::kind_secret`).
pub const JWT_SIGNING_LABEL: &str = "jwt-signing";

/// Signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// HMAC-SHA-256.
    HS256,
    /// HMAC-SHA-384.
    HS384,
    /// HMAC-SHA-512.
    HS512,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RS384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RS512,
    /// ECDSA P-256 with SHA-256.
    ES256,
    /// ECDSA P-384 with SHA-384.
    ES384,
    /// Ed25519, under the JOSE name `EdDSA` (RFC 8037).
    EdDSA,
}

impl JwtAlgorithm {
    fn name(self) -> &'static str {
        match self {
            JwtAlgorithm::HS256 => "HS256",
            JwtAlgorithm::HS384 => "HS384",
            JwtAlgorithm::HS512 => "HS512",
            JwtAlgorithm::RS256 => "RS256",
            JwtAlgorithm::RS384 => "RS384",
            JwtAlgorithm::RS512 => "RS512",
            JwtAlgorithm::ES256 => "ES256",
            JwtAlgorithm::ES384 => "ES384",
            JwtAlgorithm::EdDSA => "EdDSA",
        }
    }

    fn is_hmac(self) -> bool {
        matches!(
            self,
            JwtAlgorithm::HS256 | JwtAlgorithm::HS384 | JwtAlgorithm::HS512
        )
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            let mut m = <M as KeyInit>::new_from_slice(key)
                .map_err(|_| HoneytokenError::Internal("HMAC rejected key".into()))?;
            m.update(data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        match self {
            JwtAlgorithm::HS384 => run::<Hmac<Sha384>>(key, data),
            JwtAlgorithm::HS512 => run::<Hmac<Sha512>>(key, data),
            _ => run::<Hmac<Sha256>>(key, data),
        }
    }
}

/// Label of the derived asymmetric signing material.
const ASYM_LABEL: &str = "jwt-signing-asym";
/// Draws tried for a valid EC scalar.
const EC_DRAWS: u32 = 16;
/// RSA keys cached per kind (one per platform key).
const KEY_CACHE: usize = 16;

/// A derived asymmetric signing key.
#[derive(Debug)]
enum AsymKey {
    Rsa(RsaKey),
    P256(Zeroizing<Vec<u8>>),
    P384(Zeroizing<Vec<u8>>),
    /// The seed.
    Ed25519(Zeroizing<[u8; 32]>),
}

fn derive_asym(
    algorithm: JwtAlgorithm,
    rsa_bits: u32,
    secret: &dyn Fn(&str, usize) -> Vec<u8>,
) -> Result<AsymKey> {
    let fail = |m: &str| HoneytokenError::Internal(format!("JWT signing key: {m}"));
    match algorithm {
        JwtAlgorithm::RS256 | JwtAlgorithm::RS384 | JwtAlgorithm::RS512 => {
            let seed = Zeroizing::new(secret(&format!("{ASYM_LABEL}/rsa-prefix"), 33));
            let mut prefix = BigUint::from_bytes_be(&seed) >> (33 * 8 - rsa::PREFIX_BITS as usize);
            prefix.set_bit(u64::from(rsa::PREFIX_BITS) - 1, true);
            prefix.set_bit(u64::from(rsa::PREFIX_BITS) - 2, true);
            let mut random = |i: u32, len: usize| secret(&format!("{ASYM_LABEL}/rsa-{i}"), len);
            RsaKey::with_prefix(rsa_bits, &prefix, &mut random)
                .map(AsymKey::Rsa)
                .ok_or_else(|| fail("RSA search budget exhausted"))
        }
        JwtAlgorithm::ES256 => (0..EC_DRAWS)
            .find_map(|i| {
                let d = Zeroizing::new(secret(&format!("{ASYM_LABEL}/p256-{i}"), 32));
                p256::SecretKey::from_slice(&d).ok().map(|_| d)
            })
            .map(AsymKey::P256)
            .ok_or_else(|| fail("no P-256 scalar")),
        JwtAlgorithm::ES384 => (0..EC_DRAWS)
            .find_map(|i| {
                let d = Zeroizing::new(secret(&format!("{ASYM_LABEL}/p384-{i}"), 48));
                p384::SecretKey::from_slice(&d).ok().map(|_| d)
            })
            .map(AsymKey::P384)
            .ok_or_else(|| fail("no P-384 scalar")),
        JwtAlgorithm::EdDSA => {
            let drawn = Zeroizing::new(secret(&format!("{ASYM_LABEL}/ed25519"), 32));
            <[u8; 32]>::try_from(drawn.as_slice())
                .map(|seed| AsymKey::Ed25519(Zeroizing::new(seed)))
                .map_err(|_| fail("Ed25519 seed"))
        }
        _ => Err(fail("not an asymmetric algorithm")),
    }
}

fn sign_asym(algorithm: JwtAlgorithm, key: &AsymKey, data: &[u8]) -> Result<Vec<u8>> {
    use p256::ecdsa::signature::Signer;
    let fail = |m: &str| HoneytokenError::Internal(format!("JWT signature: {m}"));
    match key {
        AsymKey::Rsa(k) => {
            let hash = match algorithm {
                JwtAlgorithm::RS384 => RsaHash::Sha384,
                JwtAlgorithm::RS512 => RsaHash::Sha512,
                _ => RsaHash::Sha256,
            };
            k.sign_pkcs1v15(hash, data)
                .ok_or_else(|| fail("RSA modulus too small"))
        }
        AsymKey::P256(d) => {
            let sk = p256::ecdsa::SigningKey::from_slice(d).map_err(|_| fail("P-256 key"))?;
            let sig: p256::ecdsa::Signature = sk.sign(data);
            Ok(sig.to_bytes().to_vec())
        }
        AsymKey::P384(d) => {
            let sk = p384::ecdsa::SigningKey::from_slice(d).map_err(|_| fail("P-384 key"))?;
            let sig: p384::ecdsa::Signature = sk.sign(data);
            Ok(sig.to_bytes().to_vec())
        }
        AsymKey::Ed25519(seed) => {
            let sk = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(ed25519_dalek::Signer::sign(&sk, data).to_bytes().to_vec())
        }
    }
}

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn key_pair(algorithm: JwtAlgorithm, key: &AsymKey) -> Result<DecoyKeyPair> {
    use p384::elliptic_curve::sec1::ToSec1Point;
    let fail = |m: &str| HoneytokenError::Internal(format!("JWT key pair: {m}"));
    let (private_der, public_der, jwk) = match key {
        AsymKey::Rsa(k) => (
            k.pkcs8_der(),
            k.spki_der(),
            serde_json::json!({
                "kty": "RSA",
                "alg": algorithm.name(),
                "use": "sig",
                "n": b64u(&k.n.to_bytes_be()),
                "e": b64u(&k.e.to_bytes_be()),
            }),
        ),
        AsymKey::P256(d) => {
            let public = p256_public(d).ok_or_else(|| fail("P-256 key"))?;
            let (x, y) = (public.get(1..33), public.get(33..65));
            (
                p256_pkcs8_der(d, &public),
                p256_spki_der(&public),
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "alg": algorithm.name(),
                    "use": "sig",
                    "x": b64u(x.unwrap_or_default()),
                    "y": b64u(y.unwrap_or_default()),
                }),
            )
        }
        AsymKey::P384(d) => {
            let sk = p384::SecretKey::from_slice(d).map_err(|_| fail("P-384 key"))?;
            let public = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
            let (x, y) = (public.get(1..49), public.get(49..97));
            let curve = der::oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]);
            let alg = der::sequence(&[&der::oid(der::OID_EC_PUBLIC_KEY), &curve]);
            let ec = der::sequence(&[
                &der::integer_u32(1),
                &der::tlv(der::TAG_OCTET_STRING, d),
                &der::context(1, &der::bit_string(&public)),
            ]);
            (
                der::sequence(&[
                    &der::integer_u32(0),
                    &alg,
                    &der::tlv(der::TAG_OCTET_STRING, &ec),
                ]),
                der::sequence(&[&alg, &der::bit_string(&public)]),
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-384",
                    "alg": algorithm.name(),
                    "use": "sig",
                    "x": b64u(x.unwrap_or_default()),
                    "y": b64u(y.unwrap_or_default()),
                }),
            )
        }
        AsymKey::Ed25519(seed) => {
            let public = ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes();
            let mut private = ED25519_PKCS8_PREFIX.to_vec();
            private.extend_from_slice(seed.as_slice());
            // id-Ed25519, 1.3.101.112 (RFC 8410).
            let alg = der::sequence(&[&der::oid(&[0x2b, 0x65, 0x70])]);
            (
                private,
                der::sequence(&[&alg, &der::bit_string(&public)]),
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": algorithm.name(),
                    "use": "sig",
                    "x": b64u(&public),
                }),
            )
        }
    };
    Ok(DecoyKeyPair {
        algorithm: algorithm.name().to_owned(),
        private_pem: der::pem("PRIVATE KEY", &private_der, 64),
        public_pem: der::pem("PUBLIC KEY", &public_der, 64),
        jwk,
    })
}

/// Generated claim values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSource {
    /// The envelope carrier (string).
    Jti,
    /// Issue time (number).
    IssuedAt,
    /// Not-before time, equal to the issue time (number).
    NotBefore,
    /// Issue time plus `lifetime_secs` (number).
    Expiry,
}

/// One JSON member: a literal `value` or a generated one (`from`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonField {
    /// Member name.
    pub name: String,
    /// Literal value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    /// Generated value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<ClaimSource>,
}

impl JsonField {
    /// A literal member.
    pub fn literal(name: &str, value: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            value: Some(value),
            from: None,
        }
    }

    /// A generated member.
    pub fn generated(name: &str, from: ClaimSource) -> Self {
        Self {
            name: name.to_owned(),
            value: None,
            from: Some(from),
        }
    }
}

/// Descriptor of a JWT kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JwtSpec {
    /// Kind id.
    pub id: String,
    /// Format of the `jti` claim (the carrier).
    pub jti: FormatSpec,
    /// Force the carrier's tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti_tier: Option<Tier>,
    /// Signature algorithm.
    pub algorithm: JwtAlgorithm,
    /// Header members in order; must contain `alg` equal to the algorithm.
    pub header: Vec<JsonField>,
    /// Claims in order; exactly one must be generated from `jti`.
    pub claims: Vec<JsonField>,
    /// `exp − iat`.
    pub lifetime_secs: u64,
    /// The decoy application's signing secret (UTF-8), HS* only. When absent, a per-kind key
    /// is derived from the platform key (`Minter::kind_secret(kind, key, "jwt-signing", 32)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
    /// RSA modulus size for RS* (2048, 3072 or 4096; default 2048).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_bits: Option<u32>,
}

/// The JWT kind.
#[derive(Debug)]
pub struct JwtKind {
    spec: JwtSpec,
    carriers: Vec<Carrier>,
    keys: Mutex<Vec<(u16, Arc<AsymKey>)>>,
}

impl JwtKind {
    /// Validates the descriptor.
    pub fn new(spec: &JwtSpec) -> Result<Self> {
        check_ident("kind id", &spec.id)?;
        let err = |m: &str| {
            Err(HoneytokenError::Descriptor(format!(
                "jwt `{}`: {m}",
                spec.id
            )))
        };
        let alg_ok = spec.header.iter().any(|f| {
            f.name == "alg"
                && f.value.as_ref().and_then(|v| v.as_str()) == Some(spec.algorithm.name())
        });
        if !alg_ok {
            return err("header must contain `alg` equal to the algorithm");
        }
        if spec
            .header
            .iter()
            .any(|f| f.value.is_none() || f.from.is_some())
        {
            return err("header members must be literal");
        }
        for fields in [&spec.header, &spec.claims] {
            for (i, f) in fields.iter().enumerate() {
                if f.value.is_some() == f.from.is_some() {
                    return err(&format!(
                        "member `{}` needs exactly one of value/from",
                        f.name
                    ));
                }
                if fields.iter().skip(i + 1).any(|o| o.name == f.name) {
                    return err(&format!("member `{}` repeated", f.name));
                }
            }
        }
        if spec
            .claims
            .iter()
            .filter(|f| f.from == Some(ClaimSource::Jti))
            .count()
            != 1
        {
            return err("exactly one claim must come from `jti`");
        }
        if spec.lifetime_secs > 100 * 365 * 86_400 {
            return err("lifetime too long");
        }
        if spec.signing_secret.is_some() && !spec.algorithm.is_hmac() {
            return err("`signing_secret` applies to HS* algorithms only");
        }
        if let Some(b) = spec.rsa_bits {
            if !matches!(
                spec.algorithm,
                JwtAlgorithm::RS256 | JwtAlgorithm::RS384 | JwtAlgorithm::RS512
            ) {
                return err("`rsa_bits` applies to RS* algorithms only");
            }
            if !matches!(b, 2048 | 3072 | 4096) {
                return err("RSA size must be 2048, 3072 or 4096 bits");
            }
        }
        let format = spec.jti.build()?;
        Ok(Self {
            spec: spec.clone(),
            carriers: vec![Carrier {
                role: "jti".into(),
                domain: CarrierDomain::Text(format),
                tier: spec.jti_tier,
                free_text: true,
            }],
            keys: Mutex::new(Vec::new()),
        })
    }

    fn rsa_bits(&self) -> u32 {
        self.spec.rsa_bits.unwrap_or(2048)
    }

    fn asym_key(&self, ctx: &AssembleContext<'_>) -> Result<Arc<AsymKey>> {
        let id = ctx.keys.id.0;
        if let Ok(cache) = self.keys.lock()
            && let Some((_, k)) = cache.iter().find(|(i, _)| *i == id)
        {
            return Ok(k.clone());
        }
        let secret = |label: &str, len: usize| ctx.kind_secret(label, len);
        let key = Arc::new(derive_asym(self.spec.algorithm, self.rsa_bits(), &secret)?);
        if let Ok(mut cache) = self.keys.lock() {
            if cache.len() >= KEY_CACHE {
                cache.remove(0);
            }
            cache.push((id, key.clone()));
        }
        Ok(key)
    }
}

fn compact(fields: &[JsonField], jti: &str, iat: u64, exp: u64) -> Result<String> {
    let mut out = String::from("{");
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let name =
            serde_json::to_string(&f.name).map_err(|e| HoneytokenError::Internal(e.to_string()))?;
        let value = match (&f.value, f.from) {
            (Some(v), _) => serde_json::to_string(v),
            (None, Some(ClaimSource::Jti)) => serde_json::to_string(jti),
            (None, Some(ClaimSource::IssuedAt | ClaimSource::NotBefore)) => {
                serde_json::to_string(&iat)
            }
            (None, Some(ClaimSource::Expiry)) => serde_json::to_string(&exp),
            (None, None) => Ok("null".to_owned()),
        }
        .map_err(|e| HoneytokenError::Internal(e.to_string()))?;
        out.push_str(&name);
        out.push(':');
        out.push_str(&value);
    }
    out.push('}');
    Ok(out)
}

impl TokenKind for JwtKind {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn class(&self) -> KindClass {
        KindClass::Jwt
    }

    fn carriers(&self) -> &[Carrier] {
        &self.carriers
    }

    fn decoy_key_pair(
        &self,
        secret: &dyn Fn(&str, usize) -> Vec<u8>,
    ) -> Option<Result<DecoyKeyPair>> {
        if self.spec.algorithm.is_hmac() {
            return None;
        }
        Some(
            derive_asym(self.spec.algorithm, self.rsa_bits(), secret)
                .and_then(|k| key_pair(self.spec.algorithm, &k)),
        )
    }

    fn assemble(&self, ctx: &AssembleContext<'_>) -> Result<Assembled> {
        let jti = ctx
            .text("jti")
            .ok_or_else(|| HoneytokenError::Internal("missing jti".into()))?;
        let jitter = ctx.filler("iat", 8);
        let mut arr = [0u8; 8];
        arr.copy_from_slice(jitter.get(..8).unwrap_or(&[0; 8]));
        let iat = ctx
            .issued_unix()
            .saturating_add(u64::from_be_bytes(arr) % SECONDS_PER_WEEK);
        let exp = iat.saturating_add(self.spec.lifetime_secs);
        let header = compact(&self.spec.header, jti, iat, exp)?;
        let claims = compact(&self.spec.claims, jti, iat, exp)?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.as_bytes())
        );
        let sig = if self.spec.algorithm.is_hmac() {
            let key = Zeroizing::new(match &self.spec.signing_secret {
                Some(s) => s.as_bytes().to_vec(),
                None => ctx.kind_secret(JWT_SIGNING_LABEL, 32),
            });
            self.spec.algorithm.hmac(&key, signing_input.as_bytes())?
        } else {
            let key = self.asym_key(ctx)?;
            sign_asym(self.spec.algorithm, &key, signing_input.as_bytes())?
        };
        Ok(Assembled {
            value: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)),
            extra_exact: Vec::new(),
        })
    }
}
