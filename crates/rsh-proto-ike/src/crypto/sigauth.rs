//! Verification of certificate-based signature authentication.
//!
//! * IKEv2 `AUTH` method 1: RSASSA-PKCS1-v1_5, SHA-1 by default (RFC 7296 §3.8 makes SHA-1
//!   the default, not the only hash, so the SHA-2 `DigestInfo`s are tried next); methods 9, 10, 11:
//!   ECDSA on P-256/SHA-256, P-384/SHA-384, P-521/SHA-512 with the signature as `r ‖ s`
//!   (RFC 4754 §7); method 14: the RFC 7427 "Digital Signature" format (a length-prefixed DER
//!   `AlgorithmIdentifier`, then the signature), with the PKCS #1 v1.5, RSASSA-PSS and ECDSA
//!   identifiers of RFC 7427 Appendix A.
//! * IKEv1 main mode, method 3 (and the XAUTH RSA variants the crate already treats as
//!   signatures, 65005 and 65006): RSA "private key encryption in PKCS #1 format", without
//!   the hash OID, of `HASH_I` (RFC 2409 §5.1); methods 9 to 11: ECDSA as `r ‖ s` with `HASH_I`
//!   itself as the digest, `HASH_I` being computed with the curve's hash as PRF
//!   ([`v1_hash_i_prf`]).
//!
//! The first certificate (X.509, CERT encoding 4) carries the verifying key; the others are
//! searched for issuers up to the persona's trust anchors. Only public-key operations run;
//! RSA moduli outside the `rsa` crate's bounds (at most 8192 bits) are refused, the chain is
//! cut at `max_chain` (at most 16), and the responder spends one unit of its expensive-work
//! budget per attempt (over budget: not verified, the farm's policy decides).

use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use der::{Decode, Encode};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, Pss, PublicKey as RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::{AlgorithmIdentifierOwned, DecodePublicKey};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::crypto::HashAlg;
use crate::event::{CertificateInfo, SignatureCheck, SignatureVerdict};
use crate::persona::{SignatureAnswer, SignatureAuth};

/// Hard bound on the certificates examined, whatever the persona says.
const MAX_CHAIN: usize = 16;
/// Hard bound on the trust anchors used.
const MAX_ANCHORS: usize = 64;
/// Hard bound on the certificate signatures checked while building one chain (names must
/// match before a signature is checked, so honest chains need one per link).
const MAX_LINK_CHECKS: usize = 32;

// Signature algorithm identifiers (RFC 7427 Appendix A).
const SHA1_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const SHA256_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

/// Which protocol's rules apply to the method number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Proto {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, m: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(m).to_vec(),
            Hash::Sha256 => Sha256::digest(m).to_vec(),
            Hash::Sha384 => Sha384::digest(m).to_vec(),
            Hash::Sha512 => Sha512::digest(m).to_vec(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Hash::Sha1 => "sha1",
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            Hash::Sha512 => "sha512",
        }
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Hash> {
        [
            (Sha1::OID, Hash::Sha1),
            (Sha256::OID, Hash::Sha256),
            (Sha384::OID, Hash::Sha384),
            (Sha512::OID, Hash::Sha512),
        ]
        .into_iter()
        .find(|(o, _)| o == oid)
        .map(|(_, h)| h)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    fn name(self) -> &'static str {
        match self {
            Curve::P256 => "p256",
            Curve::P384 => "p384",
            Curve::P521 => "p521",
        }
    }

    /// The hash RFC 4754 pairs with the curve.
    fn hash(self) -> Hash {
        match self {
            Curve::P256 => Hash::Sha256,
            Curve::P384 => Hash::Sha384,
            Curve::P521 => Hash::Sha512,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Scheme {
    /// RSASSA-PKCS1-v1_5 with the hash's `DigestInfo`.
    RsaPkcs1(Hash),
    /// PKCS #1 type 1 padding over the data itself (IKEv1).
    RsaRaw,
    RsaPss {
        hash: Hash,
        salt: usize,
    },
    /// ECDSA over the data hashed with `hash`; `der`: DER `Ecdsa-Sig-Value` (else `r ‖ s`);
    /// `curve`: the curve the method requires.
    Ecdsa {
        hash: Hash,
        der: bool,
        curve: Option<Curve>,
    },
    /// IKEv1: ECDSA with `HASH_I` itself as the message digest (`r ‖ s`); `HASH_I` is then
    /// computed with the curve's hash as PRF ([`v1_hash_i_prf`]).
    EcdsaPrehashed {
        curve: Curve,
    },
}

impl Scheme {
    fn name(self) -> String {
        match self {
            Scheme::RsaPkcs1(h) => format!("rsa-pkcs1-{}", h.name()),
            Scheme::RsaRaw => "rsa-pkcs1-raw".into(),
            Scheme::RsaPss { hash, salt } => format!("rsa-pss-{}-salt{salt}", hash.name()),
            Scheme::Ecdsa { hash, curve, .. } => match curve {
                Some(Curve::P256) => format!("ecdsa-p256-{}", hash.name()),
                Some(Curve::P384) => format!("ecdsa-p384-{}", hash.name()),
                Some(Curve::P521) => format!("ecdsa-p521-{}", hash.name()),
                None => format!("ecdsa-{}", hash.name()),
            },
            Scheme::EcdsaPrehashed { curve } => {
                format!("ecdsa-{}-{}", curve.name(), curve.hash().name())
            }
        }
    }
}

enum Key {
    Rsa(RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

impl Key {
    fn of(cert: &Certificate) -> Option<Key> {
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .ok()?;
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            return Some(Key::P256(k));
        }
        if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            return Some(Key::P384(k));
        }
        if let Ok(k) = p521::ecdsa::VerifyingKey::from_public_key_der(&spki) {
            return Some(Key::P521(k));
        }
        RsaPublicKey::from_public_key_der(&spki).ok().map(Key::Rsa)
    }

    fn name(&self) -> String {
        match self {
            Key::Rsa(k) => format!("rsa-{}", k.size().saturating_mul(8)),
            Key::P256(_) => "ec-p256".into(),
            Key::P384(_) => "ec-p384".into(),
            Key::P521(_) => "ec-p521".into(),
        }
    }

    fn curve(&self) -> Option<Curve> {
        match self {
            Key::Rsa(_) => None,
            Key::P256(_) => Some(Curve::P256),
            Key::P384(_) => Some(Curve::P384),
            Key::P521(_) => Some(Curve::P521),
        }
    }
}

/// Why a verification did not run to a yes or no.
type Unverified = (SignatureVerdict, String);

macro_rules! ec_verify {
    ($key:expr, $curve:ident, $digest:expr, $der:expr, $sig:expr) => {{
        use $curve::ecdsa::Signature;
        use $curve::ecdsa::signature::hazmat::PrehashVerifier;
        let parsed = if $der {
            Signature::from_der($sig).or_else(|_| Signature::from_slice($sig))
        } else {
            Signature::from_slice($sig)
        };
        match parsed {
            Ok(s) => Ok($key.verify_prehash($digest, &s).is_ok()),
            Err(_) => Err((
                SignatureVerdict::Malformed,
                "undecodable ECDSA signature".to_owned(),
            )),
        }
    }};
}

fn verify(key: &Key, scheme: Scheme, msg: &[u8], sig: &[u8]) -> Result<bool, Unverified> {
    let mismatch = || -> Result<bool, Unverified> {
        Err((
            SignatureVerdict::BadSignature,
            "the key type does not match the signature algorithm".to_owned(),
        ))
    };
    match (key, scheme) {
        (Key::Rsa(k), Scheme::RsaPkcs1(h)) => {
            let padding = match h {
                Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
            };
            Ok(k.verify(padding, &h.digest(msg), sig).is_ok())
        }
        (Key::Rsa(k), Scheme::RsaRaw) => {
            Ok(k.verify(Pkcs1v15Sign::new_unprefixed(), msg, sig).is_ok())
        }
        (Key::Rsa(k), Scheme::RsaPss { hash, salt }) => {
            let d = hash.digest(msg);
            let r = match hash {
                Hash::Sha1 => k.verify(Pss::<Sha1>::new_with_salt(salt), &d, sig),
                Hash::Sha256 => k.verify(Pss::<Sha256>::new_with_salt(salt), &d, sig),
                Hash::Sha384 => k.verify(Pss::<Sha384>::new_with_salt(salt), &d, sig),
                Hash::Sha512 => k.verify(Pss::<Sha512>::new_with_salt(salt), &d, sig),
            };
            Ok(r.is_ok())
        }
        (_, Scheme::Ecdsa { curve: Some(c), .. } | Scheme::EcdsaPrehashed { curve: c })
            if key.curve() != Some(c) =>
        {
            mismatch()
        }
        (key, Scheme::Ecdsa { hash, der, .. }) => ecdsa_digest(key, &hash.digest(msg), der, sig),
        (key, Scheme::EcdsaPrehashed { .. }) => ecdsa_digest(key, msg, false, sig),
        _ => mismatch(),
    }
}

fn ecdsa_digest(key: &Key, digest: &[u8], der: bool, sig: &[u8]) -> Result<bool, Unverified> {
    match key {
        Key::P256(k) => ec_verify!(k, p256, digest, der, sig),
        Key::P384(k) => ec_verify!(k, p384, digest, der, sig),
        Key::P521(k) => ec_verify!(k, p521, digest, der, sig),
        Key::Rsa(_) => Err((
            SignatureVerdict::BadSignature,
            "the key type does not match the signature algorithm".to_owned(),
        )),
    }
}

/// The PRF hash of `HASH_I` for an IKEv1 ECDSA method: the curve's, whatever hash the
/// proposal negotiated (strongSwan, checked in `tests/interop.rs`). `None`: the negotiated
/// one.
pub(crate) fn v1_hash_i_prf(method: u64) -> Option<HashAlg> {
    match method {
        9 => Some(HashAlg::Sha256),
        10 => Some(HashAlg::Sha384),
        11 => Some(HashAlg::Sha512),
        _ => None,
    }
}

/// The scheme of a PKIX signature `AlgorithmIdentifier`.
fn scheme_of(ai: &AlgorithmIdentifierOwned) -> Result<Scheme, Unverified> {
    let ecdsa = |hash| Scheme::Ecdsa {
        hash,
        der: true,
        curve: None,
    };
    let s = match ai.oid {
        SHA1_RSA => Scheme::RsaPkcs1(Hash::Sha1),
        SHA256_RSA => Scheme::RsaPkcs1(Hash::Sha256),
        SHA384_RSA => Scheme::RsaPkcs1(Hash::Sha384),
        SHA512_RSA => Scheme::RsaPkcs1(Hash::Sha512),
        ECDSA_SHA1 => ecdsa(Hash::Sha1),
        ECDSA_SHA256 => ecdsa(Hash::Sha256),
        ECDSA_SHA384 => ecdsa(Hash::Sha384),
        ECDSA_SHA512 => ecdsa(Hash::Sha512),
        RSASSA_PSS => {
            let malformed =
                |what: &str| (SignatureVerdict::Malformed, format!("RSASSA-PSS {what}"));
            let params = match &ai.parameters {
                Some(p) => p.to_der().map_err(|_| malformed("parameters"))?,
                None => return Err(malformed("parameters missing")),
            };
            let pss = pkcs1::RsaPssParamsOwned::try_from(params.as_slice())
                .map_err(|_| malformed("parameters"))?;
            let hash = Hash::from_oid(&pss.hash.oid).ok_or((
                SignatureVerdict::Unsupported,
                format!("RSASSA-PSS hash {}", pss.hash.oid),
            ))?;
            let mgf_hash = pss.mask_gen.parameters.as_ref().map(|p| p.oid);
            if pss.mask_gen.oid != MGF1 || mgf_hash != Some(pss.hash.oid) {
                return Err((
                    SignatureVerdict::Unsupported,
                    "RSASSA-PSS mask generation other than MGF1 with the message hash".into(),
                ));
            }
            Scheme::RsaPss {
                hash,
                salt: usize::from(pss.salt_len),
            }
        }
        other => {
            return Err((
                SignatureVerdict::Unsupported,
                format!("signature algorithm {other}"),
            ));
        }
    };
    Ok(s)
}

/// The scheme and the signature bytes of an `AUTH` / `SIG` payload.
fn scheme_for(proto: Proto, method: u64, data: &[u8]) -> Result<(Scheme, &[u8]), Unverified> {
    let ecdsa = |hash, curve| Scheme::Ecdsa {
        hash,
        der: false,
        curve: Some(curve),
    };
    let prehashed = |curve| Scheme::EcdsaPrehashed { curve };
    match (proto, method) {
        (Proto::V2, 1) => Ok((Scheme::RsaPkcs1(Hash::Sha1), data)),
        (Proto::V1, 3 | 65005 | 65006) => Ok((Scheme::RsaRaw, data)),
        (Proto::V1, 9) => Ok((prehashed(Curve::P256), data)),
        (Proto::V1, 10) => Ok((prehashed(Curve::P384), data)),
        (Proto::V1, 11) => Ok((prehashed(Curve::P521), data)),
        (_, 9) => Ok((ecdsa(Hash::Sha256, Curve::P256), data)),
        (_, 10) => Ok((ecdsa(Hash::Sha384, Curve::P384), data)),
        (_, 11) => Ok((ecdsa(Hash::Sha512, Curve::P521), data)),
        (Proto::V2, 14) => {
            let malformed = || {
                (
                    SignatureVerdict::Malformed,
                    "RFC 7427 authentication data".to_owned(),
                )
            };
            let (&len, rest) = data.split_first().ok_or_else(malformed)?;
            let (alg, sig) = rest
                .split_at_checked(usize::from(len))
                .ok_or_else(malformed)?;
            let ai = AlgorithmIdentifierOwned::from_der(alg).map_err(|_| malformed())?;
            Ok((scheme_of(&ai)?, sig))
        }
        _ => Err((
            SignatureVerdict::Unsupported,
            format!("authentication method {method}"),
        )),
    }
}

fn info(c: &Certificate, der: &[u8]) -> CertificateInfo {
    let tbs = c.tbs_certificate();
    let validity = tbs.validity();
    CertificateInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        serial: hex::encode(tbs.serial_number().as_bytes()),
        not_before_unix: validity.not_before.to_unix_duration().as_secs(),
        not_after_unix: validity.not_after.to_unix_duration().as_secs(),
        public_key: Key::of(c).map_or_else(|| "other".to_owned(), |k| k.name()),
        sha256: hex::encode(Sha256::digest(der)),
    }
}

/// Whether `issuer`'s key verifies `cert`'s signature.
fn signed_by(cert: &Certificate, issuer: &Certificate, budget: &mut usize) -> bool {
    if cert.tbs_certificate().issuer() != issuer.tbs_certificate().subject() || *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);
    let (Some(key), Ok(scheme), Ok(tbs)) = (
        Key::of(issuer),
        scheme_of(cert.signature_algorithm()),
        cert.tbs_certificate().to_der(),
    ) else {
        return false;
    };
    verify(&key, scheme, &tbs, cert.signature().raw_bytes()).unwrap_or(false)
}

fn in_period(c: &Certificate, now_unix: u64) -> bool {
    let v = c.tbs_certificate().validity();
    v.not_before.to_unix_duration().as_secs() <= now_unix
        && now_unix <= v.not_after.to_unix_duration().as_secs()
}

/// Whether `cert` may have signed a certificate of the path, with `below` intermediate
/// certificates between it and the end entity (RFC 5280 §6.1.4: a CA by basic constraints,
/// within its path length, and allowed to sign certificates by its key usage, if it has one).
/// Trust anchors are the operator's choice and are not held to this.
fn may_issue(cert: &Certificate, below: usize) -> bool {
    let tbs = cert.tbs_certificate();
    let Ok(Some((_, constraints))) = tbs.get_extension::<BasicConstraints>() else {
        return false;
    };
    if !constraints.ca
        || constraints
            .path_len_constraint
            .is_some_and(|n| usize::from(n) < below)
    {
        return false;
    }
    match tbs.get_extension::<KeyUsage>() {
        Ok(None) => true,
        Ok(Some((_, usage))) => usage.key_cert_sign(),
        Err(_) => false,
    }
}

/// The trust anchors of `cfg`: PEM entries (several blocks allowed) or hex DER.
pub(crate) fn anchors(cfg: &SignatureAuth) -> Result<Vec<Certificate>, String> {
    let mut out = Vec::new();
    for (i, entry) in cfg.trust_anchors.iter().enumerate() {
        let parsed = if entry.contains("-----BEGIN") {
            Certificate::load_pem_chain(entry.as_bytes()).map_err(|e| e.to_string())
        } else {
            hex::decode(entry.trim())
                .map_err(|e| e.to_string())
                .and_then(|d| Certificate::from_der(&d).map_err(|e| e.to_string()))
                .map(|c| vec![c])
        };
        match parsed {
            Ok(certs) if !certs.is_empty() => out.extend(certs),
            Ok(_) => return Err(format!("trust anchor {i}: no certificate")),
            Err(e) => return Err(format!("trust anchor {i}: {e}")),
        }
    }
    if out.len() > MAX_ANCHORS {
        return Err(format!("more than {MAX_ANCHORS} trust anchors"));
    }
    Ok(out)
}

/// Whether the path from `ee` through `rest` reaches an anchor, and the certificates on it.
fn anchored<'a>(
    ee: &'a Certificate,
    rest: &'a [Certificate],
    anchors: &'a [Certificate],
) -> (bool, Vec<&'a Certificate>) {
    let mut budget = MAX_LINK_CHECKS;
    let mut path = vec![ee];
    let mut used = vec![false; rest.len()];
    let mut cur = ee;
    for _ in 0..=rest.len() {
        if let Some(a) = anchors
            .iter()
            .find(|a| *a == cur || signed_by(cur, a, &mut budget))
        {
            if *a != *cur {
                path.push(a);
            }
            return (true, path);
        }
        let below = path.len().saturating_sub(1);
        let next = rest.iter().enumerate().find(|(i, c)| {
            !used.get(*i).copied().unwrap_or(true)
                && may_issue(c, below)
                && signed_by(cur, c, &mut budget)
        });
        match next {
            Some((i, c)) => {
                if let Some(u) = used.get_mut(i) {
                    *u = true;
                }
                path.push(c);
                cur = c;
            }
            None => return (false, path),
        }
    }
    (false, path)
}

/// Verifies one signature attempt. `signed` is what the method signs (IKEv2: the signed
/// octets; IKEv1: `HASH_I`).
pub(crate) fn check(
    proto: Proto,
    method: u64,
    data: &[u8],
    signed: &[u8],
    certs: &[Vec<u8>],
    cfg: &SignatureAuth,
    now_unix: u64,
) -> SignatureCheck {
    let presented: Vec<&Vec<u8>> = certs.iter().take(cfg.max_chain.min(MAX_CHAIN)).collect();
    let parsed: Vec<Option<Certificate>> = presented
        .iter()
        .map(|d| Certificate::from_der(d).ok())
        .collect();
    let chain: Vec<CertificateInfo> = presented
        .iter()
        .zip(&parsed)
        .filter_map(|(d, c)| c.as_ref().map(|c| info(c, d)))
        .collect();
    let done =
        |algorithm: String, verdict: SignatureVerdict, detail: Option<String>| SignatureCheck {
            method,
            algorithm,
            verdict,
            chain: chain.clone(),
            detail,
        };
    let (scheme, sig) = match scheme_for(proto, method, data) {
        Ok(s) => s,
        Err((verdict, detail)) => return done("unknown".into(), verdict, Some(detail)),
    };
    let mut algorithm = scheme.name();
    let Some(first) = parsed.first() else {
        return done(algorithm, SignatureVerdict::NoCertificate, None);
    };
    let Some(ee) = first else {
        let detail = "end-entity certificate undecodable".to_owned();
        return done(algorithm, SignatureVerdict::Malformed, Some(detail));
    };
    let Some(key) = Key::of(ee) else {
        let detail = "end-entity public key type not served".to_owned();
        return done(algorithm, SignatureVerdict::Unsupported, Some(detail));
    };
    // IKEv2 method 1 names no hash: SHA-1 first, then the SHA-2 `DigestInfo`s.
    let candidates: Vec<Scheme> = match scheme {
        Scheme::RsaPkcs1(Hash::Sha1) if proto == Proto::V2 && method == 1 => {
            [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512]
                .into_iter()
                .map(Scheme::RsaPkcs1)
                .collect()
        }
        s => vec![s],
    };
    let mut verified = false;
    for s in candidates {
        match verify(&key, s, signed, sig) {
            Err((verdict, detail)) => return done(algorithm, verdict, Some(detail)),
            Ok(true) => {
                algorithm = s.name();
                verified = true;
                break;
            }
            Ok(false) => {}
        }
    }
    if !verified {
        return done(algorithm, SignatureVerdict::BadSignature, None);
    }
    let anchors = anchors(cfg).unwrap_or_default();
    let rest: Vec<Certificate> = parsed.iter().skip(1).flatten().cloned().collect();
    let (trusted, path) = anchored(ee, &rest, &anchors);
    if cfg.check_validity && !path.iter().all(|c| in_period(c, now_unix)) {
        let detail = "a certificate of the chain is outside its validity period".to_owned();
        return done(algorithm, SignatureVerdict::Expired, Some(detail));
    }
    if !trusted {
        let detail = "the chain does not reach a trust anchor".to_owned();
        return done(algorithm, SignatureVerdict::Untrusted, Some(detail));
    }
    done(algorithm, SignatureVerdict::Valid, None)
}

/// `matches_persona_key` for a verdict: yes when valid, no when the proof fails or is not
/// trusted, unknown when nothing could be verified.
pub(crate) fn matches(v: SignatureVerdict) -> Option<bool> {
    match v {
        SignatureVerdict::Valid => Some(true),
        SignatureVerdict::Untrusted
        | SignatureVerdict::Expired
        | SignatureVerdict::BadSignature => Some(false),
        SignatureVerdict::NoCertificate
        | SignatureVerdict::Malformed
        | SignatureVerdict::Unsupported => None,
    }
}

/// The persona's answer to a verdict.
pub(crate) fn answer(cfg: &SignatureAuth, v: SignatureVerdict) -> SignatureAnswer {
    match v {
        SignatureVerdict::Valid => cfg.on_valid,
        SignatureVerdict::Untrusted | SignatureVerdict::Expired => cfg.on_untrusted,
        SignatureVerdict::BadSignature => cfg.on_invalid,
        SignatureVerdict::NoCertificate
        | SignatureVerdict::Malformed
        | SignatureVerdict::Unsupported => cfg.on_unverifiable,
    }
}
