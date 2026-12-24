//! Client public keys: parsing, fingerprints and signature verification.
//!
//! Every offered key is captured whatever its type. Only the types listed in
//! [`VERIFIABLE`] can be verified; signatures with other types are reported as
//! [`SignatureCheck::Unsupported`] and the attempt is rejected.

use signature::Verifier;

use crate::hostkey::left_pad;
use crate::wire::{Reader, mpint_magnitude};

/// Signature algorithms whose signatures the engine verifies.
pub const VERIFIABLE: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-rsa",
];

/// Security-key (FIDO) signature algorithms the engine verifies. They authenticate only when
/// the persona lists them in `auth.publickey.accepted_algorithms`.
pub const SECURITY_KEY_ALGORITHMS: &[&str] = &[
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// OpenSSH certificate algorithms the engine parses and verifies (PROTOCOL.certkeys). They
/// authenticate only when listed in `auth.publickey.accepted_algorithms` and signed by a CA
/// the persona trusts.
pub const CERTIFICATE_ALGORITHMS: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
];

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

/// Most principals, options or extensions kept from one certificate.
const MAX_CERT_LIST: usize = 256;

/// A parsed OpenSSH certificate.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Certificate {
    /// Certificate key type, e.g. `ssh-ed25519-cert-v01@openssh.com`.
    pub cert_type: String,
    /// Plain type of the certified key, e.g. `ssh-ed25519`.
    pub key_type: String,
    /// The certified key as a plain public-key blob.
    pub public_key: Vec<u8>,
    /// SHA-256 fingerprint of the certified key.
    pub key_fingerprint_sha256: String,
    /// Nonce.
    pub nonce: Vec<u8>,
    /// Serial number.
    pub serial: u64,
    /// 1 for a user certificate, 2 for a host certificate.
    pub kind: u32,
    /// Key id (lossy).
    pub key_id: String,
    /// Valid principals (lossy). Empty: any.
    pub principals: Vec<String>,
    /// Start of validity, seconds since the epoch.
    pub valid_after: u64,
    /// End of validity (exclusive), seconds since the epoch.
    pub valid_before: u64,
    /// Critical options `(name, data)`.
    pub critical_options: Vec<(String, Vec<u8>)>,
    /// Extensions `(name, data)`.
    pub extensions: Vec<(String, Vec<u8>)>,
    /// What the extensions permit, read over all of them and not only the ones kept.
    #[serde(default)]
    pub permits: CertificatePermits,
    /// It holds more principals or critical options than are kept: it does not
    /// authenticate (OpenSSH takes 256 principals, and no option it does not know).
    #[serde(default)]
    pub over_limit: bool,
    /// Type of the CA key.
    pub ca_key_type: String,
    /// SHA-256 fingerprint of the CA key.
    pub ca_fingerprint_sha256: String,
    /// The CA key blob.
    pub ca_key: Vec<u8>,
    /// Algorithm of the CA signature.
    pub signature_algorithm: String,
    /// Whether the CA signature verifies.
    pub ca_signature: SignatureCheck,
}

/// The `permit-*` and `no-touch-required` extensions of a certificate (PROTOCOL.certkeys).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CertificatePermits {
    /// `permit-agent-forwarding`.
    pub agent_forwarding: bool,
    /// `no-touch-required`.
    pub no_touch_required: bool,
    /// `permit-port-forwarding`.
    pub port_forwarding: bool,
    /// `permit-pty`.
    pub pty: bool,
    /// `permit-user-rc`.
    pub user_rc: bool,
    /// `permit-X11-forwarding`.
    pub x11_forwarding: bool,
}

impl CertificatePermits {
    fn note(&mut self, extension: &[u8]) {
        match extension {
            b"permit-agent-forwarding" => self.agent_forwarding = true,
            b"no-touch-required" => self.no_touch_required = true,
            b"permit-port-forwarding" => self.port_forwarding = true,
            b"permit-pty" => self.pty = true,
            b"permit-user-rc" => self.user_rc = true,
            b"permit-X11-forwarding" => self.x11_forwarding = true,
            _ => {}
        }
    }
}

/// What a security key reported with its signature.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecurityKeySignature {
    /// FIDO application string of the key (lossy), e.g. `ssh:`.
    pub application: String,
    /// Flags byte.
    pub flags: u8,
    /// Signature counter.
    pub counter: u32,
    /// User-presence flag (0x01).
    pub user_presence: bool,
    /// User-verification flag (0x04).
    pub user_verification: bool,
}

/// Result of [`verify_signature_ex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification {
    /// The signature check.
    pub check: SignatureCheck,
    /// Present when the key is a certificate (whether or not the signature was checked).
    pub certificate: Option<Certificate>,
    /// Present for security-key signatures that parsed.
    pub security_key: Option<SecurityKeySignature>,
}

/// Plain key type for a certificate key type (`None` when `t` is not a certificate type).
pub fn certificate_base_type(t: &str) -> Option<String> {
    let base = t.strip_suffix(CERT_SUFFIX)?;
    Some(match base {
        "sk-ssh-ed25519" => "sk-ssh-ed25519@openssh.com".to_owned(),
        "sk-ecdsa-sha2-nistp256" => "sk-ecdsa-sha2-nistp256@openssh.com".to_owned(),
        other => other.to_owned(),
    })
}

/// Parses a certificate blob. Signature of the CA checked; validity, principals and trust
/// are left to the caller.
pub fn parse_certificate(blob: &[u8]) -> Option<Certificate> {
    read_certificate(blob).map(|(certificate, _)| certificate)
}

/// [`parse_certificate`], with the number of bytes left after the CA signature.
fn read_certificate(blob: &[u8]) -> Option<(Certificate, usize)> {
    let mut r = Reader::new(blob);
    let cert_type = String::from_utf8_lossy(r.string().ok()?).into_owned();
    let base = certificate_base_type(&cert_type)?;
    let nonce = r.string().ok()?.to_vec();
    let mut key = crate::wire::Writer::new();
    key.str(&base);
    match base.as_str() {
        "ssh-ed25519" => {
            key.string(r.string().ok()?);
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            key.string(r.string().ok()?).string(r.string().ok()?);
        }
        "ssh-rsa" => {
            key.string(r.mpint().ok()?).string(r.mpint().ok()?);
        }
        "sk-ssh-ed25519@openssh.com" => {
            key.string(r.string().ok()?).string(r.string().ok()?);
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            key.string(r.string().ok()?)
                .string(r.string().ok()?)
                .string(r.string().ok()?);
        }
        _ => return None,
    }
    let serial = r.u64().ok()?;
    let kind = r.u32().ok()?;
    let key_id = String::from_utf8_lossy(r.string().ok()?).into_owned();
    let mut principals = Vec::new();
    let mut pr = Reader::new(r.string().ok()?);
    while !pr.is_empty() && principals.len() < MAX_CERT_LIST {
        principals.push(String::from_utf8_lossy(pr.string().ok()?).into_owned());
    }
    let mut over_limit = !pr.is_empty();
    let valid_after = r.u64().ok()?;
    let valid_before = r.u64().ok()?;
    // The first `MAX_CERT_LIST` pairs, whether there were more, and every name to `seen`.
    let pairs = |raw: &[u8], seen: &mut dyn FnMut(&[u8])| {
        let mut out: Vec<(String, Vec<u8>)> = Vec::new();
        let mut more = false;
        let mut pr = Reader::new(raw);
        while !pr.is_empty() {
            let n = pr.string().ok()?;
            let d = pr.string().ok()?;
            seen(n);
            if out.len() < MAX_CERT_LIST {
                out.push((String::from_utf8_lossy(n).into_owned(), d.to_vec()));
            } else {
                more = true;
            }
        }
        Some((out, more))
    };
    let (critical_options, more_options) = pairs(r.string().ok()?, &mut |_| {})?;
    over_limit |= more_options;
    let mut permits = CertificatePermits::default();
    let (extensions, _) = pairs(r.string().ok()?, &mut |name| permits.note(name))?;
    let _reserved = r.string().ok()?;
    let ca_key = r.string().ok()?.to_vec();
    let signed_len = blob.len().checked_sub(r.remaining())?;
    let signed = blob.get(..signed_len)?;
    let sig_blob = r.string().ok()?;
    let signature_algorithm = Reader::new(sig_blob)
        .string()
        .ok()
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .unwrap_or_default();
    let ca_key_type = blob_key_type(&ca_key).unwrap_or_default();
    // A certificate cannot be the CA of another one.
    let ca_signature = if certificate_base_type(&ca_key_type).is_some() {
        SignatureCheck::Unsupported
    } else {
        verify_plain(&ca_key, &signature_algorithm, sig_blob, signed).check
    };
    let public_key = key.into_vec();
    let certificate = Certificate {
        cert_type,
        key_type: base,
        key_fingerprint_sha256: crate::hostkey::fingerprint_sha256(&public_key),
        public_key,
        nonce,
        serial,
        kind,
        key_id,
        principals,
        valid_after,
        valid_before,
        critical_options,
        extensions,
        permits,
        over_limit,
        ca_fingerprint_sha256: crate::hostkey::fingerprint_sha256(&ca_key),
        ca_key_type,
        ca_key,
        signature_algorithm,
        ca_signature,
    };
    Some((certificate, r.remaining()))
}

/// Whether `blob` is a key that is read in full and fits the request algorithm `alg`: the
/// type named inside agrees with the algorithm, every field is there, nothing is left over,
/// an ECDSA point lies on the curve its name says, and an RSA modulus has at least
/// `min_rsa_bits`. The lab reference counts a `publickey` request as a login attempt, and
/// checks what follows it, only for such a key (and an accepted algorithm).
pub(crate) fn usable_key(blob: &[u8], alg: &str, min_rsa_bits: u32) -> bool {
    let Some(key_type) = blob_key_type(blob) else {
        return false;
    };
    if certificate_base_type(&key_type).is_none() {
        return usable_plain(blob, &key_type, alg, min_rsa_bits);
    }
    let Some(base_alg) = certificate_base_type(alg) else {
        return false;
    };
    read_certificate(blob).is_some_and(|(certificate, left)| {
        left == 0
            && usable_plain(
                &certificate.public_key,
                &certificate.key_type,
                &base_alg,
                min_rsa_bits,
            )
    })
}

fn usable_plain(blob: &[u8], key_type: &str, alg: &str, min_rsa_bits: u32) -> bool {
    if !sig_alg_matches_key(alg, key_type) {
        return false;
    }
    let mut r = Reader::new(blob);
    if r.string().is_err() {
        return false;
    }
    let read = match key_type {
        "ssh-ed25519" => r.string().is_ok_and(|pk| pk.len() == 32),
        "ssh-rsa" => match (r.mpint(), r.mpint()) {
            (Ok(e), Ok(n)) => {
                mpint_magnitude(e).is_some()
                    && mpint_magnitude(n).is_some_and(|n| modulus_bits(n) >= min_rsa_bits)
            }
            _ => false,
        },
        "ecdsa-sha2-nistp256" => usable_point(&mut r, b"nistp256", |p| {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(p).is_ok()
        }),
        "ecdsa-sha2-nistp384" => usable_point(&mut r, b"nistp384", |p| {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(p).is_ok()
        }),
        "ecdsa-sha2-nistp521" => usable_point(&mut r, b"nistp521", |p| {
            p521::ecdsa::VerifyingKey::from_sec1_bytes(p).is_ok()
        }),
        "sk-ssh-ed25519@openssh.com" => {
            r.string().is_ok_and(|pk| pk.len() == 32) && r.string().is_ok()
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            usable_point(&mut r, b"nistp256", |p| {
                p256::ecdsa::VerifyingKey::from_sec1_bytes(p).is_ok()
            }) && r.string().is_ok()
        }
        // A type the engine cannot read: the persona's word that it is accepted is all
        // there is.
        _ => return true,
    };
    read && r.is_empty()
}

/// `string curve || string point`, an uncompressed point on that curve.
fn usable_point(r: &mut Reader<'_>, curve: &[u8], on_curve: fn(&[u8]) -> bool) -> bool {
    let (Ok(name), Ok(point)) = (r.string(), r.string()) else {
        return false;
    };
    name == curve && point.first() == Some(&4) && on_curve(point)
}

/// Bits of an unsigned big-endian number without leading zero bytes, which is what
/// [`mpint_magnitude`] returns.
fn modulus_bits(n: &[u8]) -> u32 {
    let Some((top, rest)) = n.split_first() else {
        return 0;
    };
    let below = u32::try_from(rest.len()).unwrap_or(u32::MAX);
    below
        .saturating_mul(8)
        .saturating_add(8 - top.leading_zeros())
}

/// Like [`verify_signature`], and also for certificates (the certified key signs; the CA
/// signature is checked and reported) and security keys (flags and counter reported).
pub fn verify_signature_ex(
    blob: &[u8],
    requested_alg: &str,
    signature_blob: &[u8],
    data: &[u8],
) -> Verification {
    let key_type = blob_key_type(blob).unwrap_or_default();
    if certificate_base_type(&key_type).is_none() {
        return verify_plain(blob, requested_alg, signature_blob, data);
    }
    let Some(cert) = parse_certificate(blob) else {
        return Verification {
            check: SignatureCheck::Invalid,
            certificate: None,
            security_key: None,
        };
    };
    let Some(base_alg) = certificate_base_type(requested_alg) else {
        return Verification {
            check: SignatureCheck::Invalid,
            certificate: Some(cert),
            security_key: None,
        };
    };
    let inner = verify_plain(&cert.public_key, &base_alg, signature_blob, data);
    Verification {
        check: inner.check,
        certificate: Some(cert),
        security_key: inner.security_key,
    }
}

/// Signature check for a plain (non-certificate) key, security keys included.
fn verify_plain(blob: &[u8], alg: &str, signature_blob: &[u8], data: &[u8]) -> Verification {
    let plain = |check| Verification {
        check,
        certificate: None,
        security_key: None,
    };
    if !SECURITY_KEY_ALGORITHMS.contains(&alg) {
        return plain(verify_signature(blob, alg, signature_blob, data));
    }
    let Some(key_type) = blob_key_type(blob) else {
        return plain(SignatureCheck::Invalid);
    };
    if key_type != alg {
        return plain(SignatureCheck::Invalid);
    }
    let mut kr = Reader::new(blob);
    let _ = kr.string();
    let (pk, application) = if alg == "sk-ssh-ed25519@openssh.com" {
        match (kr.string(), kr.string()) {
            (Ok(pk), Ok(app)) => (pk, app),
            _ => return plain(SignatureCheck::Invalid),
        }
    } else {
        match (kr.string(), kr.string(), kr.string()) {
            (Ok(_curve), Ok(q), Ok(app)) => (q, app),
            _ => return plain(SignatureCheck::Invalid),
        }
    };
    let mut sr = Reader::new(signature_blob);
    let (Ok(sig_alg), Ok(sig), Ok(flags), Ok(counter)) =
        (sr.string(), sr.string(), sr.u8(), sr.u32())
    else {
        return plain(SignatureCheck::Invalid);
    };
    let security_key = Some(SecurityKeySignature {
        application: String::from_utf8_lossy(application).into_owned(),
        flags,
        counter,
        user_presence: flags & 0x01 != 0,
        user_verification: flags & 0x04 != 0,
    });
    if sig_alg != alg.as_bytes() {
        return Verification {
            check: SignatureCheck::Invalid,
            certificate: None,
            security_key,
        };
    }
    use sha2::Digest;
    let mut signed = Vec::with_capacity(69);
    signed.extend_from_slice(&sha2::Sha256::digest(application));
    signed.push(flags);
    signed.extend_from_slice(&counter.to_be_bytes());
    signed.extend_from_slice(&sha2::Sha256::digest(data));
    let ok = if alg == "sk-ssh-ed25519@openssh.com" {
        let mut fake = crate::wire::Writer::new();
        fake.str("ssh-ed25519").string(pk);
        verify_ed25519(fake.as_slice(), sig, &signed)
    } else {
        let mut fake = crate::wire::Writer::new();
        fake.str("ecdsa-sha2-nistp256").str("nistp256").string(pk);
        verify_p256(fake.as_slice(), sig, &signed)
    };
    Verification {
        check: if ok {
            SignatureCheck::Valid
        } else {
            SignatureCheck::Invalid
        },
        certificate: None,
        security_key,
    }
}

/// Outcome of a signature check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureCheck {
    /// The signature is valid for the key and data.
    Valid,
    /// The signature is malformed or does not verify.
    Invalid,
    /// The key or signature type is not one the engine verifies.
    Unsupported,
}

/// Key type named inside a public-key blob, if the blob starts with a readable string.
pub fn blob_key_type(blob: &[u8]) -> Option<String> {
    let mut r = Reader::new(blob);
    r.string()
        .ok()
        .map(|s| String::from_utf8_lossy(s).into_owned())
}

fn sig_alg_matches_key(sig_alg: &str, key_type: &str) -> bool {
    match key_type {
        "ssh-rsa" => matches!(sig_alg, "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512"),
        other => other == sig_alg,
    }
}

/// Verifies an SSH signature blob (`string alg || string sig`) made by the key `blob` over
/// `data`, for the request algorithm `requested_alg`.
pub fn verify_signature(
    blob: &[u8],
    requested_alg: &str,
    signature_blob: &[u8],
    data: &[u8],
) -> SignatureCheck {
    let Some(key_type) = blob_key_type(blob) else {
        return SignatureCheck::Invalid;
    };
    if !VERIFIABLE.contains(&requested_alg) {
        return SignatureCheck::Unsupported;
    }
    if !sig_alg_matches_key(requested_alg, &key_type) {
        return SignatureCheck::Invalid;
    }
    let mut sr = Reader::new(signature_blob);
    let (Ok(sig_alg), Ok(sig)) = (sr.string(), sr.string()) else {
        return SignatureCheck::Invalid;
    };
    if sig_alg != requested_alg.as_bytes() {
        return SignatureCheck::Invalid;
    }
    let ok = match key_type.as_str() {
        "ssh-ed25519" => verify_ed25519(blob, sig, data),
        "ecdsa-sha2-nistp256" => verify_p256(blob, sig, data),
        "ecdsa-sha2-nistp384" => verify_p384(blob, sig, data),
        "ecdsa-sha2-nistp521" => verify_p521(blob, sig, data),
        "ssh-rsa" => verify_rsa(blob, requested_alg, sig, data),
        _ => return SignatureCheck::Unsupported,
    };
    if ok {
        SignatureCheck::Valid
    } else {
        SignatureCheck::Invalid
    }
}

fn verify_ed25519(blob: &[u8], sig: &[u8], data: &[u8]) -> bool {
    let mut r = Reader::new(blob);
    let (Ok(_), Ok(pk)) = (r.string(), r.string()) else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = pk.try_into() else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    vk.verify_strict(data, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok()
}

macro_rules! ecdsa_verifier {
    ($name:ident, $curve:ident, $width:expr) => {
        fn $name(blob: &[u8], sig: &[u8], data: &[u8]) -> bool {
            let mut r = Reader::new(blob);
            let (Ok(_), Ok(_curve), Ok(point)) = (r.string(), r.string(), r.string()) else {
                return false;
            };
            let Ok(vk) = $curve::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return false;
            };
            let mut sr = Reader::new(sig);
            let (Ok(rb), Ok(sb)) = (sr.mpint(), sr.mpint()) else {
                return false;
            };
            let (Some(rb), Some(sb)) = (mpint_magnitude(rb), mpint_magnitude(sb)) else {
                return false;
            };
            let (Some(mut joined), Some(sp)) = (left_pad(rb, $width), left_pad(sb, $width)) else {
                return false;
            };
            joined.extend_from_slice(&sp);
            let Ok(signature) = $curve::ecdsa::Signature::from_slice(&joined) else {
                return false;
            };
            vk.verify(data, &signature).is_ok()
        }
    };
}

ecdsa_verifier!(verify_p256, p256, 32);
ecdsa_verifier!(verify_p384, p384, 48);
ecdsa_verifier!(verify_p521, p521, 66);

fn verify_rsa(blob: &[u8], alg: &str, sig: &[u8], data: &[u8]) -> bool {
    let mut r = Reader::new(blob);
    let (Ok(_), Ok(e), Ok(n)) = (r.string(), r.mpint(), r.mpint()) else {
        return false;
    };
    let (Some(e), Some(n)) = (mpint_magnitude(e), mpint_magnitude(n)) else {
        return false;
    };
    if n.len() > 2048 || e.len() > 64 {
        return false;
    }
    let Ok(pk) = rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(n),
        rsa::BoxedUint::from_be_slice_vartime(e),
        1024..=16_384,
    ) else {
        return false;
    };
    // Signatures shorter than the modulus (leading zeros dropped) are padded, as OpenSSH does.
    let Some(sig) = left_pad(sig, n.len()) else {
        return false;
    };
    let Ok(signature) = rsa::pkcs1v15::Signature::try_from(sig.as_slice()) else {
        return false;
    };
    match alg {
        "rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk)
            .verify(data, &signature)
            .is_ok(),
        "rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(pk)
            .verify(data, &signature)
            .is_ok(),
        "ssh-rsa" => rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(pk)
            .verify(data, &signature)
            .is_ok(),
        _ => false,
    }
}
