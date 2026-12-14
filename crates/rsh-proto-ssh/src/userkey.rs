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
