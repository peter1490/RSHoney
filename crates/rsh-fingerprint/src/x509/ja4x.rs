//! JA4X certificate fingerprint — part of JA4+, FoxIO License 1.1, feature `ja4plus`.
//!
//! `JA4X = a_b_c`, each SHA-256/12 (or twelve zeros when empty) of a comma-separated list of
//! OIDs written as the hex of their DER content octets: `a` the issuer attribute types in
//! order, `b` the subject attribute types, `c` the extension OIDs. Implemented from FoxIO's
//! Wireshark plugin (`packet-ja4.c`, `ja4x()`).

use serde::{Deserialize, Serialize};

use super::shape::ParsedCertificate;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::sha256_12_or_zero;

/// JA4X hashed and raw forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4x {
    /// Hashed form.
    pub ja4x: String,
    /// Raw form: the three OID lists joined by `_`.
    pub ja4x_r: String,
}

fn hex_list(oids: &[Vec<u8>]) -> String {
    oids.iter().map(hex::encode).collect::<Vec<_>>().join(",")
}

/// Computes JA4X of a parsed certificate.
pub fn ja4x(cert: &ParsedCertificate) -> Ja4x {
    let a = hex_list(&cert.issuer_oid_octets);
    let b = hex_list(&cert.subject_oid_octets);
    let c = hex_list(&cert.extension_oid_octets);
    Ja4x {
        ja4x: format!(
            "{}_{}_{}",
            sha256_12_or_zero(&a),
            sha256_12_or_zero(&b),
            sha256_12_or_zero(&c)
        ),
        ja4x_r: format!("{a}_{b}_{c}"),
    }
}

/// JA4X as a uniform [`Fingerprint`].
pub fn ja4x_fingerprint(cert: &ParsedCertificate) -> Fingerprint {
    let j = ja4x(cert);
    Fingerprint::new(FingerprintKind::Ja4x, j.ja4x, Some(j.ja4x_r))
}
