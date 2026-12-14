//! JA4S TLS server fingerprint — part of JA4+, FoxIO License 1.1, feature `ja4plus`.
//!
//! `JA4S = a_b_c`: `a` = transport + version (supported_versions if present, else
//! legacy_version) + 2-digit extension count + ALPN first/last characters; `b` = the selected
//! cipher (4 hex); `c` = SHA-256/12 of the extension list in wire order (or twelve zeros).
//! Implemented from FoxIO's Wireshark plugin (`packet-ja4.c`, `ja4s()`), GREASE ignored.

use serde::{Deserialize, Serialize};

use super::ja4::{Ja4Transport, alpn_code, count2, version_code};
use super::parse::{ServerHello, is_grease};
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::{hex4_list, sha256_12_or_zero};

/// JA4S hashed and raw forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4s {
    /// Hashed form.
    pub ja4s: String,
    /// Raw form (extension list unhashed).
    pub ja4s_r: String,
}

/// Computes JA4S of a ServerHello.
pub fn ja4s(sh: &ServerHello, transport: Ja4Transport) -> Ja4s {
    let exts: Vec<u16> = sh
        .extension_types()
        .into_iter()
        .filter(|e| !is_grease(*e))
        .collect();
    let letter = match transport {
        Ja4Transport::Tcp => 't',
        Ja4Transport::Quic => 'q',
        Ja4Transport::Dtls => 'd',
    };
    let alpn = sh.alpn();
    let a = format!(
        "{letter}{}{}{}",
        version_code(sh.selected_version()),
        count2(exts.len()),
        alpn_code(alpn.as_deref()),
    );
    let ext_list = hex4_list(&exts);
    Ja4s {
        ja4s: format!(
            "{a}_{:04x}_{}",
            sh.cipher_suite,
            sha256_12_or_zero(&ext_list)
        ),
        ja4s_r: format!("{a}_{:04x}_{ext_list}", sh.cipher_suite),
    }
}

/// JA4S as a uniform [`Fingerprint`] (details: `ja4s_r`).
pub fn ja4s_fingerprint(sh: &ServerHello, transport: Ja4Transport) -> Fingerprint {
    let j = ja4s(sh, transport);
    Fingerprint::new(FingerprintKind::Ja4s, j.ja4s, Some(j.ja4s_r.clone()))
        .with_detail("ja4s_r", j.ja4s_r)
}
