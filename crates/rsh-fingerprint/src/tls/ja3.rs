//! JA3 (client) and JA3S (server), as specified by salesforce/ja3 (BSD-3-Clause).
//!
//! * JA3 = MD5 of `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`,
//!   decimal values joined by `-`, GREASE values removed from every list.
//! * JA3S = MD5 of `SSLVersion,Cipher,Extensions` from the ServerHello. The reference
//!   `ja3s.py` does **not** remove GREASE from server extensions, and neither do we.
//!
//! `SSLVersion` is the hello's `legacy_version` field, as in the reference implementation.
//!
//! An SSLv2-compatible hello has no extensions; its cipher list is every 3-byte cipher spec
//! in decimal (a TLS suite `0x00XXXX` prints as the suite number). The reference `ja3.py`
//! does not read SSLv2 records; this follows Zeek's JA3 script, which receives the SSLv2
//! cipher specs from Zeek's SSL analyser (not compared with Zeek output).

use serde::{Deserialize, Serialize};

use super::parse::{ClientHello, ServerHello, is_grease};
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::{dec_list, md5_hex};

/// A JA3-style result: the pre-image string and its MD5.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja3 {
    /// The comma-separated JA3 (or JA3S) string.
    pub string: String,
    /// Lower-case hex MD5 of `string`.
    pub hash: String,
}

impl Ja3 {
    fn from_string(string: String) -> Self {
        let hash = md5_hex(string.as_bytes());
        Self { string, hash }
    }
}

fn no_grease(v: &[u16]) -> Vec<u16> {
    v.iter().copied().filter(|x| !is_grease(*x)).collect()
}

/// Builds the JA3 string from its five fields (GREASE already removed or not, as given).
pub fn ja3_from_parts(
    version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    curves: &[u16],
    point_formats: &[u8],
) -> Ja3 {
    Ja3::from_string(format!(
        "{},{},{},{},{}",
        version,
        dec_list(ciphers, "-"),
        dec_list(extensions, "-"),
        dec_list(curves, "-"),
        dec_list(point_formats, "-"),
    ))
}

fn sslv2_ja3(ch: &ClientHello, specs: &[u32]) -> Ja3 {
    let ciphers: Vec<u32> = specs
        .iter()
        .copied()
        .filter(|s| u16::try_from(*s).map_or(true, |v| !is_grease(v)))
        .collect();
    Ja3::from_string(format!(
        "{},{},,,",
        ch.legacy_version,
        dec_list(&ciphers, "-")
    ))
}

/// JA3 of a ClientHello.
pub fn ja3(ch: &ClientHello) -> Ja3 {
    if let Some(v2) = &ch.sslv2 {
        return sslv2_ja3(ch, &v2.cipher_specs);
    }
    ja3_from_parts(
        ch.legacy_version,
        &no_grease(&ch.cipher_suites),
        &no_grease(&ch.extension_types()),
        &no_grease(&ch.supported_groups()),
        &ch.ec_point_formats(),
    )
}

/// "JA3N": JA3 with the extension list sorted numerically. Not part of the original
/// specification; widely used since browsers randomise extension order. Provided in details.
pub fn ja3n(ch: &ClientHello) -> Ja3 {
    if let Some(v2) = &ch.sslv2 {
        return sslv2_ja3(ch, &v2.cipher_specs);
    }
    let mut exts = no_grease(&ch.extension_types());
    exts.sort_unstable();
    ja3_from_parts(
        ch.legacy_version,
        &no_grease(&ch.cipher_suites),
        &exts,
        &no_grease(&ch.supported_groups()),
        &ch.ec_point_formats(),
    )
}

/// JA3S of a ServerHello.
pub fn ja3s(sh: &ServerHello) -> Ja3 {
    Ja3::from_string(format!(
        "{},{},{}",
        sh.legacy_version,
        sh.cipher_suite,
        dec_list(&sh.extension_types(), "-"),
    ))
}

/// JA3 as a uniform [`Fingerprint`] (details: `ja3n`, `ja3n_string`, `sni`, `truncated`,
/// `sslv2`).
pub fn ja3_fingerprint(ch: &ClientHello) -> Fingerprint {
    let j = ja3(ch);
    let n = ja3n(ch);
    Fingerprint::new(FingerprintKind::Ja3, j.hash, Some(j.string))
        .with_detail("ja3n", n.hash)
        .with_detail("ja3n_string", n.string)
        .with_detail("sni", ch.server_name())
        .with_detail("truncated", ch.truncated)
        .with_detail("sslv2", ch.sslv2.is_some())
}

/// JA3S as a uniform [`Fingerprint`] (details: `truncated`, `hello_retry_request`).
pub fn ja3s_fingerprint(sh: &ServerHello) -> Fingerprint {
    let j = ja3s(sh);
    Fingerprint::new(FingerprintKind::Ja3s, j.hash, Some(j.string))
        .with_detail("truncated", sh.truncated)
        .with_detail("hello_retry_request", sh.is_hello_retry_request())
}
