//! JA4 TLS client fingerprint (FoxIO, BSD-3-Clause), per `technical_details/JA4.md`.
//!
//! `JA4 = a_b_c` where
//! * `a` = transport (`t`/`q`/`d`) + 2-char version + `d`/`i` (SNI present) + 2-digit cipher
//!   count + 2-digit extension count + first/last ALPN characters;
//! * `b` = SHA-256/12 of the sorted cipher list (4-hex, comma separated);
//! * `c` = SHA-256/12 of the sorted extension list without SNI and ALPN, then `_` and the
//!   signature algorithms in wire order (omitted with the `_` when there are none).
//!
//! GREASE is ignored everywhere. `ja4_r` is the raw (unhashed) sorted form; `ja4_o` / `ja4_ro`
//! keep the original order and include SNI and ALPN in the extension list.
//!
//! An SSLv2-compatible hello is fingerprinted from its TLS reading: the version field, the
//! cipher specs that are TLS suites (SSLv2-only specs have no 4-hex form; they are listed in
//! the details as `sslv2_only_specs`), no extensions. JA4.md does not cover this case.

use serde::{Deserialize, Serialize};

use super::parse::{ClientHello, HelloFlavor, is_grease};
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::{hex4_list, sha256_12_or_zero};

/// Transport the hello was carried on (first JA4 character).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Ja4Transport {
    /// TLS over TCP: `t`.
    #[default]
    Tcp,
    /// QUIC: `q`.
    Quic,
    /// DTLS: `d`.
    Dtls,
}

impl Ja4Transport {
    fn letter(self) -> char {
        match self {
            Self::Tcp => 't',
            Self::Quic => 'q',
            Self::Dtls => 'd',
        }
    }

    /// The transport implied by a hello flavour (TLS defaults to TCP).
    pub fn for_flavor(flavor: HelloFlavor) -> Self {
        match flavor {
            HelloFlavor::Tls => Self::Tcp,
            HelloFlavor::Dtls => Self::Dtls,
        }
    }
}

/// The four JA4 forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4 {
    /// Hashed, sorted: the JA4 fingerprint.
    pub ja4: String,
    /// Raw, sorted.
    pub ja4_r: String,
    /// Hashed, original order.
    pub ja4_o: String,
    /// Raw, original order.
    pub ja4_ro: String,
}

/// JA4 two-character version code.
pub fn version_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// JA4 first/last ALPN characters. Shared with JA4S.
pub(crate) fn alpn_code(first_alpn: Option<&[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let Some(v) = first_alpn else {
        return "00".to_owned();
    };
    let (Some(&first), Some(&last)) = (v.first(), v.last()) else {
        return "00".to_owned();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        let mut s = String::with_capacity(2);
        s.push(char::from(first));
        s.push(char::from(last));
        s
    } else {
        let hi = HEX.get(usize::from(first >> 4)).copied().unwrap_or(b'0');
        let lo = HEX.get(usize::from(last & 0x0f)).copied().unwrap_or(b'0');
        let mut s = String::with_capacity(2);
        s.push(char::from(hi));
        s.push(char::from(lo));
        s
    }
}

/// Two-digit count capped at 99.
pub(crate) fn count2(n: usize) -> String {
    format!("{:02}", n.min(99))
}

/// Computes the four JA4 forms of a ClientHello.
pub fn ja4(ch: &ClientHello, transport: Ja4Transport) -> Ja4 {
    let ciphers: Vec<u16> = ch
        .cipher_suites
        .iter()
        .copied()
        .filter(|c| !is_grease(*c))
        .collect();
    let exts: Vec<u16> = ch
        .extension_types()
        .into_iter()
        .filter(|e| !is_grease(*e))
        .collect();
    let sigs: Vec<u16> = ch
        .signature_algorithms()
        .into_iter()
        .filter(|s| !is_grease(*s))
        .collect();

    let versions: Vec<u16> = ch
        .supported_versions()
        .into_iter()
        .filter(|v| !is_grease(*v))
        .collect();
    let version = versions.iter().copied().max().unwrap_or(ch.legacy_version);
    let sni = if ch.extension(super::parse::ext::SERVER_NAME).is_some() {
        'd'
    } else {
        'i'
    };
    let alpns = ch.alpn_protocols();
    let a = format!(
        "{}{}{}{}{}{}",
        transport.letter(),
        version_code(version),
        sni,
        count2(ciphers.len()),
        count2(exts.len()),
        alpn_code(alpns.first().map(Vec::as_slice)),
    );

    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let mut sorted_exts: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|e| *e != super::parse::ext::SERVER_NAME && *e != super::parse::ext::ALPN)
        .collect();
    sorted_exts.sort_unstable();

    let join_c = |ext_list: &str| -> String {
        if sigs.is_empty() {
            ext_list.to_owned()
        } else {
            format!("{ext_list}_{}", hex4_list(&sigs))
        }
    };

    let b_raw = hex4_list(&sorted_ciphers);
    let c_ext = hex4_list(&sorted_exts);
    let c_raw = join_c(&c_ext);
    let b_raw_o = hex4_list(&ciphers);
    let c_ext_o = hex4_list(&exts);
    let c_raw_o = join_c(&c_ext_o);

    // The JA4 rule zeroes JA4_c when the (sorted) extension list is empty.
    let c_hash = if c_ext.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_12_or_zero(&c_raw)
    };
    let c_hash_o = if c_ext_o.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_12_or_zero(&c_raw_o)
    };

    Ja4 {
        ja4: format!("{a}_{}_{c_hash}", sha256_12_or_zero(&b_raw)),
        ja4_r: format!("{a}_{b_raw}_{c_raw}"),
        ja4_o: format!("{a}_{}_{c_hash_o}", sha256_12_or_zero(&b_raw_o)),
        ja4_ro: format!("{a}_{b_raw_o}_{c_raw_o}"),
    }
}

/// JA4 as a uniform [`Fingerprint`] (details: `ja4_r`, `ja4_o`, `ja4_ro`, `sni`, `truncated`).
pub fn ja4_fingerprint(ch: &ClientHello, transport: Ja4Transport) -> Fingerprint {
    let j = ja4(ch, transport);
    Fingerprint::new(FingerprintKind::Ja4, j.ja4, Some(j.ja4_r.clone()))
        .with_detail("ja4_r", j.ja4_r)
        .with_detail("ja4_o", j.ja4_o)
        .with_detail("ja4_ro", j.ja4_ro)
        .with_detail("sni", ch.server_name())
        .with_detail("truncated", ch.truncated)
        .with_detail("sslv2", ch.sslv2.is_some())
        .with_detail(
            "sslv2_only_specs",
            ch.sslv2
                .as_ref()
                .map(|v| {
                    v.cipher_specs
                        .iter()
                        .filter(|s| **s > 0xffff)
                        .map(|s| format!("{s:06x}"))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_examples_from_the_specification() {
        // Every example listed under "ALPN Extension Value" in JA4.md.
        let cases: &[(&[u8], &str)] = &[
            (b"h2", "h2"),
            (b"http/1.1", "h1"),
            (b"h", "hh"),
            (&[0xab], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
        ];
        for (input, want) in cases {
            assert_eq!(alpn_code(Some(input)), *want, "{input:02x?}");
        }
        assert_eq!(alpn_code(None), "00");
        assert_eq!(alpn_code(Some(&[])), "00");
    }

    #[test]
    fn version_codes() {
        assert_eq!(version_code(0x0304), "13");
        assert_eq!(version_code(0xfefd), "d2");
        assert_eq!(version_code(0x1234), "00");
        assert_eq!(count2(150), "99");
        assert_eq!(count2(7), "07");
    }
}
