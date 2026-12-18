//! Digest helpers shared by the fingerprint modules.

use md5::{Digest as _, Md5};
use sha2::Sha256;

/// Lower-case hex MD5.
pub(crate) fn md5_hex(data: &[u8]) -> String {
    hex::encode(Md5::digest(data))
}

/// Lower-case hex SHA-256.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// First 12 lower-case hex characters of SHA-256, the JA4 family's truncated hash.
pub(crate) fn sha256_12(data: &[u8]) -> String {
    let mut h = sha256_hex(data);
    h.truncate(12);
    h
}

/// JA4 convention: twelve zeros for an empty list instead of the hash of nothing.
pub(crate) fn sha256_12_or_zero(data: &str) -> String {
    if data.is_empty() {
        "000000000000".to_owned()
    } else {
        sha256_12(data.as_bytes())
    }
}

/// Joins `u16` values as 4-digit lower-case hex with `,`.
pub(crate) fn hex4_list(values: &[u16]) -> String {
    let mut out = String::with_capacity(values.len().saturating_mul(5));
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("{v:04x}"));
    }
    out
}

/// Joins values in decimal with `sep`.
pub(crate) fn dec_list<T: std::fmt::Display>(values: &[T], sep: &str) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(sep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_match_known_values() {
        // RFC 1321 test suite and FIPS 180-2 examples.
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_12_or_zero(""), "000000000000");
        assert_eq!(hex4_list(&[0x2f, 0xc02b]), "002f,c02b");
        assert_eq!(dec_list(&[1u16, 2, 3], "-"), "1-2-3");
    }
}
