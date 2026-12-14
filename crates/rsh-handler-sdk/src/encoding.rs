//! Helpers for the encodings handlers meet most: hex, base64, percent-encoding, query strings,
//! cookies, SHA-256 and HMAC-SHA-256.
//!
//! Every function is total: malformed input yields `None` or is passed through unchanged,
//! never a panic.

use base64::Engine as _;
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Lower-case hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Upper-case hexadecimal.
pub fn hex_upper(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

/// Decodes hexadecimal (either case). `None` on odd length or a non-hex digit.
pub fn hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    hex::decode(text).ok()
}

/// Standard base64 with padding.
pub fn base64_std(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// URL-safe base64 without padding (JWT style).
pub fn base64_url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes standard base64 with padding.
pub fn base64_std_decode(text: &[u8]) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// Decodes URL-safe base64 without padding.
pub fn base64_url_decode(text: &[u8]) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA-256 of `message` under `key` (any key length).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // `new_from_slice` accepts any key length for HMAC; the error branch is unreachable but
    // handled without panicking.
    match <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        Ok(mut mac) => {
            mac.update(message);
            mac.finalize().into_bytes().into()
        }
        Err(_) => [0u8; 32],
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `input`. Invalid escapes are kept literally (lossless, like most servers).
/// When `plus_as_space` is set, `+` becomes a space (form encoding).
pub fn percent_decode(input: &[u8], plus_as_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == b'%' {
            let hi = input.get(i.saturating_add(1)).copied().and_then(hex_value);
            let lo = input.get(i.saturating_add(2)).copied().and_then(hex_value);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                i = i.saturating_add(3);
                continue;
            }
        }
        out.push(if plus_as_space && b == b'+' { b' ' } else { b });
        i = i.saturating_add(1);
    }
    out
}

/// Percent-encodes every byte for which `keep` returns false, in upper-case hex.
pub fn percent_encode(input: &[u8], keep: impl Fn(u8) -> bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if keep(b) && b.is_ascii() {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// RFC 3986 unreserved characters: `A–Z a–z 0–9 - . _ ~`.
pub fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Splits a request target at the first `?`: `(path, query)`.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|&b| b == b'?') {
        Some(at) => (
            target.get(..at).unwrap_or_default(),
            target.get(at.saturating_add(1)..),
        ),
        None => (target, None),
    }
}

/// Parses `a=1&b=2&c` into raw `(name, value)` pairs, in order, without decoding.
/// A pair without `=` has an empty value. Empty segments are skipped.
pub fn query_pairs(query: &[u8]) -> Vec<(&[u8], &[u8])> {
    query
        .split(|&b| b == b'&')
        .filter(|seg| !seg.is_empty())
        .map(|seg| match seg.iter().position(|&b| b == b'=') {
            Some(at) => (
                seg.get(..at).unwrap_or_default(),
                seg.get(at.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (seg, &[][..]),
        })
        .collect()
}

/// Parses a `Cookie` header value into raw `(name, value)` pairs, in order. Whitespace around
/// names and values is trimmed.
pub fn cookie_pairs(value: &[u8]) -> Vec<(&[u8], &[u8])> {
    value
        .split(|&b| b == b';')
        .map(|seg| seg.trim_ascii())
        .filter(|seg| !seg.is_empty())
        .map(|seg| match seg.iter().position(|&b| b == b'=') {
            Some(at) => (
                seg.get(..at).unwrap_or_default().trim_ascii(),
                seg.get(at.saturating_add(1)..)
                    .unwrap_or_default()
                    .trim_ascii(),
            ),
            None => (seg, &[][..]),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn known_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 test case 2.
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(base64_std(b"hi?"), "aGk/");
        assert_eq!(base64_url(b"hi?"), "aGk_");
        assert_eq!(base64_url_decode(b"aGk_").as_deref(), Some(&b"hi?"[..]));
        assert_eq!(hex_decode(b"zz"), None);
    }

    #[test]
    fn percent_and_query() {
        assert_eq!(percent_decode(b"a%20b%zz+%4", true), b"a b%zz %4");
        assert_eq!(percent_encode(b"a b/\xff", is_unreserved), "a%20b%2F%FF");
        let (path, query) = split_target(b"/x/y?a=1&&b&c=d=e");
        assert_eq!(path, b"/x/y");
        let pairs = query_pairs(query.unwrap());
        assert_eq!(
            pairs,
            vec![
                (&b"a"[..], &b"1"[..]),
                (&b"b"[..], &b""[..]),
                (&b"c"[..], &b"d=e"[..])
            ]
        );
        assert_eq!(
            cookie_pairs(b" sid = 42 ; flag;x=y"),
            vec![
                (&b"sid"[..], &b"42"[..]),
                (&b"flag"[..], &b""[..]),
                (&b"x"[..], &b"y"[..])
            ]
        );
    }

    proptest! {
        #[test]
        fn helpers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = percent_decode(&data, true);
            let _ = percent_encode(&data, is_unreserved);
            let (_, q) = split_target(&data);
            let _ = query_pairs(q.unwrap_or_default());
            let _ = cookie_pairs(&data);
            let _ = hex_decode(&data);
            let _ = base64_std_decode(&data);
            let _ = base64_url_decode(&data);
        }

        #[test]
        fn percent_round_trip(data in proptest::collection::vec(any::<u8>(), 0..128)) {
            let enc = percent_encode(&data, is_unreserved);
            prop_assert_eq!(percent_decode(enc.as_bytes(), false), data);
        }
    }
}
