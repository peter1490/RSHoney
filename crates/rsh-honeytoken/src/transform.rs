//! Lenient decoders for the encodings tokens travel under. Every decoder is total: malformed
//! input yields `None` or a partial decoding, never a panic.

use base64::Engine as _;
use base64::alphabet::{STANDARD, URL_SAFE};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

fn lenient(alphabet: &base64::alphabet::Alphabet) -> GeneralPurpose {
    GeneralPurpose::new(
        alphabet,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

/// Decodes base64 (standard or URL-safe alphabet, padding optional).
pub(crate) fn base64_decode(src: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    let trimmed_len = src.iter().rposition(|b| *b != b'=').map_or(0, |p| p + 1);
    let body = src.get(..trimmed_len)?;
    if body.len() % 4 == 1 {
        return None;
    }
    let engine = if url_safe {
        lenient(&URL_SAFE)
    } else {
        lenient(&STANDARD)
    };
    engine.decode(body).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes an even-length hex string.
pub(crate) fn hex_decode(src: &[u8]) -> Option<Vec<u8>> {
    if !src.len().is_multiple_of(2) {
        return None;
    }
    src.chunks_exact(2)
        .map(|p| Some((hex_val(*p.first()?)? << 4) | hex_val(*p.get(1)?)?))
        .collect()
}

/// Percent-decodes `src`. Returns the decoded bytes and, for each, the index of the source
/// byte it came from; `None` if `src` holds no valid escape.
pub(crate) fn percent_decode(src: &[u8]) -> Option<(Vec<u8>, Vec<usize>)> {
    let mut out = Vec::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    let mut any = false;
    while let Some(&b) = src.get(i) {
        if b == b'%' {
            let hi = src.get(i + 1).copied().and_then(hex_val);
            let lo = src.get(i + 2).copied().and_then(hex_val);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                map.push(i);
                i += 3;
                any = true;
                continue;
            }
        }
        out.push(b);
        map.push(i);
        i += 1;
    }
    any.then_some((out, map))
}

/// Undoes JSON string escaping (`\" \\ \/ \b \f \n \r \t \uXXXX`, surrogate pairs). Unknown
/// or truncated escapes are kept verbatim. `None` if `src` holds no backslash.
pub(crate) fn json_unescape(src: &[u8]) -> Option<(Vec<u8>, Vec<usize>)> {
    if !src.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    let push = |out: &mut Vec<u8>, map: &mut Vec<usize>, bytes: &[u8], at: usize| {
        for &b in bytes {
            out.push(b);
            map.push(at);
        }
    };
    while let Some(&b) = src.get(i) {
        if b != b'\\' {
            out.push(b);
            map.push(i);
            i += 1;
            continue;
        }
        let simple = match src.get(i + 1) {
            Some(b'"') => Some(b'"'),
            Some(b'\\') => Some(b'\\'),
            Some(b'/') => Some(b'/'),
            Some(b'b') => Some(0x08),
            Some(b'f') => Some(0x0c),
            Some(b'n') => Some(b'\n'),
            Some(b'r') => Some(b'\r'),
            Some(b't') => Some(b'\t'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            map.push(i);
            i += 2;
            continue;
        }
        if src.get(i + 1) == Some(&b'u')
            && let Some(cu) = hex4(src, i + 2)
        {
            let mut consumed = 6;
            let mut ch = None;
            if (0xD800..0xDC00).contains(&cu) {
                if src.get(i + 6) == Some(&b'\\')
                    && src.get(i + 7) == Some(&b'u')
                    && let Some(lo) = hex4(src, i + 8).filter(|l| (0xDC00..0xE000).contains(l))
                {
                    let c = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00);
                    ch = char::from_u32(c);
                    consumed = 12;
                }
            } else {
                ch = char::from_u32(cu);
            }
            if let Some(c) = ch {
                let mut buf = [0u8; 4];
                push(&mut out, &mut map, c.encode_utf8(&mut buf).as_bytes(), i);
                i += consumed;
                continue;
            }
        }
        out.push(b);
        map.push(i);
        i += 1;
    }
    Some((out, map))
}

fn hex4(src: &[u8], at: usize) -> Option<u32> {
    let s = src.get(at..at + 4)?;
    s.iter()
        .try_fold(0u32, |acc, b| Some((acc << 4) | u32::from(hex_val(*b)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_variants() {
        assert_eq!(base64_decode(b"aGVsbG8=", false).unwrap(), b"hello");
        assert_eq!(base64_decode(b"aGVsbG8", false).unwrap(), b"hello");
        assert_eq!(base64_decode(b"-_8", true).unwrap(), vec![0xfb, 0xff]);
        assert!(base64_decode(b"a", false).is_none());
        assert!(base64_decode(b"a$bc", false).is_none());
    }

    #[test]
    fn hex_and_percent() {
        assert_eq!(hex_decode(b"4a4B").unwrap(), b"JK");
        assert!(hex_decode(b"abc").is_none());
        let (d, m) = percent_decode(b"a%2Fb%zz").unwrap();
        assert_eq!(d, b"a/b%zz");
        assert_eq!(m, vec![0, 1, 4, 5, 6, 7]);
        assert!(percent_decode(b"plain").is_none());
    }

    #[test]
    fn json_escapes() {
        // Built byte-wise: 0x5c is the backslash.
        let src: Vec<u8> = [&b"a"[..], b"\"b", b"u0041", b"ud83d", b"ude00", b"x", b""].join(&0x5c);
        let (d, _) = json_unescape(&src).unwrap();
        let mut want = b"a\"bA".to_vec();
        want.extend("\u{1F600}".as_bytes());
        want.extend([0x5c, b'x', 0x5c]);
        assert_eq!(d, want);
        assert!(json_unescape(b"none").is_none());
    }
}
