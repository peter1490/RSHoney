//! Byte escapes of the corpus format (`\r \n \t \0 \\ \" \' \xNN`), hexadecimal and base64
//! payload decoding.

use base64::Engine as _;
use thiserror::Error;

/// A malformed escape sequence.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EscapeError {
    /// The string ends with a lone backslash.
    #[error("trailing backslash")]
    Trailing,
    /// A backslash followed by a character that is not an escape.
    #[error("unknown escape \\{0}")]
    Unknown(char),
    /// `\x` not followed by two hexadecimal digits.
    #[error("\\x must be followed by two hexadecimal digits")]
    BadHex,
}

/// Decodes the corpus escapes in `s`. Non-ASCII characters are kept as their UTF-8 bytes.
pub fn decode_escapes(s: &str) -> Result<Vec<u8>, EscapeError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let Some(&next) = bytes.get(i + 1) else {
            return Err(EscapeError::Trailing);
        };
        match next {
            b'r' => out.push(b'\r'),
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'0' => out.push(0),
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'\'' => out.push(b'\''),
            b'x' => {
                let hi = bytes.get(i + 2).and_then(|c| hex_val(*c));
                let lo = bytes.get(i + 3).and_then(|c| hex_val(*c));
                match (hi, lo) {
                    (Some(h), Some(l)) => out.push((h << 4) | l),
                    _ => return Err(EscapeError::BadHex),
                }
                i += 4;
                continue;
            }
            _ => {
                // Report the full character, not just its first byte.
                let ch = s.get(i + 1..).and_then(|t| t.chars().next()).unwrap_or('?');
                return Err(EscapeError::Unknown(ch));
            }
        }
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes hexadecimal, ignoring ASCII whitespace and `:` between digits.
pub fn decode_hex_loose(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err("odd number of hexadecimal digits".into());
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let (Some(&a), Some(&b)) = (pair.first(), pair.get(1)) else {
            return Err("odd number of hexadecimal digits".into());
        };
        match (hex_val(a), hex_val(b)) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => {
                return Err(format!(
                    "invalid hexadecimal digit in {:?}",
                    String::from_utf8_lossy(pair)
                ));
            }
        }
    }
    Ok(out)
}

/// Decodes standard base64 (padding optional), ignoring ASCII whitespace.
pub fn decode_b64(s: &str) -> Result<Vec<u8>, String> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = compact.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|e| format!("invalid base64: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_escapes() {
        assert_eq!(
            decode_escapes(r#"a\r\n\t\0\\\"\'\x41\xff"#).unwrap(),
            b"a\r\n\t\0\\\"'A\xff".to_vec()
        );
        assert_eq!(decode_escapes("é").unwrap(), "é".as_bytes().to_vec());
    }

    #[test]
    fn rejects_bad_escapes() {
        assert_eq!(decode_escapes("x\\"), Err(EscapeError::Trailing));
        assert_eq!(decode_escapes("\\q"), Err(EscapeError::Unknown('q')));
        assert_eq!(decode_escapes("\\x4"), Err(EscapeError::BadHex));
        assert_eq!(decode_escapes("\\xzz"), Err(EscapeError::BadHex));
        assert_eq!(decode_escapes("\\é"), Err(EscapeError::Unknown('é')));
    }

    #[test]
    fn hex_and_b64() {
        assert_eq!(
            decode_hex_loose("de:ad be\nef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(decode_hex_loose("abc").is_err());
        assert!(decode_hex_loose("zz").is_err());
        assert_eq!(decode_b64("aGk=").unwrap(), b"hi".to_vec());
        assert_eq!(decode_b64("aGk").unwrap(), b"hi".to_vec());
        assert!(decode_b64("***").is_err());
    }
}
