//! Exact, terminal-safe JSON output.
//!
//! The API's JSON is re-emitted token for token: numbers, existing escapes and key order are
//! copied verbatim, so the value is exactly the one the API sent (no float rounding, no key
//! sorting). Only the layout changes (indentation or one line), and raw characters that are
//! unsafe on a terminal ([`super::sanitize::is_unsafe_char`]: DEL, C1 controls, bidirectional
//! controls…) inside strings are written as `\uXXXX` escapes, which decode to the same value.

use serde::Serialize;

/// Why a body could not be re-encoded.
#[derive(Debug, thiserror::Error)]
pub enum JsonError {
    /// The body is not UTF-8.
    #[error("the response is not UTF-8")]
    NotUtf8,
    /// The body is not valid JSON (or nests deeper than the parser allows).
    #[error("the response is not valid JSON: {0}")]
    Invalid(String),
}

/// Re-encodes the JSON text `input` (see the module documentation). `pretty` indents by two
/// spaces; otherwise the output is one line.
pub fn reencode(input: &[u8], pretty: bool) -> Result<String, JsonError> {
    let text = std::str::from_utf8(input).map_err(|_| JsonError::NotUtf8)?;
    // Validation first: the scanner below assumes well-formed input (it never panics either way).
    serde_json::from_str::<serde::de::IgnoredAny>(text)
        .map_err(|e| JsonError::Invalid(super::sanitize::sanitize_clip(&e.to_string(), 200)))?;
    Ok(scan(text, pretty))
}

/// Serializes `value` and re-encodes it (terminal-safe strings).
pub fn to_safe_json<T: Serialize + ?Sized>(value: &T, pretty: bool) -> String {
    match serde_json::to_vec(value) {
        Ok(bytes) => match reencode(&bytes, pretty) {
            Ok(s) => s,
            Err(_) => String::from("null"),
        },
        Err(_) => String::from("null"),
    }
}

fn newline(out: &mut String, pretty: bool, depth: usize) {
    if pretty {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    }
}

fn push_escaped_char(out: &mut String, c: char) {
    let mut buf = [0u16; 2];
    for unit in c.encode_utf16(&mut buf) {
        out.push_str(&format!("\\u{unit:04x}"));
    }
}

/// Token-preserving scan of well-formed JSON text.
fn scan(text: &str, pretty: bool) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    let mut depth: usize = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {}
            '{' | '[' => {
                out.push(c);
                while chars
                    .peek()
                    .is_some_and(|n| matches!(n, ' ' | '\t' | '\n' | '\r'))
                {
                    chars.next();
                }
                let close = if c == '{' { '}' } else { ']' };
                if chars.peek() == Some(&close) {
                    chars.next();
                    out.push(close);
                } else {
                    depth = depth.saturating_add(1);
                    newline(&mut out, pretty, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, pretty, depth);
                out.push(c);
            }
            ',' => {
                out.push(',');
                newline(&mut out, pretty, depth);
            }
            ':' => {
                out.push(':');
                if pretty {
                    out.push(' ');
                }
            }
            '"' => {
                out.push('"');
                while let Some(s) = chars.next() {
                    match s {
                        '\\' => {
                            out.push('\\');
                            if let Some(e) = chars.next() {
                                out.push(e);
                                if e == 'u' {
                                    for _ in 0..4 {
                                        if let Some(h) = chars.next() {
                                            out.push(h);
                                        }
                                    }
                                }
                            }
                        }
                        '"' => {
                            out.push('"');
                            break;
                        }
                        s if super::sanitize::is_unsafe_char(s) => push_escaped_char(&mut out, s),
                        s => out.push(s),
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_numbers_order_and_escapes() {
        let src =
            br#"{"z":1.10,"a":[1E5,-0,12345678901234567890123],"s":"\u001b[2J\n","e":{},"l":[]}"#;
        let out = reencode(src, false).unwrap_or_default();
        assert_eq!(
            out,
            r#"{"z":1.10,"a":[1E5,-0,12345678901234567890123],"s":"\u001b[2J\n","e":{},"l":[]}"#
        );
    }

    #[test]
    fn escapes_raw_unsafe_characters() {
        let src = "{\"n\":\"a\u{202e}b\u{9b}c\u{7f}\u{e0041}\"}";
        let out = reencode(src.as_bytes(), false).unwrap_or_default();
        assert_eq!(out, "{\"n\":\"a\\u202eb\\u009bc\\u007f\\udb40\\udc41\"}");
        let back: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        let orig: serde_json::Value = serde_json::from_str(src).unwrap_or_default();
        assert_eq!(back, orig);
    }

    #[test]
    fn pretty_layout() {
        let out = reencode(br#"{"a":[1,2],"b":{"c":null}}"#, true).unwrap_or_default();
        assert_eq!(
            out,
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {\n    \"c\": null\n  }\n}"
        );
    }

    #[test]
    fn rejects_invalid() {
        assert!(reencode(b"{\"a\":", true).is_err());
        assert!(reencode(&[0xff, 0xfe], true).is_err());
        assert!(reencode(b"[1] x", true).is_err());
    }
}
