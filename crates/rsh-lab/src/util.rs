//! Small helpers shared by every module: hashing, byte rendering, lossless byte strings in JSON.

use std::fmt;

use base64::Engine as _;
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Lower-case hexadecimal SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest.as_slice())
}

/// Renders bytes for humans: printable ASCII as is, `\r` `\n` `\t` `\\`, everything else as
/// `\xNN`. Output is cut after `max` input bytes with a `…(+N bytes)` marker.
pub fn escape_bytes(data: &[u8], max: usize) -> String {
    let shown = data.len().min(max);
    let mut out = String::with_capacity(shown.saturating_add(16));
    for &b in data.iter().take(shown) {
        match b {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    if data.len() > shown {
        out.push_str(&format!("…(+{} bytes)", data.len() - shown));
    }
    out
}

/// `true` for `[a-z0-9]+(-[a-z0-9]+)*`.
pub fn is_kebab(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Finds the first occurrence of `needle` in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Finds every (possibly overlapping) occurrence of `needle` in `hay`.
pub fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return Vec::new();
    }
    hay.windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect()
}

/// `true` when `b` is an ASCII letter or digit.
pub fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// A byte string that serialises losslessly in JSON: as a plain string when it is valid UTF-8,
/// otherwise as `{"b64": "<standard base64>"}`.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteString(pub Vec<u8>);

impl ByteString {
    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for ByteString {
    fn from(v: &[u8]) -> Self {
        Self(v.to_vec())
    }
}

impl From<Vec<u8>> for ByteString {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<&str> for ByteString {
    fn from(v: &str) -> Self {
        Self(v.as_bytes().to_vec())
    }
}

impl fmt::Debug for ByteString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b\"{}\"", escape_bytes(&self.0, 256))
    }
}

impl fmt::Display for ByteString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape_bytes(&self.0, 4096))
    }
}

impl Serialize for ByteString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => s.serialize_str(text),
            Err(_) => {
                let mut map = s.serialize_map(Some(1))?;
                map.serialize_entry(
                    "b64",
                    &base64::engine::general_purpose::STANDARD.encode(&self.0),
                )?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ByteString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ByteString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or {\"b64\": \"...\"}")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<ByteString, E> {
                Ok(ByteString(v.as_bytes().to_vec()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ByteString, A::Error> {
                let mut out = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "b64" {
                        let text: String = map.next_value()?;
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(text.as_bytes())
                            .map_err(de::Error::custom)?;
                        out = Some(ByteString(bytes));
                    } else {
                        return Err(de::Error::unknown_field(&key, &["b64"]));
                    }
                }
                out.ok_or_else(|| de::Error::missing_field("b64"))
            }
        }
        d.deserialize_any(V)
    }
}

/// Content type of a body whose fields `req.form.<n>` reads.
pub const FORM_TYPE: &[u8] = b"application/x-www-form-urlencoded";

/// One field of an urlencoded body or query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormField {
    /// Name, decoded.
    pub name: Vec<u8>,
    /// Value, decoded as the runtime decodes it (`%XX`, `+`).
    pub value: Vec<u8>,
    /// Where the value was written, in the input.
    pub raw: std::ops::Range<usize>,
}

/// The fields of urlencoded `input`, in order (at most `MAX_FORM_FIELDS`).
pub fn form_fields(input: &[u8]) -> Vec<FormField> {
    let mut at = 0usize;
    input
        .split(|&b| b == b'&')
        .map(|pair| {
            let start = at;
            at = at.saturating_add(pair.len()).saturating_add(1);
            (start, pair)
        })
        .filter(|(_, pair)| !pair.is_empty())
        .take(MAX_FORM_FIELDS)
        .map(|(start, pair)| {
            let eq = pair.iter().position(|&b| b == b'=');
            let (name, value) = match eq {
                Some(eq) => (
                    pair.get(..eq).unwrap_or_default(),
                    pair.get(eq.saturating_add(1)..).unwrap_or_default(),
                ),
                None => (pair, &b""[..]),
            };
            let end = start.saturating_add(pair.len());
            FormField {
                name: form_decode(name),
                value: form_decode(value),
                raw: end.saturating_sub(value.len())..end,
            }
        })
        .collect()
}

/// Most fields read from one body.
const MAX_FORM_FIELDS: usize = 256;

/// `%XX` and `+` decoded; an incomplete escape stays as written.
pub fn form_decode(input: &[u8]) -> Vec<u8> {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        match b {
            b'+' => out.push(b' '),
            b'%' => match tail {
                [h, l, after @ ..] => match (hex(*h), hex(*l)) {
                    (Some(h), Some(l)) => {
                        out.push((h << 4) | l);
                        rest = after;
                    }
                    _ => out.push(b),
                },
                _ => out.push(b),
            },
            _ => out.push(b),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytestring_round_trips() {
        for v in [b"hello\r\n".to_vec(), vec![0xff, 0x00, 0x80], Vec::new()] {
            let b = ByteString(v.clone());
            let json = serde_json::to_string(&b).unwrap();
            let back: ByteString = serde_json::from_str(&json).unwrap();
            assert_eq!(back.0, v);
        }
        assert_eq!(
            serde_json::to_string(&ByteString(vec![0xff])).unwrap(),
            "{\"b64\":\"/w==\"}"
        );
    }

    #[test]
    fn escape_and_kebab() {
        assert_eq!(escape_bytes(b"a\r\n\x01", 10), "a\\r\\n\\x01");
        assert_eq!(escape_bytes(b"abcdef", 3), "abc…(+3 bytes)");
        assert!(is_kebab("get-root"));
        assert!(is_kebab("a1"));
        assert!(!is_kebab("Get-root"));
        assert!(!is_kebab("get--root"));
        assert!(!is_kebab("-x"));
        assert!(!is_kebab(""));
    }

    #[test]
    fn find_helpers() {
        assert_eq!(find(b"abcabc", b"ca"), Some(2));
        assert_eq!(find(b"ab", b"abc"), None);
        assert_eq!(find_all(b"aaa", b"aa"), vec![0, 1]);
    }

    #[test]
    fn form_fields_are_read_as_the_runtime_reads_them() {
        let body = b"log=a%40b+c&pwd=&x&&bad=%zz%4";
        let fields = form_fields(body);
        let read: Vec<(&[u8], &[u8], &[u8])> = fields
            .iter()
            .map(|f| (&f.name[..], &f.value[..], &body[f.raw.clone()]))
            .collect();
        assert_eq!(
            read,
            [
                (&b"log"[..], &b"a@b c"[..], &b"a%40b+c"[..]),
                (b"pwd", b"", b""),
                (b"x", b"", b""),
                (b"bad", b"%zz%4", b"%zz%4"),
            ]
        );
    }
}
