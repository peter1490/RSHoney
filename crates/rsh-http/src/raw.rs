//! [`RawBytes`]: a byte string that survives serde losslessly and stays readable.
//!
//! Serialised as a plain string when the bytes are valid UTF-8, otherwise as
//! `{"base64": "..."}`. Deserialised from a string (its UTF-8 bytes, taken literally),
//! `{"base64": "..."}`, `{"hex": "..."}` or an array of byte values.

use std::fmt;
use std::ops::Deref;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An immutable, cheaply clonable byte string with a lossless, human-friendly serde form.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RawBytes(pub Bytes);

impl RawBytes {
    /// An empty byte string.
    pub const fn new() -> Self {
        Self(Bytes::new())
    }

    /// Wraps a static byte string without copying.
    pub const fn from_static(b: &'static [u8]) -> Self {
        Self(Bytes::from_static(b))
    }

    /// The underlying [`Bytes`].
    pub fn bytes(&self) -> &Bytes {
        &self.0
    }

    /// Consumes `self`, returning the underlying [`Bytes`].
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// The bytes as a slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for RawBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for RawBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Bytes> for RawBytes {
    fn from(b: Bytes) -> Self {
        Self(b)
    }
}

impl From<Vec<u8>> for RawBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(Bytes::from(v))
    }
}

impl From<&'static [u8]> for RawBytes {
    fn from(b: &'static [u8]) -> Self {
        Self(Bytes::from_static(b))
    }
}

impl From<&'static str> for RawBytes {
    fn from(s: &'static str) -> Self {
        Self(Bytes::from_static(s.as_bytes()))
    }
}

impl From<String> for RawBytes {
    fn from(s: String) -> Self {
        Self(Bytes::from(s))
    }
}

impl From<RawBytes> for Bytes {
    fn from(r: RawBytes) -> Self {
        r.0
    }
}

impl PartialEq<[u8]> for RawBytes {
    fn eq(&self, other: &[u8]) -> bool {
        self.0.as_ref() == other
    }
}

impl PartialEq<&[u8]> for RawBytes {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_ref() == *other
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for RawBytes {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.0.as_ref() == other.as_slice()
    }
}

impl PartialEq<&str> for RawBytes {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_ref() == other.as_bytes()
    }
}

impl fmt::Debug for RawBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write as _;
        f.write_str("b\"")?;
        for &b in self.0.iter() {
            for c in std::ascii::escape_default(b) {
                f.write_char(char::from(c))?;
            }
        }
        f.write_str("\"")
    }
}

impl Serialize for RawBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => s.serialize_str(text),
            Err(_) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("base64", &B64.encode(&self.0))?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for RawBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(RawVisitor)
    }
}

struct RawVisitor;

impl<'de> Visitor<'de> for RawVisitor {
    type Value = RawBytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string, {\"base64\": ...}, {\"hex\": ...} or an array of bytes")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<RawBytes, E> {
        Ok(RawBytes(Bytes::copy_from_slice(v.as_bytes())))
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<RawBytes, E> {
        Ok(RawBytes(Bytes::copy_from_slice(v)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<RawBytes, A::Error> {
        let mut out = Vec::new();
        while let Some(b) = seq.next_element::<u8>()? {
            out.push(b);
        }
        Ok(RawBytes::from(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RawBytes, A::Error> {
        let Some(key) = map.next_key::<String>()? else {
            return Err(de::Error::custom("empty object, expected base64 or hex"));
        };
        let text: String = map.next_value()?;
        let out = match key.as_str() {
            "base64" => B64.decode(text.as_bytes()).map_err(de::Error::custom)?,
            "hex" => decode_hex(&text).ok_or_else(|| de::Error::custom("invalid hex"))?,
            other => return Err(de::Error::unknown_field(other, &["base64", "hex"])),
        };
        if map.next_key::<String>()?.is_some() {
            return Err(de::Error::custom("expected exactly one of base64 or hex"));
        }
        Ok(RawBytes::from(out))
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks_exact(2)
        .map(|pair| match pair {
            [hi, lo] => Some((hex_val(*hi)? << 4) | hex_val(*lo)?),
            _ => None,
        })
        .collect()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_round_trips_as_string() {
        let r = RawBytes::from("HTTP/1.1 200 OK\r\n");
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, "\"HTTP/1.1 200 OK\\r\\n\"");
        assert_eq!(serde_json::from_str::<RawBytes>(&json).unwrap(), r);
    }

    #[test]
    fn binary_round_trips_as_base64() {
        let r = RawBytes::from(vec![0x16, 0x03, 0x01, 0xff, 0x00]);
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("base64"));
        assert_eq!(serde_json::from_str::<RawBytes>(&json).unwrap(), r);
    }

    #[test]
    fn hex_and_array_forms() {
        let r: RawBytes = serde_json::from_str(r#"{"hex": "16 03 01"}"#).unwrap();
        assert_eq!(r, &[0x16u8, 0x03, 0x01]);
        let r: RawBytes = serde_json::from_str("[1,2,255]").unwrap();
        assert_eq!(r, &[1u8, 2, 255]);
        assert!(serde_json::from_str::<RawBytes>(r#"{"hex": "1"}"#).is_err());
        assert!(serde_json::from_str::<RawBytes>(r#"{"nope": "1"}"#).is_err());
    }

    #[test]
    fn debug_escapes() {
        let r = RawBytes::from(vec![b'a', b'\r', b'\n', 0]);
        assert_eq!(format!("{r:?}"), "b\"a\\r\\n\\x00\"");
    }
}
