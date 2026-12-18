//! Serde helpers: byte strings as hex, and as lossy UTF-8 text.

use serde::Serializer;

/// Serialises bytes as lower-case hex.
pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

/// Serialises optional bytes as lower-case hex or null.
pub fn option<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_some(&hex::encode(v)),
        None => s.serialize_none(),
    }
}

/// Serialises bytes as lossy UTF-8 text (invalid sequences become U+FFFD).
pub fn lossy_str<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&String::from_utf8_lossy(v))
}
