//! The TDS wire format, implemented from the protocol specification only.
//!
//! Everything here is lossless and bounded: parsers never panic on hostile input, every
//! offset and length is checked against the buffer, unknown option and token kinds are kept as
//! raw bytes, and every count has an explicit limit supplied by the caller.
//!
//! | Module | Content |
//! |---|---|
//! | [`packet`] | packet header, message reassembly, framing of outgoing messages |
//! | [`prelogin`] | `PRELOGIN` option table (request and response) |
//! | [`login7`] | the `LOGIN7` record, password obfuscation, feature extensions |
//! | [`types`] | `TYPE_INFO` and `TYPE_VARBYTE` (column and parameter types and values) |
//! | [`token`] | response token encoders and a tolerant token-stream decoder |
//! | [`request`] | SQL batch, remote procedure call, transaction manager, federated token |
//! | [`smp`] | session multiplexing (MARS) header |
//! | [`bulk`] | bulk-load data (`COLMETADATA` and rows) |
//! | [`ucs2`] | UTF-16LE text helpers |

pub mod bulk;
pub(crate) mod cp1252;
mod cursor;
pub mod login7;
pub mod packet;
pub mod prelogin;
pub mod request;
pub mod smp;
pub mod token;
pub mod types;
pub mod ucs2;
pub(crate) mod values;

pub use cursor::CodecError;
pub(crate) use cursor::Cursor;

/// Serde helper: bytes as a lower-case hexadecimal string.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialises bytes as hexadecimal.
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    /// Deserialises bytes from hexadecimal (whitespace ignored).
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        super::parse_hex(&text).map_err(serde::de::Error::custom)
    }
}

/// Parses hexadecimal text, ignoring ASCII whitespace.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    hex::decode(compact).map_err(|e| format!("bad hexadecimal: {e}"))
}
