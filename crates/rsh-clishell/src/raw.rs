//! Lossless capture of attacker bytes in serialisable events.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Bytes as typed or sent, kept losslessly.
///
/// `text` is always present (lossy UTF-8, for humans and search). `b64` carries the exact
/// bytes and is present only when they are not valid UTF-8.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawText {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64: Option<String>,
}

impl RawText {
    /// Captures `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(s) => Self {
                text: s.to_owned(),
                b64: None,
            },
            Err(_) => Self {
                text: String::from_utf8_lossy(bytes).into_owned(),
                b64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
            },
        }
    }

    /// The exact bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.b64 {
            Some(b) => base64::engine::general_purpose::STANDARD
                .decode(b)
                .unwrap_or_else(|_| self.text.as_bytes().to_vec()),
            None => self.text.as_bytes().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_utf8_and_binary() {
        for b in [&b"ls -la"[..], &[0xff, 0x00, b'a', 0xc3][..]] {
            let r = RawText::from_bytes(b);
            assert_eq!(r.to_bytes(), b);
        }
        assert!(RawText::from_bytes(b"ok").b64.is_none());
    }
}
