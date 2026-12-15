//! Vendor identifier table: data shipped as a descriptor that labels the vendor identifiers
//! clients send. Labels are informational only — they help an analyst read an event and
//! never drive the responder's behaviour.

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::codec::hex_bytes;

/// How an entry matches a vendor identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VidMatch {
    /// The whole value.
    Exact(#[serde(with = "hex_bytes")] Vec<u8>),
    /// A prefix (for identifiers that carry a version or flags after a fixed part).
    Prefix(#[serde(with = "hex_bytes")] Vec<u8>),
    /// The MD5 hash of a text (the rule several specifications use to derive identifiers).
    Md5Of(String),
}

/// One labelled entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorIdEntry {
    pub label: String,
    #[serde(rename = "match")]
    pub matcher: VidMatch,
}

/// The table.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorIdTable {
    /// Free text: where the values come from and how far they were verified.
    pub note: String,
    pub entries: Vec<VendorIdEntry>,
}

impl VendorIdTable {
    /// The first matching label (exact and hash matches are tried before prefixes).
    pub fn label(&self, vid: &[u8]) -> Option<&str> {
        let exact = self.entries.iter().find(|e| match &e.matcher {
            VidMatch::Exact(v) => v.as_slice() == vid,
            VidMatch::Md5Of(text) => Md5::digest(text.as_bytes()).as_slice() == vid,
            VidMatch::Prefix(_) => false,
        });
        exact
            .or_else(|| {
                self.entries.iter().find(|e| match &e.matcher {
                    VidMatch::Prefix(p) => !p.is_empty() && vid.starts_with(p),
                    _ => false,
                })
            })
            .map(|e| e.label.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_and_prefix_matching() {
        let table = VendorIdTable {
            note: "test".into(),
            entries: vec![
                VendorIdEntry {
                    label: "hash".into(),
                    matcher: VidMatch::Md5Of("abc".into()),
                },
                VendorIdEntry {
                    label: "prefix".into(),
                    matcher: VidMatch::Prefix(vec![0xde, 0xad]),
                },
            ],
        };
        // MD5("abc") from RFC 1321 Appendix A.5.
        let md5_abc = hex::decode("900150983cd24fb0d6963f7d28e17f72").unwrap();
        assert_eq!(table.label(&md5_abc), Some("hash"));
        assert_eq!(table.label(&[0xde, 0xad, 1]), Some("prefix"));
        assert_eq!(table.label(&[1]), None);
    }
}
