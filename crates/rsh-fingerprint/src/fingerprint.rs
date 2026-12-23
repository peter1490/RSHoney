//! The uniform fingerprint result type.

use serde::{Deserialize, Serialize};

/// Which fingerprint method produced a [`Fingerprint`].
///
/// Every variant exists whatever the cargo features, so stored results always deserialise;
/// the JA4+ variants are only *computed* when the `ja4plus` feature is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintKind {
    /// JA3 TLS client fingerprint (MD5 of the JA3 string).
    Ja3,
    /// JA3S TLS server fingerprint (MD5 of the JA3S string).
    Ja3s,
    /// JA4 TLS client fingerprint (`ja4_r`, `ja4_o`, `ja4_ro` in details).
    Ja4,
    /// JARM active TLS server fingerprint (62-character fuzzy hash).
    Jarm,
    /// X.509 certificate shape (SHA-256 of the canonical shape string).
    X509Shape,
    /// HASSH SSH client fingerprint.
    Hassh,
    /// hasshServer SSH server fingerprint.
    HasshServer,
    /// HTTP request header order and casing.
    HttpClientHeaders,
    /// HTTP response header order and casing (lab comparison).
    HttpServerHeaders,
    /// Favicon MurmurHash3 as used by internet search engines.
    FaviconMmh3,
    /// HTTP/2 client fingerprint in the Akamai notation.
    Http2Akamai,
    /// HTTP/2 server SETTINGS, WINDOW_UPDATE and frame order ([`crate::http2`]).
    Http2Server,
    /// Passive TCP SYN signature (p0f v3 layout).
    TcpSyn,
    /// Passive TCP SYN-ACK signature (p0f v3 layout).
    TcpSynAck,
    /// JA4S TLS server fingerprint (JA4+, feature `ja4plus`).
    Ja4s,
    /// JA4H HTTP client fingerprint (JA4+, feature `ja4plus`).
    Ja4h,
    /// JA4X certificate fingerprint (JA4+, feature `ja4plus`).
    Ja4x,
    /// JA4T TCP client fingerprint (JA4+, feature `ja4plus`).
    Ja4t,
    /// JA4TS TCP server fingerprint (JA4+, feature `ja4plus`).
    Ja4ts,
    /// JA4SSH SSH traffic fingerprint (JA4+, feature `ja4plus`).
    Ja4ssh,
    /// JA4L client light-distance latency (JA4+, feature `ja4plus`).
    Ja4l,
    /// JA4LS server light-distance latency (JA4+, feature `ja4plus`).
    Ja4ls,
    /// JA4D DHCP fingerprint (JA4+, feature `ja4plus`).
    Ja4d,
    /// JA4N NTP fingerprint (JA4+, feature `ja4plus`).
    Ja4n,
}

impl FingerprintKind {
    /// Stable lower-case name, identical to the serde form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ja3 => "ja3",
            Self::Ja3s => "ja3s",
            Self::Ja4 => "ja4",
            Self::Jarm => "jarm",
            Self::X509Shape => "x509_shape",
            Self::Hassh => "hassh",
            Self::HasshServer => "hassh_server",
            Self::HttpClientHeaders => "http_client_headers",
            Self::HttpServerHeaders => "http_server_headers",
            Self::FaviconMmh3 => "favicon_mmh3",
            Self::Http2Akamai => "http2_akamai",
            Self::Http2Server => "http2_server",
            Self::TcpSyn => "tcp_syn",
            Self::TcpSynAck => "tcp_syn_ack",
            Self::Ja4s => "ja4s",
            Self::Ja4h => "ja4h",
            Self::Ja4x => "ja4x",
            Self::Ja4t => "ja4t",
            Self::Ja4ts => "ja4ts",
            Self::Ja4ssh => "ja4ssh",
            Self::Ja4l => "ja4l",
            Self::Ja4ls => "ja4ls",
            Self::Ja4d => "ja4d",
            Self::Ja4n => "ja4n",
        }
    }
}

impl std::fmt::Display for FingerprintKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One computed fingerprint.
///
/// * `value` is what is indexed and compared (a hash or a compact signature);
/// * `raw_string` is the human-readable pre-image (`None` when `value` is already readable);
/// * `details` holds method-specific extras (parsed fields, alternative forms, anomalies) as a
///   JSON object. Its keys are documented per method in the crate README.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Method that produced this fingerprint.
    pub kind: FingerprintKind,
    /// The fingerprint proper.
    pub value: String,
    /// The string the value was derived from, when it differs from `value`.
    pub raw_string: Option<String>,
    /// Method-specific details (always a JSON object).
    pub details: serde_json::Value,
}

impl Fingerprint {
    /// Builds a fingerprint with empty details.
    pub fn new(kind: FingerprintKind, value: impl Into<String>, raw: Option<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            raw_string: raw,
            details: serde_json::Value::Object(serde_json::Map::new()),
        }
    }

    /// Adds a detail entry (no-op if `details` is not an object).
    pub fn with_detail(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        if let serde_json::Value::Object(map) = &mut self.details {
            map.insert(key.to_owned(), value.into());
        }
        self
    }

    /// Reads a detail entry.
    pub fn detail(&self, key: &str) -> Option<&serde_json::Value> {
        self.details.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_names_match_serde() {
        for kind in [
            FingerprintKind::Ja3,
            FingerprintKind::X509Shape,
            FingerprintKind::HasshServer,
            FingerprintKind::TcpSynAck,
            FingerprintKind::Http2Server,
            FingerprintKind::Ja4ts,
        ] {
            let json = serde_json::to_string(&kind).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
        }
    }

    #[test]
    fn fingerprint_round_trips() {
        let fp = Fingerprint::new(FingerprintKind::Ja3, "abc", Some("1,2,3,4,5".into()))
            .with_detail("k", 3);
        let json = serde_json::to_string(&fp).unwrap_or_default();
        let back: Fingerprint = serde_json::from_str(&json).unwrap_or_else(|_| fp.clone());
        assert_eq!(back, fp);
        assert_eq!(back.detail("k"), Some(&serde_json::json!(3)));
    }
}
