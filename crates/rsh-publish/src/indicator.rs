//! The indicator model: what the pipeline proposes for publication.
//!
//! An [`IndicatorCandidate`] is a value (address, network, URL, domain, file hash or client
//! fingerprint) with a confidence, first and last sightings, an expiry, the source class of whoever
//! produced it, context tags, and the references to the sessions that justify it. Every string in
//! a candidate originated with an attacker, so values are canonicalised and bounded before they
//! reach any output format.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::net::{Cidr, addr_sort_key};
use crate::timestamp::Timestamp;

/// The kind of an indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    /// A single IPv4 or IPv6 address.
    Address,
    /// A CIDR network.
    Network,
    /// A URL.
    Url,
    /// A domain name.
    Domain,
    /// A file digest.
    FileHash,
    /// A client fingerprint (JA3, JA4, HASSH…).
    ClientFingerprint,
}

impl IndicatorKind {
    /// Stable lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            IndicatorKind::Address => "address",
            IndicatorKind::Network => "network",
            IndicatorKind::Url => "url",
            IndicatorKind::Domain => "domain",
            IndicatorKind::FileHash => "file_hash",
            IndicatorKind::ClientFingerprint => "client_fingerprint",
        }
    }
}

/// Digest algorithm of a file hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    /// MD5 (32 hex digits).
    Md5,
    /// SHA-1 (40 hex digits).
    Sha1,
    /// SHA-256 (64 hex digits).
    Sha256,
    /// SHA-512 (128 hex digits).
    Sha512,
}

impl HashAlgorithm {
    /// Number of hexadecimal digits of a digest.
    pub fn hex_len(self) -> usize {
        match self {
            HashAlgorithm::Md5 => 32,
            HashAlgorithm::Sha1 => 40,
            HashAlgorithm::Sha256 => 64,
            HashAlgorithm::Sha512 => 128,
        }
    }

    /// Lower-case name (`md5`, `sha1`, `sha256`, `sha512`).
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgorithm::Md5 => "md5",
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha512 => "sha512",
        }
    }
}

/// An indicator value. Deserialises from `{"kind": "...", ...}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IndicatorValue {
    /// A single address.
    Address {
        /// The address.
        value: IpAddr,
    },
    /// A network.
    Network {
        /// The network.
        value: Cidr,
    },
    /// A URL.
    Url {
        /// The URL as observed.
        value: String,
    },
    /// A domain name.
    Domain {
        /// The name as observed.
        value: String,
    },
    /// A file digest.
    FileHash {
        /// Digest algorithm.
        algorithm: HashAlgorithm,
        /// Hexadecimal digest.
        value: String,
    },
    /// A client fingerprint.
    ClientFingerprint {
        /// Method name, lower case: `ja3`, `ja4`, `hassh`, `ja4h`…
        method: String,
        /// Fingerprint value.
        value: String,
    },
}

/// Size limits applied to indicator values and their context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValueLimits {
    /// Longest URL accepted, in bytes.
    pub max_url_len: usize,
    /// Longest fingerprint value accepted, in bytes.
    pub max_fingerprint_len: usize,
    /// Most tags kept per entry (the lexicographically first ones).
    pub max_tags: usize,
    /// Longest tag kept, in bytes.
    pub max_tag_len: usize,
    /// Most session references kept per entry (the most recent ones).
    pub max_session_refs: usize,
    /// Longest session identifier accepted.
    pub max_session_id_len: usize,
    /// Most vulnerability identifiers kept per entry.
    pub max_vulns: usize,
    /// Most candidates processed in one compilation; the rest are rejected.
    pub max_candidates: usize,
    /// How far in the future (seconds) a sighting may be before it is treated as invalid.
    pub max_clock_skew_secs: u64,
}

impl Default for ValueLimits {
    fn default() -> Self {
        Self {
            max_url_len: 2048,
            max_fingerprint_len: 512,
            max_tags: 32,
            max_tag_len: 64,
            max_session_refs: 32,
            max_session_id_len: 128,
            max_vulns: 32,
            max_candidates: 1_000_000,
            max_clock_skew_secs: 300,
        }
    }
}

/// Why a value is not a valid indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum InvalidValue {
    /// The URL does not parse, has no host, or uses a scheme the feed does not accept.
    #[error("invalid URL: {0}")]
    Url(String),
    /// The URL carries a user name or password; publishing it could leak a honey credential.
    #[error("URL carries credentials")]
    UrlCredentials,
    /// The URL is longer than the limit.
    #[error("URL longer than {max} bytes")]
    UrlTooLong {
        /// The limit.
        max: usize,
    },
    /// The domain name is malformed.
    #[error("invalid domain name: {0}")]
    Domain(String),
    /// The domain has fewer labels than the policy requires (it would block a whole zone).
    #[error("domain has {labels} labels, minimum {minimum}")]
    DomainTooShort {
        /// Labels in the name.
        labels: usize,
        /// The minimum.
        minimum: u8,
    },
    /// The digest is not hexadecimal of the right length.
    #[error("invalid {0:?} digest")]
    Hash(HashAlgorithm),
    /// The fingerprint method or value is malformed.
    #[error("invalid fingerprint: {0}")]
    Fingerprint(String),
    /// Confidence is above 100.
    #[error("confidence {0} is above 100")]
    Confidence(u8),
}

/// Canonicalisation settings, taken from the feed policy.
#[derive(Clone, Debug)]
pub struct CanonOptions<'a> {
    /// Accepted URL schemes, lower case.
    pub url_schemes: &'a BTreeSet<String>,
    /// Minimum labels in a domain name.
    pub min_domain_labels: u8,
    /// Size limits.
    pub limits: &'a ValueLimits,
}

impl IndicatorValue {
    /// The kind of this value.
    pub fn kind(&self) -> IndicatorKind {
        match self {
            IndicatorValue::Address { .. } => IndicatorKind::Address,
            IndicatorValue::Network { .. } => IndicatorKind::Network,
            IndicatorValue::Url { .. } => IndicatorKind::Url,
            IndicatorValue::Domain { .. } => IndicatorKind::Domain,
            IndicatorValue::FileHash { .. } => IndicatorKind::FileHash,
            IndicatorValue::ClientFingerprint { .. } => IndicatorKind::ClientFingerprint,
        }
    }

    /// The value as one string: `198.18.0.5`, `198.18.0.0/24`, the URL, the domain, the digest,
    /// or `method:value` for a fingerprint.
    pub fn value_string(&self) -> String {
        match self {
            IndicatorValue::Address { value } => value.to_string(),
            IndicatorValue::Network { value } => value.to_string(),
            IndicatorValue::Url { value } | IndicatorValue::Domain { value } => value.clone(),
            IndicatorValue::FileHash { value, .. } => value.clone(),
            IndicatorValue::ClientFingerprint { method, value } => format!("{method}:{value}"),
        }
    }

    /// A stable identity string, `kind:value` (with the algorithm for hashes). Two values with
    /// the same key are the same indicator.
    pub fn key(&self) -> String {
        match self {
            IndicatorValue::FileHash { algorithm, value } => {
                format!("file_hash:{}:{value}", algorithm.as_str())
            }
            other => format!("{}:{}", other.kind().as_str(), other.value_string()),
        }
    }

    /// Canonical form, or why the value is unusable. Addresses lose IPv4 mapping, networks
    /// lose host bits, URLs are parsed with the WHATWG algorithm (lower-case scheme and host,
    /// IDN to ASCII, percent-encoding of spaces and controls), domains are lower-cased and
    /// IDN-encoded, digests are lower-cased.
    pub fn canonicalize(&self, opts: &CanonOptions<'_>) -> Result<IndicatorValue, InvalidValue> {
        match self {
            IndicatorValue::Address { value } => Ok(IndicatorValue::Address {
                value: value.to_canonical(),
            }),
            IndicatorValue::Network { value } => {
                let net = value.net();
                // A host network is an address.
                if net.prefix_len() == net.max_prefix_len() {
                    Ok(IndicatorValue::Address {
                        value: net.network(),
                    })
                } else {
                    Ok(IndicatorValue::Network { value: *value })
                }
            }
            IndicatorValue::Url { value } => canonical_url(value, opts),
            IndicatorValue::Domain { value } => canonical_domain(value, opts.min_domain_labels)
                .map(|d| IndicatorValue::Domain { value: d }),
            IndicatorValue::FileHash { algorithm, value } => {
                let v = value.trim();
                if v.len() != algorithm.hex_len() || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(InvalidValue::Hash(*algorithm));
                }
                Ok(IndicatorValue::FileHash {
                    algorithm: *algorithm,
                    value: v.to_ascii_lowercase(),
                })
            }
            IndicatorValue::ClientFingerprint { method, value } => {
                let m = method.to_ascii_lowercase();
                if m.is_empty()
                    || m.len() > 32
                    || !m
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(InvalidValue::Fingerprint("method".into()));
                }
                if value.is_empty()
                    || value.len() > opts.limits.max_fingerprint_len
                    || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    return Err(InvalidValue::Fingerprint("value".into()));
                }
                Ok(IndicatorValue::ClientFingerprint {
                    method: m,
                    value: value.clone(),
                })
            }
        }
    }

    /// The host of a URL value, if it has one.
    pub fn url_host(&self) -> Option<UrlHost> {
        match self {
            IndicatorValue::Url { value } => {
                let u = url::Url::parse(value).ok()?;
                match u.host()? {
                    // Normalised like a domain indicator (a trailing dot or upper case must
                    // not slip past protected names and allow-lists).
                    url::Host::Domain(d) => Some(UrlHost::Domain(
                        canonical_domain(d, 1).unwrap_or_else(|_| d.to_ascii_lowercase()),
                    )),
                    url::Host::Ipv4(a) => Some(UrlHost::Address(IpAddr::V4(a))),
                    url::Host::Ipv6(a) => Some(UrlHost::Address(IpAddr::V6(a).to_canonical())),
                }
            }
            _ => None,
        }
    }

    /// A total order consistent with [`IndicatorValue::key`] equality: by kind, then addresses
    /// and networks numerically, then strings.
    pub fn canonical_cmp(&self, other: &IndicatorValue) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }

    fn sort_key(&self) -> (IndicatorKind, (u8, u128), u8, String) {
        match self {
            IndicatorValue::Address { value } => (
                IndicatorKind::Address,
                addr_sort_key(*value),
                0,
                String::new(),
            ),
            IndicatorValue::Network { value } => {
                let n: IpNet = value.net();
                (
                    IndicatorKind::Network,
                    addr_sort_key(n.network()),
                    n.prefix_len(),
                    String::new(),
                )
            }
            other => (other.kind(), (0, 0), 0, other.key()),
        }
    }
}

/// The host part of a URL indicator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlHost {
    /// A domain name (ASCII, lower case).
    Domain(String),
    /// An address literal.
    Address(IpAddr),
}

fn canonical_url(raw: &str, opts: &CanonOptions<'_>) -> Result<IndicatorValue, InvalidValue> {
    if raw.len() > opts.limits.max_url_len {
        return Err(InvalidValue::UrlTooLong {
            max: opts.limits.max_url_len,
        });
    }
    let u = url::Url::parse(raw.trim()).map_err(|e| InvalidValue::Url(e.to_string()))?;
    if !opts.url_schemes.contains(u.scheme()) {
        return Err(InvalidValue::Url(format!(
            "scheme {} not accepted",
            u.scheme()
        )));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(InvalidValue::UrlCredentials);
    }
    match u.host() {
        None => return Err(InvalidValue::Url("no host".into())),
        Some(url::Host::Domain(d)) => {
            canonical_domain(d, 1).map_err(|_| InvalidValue::Url("invalid host".into()))?;
        }
        Some(_) => {}
    }
    let mut u = u;
    u.set_fragment(None);
    let s = u.to_string();
    if s.len() > opts.limits.max_url_len {
        return Err(InvalidValue::UrlTooLong {
            max: opts.limits.max_url_len,
        });
    }
    Ok(IndicatorValue::Url { value: s })
}

/// Lower-cases, strips one trailing dot, converts IDN to ASCII and validates labels.
pub fn canonical_domain(raw: &str, min_labels: u8) -> Result<String, InvalidValue> {
    let raw = raw.trim();
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if raw.is_empty() || raw.len() > 253 {
        return Err(InvalidValue::Domain("length".into()));
    }
    let ascii = match url::Host::parse(raw) {
        Ok(url::Host::Domain(d)) => d,
        Ok(_) => return Err(InvalidValue::Domain("address, not a name".into())),
        Err(e) => return Err(InvalidValue::Domain(e.to_string())),
    };
    let ascii = ascii.to_ascii_lowercase();
    if ascii.len() > 253 {
        return Err(InvalidValue::Domain("length".into()));
    }
    let mut labels = 0usize;
    for label in ascii.split('.') {
        labels = labels.saturating_add(1);
        if label.is_empty() || label.len() > 63 {
            return Err(InvalidValue::Domain("label length".into()));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(InvalidValue::Domain("label characters".into()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(InvalidValue::Domain("label hyphen".into()));
        }
    }
    if labels < usize::from(min_labels) {
        return Err(InvalidValue::DomainTooShort {
            labels,
            minimum: min_labels,
        });
    }
    Ok(ascii)
}

/// The furthest exploit stage a session reached (docs/06 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExploitStage {
    /// Checked whether the target is vulnerable. A probe, not an exploit.
    Check,
    /// Sent the triggering request.
    Trigger,
    /// Delivered a payload.
    PayloadDelivery,
    /// Achieved execution.
    Execution,
    /// Worked interactively.
    Interactive,
}

/// Source classes (docs/06 §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Not classified.
    Unknown,
    /// A known research scanner. Never on a blocking feed.
    ResearchScanner,
    /// The organisation's own tooling. Never published.
    OwnTooling,
    /// High volume, one behaviour, many targets.
    CommodityBot,
    /// One exploit, many targets, automatic follow-up.
    ExploitSprayer,
    /// Irregular timing, adaptation, interactive commands.
    HandsOnOperator,
    /// Only touches branded decoys, uses organisation-specific names.
    Targeted,
}

impl SourceClass {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceClass::Unknown => "unknown",
            SourceClass::ResearchScanner => "research_scanner",
            SourceClass::OwnTooling => "own_tooling",
            SourceClass::CommodityBot => "commodity_bot",
            SourceClass::ExploitSprayer => "exploit_sprayer",
            SourceClass::HandsOnOperator => "hands_on_operator",
            SourceClass::Targeted => "targeted",
        }
    }
}

/// One session that justifies an indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// Session identifier (`[A-Za-z0-9_.:-]`, bounded length).
    pub session_id: String,
    /// When the session was observed.
    pub observed_at: Timestamp,
    /// The furthest exploit stage reached in that session, if any.
    #[serde(default)]
    pub stage: Option<ExploitStage>,
    /// Whether a honey credential was used in that session.
    #[serde(default)]
    pub honey_credential: bool,
    /// Vulnerability identifiers attributed in that session.
    #[serde(default)]
    pub vulns: Vec<String>,
}

/// Whether `id` is an acceptable session or object identifier.
pub fn valid_ref_id(id: &str, max_len: usize) -> bool {
    !id.is_empty()
        && id.len() <= max_len
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Whether `tag` is an acceptable context tag.
pub fn valid_tag(tag: &str, max_len: usize) -> bool {
    !tag.is_empty()
        && tag.len() <= max_len
        && tag.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-' | b'/' | b'=')
        })
}

/// A vulnerability identifier is kept when it looks like `CVE-2024-21762` or similar.
pub fn valid_vuln_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// An indicator proposed for publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndicatorCandidate {
    /// The value.
    pub indicator: IndicatorValue,
    /// Confidence, 0–100.
    pub confidence: u8,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// When the indicator stops being valid. Mandatory for publication.
    #[serde(default)]
    pub expires: Option<Timestamp>,
    /// Who produced it.
    pub source_class: SourceClass,
    /// Context tags.
    #[serde(default)]
    pub tags: BTreeSet<String>,
    /// The sessions that justify it. Mandatory for publication.
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

impl fmt::Display for IndicatorValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(schemes: &BTreeSet<String>, limits: &ValueLimits) -> CanonOptions<'static> {
        // Leak in tests only, to keep the helper short.
        let schemes: &'static BTreeSet<String> = Box::leak(Box::new(schemes.clone()));
        let limits: &'static ValueLimits = Box::leak(Box::new(limits.clone()));
        CanonOptions {
            url_schemes: schemes,
            min_domain_labels: 2,
            limits,
        }
    }

    fn default_opts() -> CanonOptions<'static> {
        let schemes: BTreeSet<String> = ["http", "https"].iter().map(|s| s.to_string()).collect();
        opts(&schemes, &ValueLimits::default())
    }

    #[test]
    fn url_canonicalisation() {
        let o = default_opts();
        let v = IndicatorValue::Url {
            value: "HTTP://Bad.EXAMPLE-host.net:8080/a b?x=1#frag".into(),
        };
        let c = v.canonicalize(&o).unwrap();
        assert_eq!(
            c,
            IndicatorValue::Url {
                value: "http://bad.example-host.net:8080/a%20b?x=1".into()
            }
        );
        let creds = IndicatorValue::Url {
            value: "ftp://u:p@host.net/".into(),
        };
        assert!(creds.canonicalize(&o).is_err());
        let creds = IndicatorValue::Url {
            value: "http://u:p@host.net/".into(),
        };
        assert_eq!(creds.canonicalize(&o), Err(InvalidValue::UrlCredentials));
        let js = IndicatorValue::Url {
            value: "javascript:alert(1)".into(),
        };
        assert!(js.canonicalize(&o).is_err());
    }

    #[test]
    fn domain_canonicalisation() {
        assert_eq!(
            canonical_domain("Evil.Example-Host.NET.", 2).unwrap(),
            "evil.example-host.net"
        );
        assert_eq!(
            canonical_domain("bücher.de", 2).unwrap(),
            "xn--bcher-kva.de"
        );
        assert!(matches!(
            canonical_domain("com", 2),
            Err(InvalidValue::DomainTooShort { .. })
        ));
        assert!(canonical_domain("a..b", 2).is_err());
        assert!(canonical_domain("1.2.3.4", 2).is_err());
        assert!(canonical_domain("-x.net", 2).is_err());
        assert!(canonical_domain("a b.net", 2).is_err());
    }

    #[test]
    fn hash_and_fingerprint() {
        let o = default_opts();
        let h = IndicatorValue::FileHash {
            algorithm: HashAlgorithm::Sha256,
            value: "AB".repeat(32),
        };
        assert_eq!(h.canonicalize(&o).unwrap().value_string(), "ab".repeat(32));
        let bad = IndicatorValue::FileHash {
            algorithm: HashAlgorithm::Md5,
            value: "zz".repeat(16),
        };
        assert!(bad.canonicalize(&o).is_err());
        let fp = IndicatorValue::ClientFingerprint {
            method: "JA3".into(),
            value: "771,4865-4866,0-23,29-23,0".into(),
        };
        assert_eq!(
            fp.canonicalize(&o).unwrap().key(),
            "client_fingerprint:ja3:771,4865-4866,0-23,29-23,0"
        );
        let fp_bad = IndicatorValue::ClientFingerprint {
            method: "ja3".into(),
            value: "with space".into(),
        };
        assert!(fp_bad.canonicalize(&o).is_err());
    }

    #[test]
    fn host_networks_become_addresses() {
        let o = default_opts();
        let n = IndicatorValue::Network {
            value: Cidr::parse("198.18.0.7/32").unwrap(),
        };
        assert_eq!(n.canonicalize(&o).unwrap().kind(), IndicatorKind::Address);
    }

    #[test]
    fn candidate_deserialises() {
        let json = r#"{
            "indicator": {"kind": "address", "value": "198.18.0.5"},
            "confidence": 80,
            "first_seen": "2026-12-14T03:12:44.218Z",
            "last_seen": "2026-12-14T03:12:44.218Z",
            "expires": "2026-12-21T03:12:44.218Z",
            "source_class": "exploit_sprayer",
            "evidence": [{"session_id": "ses_1", "observed_at": "2026-12-14T03:12:44.218Z", "stage": "trigger"}]
        }"#;
        let c: IndicatorCandidate = serde_json::from_str(json).unwrap();
        assert_eq!(c.evidence[0].stage, Some(ExploitStage::Trigger));
    }
}
