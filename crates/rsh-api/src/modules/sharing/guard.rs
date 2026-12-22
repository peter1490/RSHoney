//! Guard rails of the publication engine (docs/06 §9): what may be published in a feed.
//!
//! The checks mirror `rsh_publish::compiler::FeedCompiler` (same order, same reason codes) so
//! that the in-memory engine refuses what the real compiler refuses. The first failing check
//! is the reason. Protection always wins, over any evidence and over the allow-list:
//!
//! 1. `invalid_value` — canonicalisation (addresses, networks, domains, URLs, hashes,
//!    fingerprints) and confidence above 100;
//! 2. `protected` — built-in ranges (private, loopback, link-local, reserved…), decoy and sensor
//!    addresses, internal or special-use names and their parents, digests of empty input;
//! 3. `allow_listed` — research scanners, CDNs, shared egress, the organisation's own and
//!    partner addresses, operator entries;
//! 4. `kind_not_accepted`; 5. `no_justification`; 6. `invalid_evidence`;
//! 7. `source_class_excluded`; 8. `below_confidence`; 9. `invalid_times`;
//! 10. `missing_expiry`; 11. `expired`; 12. `network_too_broad`;
//! 13. `insufficient_evidence` (blocking feeds: an exploit stage or a honey credential);
//! 14. `cap_exceeded` (applied by the engine when merging).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use rsh_alert::console::values;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use super::model::{
    AllowCategory, AllowEntry, AllowKind, Candidate, ExploitStage, FeedPurpose, FeedSourceClass,
    HashAlgorithm, IndicatorKind,
};
use super::net::{Cidr, ProtectedCategory, canonical_ip, protected_category};
use super::opsec::OpsecFilter;
use crate::macros::api_enum;
use crate::modules::detection::routing::KnownScanner;

/// Limits and thresholds of the guard rails (serde: deployments override the defaults).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GuardPolicy {
    /// Broadest IPv4 network accepted.
    pub min_prefix_v4: u8,
    /// Broadest IPv6 network accepted.
    pub min_prefix_v6: u8,
    /// Fewest labels in a published domain.
    pub min_domain_labels: usize,
    /// URL schemes accepted.
    pub url_schemes: Vec<String>,
    /// Longest indicator value, bytes.
    pub max_value_bytes: usize,
    /// Most tags kept per entry.
    pub max_tags: usize,
    /// Longest tag, bytes.
    pub max_tag_bytes: usize,
    /// Most session references per candidate.
    pub max_evidence: usize,
    /// Most session references kept per entry.
    pub max_sessions_kept: usize,
    /// Longest session identifier, bytes.
    pub max_ref_bytes: usize,
    /// Tolerated clock skew for sightings in the future, seconds.
    pub clock_skew_secs: u64,
    /// Lowest exploit stage that qualifies an address on a blocking feed (at least `trigger`).
    pub min_blocking_stage: ExploitStage,
    /// Whether a honey-credential use qualifies an address on a blocking feed by itself.
    pub honey_credential_qualifies: bool,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            min_prefix_v4: 24,
            min_prefix_v6: 48,
            min_domain_labels: 2,
            url_schemes: vec!["http".into(), "https".into()],
            max_value_bytes: 2048,
            max_tags: 32,
            max_tag_bytes: 64,
            max_evidence: 100,
            max_sessions_kept: 20,
            max_ref_bytes: 128,
            clock_skew_secs: 300,
            min_blocking_stage: ExploitStage::Trigger,
            honey_credential_qualifies: true,
        }
    }
}

api_enum! {
    /// Why a candidate was not published (the codes of `rsh_publish::RejectionReason::code`).
    pub enum RejectionCode {
        /// The value is malformed or over a size limit.
        InvalidValue => "invalid_value",
        /// The value touches a protected range or name.
        Protected => "protected",
        /// The value matches the allow-list.
        AllowListed => "allow_listed",
        /// The feed does not carry this kind.
        KindNotAccepted => "kind_not_accepted",
        /// No session reference.
        NoJustification => "no_justification",
        /// A session reference is malformed or in the future.
        InvalidEvidence => "invalid_evidence",
        /// The source class is excluded from this feed.
        SourceClassExcluded => "source_class_excluded",
        /// Confidence below the feed's minimum.
        BelowConfidence => "below_confidence",
        /// Sighting times are inconsistent or in the future.
        InvalidTimes => "invalid_times",
        /// No expiry.
        MissingExpiry => "missing_expiry",
        /// Expiry at or before now.
        Expired => "expired",
        /// A network broader than the feed accepts.
        NetworkTooBroad => "network_too_broad",
        /// A blocking feed needs an exploit stage reached or a honey credential used.
        InsufficientEvidence => "insufficient_evidence",
        /// The feed is full; higher-priority entries filled it.
        CapExceeded => "cap_exceeded",
    }
}

/// A refusal, before it is attached to an input index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Code.
    pub code: RejectionCode,
    /// Curated explanation (never the raw input).
    pub detail: String,
    /// Canonical key, when the value could be canonicalised.
    pub key: Option<String>,
}

fn refuse(code: RejectionCode, key: Option<&str>, detail: impl Into<String>) -> Refusal {
    Refusal {
        code,
        detail: detail.into(),
        key: key.map(str::to_owned),
    }
}

/// A canonical indicator value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Canon {
    /// Address.
    Address(IpAddr),
    /// Network.
    Network(Cidr),
    /// Domain (lower case, no trailing dot).
    Domain(String),
    /// URL and its host.
    Url {
        /// Canonical URL.
        url: String,
        /// Host.
        host: UrlHost,
    },
    /// Digest.
    FileHash(HashAlgorithm, String),
    /// Client fingerprint.
    Fingerprint(String, String),
}

/// Host of a URL.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UrlHost {
    /// An address.
    Ip(IpAddr),
    /// A name.
    Name(String),
}

impl Canon {
    /// Kind.
    pub fn kind(&self) -> IndicatorKind {
        match self {
            Canon::Address(_) => IndicatorKind::Address,
            Canon::Network(_) => IndicatorKind::Network,
            Canon::Domain(_) => IndicatorKind::Domain,
            Canon::Url { .. } => IndicatorKind::Url,
            Canon::FileHash(..) => IndicatorKind::FileHash,
            Canon::Fingerprint(..) => IndicatorKind::ClientFingerprint,
        }
    }

    /// Canonical value text.
    pub fn value(&self) -> String {
        match self {
            Canon::Address(a) => a.to_string(),
            Canon::Network(n) => n.to_string(),
            Canon::Domain(d) => d.clone(),
            Canon::Url { url, .. } => url.clone(),
            Canon::FileHash(_, v) => v.clone(),
            Canon::Fingerprint(_, v) => v.clone(),
        }
    }

    /// Canonical key (`address:203.0.113.7`, `file_hash:sha256:…`, `client_fingerprint:ja3:…`).
    pub fn key(&self) -> String {
        match self {
            Canon::FileHash(a, v) => format!("file_hash:{a}:{v}"),
            Canon::Fingerprint(m, v) => format!("client_fingerprint:{m}:{v}"),
            other => format!("{}:{}", other.kind(), other.value()),
        }
    }
}

/// Canonical domain: lower-case ASCII (punycode accepted), labels of 1–63 `[a-z0-9-]` not
/// starting or ending with `-`, at most 253 bytes, at least `min_labels` labels, and a last
/// label that is not numeric.
pub fn canonical_domain(value: &str, min_labels: usize) -> Option<String> {
    let v = value.strip_suffix('.').unwrap_or(value);
    if v.is_empty() || v.len() > 253 || !v.is_ascii() {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < min_labels.max(1) {
        return None;
    }
    for l in &labels {
        if l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(lower)
}

fn canonical_url(value: &str, policy: &GuardPolicy) -> Option<(String, UrlHost)> {
    let (scheme, rest) = value.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !policy
        .url_schemes
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&scheme))
    {
        return None;
    }
    if !rest.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or("");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host_text, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (h, after) = inner.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port: Option<u16> = match port {
        None => None,
        Some(p) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse().ok()?)
        }
        Some(_) => return None,
    };
    let host = match host_text.parse::<IpAddr>() {
        Ok(ip) => UrlHost::Ip(canonical_ip(ip)),
        Err(_) => UrlHost::Name(canonical_domain(host_text, 1)?),
    };
    let host_out = match &host {
        UrlHost::Ip(IpAddr::V6(a)) => format!("[{a}]"),
        UrlHost::Ip(a) => a.to_string(),
        UrlHost::Name(n) => n.clone(),
    };
    let default_port = match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let port_out = match port {
        Some(p) if Some(p) != default_port => format!(":{p}"),
        _ => String::new(),
    };
    let path = if tail.is_empty() { "/" } else { tail };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Some((format!("{scheme}://{host_out}{port_out}{path}"), host))
}

fn valid_method(m: &str) -> bool {
    !m.is_empty()
        && m.len() <= 16
        && m.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Canonicalises an indicator.
pub fn canonicalize(
    kind: IndicatorKind,
    value: &str,
    algorithm: Option<HashAlgorithm>,
    method: Option<&str>,
    policy: &GuardPolicy,
) -> Result<Canon, String> {
    if value.is_empty() || value.len() > policy.max_value_bytes {
        return Err(format!(
            "the value must be 1 to {} bytes",
            policy.max_value_bytes
        ));
    }
    if algorithm.is_some() && kind != IndicatorKind::FileHash {
        return Err("`algorithm` applies to file hashes only".into());
    }
    if method.is_some() && kind != IndicatorKind::ClientFingerprint {
        return Err("`method` applies to client fingerprints only".into());
    }
    match kind {
        IndicatorKind::Address => value
            .parse::<IpAddr>()
            .map(|a| Canon::Address(canonical_ip(a)))
            .map_err(|_| "not an IP address".into()),
        IndicatorKind::Network => value
            .parse::<Cidr>()
            .map(Canon::Network)
            .map_err(|_| "not a network in CIDR form".into()),
        IndicatorKind::Domain => canonical_domain(value, policy.min_domain_labels)
            .map(Canon::Domain)
            .ok_or_else(|| {
                format!(
                    "not a domain name of at least {} labels (ASCII or punycode)",
                    policy.min_domain_labels
                )
            }),
        IndicatorKind::Url => canonical_url(value, policy)
            .map(|(url, host)| Canon::Url { url, host })
            .ok_or_else(|| {
                "not an accepted URL (scheme, host, no credentials, printable ASCII)".into()
            }),
        IndicatorKind::FileHash => {
            let a = algorithm.ok_or("`algorithm` is required for a file hash")?;
            if value.len() != a.hex_len() || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("a {a} digest is {} hex digits", a.hex_len()));
            }
            Ok(Canon::FileHash(a, value.to_ascii_lowercase()))
        }
        IndicatorKind::ClientFingerprint => {
            let m = method.ok_or("`method` is required for a client fingerprint")?;
            let m = m.to_ascii_lowercase();
            if !valid_method(&m) {
                return Err("`method` is 1 to 16 characters `[a-z0-9_]`".into());
            }
            if value.len() > 256 || !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return Err("a fingerprint is 1 to 256 printable ASCII characters".into());
            }
            Ok(Canon::Fingerprint(m, values::fingerprint(value)))
        }
    }
}

fn empty_digest(a: HashAlgorithm) -> String {
    match a {
        HashAlgorithm::Md5 => "d41d8cd98f00b204e9800998ecf8427e".to_owned(),
        HashAlgorithm::Sha1 => "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_owned(),
        HashAlgorithm::Sha256 => hex::encode(Sha256::digest(b"")),
        HashAlgorithm::Sha512 => hex::encode(Sha512::digest(b"")),
    }
}

/// Special-use names (RFC 6761, RFC 6762, RFC 8375, RFC 2606 and common internal
/// conventions); a name equal to, under or a parent of one is protected.
pub const SPECIAL_USE_NAMES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "corp",
    "home",
    "lan",
    "arpa",
    "test",
    "example",
    "invalid",
    "onion",
    "localdomain",
    "home.arpa",
    "example.com",
    "example.net",
    "example.org",
];

fn under_or_parent(name: &str, other: &str) -> bool {
    let under = |a: &str, b: &str| {
        a == b
            || (a.len() > b.len()
                && a.ends_with(b)
                && a.as_bytes()
                    .get(a.len().saturating_sub(b.len()).saturating_sub(1))
                    == Some(&b'.'))
    };
    under(name, other) || under(other, name)
}

fn protected_name(name: &str, opsec: &OpsecFilter) -> Option<String> {
    if let Some(s) = SPECIAL_USE_NAMES.iter().find(|s| under_or_parent(name, s)) {
        return Some(format!("special-use name `{s}`"));
    }
    if opsec.is_internal_name(name) || opsec.covers_internal_name(name) {
        return Some("an internal or decoy name".to_owned());
    }
    None
}

fn protected_net(net: &Cidr, opsec: &OpsecFilter) -> Option<(ProtectedCategory, String)> {
    if let Some((cat, range)) = protected_category(net) {
        return Some((cat, range.to_string()));
    }
    if opsec.touches_decoy_net(net) {
        return Some((
            ProtectedCategory::Decoy,
            "a decoy or sensor address".to_owned(),
        ));
    }
    None
}

/// The protection a canonical value hits, if any.
pub fn protection(c: &Canon, opsec: &OpsecFilter) -> Option<String> {
    let net = |n: &Cidr| protected_net(n, opsec).map(|(cat, what)| format!("{cat}: {what}"));
    match c {
        Canon::Address(a) => net(&Cidr::host(*a)),
        Canon::Network(n) => net(n),
        Canon::Domain(d) => {
            protected_name(d, opsec).map(|w| format!("{}: {w}", ProtectedCategory::InternalName))
        }
        Canon::Url { host, .. } => match host {
            UrlHost::Ip(a) => net(&Cidr::host(*a)),
            UrlHost::Name(n) => protected_name(n, opsec)
                .map(|w| format!("{}: {w}", ProtectedCategory::InternalName)),
        },
        Canon::FileHash(a, v) => (*v == empty_digest(*a))
            .then(|| format!("{}: digest of empty input", ProtectedCategory::EmptyDigest)),
        Canon::Fingerprint(..) => None,
    }
}

/// The addresses a value is about: itself, its network or its URL's host.
fn addresses_of(c: &Canon) -> Option<Cidr> {
    match c {
        Canon::Address(a)
        | Canon::Url {
            host: UrlHost::Ip(a),
            ..
        } => Some(Cidr::host(*a)),
        Canon::Network(n) => Some(*n),
        _ => None,
    }
}

/// The name a value is about: itself or its URL's host.
fn name_of(c: &Canon) -> Option<&str> {
    match c {
        Canon::Domain(n)
        | Canon::Url {
            host: UrlHost::Name(n),
            ..
        } => Some(n),
        _ => None,
    }
}

/// The allow-list entry a value matches, if any. A stored value is read as the workers read
/// it ([`rsh_alert::console::values`]), whatever form it was stored in.
pub fn allow_match<'a>(c: &Canon, allow: &'a [AllowEntry]) -> Option<&'a AllowEntry> {
    allow.iter().find(|e| match e.kind {
        AllowKind::Network => addresses_of(c).is_some_and(|net| {
            values::covered(&e.value).is_some_and(|listed| {
                listed
                    .into_iter()
                    .filter_map(|n| Cidr::new(n.addr, n.prefix))
                    .any(|n| n.overlaps(&net))
            })
        }),
        AllowKind::Domain => name_of(c)
            .zip(values::labels(&e.value))
            .is_some_and(|(name, listed)| under_or_parent(name, &listed)),
        AllowKind::Hash => matches!(c, Canon::FileHash(a, v)
            if e.algorithm == Some(*a)
                && values::digest(&e.value, a.hex_len()).as_ref() == Some(v)),
        AllowKind::Fingerprint => matches!(c, Canon::Fingerprint(m, v)
            if e.method.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(m))
                && values::fingerprint(&e.value) == values::fingerprint(v)),
    })
}

/// The allow-list entry that cannot be read and might allow a value: what the workers hold
/// back ([`allow_match`] says what a readable one allows).
pub fn allow_unreadable<'a>(c: &Canon, allow: &'a [AllowEntry]) -> Option<&'a AllowEntry> {
    allow.iter().find(|e| match e.kind {
        AllowKind::Network => addresses_of(c).is_some() && values::covered(&e.value).is_none(),
        AllowKind::Domain if values::name(&e.value).is_some() => false,
        // An address in a name's place holds every address; what is not even written like a
        // name could be any name (one written like a name holds its relatives, which
        // `allow_match` refuses).
        AllowKind::Domain => {
            (addresses_of(c).is_some() && values::names_an_address(&e.value))
                || (name_of(c).is_some()
                    && values::labels(&e.value).is_none_or(|l| l.parse::<IpAddr>().is_ok()))
        }
        AllowKind::Hash => {
            matches!(c, Canon::FileHash(..))
                && e.algorithm
                    .and_then(|a| values::digest(&e.value, a.hex_len()))
                    .is_none()
        }
        AllowKind::Fingerprint => matches!(c, Canon::Fingerprint(..)) && e.method.is_none(),
    })
}

/// Why a blocking feed must not carry a value for the known scanners in force at `now`: one
/// lists it, or cannot be read and so might.
pub fn scanner_refusal(
    c: &Canon,
    scanners: &[(String, KnownScanner)],
    now: Timestamp,
) -> Option<String> {
    let net = addresses_of(c)?;
    let in_force = || {
        scanners
            .iter()
            .filter(|(_, s)| s.expires_at.is_none_or(|e| e > now))
    };
    let listed = in_force().find(|(_, s)| {
        s.parsed()
            .into_iter()
            .filter_map(|(addr, prefix)| Cidr::new(addr, prefix))
            .any(|n| n.overlaps(&net))
    });
    if let Some((id, _)) = listed {
        return Some(format!(
            "a known scanner ({id}): scanners are never blocked"
        ));
    }
    in_force().find(|(_, s)| s.unreadable()).map(|(id, _)| {
        format!("known scanner {id} cannot be read: no address it might list is blocked")
    })
}

/// What a feed accepts.
#[derive(Clone, Debug)]
pub struct FeedRules {
    /// Purpose.
    pub purpose: FeedPurpose,
    /// Kinds carried.
    pub kinds: BTreeSet<IndicatorKind>,
    /// Lowest confidence.
    pub min_confidence: u8,
    /// Longest lifetime of an entry.
    pub max_ttl: Duration,
}

/// A candidate that passed every check, canonicalised and trimmed.
#[derive(Clone, Debug)]
pub struct Accepted {
    /// Canonical value.
    pub canon: Canon,
    /// Confidence.
    pub confidence: u8,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Expiry (clamped).
    pub expires: Timestamp,
    /// Source class.
    pub source_class: FeedSourceClass,
    /// Furthest stage.
    pub max_stage: Option<ExploitStage>,
    /// Honey credential used.
    pub honey_credential: bool,
    /// Tags kept.
    pub tags: BTreeSet<String>,
    /// Vulnerability identifiers.
    pub vulns: BTreeSet<String>,
    /// Session references (sorted, deduplicated).
    pub sessions: BTreeSet<String>,
    /// Adjustments made.
    pub warnings: Vec<String>,
}

fn valid_ref(id: &str, max: usize) -> bool {
    !id.is_empty()
        && id.len() <= max
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

pub(super) fn valid_tag(tag: &str, max: usize) -> bool {
    !tag.is_empty()
        && tag.len() <= max
        && tag.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-' | b'/' | b'=')
        })
}

fn valid_vuln(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Runs checks 1 to 13 on one candidate.
pub fn check(
    c: &Candidate,
    rules: &FeedRules,
    allow: &[AllowEntry],
    opsec: &OpsecFilter,
    policy: &GuardPolicy,
    now: Timestamp,
) -> Result<Accepted, Refusal> {
    use RejectionCode as R;
    // 1. Canonical value.
    let canon = canonicalize(
        c.indicator.kind,
        &c.indicator.value,
        c.indicator.algorithm,
        c.indicator.method.as_deref(),
        policy,
    )
    .map_err(|e| refuse(R::InvalidValue, None, e))?;
    let key = canon.key();
    let k = Some(key.as_str());
    if c.confidence > 100 {
        return Err(refuse(R::InvalidValue, k, "confidence is 0 to 100"));
    }
    // 2. Protection always wins.
    if let Some(what) = protection(&canon, opsec) {
        return Err(refuse(R::Protected, k, format!("protected ({what})")));
    }
    // 3. Allow-list.
    if let Some(e) = allow_match(&canon, allow) {
        return Err(refuse(
            R::AllowListed,
            k,
            format!("matches allow-list entry {} ({})", e.id, e.category),
        ));
    }
    if let Some(e) = allow_unreadable(&canon, allow) {
        return Err(refuse(
            R::AllowListed,
            k,
            format!(
                "allow-list entry {} cannot be read: nothing it might allow is published",
                e.id
            ),
        ));
    }
    // 4. Kind.
    if !rules.kinds.contains(&canon.kind()) {
        return Err(refuse(
            R::KindNotAccepted,
            k,
            format!("this feed does not carry {}", canon.kind()),
        ));
    }
    // 5–6. Evidence.
    if c.evidence.is_empty() {
        return Err(refuse(
            R::NoJustification,
            k,
            "an entry needs at least one session reference",
        ));
    }
    if c.evidence.len() > policy.max_evidence {
        return Err(refuse(
            R::InvalidEvidence,
            k,
            format!("at most {} session references", policy.max_evidence),
        ));
    }
    let skew = Duration::from_secs(policy.clock_skew_secs);
    let latest = now.checked_add(skew).unwrap_or(now);
    for e in &c.evidence {
        if !valid_ref(&e.session_id, policy.max_ref_bytes) {
            return Err(refuse(
                R::InvalidEvidence,
                k,
                "a session reference is malformed",
            ));
        }
        if e.observed_at > latest {
            return Err(refuse(
                R::InvalidEvidence,
                k,
                "a session is dated in the future",
            ));
        }
    }
    // 7. Source class.
    let excluded = match c.source_class {
        FeedSourceClass::OwnTooling => Some("the organisation's own tooling is never published"),
        FeedSourceClass::ResearchScanner if rules.purpose == FeedPurpose::Blocking => {
            Some("research scanners are never blocked")
        }
        _ => None,
    };
    if let Some(why) = excluded {
        return Err(refuse(R::SourceClassExcluded, k, why));
    }
    // 8. Confidence.
    if c.confidence < rules.min_confidence {
        return Err(refuse(
            R::BelowConfidence,
            k,
            format!(
                "confidence {} below the feed's minimum {}",
                c.confidence, rules.min_confidence
            ),
        ));
    }
    // 9. Times.
    if c.first_seen > c.last_seen {
        return Err(refuse(R::InvalidTimes, k, "first sighting after the last"));
    }
    if c.last_seen > latest {
        return Err(refuse(R::InvalidTimes, k, "last sighting in the future"));
    }
    // 10–11. Expiry.
    let Some(expires) = c.expires else {
        return Err(refuse(R::MissingExpiry, k, "an expiry is mandatory"));
    };
    if expires <= c.first_seen {
        return Err(refuse(
            R::InvalidTimes,
            k,
            "expiry not after the first sighting",
        ));
    }
    if expires <= now {
        return Err(refuse(R::Expired, k, "the entry has already expired"));
    }
    // 12. Breadth.
    if let Canon::Network(n) = &canon {
        let min = if n.addr().is_ipv4() {
            policy.min_prefix_v4
        } else {
            policy.min_prefix_v6
        };
        if n.prefix() < min {
            return Err(refuse(
                R::NetworkTooBroad,
                k,
                format!("prefix /{} is broader than /{min}", n.prefix()),
            ));
        }
    }
    // 13. Evidence strength on blocking feeds.
    let max_stage = c.evidence.iter().filter_map(|e| e.stage).max();
    let honey = c.evidence.iter().any(|e| e.honey_credential);
    if rules.purpose == FeedPurpose::Blocking
        && matches!(
            canon.kind(),
            IndicatorKind::Address | IndicatorKind::Network
        )
    {
        let staged =
            max_stage.is_some_and(|s| s >= policy.min_blocking_stage.max(ExploitStage::Trigger));
        let honeyed = honey && policy.honey_credential_qualifies;
        if !staged && !honeyed {
            return Err(refuse(
                R::InsufficientEvidence,
                k,
                "a blocking entry needs an exploit stage reached or a honey credential used; \
                 probes never qualify",
            ));
        }
    }
    let mut warnings = Vec::new();
    let cap = now.checked_add(rules.max_ttl).unwrap_or(expires);
    let expires = if expires > cap {
        warnings.push("expiry shortened to the feed's maximum lifetime".to_owned());
        cap
    } else {
        expires
    };
    let mut tags = BTreeSet::new();
    for t in &c.tags {
        if !valid_tag(t, policy.max_tag_bytes) {
            warnings.push("a malformed tag was dropped".to_owned());
        } else if opsec.is_sensitive(t) {
            warnings.push("a tag naming an internal detail was dropped".to_owned());
        } else if tags.len() >= policy.max_tags {
            warnings.push(format!("tags beyond {} were dropped", policy.max_tags));
            break;
        } else {
            tags.insert(t.clone());
        }
    }
    let vulns = c
        .evidence
        .iter()
        .flat_map(|e| e.vulns.iter())
        .filter(|v| valid_vuln(v))
        .take(64)
        .cloned()
        .collect();
    let sessions = c.evidence.iter().map(|e| e.session_id.clone()).collect();
    Ok(Accepted {
        canon,
        confidence: c.confidence,
        first_seen: c.first_seen,
        last_seen: c.last_seen,
        expires,
        source_class: c.source_class,
        max_stage,
        honey_credential: honey,
        tags,
        vulns,
        sessions,
        warnings,
    })
}

/// Validates and canonicalises an allow-list matcher; returns the canonical value. A network
/// and a name are read by [`rsh_alert::console::values`], as the workers read them.
pub fn canonical_allow_value(
    kind: AllowKind,
    value: &str,
    algorithm: Option<HashAlgorithm>,
    method: Option<&str>,
    policy: &GuardPolicy,
) -> Result<String, String> {
    let ik = match kind {
        AllowKind::Hash => IndicatorKind::FileHash,
        AllowKind::Fingerprint => IndicatorKind::ClientFingerprint,
        // Networks and names are read by the functions the workers read them with.
        AllowKind::Network | AllowKind::Domain => {
            if algorithm.is_some() {
                return Err("`algorithm` applies to file hashes only".into());
            }
            if method.is_some() {
                return Err("`method` applies to client fingerprints only".into());
            }
            return match kind {
                AllowKind::Network => values::network(value)
                    .map(|n| n.to_string())
                    .map_err(|e| e.to_string()),
                // A top-level name is taken: it only makes the guard stricter.
                _ => values::name(value)
                    .ok_or_else(|| "not a domain name (ASCII or punycode)".into()),
            };
        }
    };
    canonicalize(ik, value, algorithm, method, policy).map(|c| c.value())
}

/// Whether an allow-list category describes the organisation itself or a partner.
pub fn is_own_category(c: AllowCategory) -> bool {
    matches!(c, AllowCategory::OwnOrganisation | AllowCategory::Partner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::sharing::opsec::OpsecSnapshot;

    fn policy() -> GuardPolicy {
        GuardPolicy::default()
    }

    #[test]
    fn canonical_values() {
        let p = policy();
        let c = canonicalize(
            IndicatorKind::Url,
            "HTTPS://Evil.Example-Host.NET:443/a?b=1#x",
            None,
            None,
            &p,
        )
        .unwrap();
        assert_eq!(c.value(), "https://evil.example-host.net/a?b=1");
        assert!(canonicalize(IndicatorKind::Url, "http://u:p@host.net/", None, None, &p).is_err());
        assert!(canonicalize(IndicatorKind::Url, "javascript:alert(1)", None, None, &p).is_err());
        assert!(canonicalize(IndicatorKind::Url, "http://a b/", None, None, &p).is_err());
        let c = canonicalize(
            IndicatorKind::Url,
            "http://[2001:db8::1]:8080",
            None,
            None,
            &p,
        )
        .unwrap();
        assert_eq!(c.value(), "http://[2001:db8::1]:8080/");
        let c = canonicalize(IndicatorKind::Address, "::ffff:8.8.8.8", None, None, &p).unwrap();
        assert_eq!(c.key(), "address:8.8.8.8");
        assert!(canonicalize(IndicatorKind::Domain, "com", None, None, &p).is_err());
        assert!(canonicalize(IndicatorKind::Domain, "a..b", None, None, &p).is_err());
        assert!(canonicalize(IndicatorKind::Domain, "1.2.3.4", None, None, &p).is_err());
        assert!(canonicalize(IndicatorKind::Domain, "bücher.de", None, None, &p).is_err());
        let h = canonicalize(
            IndicatorKind::FileHash,
            &"AB".repeat(32),
            Some(HashAlgorithm::Sha256),
            None,
            &p,
        )
        .unwrap();
        assert_eq!(h.key(), format!("file_hash:sha256:{}", "ab".repeat(32)));
        assert!(
            canonicalize(
                IndicatorKind::FileHash,
                "ab",
                Some(HashAlgorithm::Md5),
                None,
                &p
            )
            .is_err()
        );
        assert!(
            canonicalize(
                IndicatorKind::Address,
                "1.2.3.4",
                Some(HashAlgorithm::Md5),
                None,
                &p
            )
            .is_err()
        );
    }

    #[test]
    fn stored_digests_and_fingerprints_are_compared_in_one_form() {
        let p = policy();
        let stored = |v: serde_json::Value| -> AllowEntry {
            let mut entry = serde_json::json!({
                "id": crate::ids::AllowEntryId::generate(&rsh_base::TestEnv::new(1_767_225_600, 1)), "category": "operator", "note": "",
                "created_by": "ann", "created_at": "2026-01-01T00:00:00Z"
            });
            for (k, v) in v.as_object().expect("object") {
                entry[k] = v.clone();
            }
            serde_json::from_value(entry).expect("entry")
        };
        let md5 = "e7d705a3286e19ea42f587b344ee6865";
        let allow = [
            stored(serde_json::json!({"kind": "hash", "algorithm": "md5",
                                      "value": md5.to_uppercase()})),
            stored(serde_json::json!({"kind": "fingerprint", "method": "JA3",
                                      "value": md5.to_uppercase()})),
        ];
        let hash = canonicalize(
            IndicatorKind::FileHash,
            md5,
            Some(HashAlgorithm::Md5),
            None,
            &p,
        )
        .expect("digest");
        let ja3 = |v: &str| {
            canonicalize(IndicatorKind::ClientFingerprint, v, None, Some("ja3"), &p)
                .expect("fingerprint")
        };
        assert_eq!(ja3(&md5.to_uppercase()).value(), md5);
        assert_eq!(
            allow_match(&hash, &allow).map(|e| e.kind),
            Some(AllowKind::Hash)
        );
        assert_eq!(
            allow_match(&ja3(md5), &allow).map(|e| e.kind),
            Some(AllowKind::Fingerprint)
        );
        assert!(allow_unreadable(&hash, &allow).is_none());
        // A stored digest that is not one: what it was meant to allow is not known.
        let broken = [stored(
            serde_json::json!({"kind": "hash", "algorithm": "md5",
                                                "value": "e7d705"}),
        )];
        assert!(allow_match(&hash, &broken).is_none());
        assert!(allow_unreadable(&hash, &broken).is_some());
        assert!(allow_unreadable(&ja3(md5), &broken).is_none());
    }

    #[test]
    fn protection_wins() {
        let opsec = OpsecFilter::new(&OpsecSnapshot {
            networks: vec!["198.51.100.10".parse().unwrap()],
            strings: vec!["vpn.brand.example.net".into()],
            internal_suffixes: vec!["corp.acme.net".into()],
        });
        let p = policy();
        let prot = |k, v: &str| {
            let c = canonicalize(k, v, None, None, &p).unwrap();
            protection(&c, &opsec)
        };
        for (k, v) in [
            (IndicatorKind::Address, "10.0.0.1"),
            (IndicatorKind::Address, "127.0.0.1"),
            (IndicatorKind::Address, "169.254.1.1"),
            (IndicatorKind::Address, "::1"),
            (IndicatorKind::Address, "fe80::1"),
            (IndicatorKind::Address, "fd00::1"),
            (IndicatorKind::Address, "0.0.0.0"),
            (IndicatorKind::Address, "255.255.255.255"),
            (IndicatorKind::Address, "198.51.100.10"),
            (IndicatorKind::Network, "8.0.0.0/4"),
            (IndicatorKind::Domain, "localhost.localdomain"),
            (IndicatorKind::Domain, "app.corp.acme.net"),
            (IndicatorKind::Domain, "acme.net"),
            (IndicatorKind::Domain, "brand.example.net"),
            (IndicatorKind::Url, "http://192.168.1.1/x"),
            (IndicatorKind::Url, "http://intranet.corp/x"),
        ] {
            assert!(prot(k, v).is_some(), "{k} {v} must be protected");
        }
        assert!(prot(IndicatorKind::Address, "8.8.8.8").is_none());
        assert!(prot(IndicatorKind::Domain, "evil-host.net").is_none());
        let e = canonicalize(
            IndicatorKind::FileHash,
            &empty_digest(HashAlgorithm::Sha256),
            Some(HashAlgorithm::Sha256),
            None,
            &p,
        )
        .unwrap();
        assert!(protection(&e, &opsec).is_some());
    }
}
