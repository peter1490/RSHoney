//! Feed policy: the guard rails a feed is compiled under.
//!
//! The rules follow docs/06 §9 exactly. On a blocking feed an address is published only when its
//! evidence shows an exploit stage reached or a honey credential used, never for a single probe;
//! entries expire; research scanners, content-delivery networks, shared egress points and anything
//! on the allow-list are excluded; every published entry links to the sessions that justify it.
//! Protected ranges and allow-lists always win over evidence.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::indicator::{ExploitStage, HashAlgorithm, IndicatorKind, SourceClass, ValueLimits};
use crate::net::Cidr;

/// What the feed is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedPurpose {
    /// Consumed by firewalls and proxies to block traffic. The strictest rules apply.
    Blocking,
    /// Consumed by EDR and CTI platforms as indicators (detection, enrichment, hunting).
    IndicatorSet,
}

/// Category of an allow-list entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowCategory {
    /// A known research scanner.
    ResearchScanner,
    /// A content-delivery network.
    ContentDelivery,
    /// A large shared egress point (cloud NAT, mobile carrier, corporate proxy).
    SharedEgress,
    /// Anything else the operator declared.
    Operator,
}

/// What an allow-list entry matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AllowMatcher {
    /// Any address inside, and any network or URL host overlapping it.
    Network {
        /// The network (a bare address is a host network).
        value: Cidr,
    },
    /// The domain and its subdomains, URLs on them, and any parent domain of it (blocking a
    /// parent would block the allow-listed name).
    Domain {
        /// The domain.
        value: String,
    },
    /// One file digest.
    Hash {
        /// Algorithm.
        algorithm: HashAlgorithm,
        /// Hexadecimal digest (any case).
        value: String,
    },
    /// One client fingerprint (for example a common library's default TLS hello).
    Fingerprint {
        /// Method (`ja3`, `ja4`…).
        method: String,
        /// Value.
        value: String,
    },
}

/// One allow-list entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    /// Why it is allowed.
    pub category: AllowCategory,
    /// What it matches.
    pub matcher: AllowMatcher,
    /// Free-text note for the audit trail.
    #[serde(default)]
    pub note: String,
}

/// Aggregation of addresses into networks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregationPolicy {
    /// IPv4 prefix length of the aggregate (for example 24).
    pub ipv4_prefix: u8,
    /// IPv6 prefix length of the aggregate (for example 64).
    pub ipv6_prefix: u8,
    /// Accepted addresses needed inside one aggregate before it replaces them.
    pub min_addresses: usize,
}

fn default_min_stage() -> ExploitStage {
    ExploitStage::Trigger
}
fn default_true() -> bool {
    true
}
fn default_prefix_v4() -> u8 {
    24
}
fn default_prefix_v6() -> u8 {
    48
}
fn default_schemes() -> BTreeSet<String> {
    ["http", "https"].iter().map(|s| (*s).to_owned()).collect()
}
fn default_min_labels() -> u8 {
    2
}

/// The rules a feed is compiled under. Deserialisable from operator configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedPolicy {
    /// Stable identifier (`[a-z0-9_-]`, 1–64).
    pub feed_id: String,
    /// Human-readable name.
    pub name: String,
    /// Blocking feed or indicator set.
    pub purpose: FeedPurpose,
    /// Indicator kinds this feed carries.
    pub kinds: BTreeSet<IndicatorKind>,
    /// Lowest confidence published.
    #[serde(default)]
    pub min_confidence: u8,
    /// On a blocking feed, the lowest exploit stage that qualifies an address or a network.
    /// Must be at least `trigger`: a `check` is a probe.
    #[serde(default = "default_min_stage")]
    pub min_blocking_stage: ExploitStage,
    /// On a blocking feed, whether use of a honey credential qualifies an address on its own.
    #[serde(default = "default_true")]
    pub honey_credential_qualifies: bool,
    /// Longest lifetime of a published entry, in seconds from compilation. Longer candidate
    /// expiries are shortened to this.
    pub max_ttl_secs: u64,
    /// Source classes excluded in addition to the always-excluded ones (own tooling everywhere;
    /// research scanners on blocking feeds).
    #[serde(default)]
    pub excluded_source_classes: BTreeSet<SourceClass>,
    /// Allow-list entries.
    #[serde(default)]
    pub allow_list: Vec<AllowEntry>,
    /// Operator-declared protected ranges: own egress, partners, decoy sensors.
    #[serde(default)]
    pub own_ranges: Vec<Cidr>,
    /// Operator-declared protected domains (and their subdomains).
    #[serde(default)]
    pub own_domains: Vec<String>,
    /// Most entries in the feed.
    #[serde(default)]
    pub max_entries: Option<usize>,
    /// Most entries per kind.
    #[serde(default)]
    pub max_entries_per_kind: BTreeMap<IndicatorKind, usize>,
    /// Broadest IPv4 network accepted (a network with a shorter prefix is rejected).
    #[serde(default = "default_prefix_v4")]
    pub min_prefix_v4: u8,
    /// Broadest IPv6 network accepted.
    #[serde(default = "default_prefix_v6")]
    pub min_prefix_v6: u8,
    /// Aggregation of addresses into networks; off when absent.
    #[serde(default)]
    pub aggregation: Option<AggregationPolicy>,
    /// URL schemes accepted.
    #[serde(default = "default_schemes")]
    pub url_schemes: BTreeSet<String>,
    /// Fewest labels in a published domain (2 refuses bare top-level domains).
    #[serde(default = "default_min_labels")]
    pub min_domain_labels: u8,
    /// Public-suffix list supplied by the operator: a domain that is itself a public suffix
    /// (a registry-level name) is refused (`public_suffix`). Off when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_suffix: Option<crate::psl::PublicSuffixPolicy>,
    /// Size limits.
    #[serde(default)]
    pub limits: ValueLimits,
}

/// A policy that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// `feed_id` is empty, too long or has characters outside `[a-z0-9_-]`.
    #[error("feed_id must match [a-z0-9_-]{{1,64}}")]
    FeedId,
    /// No indicator kind.
    #[error("a feed must carry at least one indicator kind")]
    NoKinds,
    /// `min_blocking_stage` is `check`.
    #[error("min_blocking_stage must be trigger or later: a check is a probe")]
    ProbeStage,
    /// `max_ttl_secs` is zero.
    #[error("max_ttl_secs must be positive")]
    Ttl,
    /// `min_confidence` above 100.
    #[error("min_confidence must be 0-100")]
    Confidence,
    /// A prefix length is out of range.
    #[error("prefix length out of range: {0}")]
    Prefix(&'static str),
    /// Aggregation is configured but the feed cannot carry networks, or its prefixes are
    /// broader than the feed accepts.
    #[error("aggregation: {0}")]
    Aggregation(&'static str),
    /// An allow-list domain or own domain is malformed.
    #[error("invalid domain in policy: {0}")]
    Domain(String),
    /// A URL scheme is not lower-case ASCII.
    #[error("invalid URL scheme in policy")]
    Scheme,
    /// The public-suffix list could not be loaded.
    #[error(transparent)]
    PublicSuffix(#[from] crate::psl::PublicSuffixError),
}

impl FeedPolicy {
    /// A blocking feed for addresses and networks with conservative defaults.
    pub fn blocking(feed_id: &str, name: &str, max_ttl_secs: u64) -> Self {
        Self {
            feed_id: feed_id.to_owned(),
            name: name.to_owned(),
            purpose: FeedPurpose::Blocking,
            kinds: [IndicatorKind::Address, IndicatorKind::Network]
                .into_iter()
                .collect(),
            min_confidence: 0,
            min_blocking_stage: ExploitStage::Trigger,
            honey_credential_qualifies: true,
            max_ttl_secs,
            excluded_source_classes: BTreeSet::new(),
            allow_list: Vec::new(),
            own_ranges: Vec::new(),
            own_domains: Vec::new(),
            max_entries: None,
            max_entries_per_kind: BTreeMap::new(),
            min_prefix_v4: default_prefix_v4(),
            min_prefix_v6: default_prefix_v6(),
            aggregation: None,
            url_schemes: default_schemes(),
            min_domain_labels: default_min_labels(),
            public_suffix: None,
            limits: ValueLimits::default(),
        }
    }

    /// Checks the policy itself.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.feed_id.is_empty()
            || self.feed_id.len() > 64
            || !self
                .feed_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(PolicyError::FeedId);
        }
        if self.kinds.is_empty() {
            return Err(PolicyError::NoKinds);
        }
        if self.min_blocking_stage < ExploitStage::Trigger {
            return Err(PolicyError::ProbeStage);
        }
        if self.max_ttl_secs == 0 {
            return Err(PolicyError::Ttl);
        }
        if self.min_confidence > 100 {
            return Err(PolicyError::Confidence);
        }
        if self.min_prefix_v4 > 32 {
            return Err(PolicyError::Prefix("min_prefix_v4"));
        }
        if self.min_prefix_v6 > 128 {
            return Err(PolicyError::Prefix("min_prefix_v6"));
        }
        if let Some(agg) = &self.aggregation {
            if !self.kinds.contains(&IndicatorKind::Network) {
                return Err(PolicyError::Aggregation("feed does not carry networks"));
            }
            if agg.ipv4_prefix > 31 || agg.ipv6_prefix > 127 {
                return Err(PolicyError::Aggregation("prefix too long to aggregate"));
            }
            if agg.ipv4_prefix < self.min_prefix_v4 || agg.ipv6_prefix < self.min_prefix_v6 {
                return Err(PolicyError::Aggregation(
                    "aggregate broader than the broadest accepted network",
                ));
            }
            if agg.min_addresses < 2 {
                return Err(PolicyError::Aggregation("min_addresses must be at least 2"));
            }
        }
        for s in &self.url_schemes {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_lowercase() || b == b'+') {
                return Err(PolicyError::Scheme);
            }
        }
        for d in self
            .own_domains
            .iter()
            .chain(self.allow_list.iter().filter_map(|e| match &e.matcher {
                AllowMatcher::Domain { value } => Some(value),
                _ => None,
            }))
        {
            crate::indicator::canonical_domain(d, 1)
                .map_err(|_| PolicyError::Domain(crate::escape::visible(d, 80)))?;
        }
        Ok(())
    }

    /// Whether `class` is excluded from this feed. Own tooling is always excluded; research
    /// scanners are always excluded from blocking feeds.
    pub fn excludes_class(&self, class: SourceClass) -> bool {
        class == SourceClass::OwnTooling
            || (self.purpose == FeedPurpose::Blocking && class == SourceClass::ResearchScanner)
            || self.excluded_source_classes.contains(&class)
    }
}
