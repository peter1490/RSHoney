//! [`SourceContext`]: everything known about a source address, with provenance.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::lists::{ListClass, ListHit};
use crate::provider::{ProviderFacts, SkipReason};

/// Kind of source that supplied a fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// A local MaxMind-format database.
    Database,
    /// A named address or ASN list.
    List,
    /// A reverse-DNS lookup.
    ReverseDns,
    /// A pattern rule over a reverse-DNS name.
    NameRule,
    /// A reputation or intelligence provider.
    Provider,
    /// Built-in knowledge (special-purpose address ranges).
    Builtin,
    /// A reverse-DNS name supplied by the caller.
    Hint,
}

/// Which source supplied a fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    pub kind: SourceKind,
    /// Database, list, rule or provider name.
    pub name: String,
}

/// Where a fact came from and how old it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: SourceRef,
    /// Freshness of the underlying data: database build time, list refresh time, lookup time.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub as_of: Option<OffsetDateTime>,
    /// Seconds between `as_of` and [`SourceContext::enriched_at`].
    #[serde(default)]
    pub age_secs: Option<u64>,
}

impl Provenance {
    pub(crate) fn new(
        kind: SourceKind,
        name: impl Into<String>,
        as_of: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Self {
        Self {
            source: SourceRef {
                kind,
                name: name.into(),
            },
            as_of,
            age_secs: as_of.and_then(|t| crate::timeutil::age_secs(now, t)),
        }
    }
}

/// Geography.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Geo {
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub region_iso: Option<String>,
    pub region_name: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// Radius around the coordinates within which the address is likely located.
    pub accuracy_radius_km: Option<u32>,
}

impl Geo {
    /// True when no field is set.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The network an address belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkOwner {
    pub asn: Option<u32>,
    pub organisation: Option<String>,
    /// The database network containing the address.
    pub prefix: Option<IpNet>,
}

impl NetworkOwner {
    /// True when no field is set.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Network class flags. Each set flag has at least one [`ClassEvidence`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkClasses {
    pub hosting: bool,
    pub residential: bool,
    pub mobile: bool,
    pub vpn: bool,
    pub proxy: bool,
    pub tor: bool,
    pub cdn: bool,
    pub shared_egress: bool,
    pub research_scanner: bool,
    pub own_network: bool,
    pub own_tooling: bool,
    pub internal: bool,
}

impl NetworkClasses {
    fn flag_mut(&mut self, class: ListClass) -> Option<&mut bool> {
        Some(match class {
            ListClass::Hosting => &mut self.hosting,
            ListClass::Residential => &mut self.residential,
            ListClass::Mobile => &mut self.mobile,
            ListClass::Vpn => &mut self.vpn,
            ListClass::Proxy => &mut self.proxy,
            ListClass::Tor => &mut self.tor,
            ListClass::Cdn => &mut self.cdn,
            ListClass::SharedEgress => &mut self.shared_egress,
            ListClass::ResearchScanner => &mut self.research_scanner,
            ListClass::OwnNetwork => &mut self.own_network,
            ListClass::OwnTooling => &mut self.own_tooling,
            ListClass::Internal => &mut self.internal,
            ListClass::Allow | ListClass::Other => return None,
        })
    }

    /// Sets the flag for `class`; returns false for classes without a flag.
    pub fn set(&mut self, class: ListClass) -> bool {
        match self.flag_mut(class) {
            Some(f) => {
                *f = true;
                true
            }
            None => false,
        }
    }

    /// Whether the flag for `class` is set.
    pub fn has(&self, class: ListClass) -> bool {
        let mut copy = *self;
        copy.flag_mut(class).is_some_and(|f| *f)
    }
}

/// Why a class flag is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassEvidence {
    pub class: ListClass,
    pub provenance: Provenance,
    /// Human-readable detail: matched prefix, rule, provider tag.
    pub detail: String,
}

/// Outcome of a reverse-DNS lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdnsStatus {
    /// At least one valid name was returned.
    Resolved,
    /// The address has no reverse name.
    NoName,
    /// The resolver failed.
    Failed,
    /// The lookup did not finish in time.
    TimedOut,
    /// No lookup was made (fast path, disabled, or no resolver); only a hint may be present.
    NotLookedUp,
}

/// Reverse DNS of the address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseDns {
    /// The chosen name: the first forward-confirmed one, else the first valid one.
    pub name: Option<String>,
    /// The name resolves back to the address. Unconfirmed names are attacker-controlled.
    pub forward_confirmed: bool,
    /// Other valid names returned.
    #[serde(default)]
    pub other_names: Vec<String>,
    /// Returned names that are not valid host names, escaped and shortened.
    #[serde(default)]
    pub rejected_names: Vec<String>,
    pub status: RdnsStatus,
    /// True when the name was supplied by the caller rather than looked up.
    #[serde(default)]
    pub from_hint: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub resolved_at: Option<OffsetDateTime>,
}

/// Facts from one provider, with provenance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderFactRecord {
    pub provider: String,
    pub facts: ProviderFacts,
    pub provenance: Provenance,
    pub from_cache: bool,
}

/// What happened with one provider for this address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProviderState {
    /// The provider knows the address; see [`SourceContext::provider_facts`].
    Found {
        from_cache: bool,
        #[serde(with = "time::serde::rfc3339")]
        fetched_at: OffsetDateTime,
    },
    /// The provider does not know the address.
    NotFound {
        from_cache: bool,
        #[serde(with = "time::serde::rfc3339")]
        fetched_at: OffsetDateTime,
    },
    /// No request was made.
    Skipped { reason: SkipReason },
    /// The request failed.
    Failed { error: String },
    /// A lookup is running and did not finish before the deadline; a later enrichment will
    /// find its result in the cache.
    Pending,
    /// Fast path: nothing cached and no lookup made.
    NotFetched,
}

/// Status of one provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub provider: String,
    #[serde(flatten)]
    pub state: ProviderState,
}

/// How much work went into a [`SourceContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Depth {
    /// Local databases, lists and caches only.
    Fast,
    /// Plus reverse DNS and providers, within a deadline.
    Full,
}

/// Everything known about a source address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceContext {
    pub ip: IpAddr,
    #[serde(with = "time::serde::rfc3339")]
    pub enriched_at: OffsetDateTime,
    pub depth: Depth,
    pub geo: Option<Geo>,
    pub network: Option<NetworkOwner>,
    pub classes: NetworkClasses,
    #[serde(default)]
    pub class_evidence: Vec<ClassEvidence>,
    pub reverse_dns: Option<ReverseDns>,
    #[serde(default)]
    pub provider_facts: Vec<ProviderFactRecord>,
    #[serde(default)]
    pub provider_status: Vec<ProviderStatus>,
    /// Every list the address is on.
    #[serde(default)]
    pub list_hits: Vec<ListHit>,
    /// Allow-lists the address is on, with the reason. Blocking feeds exclude these.
    #[serde(default)]
    pub allow_list: Vec<ListHit>,
    /// Source of each populated field, keyed by field path (`geo.country_iso`, `network.asn`,
    /// `reverse_dns.name`, `classes.tor`…).
    #[serde(default)]
    pub provenance: BTreeMap<String, Provenance>,
}

impl SourceContext {
    /// An empty context.
    pub fn new(ip: IpAddr, enriched_at: OffsetDateTime, depth: Depth) -> Self {
        Self {
            ip,
            enriched_at,
            depth,
            geo: None,
            network: None,
            classes: NetworkClasses::default(),
            class_evidence: Vec::new(),
            reverse_dns: None,
            provider_facts: Vec::new(),
            provider_status: Vec::new(),
            list_hits: Vec::new(),
            allow_list: Vec::new(),
            provenance: BTreeMap::new(),
        }
    }

    /// True when the address is on an allow-list.
    pub fn is_allow_listed(&self) -> bool {
        !self.allow_list.is_empty()
    }

    /// True when the address must not be published in a blocking feed: allow-listed, a
    /// research scanner, a CDN, a shared egress point, our own network or tooling, internal.
    pub fn is_block_exempt(&self) -> bool {
        self.is_allow_listed()
            || self
                .class_evidence
                .iter()
                .any(|e| e.class.is_block_exempt())
    }

    /// Sets a class flag with its evidence. The first evidence of a class also becomes the
    /// class's provenance entry.
    pub(crate) fn add_class(&mut self, class: ListClass, provenance: Provenance, detail: String) {
        if class == ListClass::Other || class == ListClass::Allow {
            return;
        }
        self.classes.set(class);
        if self.class_evidence.iter().any(|e| {
            e.class == class && e.provenance.source == provenance.source && e.detail == detail
        }) {
            return;
        }
        self.provenance
            .entry(format!("classes.{}", class.as_str()))
            .or_insert_with(|| provenance.clone());
        self.class_evidence.push(ClassEvidence {
            class,
            provenance,
            detail,
        });
    }

    pub(crate) fn set_provenance(&mut self, field: &str, provenance: &Provenance) {
        self.provenance.insert(field.to_owned(), provenance.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_and_exemption() {
        let now = crate::timeutil::from_unix(1_000);
        let mut ctx = SourceContext::new("192.0.2.1".parse().expect("ip"), now, Depth::Fast);
        assert!(!ctx.is_block_exempt());
        let prov = Provenance::new(
            SourceKind::List,
            "tor",
            Some(crate::timeutil::from_unix(400)),
            now,
        );
        assert_eq!(prov.age_secs, Some(600));
        ctx.add_class(ListClass::Tor, prov.clone(), "192.0.2.1/32".into());
        ctx.add_class(ListClass::Tor, prov.clone(), "192.0.2.1/32".into());
        assert!(ctx.classes.tor && ctx.classes.has(ListClass::Tor));
        assert_eq!(ctx.class_evidence.len(), 1);
        assert!(ctx.provenance.contains_key("classes.tor"));
        assert!(!ctx.is_block_exempt());
        ctx.add_class(ListClass::Cdn, prov, "x".into());
        assert!(ctx.is_block_exempt());
        let json = serde_json::to_value(&ctx).expect("json");
        assert_eq!(json["classes"]["tor"], serde_json::Value::Bool(true));
        let back: SourceContext = serde_json::from_value(json).expect("back");
        assert_eq!(back, ctx);
    }
}
