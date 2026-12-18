//! Named address and ASN lists, and the engine that answers "which lists is this address on".
//!
//! Each [`NetList`] has a name, a source, a freshness timestamp and a [`ListClass`]. A
//! [`ListEngine`] is an immutable snapshot built from many lists; replace it wholesale when a
//! list is refreshed.

use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::prefix::{PrefixTable, PrefixTableError};

/// What membership of a list says about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListClass {
    /// Hosting and cloud provider ranges.
    Hosting,
    /// Residential access networks.
    Residential,
    /// Mobile carrier networks.
    Mobile,
    /// Commercial VPN egress.
    Vpn,
    /// Open or commercial proxies.
    Proxy,
    /// Tor exit relays.
    Tor,
    /// Content-delivery networks.
    Cdn,
    /// Large shared egress points: carrier-grade NAT, corporate gateways.
    SharedEgress,
    /// Known research scanners (published ranges).
    ResearchScanner,
    /// The organisation's own addresses.
    OwnNetwork,
    /// Declared source addresses of the organisation's own scanners and testers.
    OwnTooling,
    /// Internal networks (internal decoys see these).
    Internal,
    /// Allow-list: never published for blocking.
    Allow,
    /// Informational list with no built-in meaning.
    Other,
}

impl ListClass {
    /// Classes that exclude an address from blocking feeds (plan 06 §9 guard rails).
    pub fn is_block_exempt(self) -> bool {
        matches!(
            self,
            Self::Allow
                | Self::ResearchScanner
                | Self::Cdn
                | Self::SharedEgress
                | Self::OwnNetwork
                | Self::OwnTooling
                | Self::Internal
        )
    }

    /// Stable lower-case name, as used in serialised output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hosting => "hosting",
            Self::Residential => "residential",
            Self::Mobile => "mobile",
            Self::Vpn => "vpn",
            Self::Proxy => "proxy",
            Self::Tor => "tor",
            Self::Cdn => "cdn",
            Self::SharedEgress => "shared_egress",
            Self::ResearchScanner => "research_scanner",
            Self::OwnNetwork => "own_network",
            Self::OwnTooling => "own_tooling",
            Self::Internal => "internal",
            Self::Allow => "allow",
            Self::Other => "other",
        }
    }
}

/// Description of a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMeta {
    /// Unique name, for example `tor-exits` or `allow-partners`.
    pub name: String,
    /// Where the content came from: a URL, a file, a team.
    pub source: String,
    pub class: ListClass,
    /// When the content was last refreshed from its source.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    /// Operator or provider the list describes, for example a cloud or scanner name.
    #[serde(default)]
    pub label: Option<String>,
    /// Why entries are on the list. Shown to analysts; required in practice for allow-lists.
    #[serde(default)]
    pub reason: Option<String>,
}

/// A list's content: prefixes and autonomous-system numbers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetList {
    pub meta: ListMeta,
    #[serde(default)]
    pub prefixes: Vec<IpNet>,
    #[serde(default)]
    pub asns: Vec<u32>,
}

/// How an address matched a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum ListMatch {
    /// The most specific prefix of the list that contains the address.
    Prefix { prefix: IpNet },
    /// The address's autonomous system is on the list.
    Asn { asn: u32 },
}

/// Membership of an address in one list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListHit {
    pub list: String,
    pub class: ListClass,
    pub source: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    pub matched: ListMatch,
}

/// Errors raised while building a [`ListEngine`] or reading lists.
#[derive(Debug, thiserror::Error)]
pub enum ListError {
    #[error("too many lists ({0}); at most 65535")]
    TooManyLists(usize),
    #[error("duplicate list name {0:?}")]
    DuplicateName(String),
    #[error(transparent)]
    Table(#[from] PrefixTableError),
    #[error("cannot read list {name:?}: {reason}")]
    Read { name: String, reason: String },
    #[error("list {name:?} is larger than the limit of {limit} bytes")]
    TooLarge { name: String, limit: u64 },
}

type ListId = u16;

/// Immutable snapshot of many lists with fast address and ASN membership queries.
#[derive(Debug, Clone, Default)]
pub struct ListEngine {
    lists: Vec<ListMeta>,
    table: PrefixTable<u32>,
    /// Interned sets of list ids; `table` values index into it.
    sets: Vec<Box<[ListId]>>,
    asns: HashMap<u32, Box<[ListId]>>,
}

impl ListEngine {
    /// An engine with no list.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds an engine. List names must be unique.
    pub fn build(lists: Vec<NetList>) -> Result<Self, ListError> {
        if lists.len() > usize::from(ListId::MAX) {
            return Err(ListError::TooManyLists(lists.len()));
        }
        let mut names = std::collections::HashSet::new();
        for l in &lists {
            if !names.insert(l.meta.name.as_str()) {
                return Err(ListError::DuplicateName(l.meta.name.clone()));
            }
        }

        // (canonical prefix, list id), sorted and deduplicated, then grouped per prefix.
        let mut pairs: Vec<(IpNet, ListId)> = Vec::new();
        let mut asn_map: HashMap<u32, Vec<ListId>> = HashMap::new();
        let mut metas = Vec::with_capacity(lists.len());
        for (i, list) in lists.into_iter().enumerate() {
            let id = ListId::try_from(i).map_err(|_| ListError::TooManyLists(i))?;
            pairs.extend(
                list.prefixes
                    .into_iter()
                    .map(|p| (crate::prefix::canonical_net(p), id)),
            );
            for asn in list.asns {
                let ids = asn_map.entry(asn).or_default();
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            metas.push(list.meta);
        }
        pairs.sort_unstable();
        pairs.dedup();

        let mut set_ids: HashMap<Vec<ListId>, u32> = HashMap::new();
        let mut sets: Vec<Box<[ListId]>> = Vec::new();
        let mut entries: Vec<(IpNet, u32)> = Vec::new();
        let mut i = 0;
        while i < pairs.len() {
            let net = pairs[i].0;
            let mut group = Vec::new();
            while i < pairs.len() && pairs[i].0 == net {
                group.push(pairs[i].1);
                i += 1;
            }
            let next = u32::try_from(sets.len()).unwrap_or(u32::MAX);
            let id = *set_ids.entry(group.clone()).or_insert_with(|| {
                sets.push(group.into_boxed_slice());
                next
            });
            entries.push((net, id));
        }
        drop(pairs);
        let table = PrefixTable::build(entries, |_, _| {})?;
        let asns = asn_map
            .into_iter()
            .map(|(k, v)| (k, v.into_boxed_slice()))
            .collect();
        Ok(Self {
            lists: metas,
            table,
            sets,
            asns,
        })
    }

    /// The lists in this snapshot.
    pub fn lists(&self) -> &[ListMeta] {
        &self.lists
    }

    /// Number of distinct prefixes across all lists.
    pub fn prefix_count(&self) -> usize {
        self.table.len()
    }

    /// Every list containing `ip` (by prefix) or `asn`, each reported once with its most
    /// specific matching prefix (prefix matches take precedence over ASN matches).
    pub fn lookup(&self, ip: IpAddr, asn: Option<u32>) -> Vec<ListHit> {
        let mut seen: Vec<ListId> = Vec::new();
        let mut hits = Vec::new();
        for m in self.table.matches_iter(ip) {
            let Some(set) = self.sets.get(*m.value as usize) else {
                continue;
            };
            for &id in set.iter() {
                if !seen.contains(&id) {
                    seen.push(id);
                    if let Some(hit) = self.hit(id, ListMatch::Prefix { prefix: m.prefix }) {
                        hits.push(hit);
                    }
                }
            }
        }
        if let Some(asn) = asn
            && let Some(ids) = self.asns.get(&asn)
        {
            for &id in ids.iter() {
                if !seen.contains(&id) {
                    seen.push(id);
                    if let Some(hit) = self.hit(id, ListMatch::Asn { asn }) {
                        hits.push(hit);
                    }
                }
            }
        }
        hits
    }

    /// The first list of one of `classes` that contains `ip` or `asn`.
    pub fn first_of_classes(
        &self,
        ip: IpAddr,
        asn: Option<u32>,
        classes: &[ListClass],
    ) -> Option<ListHit> {
        self.lookup(ip, asn)
            .into_iter()
            .find(|h| classes.contains(&h.class))
    }

    /// The ASN entries of the lists in `classes`, with their list, sorted by ASN then list.
    pub fn asn_entries(&self, classes: &[ListClass]) -> Vec<(u32, ListMeta)> {
        let mut out: Vec<(u32, ListMeta)> = Vec::new();
        for (asn, ids) in &self.asns {
            for &id in ids.iter() {
                if let Some(meta) = self.lists.get(usize::from(id))
                    && classes.contains(&meta.class)
                {
                    out.push((*asn, meta.clone()));
                }
            }
        }
        out.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));
        out
    }

    /// The lists of this snapshot with their content (canonical, deduplicated prefixes in
    /// address order; ASNs sorted), in snapshot order: what [`ListEngine::build`] needs to
    /// rebuild it with one list replaced.
    pub fn to_lists(&self) -> Vec<NetList> {
        let mut out: Vec<NetList> = self
            .lists
            .iter()
            .map(|meta| NetList {
                meta: meta.clone(),
                prefixes: Vec::new(),
                asns: Vec::new(),
            })
            .collect();
        for m in self.table.iter() {
            let Some(set) = self.sets.get(*m.value as usize) else {
                continue;
            };
            for &id in set.iter() {
                if let Some(l) = out.get_mut(usize::from(id)) {
                    l.prefixes.push(m.prefix);
                }
            }
        }
        for (asn, ids) in &self.asns {
            for &id in ids.iter() {
                if let Some(l) = out.get_mut(usize::from(id)) {
                    l.asns.push(*asn);
                }
            }
        }
        for l in &mut out {
            l.asns.sort_unstable();
            l.asns.dedup();
        }
        out
    }

    /// Stored prefixes of lists in `classes` that overlap `net`, with the relation.
    pub(crate) fn overlapping(
        &self,
        net: IpNet,
        classes: &[ListClass],
        limit: usize,
    ) -> Vec<(IpNet, ListMeta)> {
        let mut out = Vec::new();
        let covering = self.table.covering(net);
        let within = self.table.within(net, limit);
        for m in covering.iter().chain(within.iter()) {
            let Some(set) = self.sets.get(*m.value as usize) else {
                continue;
            };
            for &id in set.iter() {
                if let Some(meta) = self.lists.get(usize::from(id))
                    && classes.contains(&meta.class)
                    && !out
                        .iter()
                        .any(|(p, l): &(IpNet, ListMeta)| *p == m.prefix && l.name == meta.name)
                {
                    out.push((m.prefix, meta.clone()));
                }
            }
            if out.len() >= limit {
                break;
            }
        }
        out.truncate(limit);
        out
    }

    fn hit(&self, id: ListId, matched: ListMatch) -> Option<ListHit> {
        let meta = self.lists.get(usize::from(id))?;
        Some(ListHit {
            list: meta.name.clone(),
            class: meta.class,
            source: meta.source.clone(),
            updated_at: meta.updated_at,
            label: meta.label.clone(),
            reason: meta.reason.clone(),
            matched,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn meta(name: &str, class: ListClass) -> ListMeta {
        ListMeta {
            name: name.into(),
            source: format!("test:{name}"),
            class,
            updated_at: None,
            label: None,
            reason: None,
        }
    }

    fn list(name: &str, class: ListClass, prefixes: &[&str], asns: &[u32]) -> NetList {
        NetList {
            meta: meta(name, class),
            prefixes: prefixes
                .iter()
                .map(|p| p.parse().expect("prefix"))
                .collect(),
            asns: asns.to_vec(),
        }
    }

    #[test]
    fn lookup_reports_each_list_once_with_most_specific_prefix() {
        let engine = ListEngine::build(vec![
            list(
                "cloud",
                ListClass::Hosting,
                &["198.51.100.0/24", "198.51.0.0/16"],
                &[64500],
            ),
            list("tor", ListClass::Tor, &["198.51.100.7/32"], &[]),
            list("allow", ListClass::Allow, &["198.51.0.0/16"], &[64501]),
        ])
        .expect("build");
        let hits = engine.lookup("198.51.100.7".parse().expect("ip"), Some(64500));
        let names: Vec<&str> = hits.iter().map(|h| h.list.as_str()).collect();
        assert_eq!(names, vec!["tor", "cloud", "allow"]);
        assert_eq!(
            hits[1].matched,
            ListMatch::Prefix {
                prefix: "198.51.100.0/24".parse().expect("p")
            }
        );
        let by_asn = engine.lookup("192.0.2.1".parse().expect("ip"), Some(64501));
        assert_eq!(by_asn.len(), 1);
        assert_eq!(by_asn[0].matched, ListMatch::Asn { asn: 64501 });
        assert!(
            engine
                .lookup("192.0.2.1".parse().expect("ip"), None)
                .is_empty()
        );
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let err = ListEngine::build(vec![
            list("a", ListClass::Tor, &[], &[]),
            list("a", ListClass::Cdn, &[], &[]),
        ])
        .expect_err("duplicate");
        assert!(matches!(err, ListError::DuplicateName(_)));
    }

    #[test]
    fn serde_round_trip() {
        let l = list("x", ListClass::SharedEgress, &["2001:db8::/32"], &[1]);
        let json = serde_json::to_string(&l).expect("ser");
        let back: NetList = serde_json::from_str(&json).expect("de");
        assert_eq!(back, l);
        assert!(json.contains("\"shared_egress\""));
    }
}
