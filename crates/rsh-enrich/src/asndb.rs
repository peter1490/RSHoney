//! An ASN database: the prefixes each autonomous system originates, used to expand the ASN
//! entries of lists ([`crate::listfmt::overlaps_with_asns`]).
//!
//! Sources, all supplied by the operator:
//!
//! * a MaxMind-format ASN database already configured for enrichment
//!   ([`AsnPrefixes::from_mmdb`]: every network of the file is walked once, blocking);
//! * a prefix-to-AS text table ([`AsnPrefixes::parse_table`]): one mapping per line, either
//!   `address<TAB>length<TAB>asn` (the RouteViews `pfx2as` layout, where the AS field may hold
//!   several origins joined by `_` or an AS set joined by `,`) or `prefix asn` separated by
//!   whitespace or a comma (`192.0.2.0/24 64500`, `192.0.2.0/24,AS64500`);
//! * pairs from anywhere else ([`AsnPrefixes::from_pairs`]).
//!
//! Size is bounded by `max_prefixes`; lines that do not parse are counted, not fatal.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;

use crate::mmdb::{MmdbDatabase, MmdbError};
use crate::prefix::{PrefixTable, canonical_net};

/// Prefixes per autonomous system.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsnPrefixes {
    by_asn: BTreeMap<u32, Vec<IpNet>>,
    prefixes: usize,
    /// Input lines or records that could not be read.
    pub invalid: usize,
    /// True when `max_prefixes` stopped the load.
    pub truncated: bool,
}

/// Default bound on the prefixes loaded.
pub const DEFAULT_MAX_PREFIXES: usize = 5_000_000;

fn parse_asn_field(f: &str) -> Vec<u32> {
    f.split(['_', ','])
        .filter_map(|a| {
            let a = a.trim();
            let a = a
                .strip_prefix("AS")
                .or_else(|| a.strip_prefix("as"))
                .unwrap_or(a);
            (!a.is_empty() && a.len() <= 10 && a.bytes().all(|b| b.is_ascii_digit()))
                .then(|| a.parse::<u32>().ok())
                .flatten()
        })
        .collect()
}

impl AsnPrefixes {
    /// An empty database.
    pub fn new() -> Self {
        Self::default()
    }

    /// From (prefix, ASN) pairs, at most `max_prefixes` of them.
    pub fn from_pairs<I>(pairs: I, max_prefixes: usize) -> Self
    where
        I: IntoIterator<Item = (IpNet, u32)>,
    {
        let mut db = Self::new();
        for (net, asn) in pairs {
            if !db.push(net, asn, max_prefixes) {
                break;
            }
        }
        db.finish();
        db
    }

    fn push(&mut self, net: IpNet, asn: u32, max: usize) -> bool {
        if self.prefixes >= max {
            self.truncated = true;
            return false;
        }
        self.by_asn
            .entry(asn)
            .or_default()
            .push(canonical_net(net).trunc());
        self.prefixes = self.prefixes.saturating_add(1);
        true
    }

    fn finish(&mut self) {
        let mut total = 0usize;
        for v in self.by_asn.values_mut() {
            v.sort_unstable();
            v.dedup();
            total = total.saturating_add(v.len());
        }
        self.prefixes = total;
    }

    /// Parses a prefix-to-AS table (see the module documentation).
    pub fn parse_table(text: &str, max_prefixes: usize, max_line_len: usize) -> Self {
        let mut db = Self::new();
        'lines: for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.len() > max_line_len {
                db.invalid = db.invalid.saturating_add(1);
                continue;
            }
            let fields: Vec<&str> = if line.contains('\t') {
                line.split('\t').map(str::trim).collect()
            } else {
                line.split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|f| !f.is_empty())
                    .collect()
            };
            let (net, asn_field): (Option<IpNet>, Option<&str>) = match fields.as_slice() {
                [addr, len, asn, ..] if !addr.contains('/') => {
                    let net = addr
                        .parse::<std::net::IpAddr>()
                        .ok()
                        .zip(len.parse::<u8>().ok())
                        .and_then(|(a, l)| IpNet::new(a, l).ok());
                    (net, Some(*asn))
                }
                [prefix, asn, ..] => (prefix.parse::<IpNet>().ok(), Some(*asn)),
                _ => (None, None),
            };
            let asns = asn_field.map(parse_asn_field).unwrap_or_default();
            let Some(net) = net else {
                db.invalid = db.invalid.saturating_add(1);
                continue;
            };
            if asns.is_empty() {
                db.invalid = db.invalid.saturating_add(1);
                continue;
            }
            for asn in asns {
                if !db.push(net, asn, max_prefixes) {
                    break 'lines;
                }
            }
        }
        db.finish();
        db
    }

    /// Walks every network of an ASN database (its configured `asn.number` field). Only the
    /// ASNs in `wanted` are kept when it is given. Blocking, proportional to the file.
    pub fn from_mmdb(
        db: &MmdbDatabase,
        wanted: Option<&BTreeSet<u32>>,
        max_prefixes: usize,
    ) -> Result<Self, MmdbError> {
        let mut out = Self::new();
        let mut invalid = 0usize;
        let truncated = db.for_each_asn_network(
            |net, asn| {
                if wanted.is_some_and(|w| !w.contains(&asn)) {
                    return true;
                }
                out.push(net, asn, max_prefixes)
            },
            &mut invalid,
        )?;
        out.invalid = invalid;
        out.truncated = out.truncated || truncated;
        out.finish();
        Ok(out)
    }

    /// Prefixes of `asn`.
    pub fn prefixes(&self, asn: u32) -> &[IpNet] {
        self.by_asn.get(&asn).map_or(&[], Vec::as_slice)
    }

    /// Autonomous systems known.
    pub fn asn_count(&self) -> usize {
        self.by_asn.len()
    }

    /// Prefixes held.
    pub fn prefix_count(&self) -> usize {
        self.prefixes
    }

    /// The ASNs of `asns` that the database does not know.
    pub fn missing<I: IntoIterator<Item = u32>>(&self, asns: I) -> Vec<u32> {
        let mut v: Vec<u32> = asns
            .into_iter()
            .filter(|a| !self.by_asn.contains_key(a))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// A prefix table of the prefixes of `asns` (each prefix with the ASNs originating it).
    pub fn table_for<I: IntoIterator<Item = u32>>(&self, asns: I) -> PrefixTable<Vec<u32>> {
        let wanted: BTreeSet<u32> = asns.into_iter().collect();
        let entries = wanted
            .iter()
            .flat_map(|asn| self.prefixes(*asn).iter().map(move |p| (*p, vec![*asn])));
        PrefixTable::build(entries, |a: &mut Vec<u32>, b: Vec<u32>| {
            for x in b {
                if !a.contains(&x) {
                    a.push(x);
                }
            }
        })
        .unwrap_or_default()
    }
}
