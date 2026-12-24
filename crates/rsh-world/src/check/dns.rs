//! DNS rules: zones agree with the hosts and with themselves. A world without zones has
//! nothing to check.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::{Rule, Sink, path};
use crate::generate::dns::{APEX, in_addr, ip6_arpa};
use crate::model::{DnsData, DnsView, World, Zone};

type Names<'a> = BTreeMap<(DnsView, String), Vec<&'a DnsData>>;

fn full_name(zone: &str, name: &str) -> String {
    if name == APEX {
        zone.to_owned()
    } else {
        format!("{name}.{zone}")
    }
}

fn addresses_of(names: &Names<'_>, view: DnsView, name: &str) -> Vec<IpAddr> {
    names
        .get(&(view, name.to_owned()))
        .into_iter()
        .flatten()
        .filter_map(|d| match d {
            DnsData::A(ip) => Some(IpAddr::V4(*ip)),
            DnsData::Aaaa(ip) => Some(IpAddr::V6(*ip)),
            _ => None,
        })
        .collect()
}

pub(super) fn check(w: &World, sink: &mut Sink) {
    let zones = &w.content.dns_zones;
    if zones.is_empty() {
        return;
    }
    let inside: BTreeSet<IpAddr> = w
        .hosts
        .iter()
        .flat_map(|h| &h.addresses)
        .flat_map(|a| std::iter::once(IpAddr::V4(a.ip)).chain(a.ip6.map(IpAddr::V6)))
        .collect();
    let outside: BTreeSet<IpAddr> = w
        .hosts
        .iter()
        .flat_map(|h| {
            h.public_ip
                .map(IpAddr::V4)
                .into_iter()
                .chain(h.public_ip6.map(IpAddr::V6))
        })
        .collect();

    let mut names: Names<'_> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for z in zones {
        let at = path("dns_zones", &z.id, "name");
        if !seen.insert((z.view, z.name.as_str())) {
            sink.error(Rule::Dns, at.clone(), format!("{} is there twice", z.name));
        }
        let reverse = z.view == DnsView::Internal
            && (z.name.ends_with(".in-addr.arpa") || z.name.ends_with(".ip6.arpa"));
        let ours = z.name == w.domains.public
            || z.name == w.domains.mail
            || (z.view == DnsView::Internal && z.name == w.domains.internal);
        if !reverse && !ours {
            sink.error(
                Rule::Dns,
                at,
                format!("{} is not a domain of the organisation", z.name),
            );
        }
        for r in &z.records {
            names
                .entry((z.view, full_name(&z.name, &r.name)))
                .or_default()
                .push(&r.data);
        }
    }

    for z in zones {
        let at = path("dns_zones", &z.id, "records");
        for r in &z.records {
            let full = full_name(&z.name, &r.name);
            match &r.data {
                DnsData::A(_) | DnsData::Aaaa(_) => {
                    let ip = match r.data {
                        DnsData::A(ip) => IpAddr::V4(ip),
                        DnsData::Aaaa(ip) => IpAddr::V6(ip),
                        _ => continue,
                    };
                    let known = match z.view {
                        DnsView::Internal => &inside,
                        DnsView::Public => &outside,
                    };
                    if !known.contains(&ip) {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} is at {ip}, which no host has on that side"),
                        );
                    }
                }
                DnsData::Cname(target) => {
                    if names.get(&(z.view, full.clone())).map_or(0, Vec::len) > 1 {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} is an alias and something else"),
                        );
                    }
                    if addresses_of(&names, z.view, target).is_empty() {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} points at {target}, which has no address"),
                        );
                    }
                }
                DnsData::Mx { exchange, .. } => {
                    if addresses_of(&names, z.view, exchange).is_empty() {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("mail for {full} goes to {exchange}, which has no address"),
                        );
                    }
                }
                DnsData::Ns(target) | DnsData::Srv { target, .. } => {
                    if addresses_of(&names, z.view, target).is_empty() {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} points at {target}, which has no address"),
                        );
                    }
                }
                DnsData::Txt(value) => {
                    if value.len() > 255 || value.chars().any(char::is_control) {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} has a text no record can carry"),
                        );
                    }
                }
                DnsData::Ptr(target) => {
                    let back = addresses_of(&names, z.view, target).iter().any(|ip| {
                        let (zone, name) = match ip {
                            IpAddr::V4(ip) => in_addr(*ip),
                            IpAddr::V6(ip) => ip6_arpa(*ip),
                        };
                        zone == z.name && name == r.name
                    });
                    if !back {
                        sink.error(
                            Rule::Dns,
                            at.clone(),
                            format!("{full} names {target}, which is not at that address"),
                        );
                    }
                }
            }
        }
    }

    // Every host that has an address inside resolves inside.
    let public: BTreeSet<_> = w
        .address_plan
        .subnets
        .iter()
        .filter(|s| s.zone == Zone::Public)
        .map(|s| &s.id)
        .collect();
    for h in &w.hosts {
        if h.addresses.iter().all(|a| public.contains(&a.subnet)) {
            continue;
        }
        if addresses_of(&names, DnsView::Internal, &h.fqdn).is_empty() {
            sink.error(
                Rule::Dns,
                path("hosts", &h.id, "fqdn"),
                format!("{} has no address in the internal zones", h.fqdn),
            );
        }
    }
}
