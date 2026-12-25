//! DNS zones of the organisation, derived from its hosts and published names. Nothing here is
//! random: the same world gives the same zones, and a refresh only appends records (and zones
//! for address ranges that come into use).
//!
//! The internal view holds the directory domain, the organisation's own side of its public
//! domain (split horizon: servers of the DMZ and published names at their private addresses)
//! and the reverse zones of the inside addresses. The public view holds the published names at
//! their public addresses; its reverse zones belong to whoever leases those addresses.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{
    DnsData, DnsRecord, DnsView, DnsZone, DnsZoneId, Host, HostAddress, HostId, HostRole,
    SubDomain, SubnetId, World, Zone, next_number,
};
use crate::packs::{DnsDomain, DnsNaming};

use super::hosts_of_role;

/// The name of a zone itself.
pub(crate) const APEX: &str = "@";

/// Reverse zone (per /24) and record name of an IPv4 address.
pub(crate) fn in_addr(ip: Ipv4Addr) -> (String, String) {
    let [a, b, c, d] = ip.octets();
    (format!("{c}.{b}.{a}.in-addr.arpa"), d.to_string())
}

/// Reverse zone (per /64) and record name of an IPv6 address.
pub(crate) fn ip6_arpa(ip: Ipv6Addr) -> (String, String) {
    // Least significant nibble first: the first sixteen name the interface, the rest the zone.
    let nibbles: Vec<String> = ip
        .octets()
        .iter()
        .rev()
        .flat_map(|o| [o & 0x0f, o >> 4])
        .map(|n| format!("{n:x}"))
        .collect();
    let (name, zone) = nibbles.split_at(nibbles.len() / 2);
    (format!("{}.ip6.arpa", zone.join(".")), name.join("."))
}

/// Zones being assembled, in the order they were first needed.
#[derive(Default)]
struct Builder {
    zones: Vec<Pending>,
    index: BTreeMap<(DnsView, String), usize>,
}

struct Pending {
    view: DnsView,
    name: String,
    host: Option<HostId>,
    records: Vec<DnsRecord>,
    present: BTreeSet<DnsRecord>,
    /// Names holding anything, and names holding an alias: an alias stands alone.
    names: BTreeSet<String>,
    aliases: BTreeSet<String>,
}

impl Pending {
    fn new(view: DnsView, name: String, host: Option<HostId>) -> Self {
        Self {
            view,
            name,
            host,
            records: Vec::new(),
            present: BTreeSet::new(),
            names: BTreeSet::new(),
            aliases: BTreeSet::new(),
        }
    }

    fn add(&mut self, name: &str, data: DnsData) {
        let record = DnsRecord {
            name: name.to_owned(),
            data,
        };
        let alias = matches!(record.data, DnsData::Cname(_));
        if self.present.contains(&record)
            || self.aliases.contains(name)
            || (alias && (name == APEX || self.names.contains(name)))
        {
            return;
        }
        self.names.insert(record.name.clone());
        if alias {
            self.aliases.insert(record.name.clone());
        }
        self.present.insert(record.clone());
        self.records.push(record);
    }
}

impl Builder {
    fn zone(&mut self, view: DnsView, name: &str, host: Option<&HostId>) -> Option<&mut Pending> {
        let next = self.zones.len();
        let i = *self
            .index
            .entry((view, name.to_owned()))
            .or_insert_with(|| next);
        if i == next {
            self.zones
                .push(Pending::new(view, name.to_owned(), host.cloned()));
        }
        self.zones.get_mut(i)
    }

    fn add(&mut self, view: DnsView, zone: &str, host: Option<&HostId>, name: &str, data: DnsData) {
        if let Some(z) = self.zone(view, zone, host) {
            z.add(name, data);
        }
    }
}

/// Addresses of a host that are inside the organisation (not in a public subnet).
fn inside<'a>(
    public: &'a BTreeSet<&SubnetId>,
    h: &'a Host,
) -> impl Iterator<Item = &'a HostAddress> + 'a {
    h.addresses.iter().filter(|a| !public.contains(&a.subnet))
}

/// The label of a published name under the public domain.
fn label_in<'a>(name: &'a str, domain: &str) -> Option<&'a str> {
    name.strip_suffix(domain)?.strip_suffix('.')
}

/// The zones of the world as they should be now.
fn desired(w: &World, naming: &DnsNaming) -> Builder {
    let public_subnets: BTreeSet<&SubnetId> = w
        .address_plan
        .subnets
        .iter()
        .filter(|s| s.zone == Zone::Public)
        .map(|s| &s.id)
        .collect();
    let by_id: BTreeMap<&HostId, &Host> = w.hosts.iter().map(|h| (&h.id, h)).collect();
    let first_of = |role: HostRole| hosts_of_role(w, role).first().and_then(|&i| w.hosts.get(i));
    let internal = w.domains.internal.as_str();
    let public = w.domains.public.as_str();
    let server = first_of(HostRole::DomainController).map(|h| &h.id);
    let mut b = Builder::default();
    // The two inside forward zones exist even when a world has nothing to put in one.
    b.zone(DnsView::Internal, internal, server);
    b.zone(DnsView::Internal, public, server);

    // Hosts: forward and reverse.
    for h in &w.hosts {
        let label = h.hostname.to_ascii_lowercase();
        let zone = h.dns_domain.as_str();
        for a in inside(&public_subnets, h) {
            b.add(DnsView::Internal, zone, server, &label, DnsData::A(a.ip));
            let (rz, name) = in_addr(a.ip);
            let target = DnsData::Ptr(h.fqdn.clone());
            b.add(DnsView::Internal, &rz, server, &name, target);
            if let Some(ip6) = a.ip6 {
                b.add(DnsView::Internal, zone, server, &label, DnsData::Aaaa(ip6));
                let (rz, name) = ip6_arpa(ip6);
                let target = DnsData::Ptr(h.fqdn.clone());
                b.add(DnsView::Internal, &rz, server, &name, target);
            }
        }
    }

    // The domain name itself.
    for role in &naming.apex_roles {
        for i in hosts_of_role(w, *role) {
            let Some(h) = w.hosts.get(i) else { continue };
            for a in inside(&public_subnets, h) {
                b.add(DnsView::Internal, internal, server, APEX, DnsData::A(a.ip));
                if let Some(ip6) = a.ip6 {
                    b.add(
                        DnsView::Internal,
                        internal,
                        server,
                        APEX,
                        DnsData::Aaaa(ip6),
                    );
                }
            }
        }
    }

    // Published names, seen from outside and from inside.
    let published: Vec<(&SubDomain, &Host)> = w
        .domains
        .subdomains
        .iter()
        .filter_map(|s| {
            s.host
                .as_ref()
                .and_then(|id| by_id.get(id))
                .map(|h| (s, *h))
        })
        .collect();
    let outside = |b: &mut Builder, name: &str, h: &Host| {
        if let Some(ip) = h.public_ip {
            b.add(DnsView::Public, public, None, name, DnsData::A(ip));
            if let Some(ip6) = h.public_ip6 {
                b.add(DnsView::Public, public, None, name, DnsData::Aaaa(ip6));
            }
        }
    };
    let within = |b: &mut Builder, name: &str, h: &Host| {
        if let Some(a) = inside(&public_subnets, h).next() {
            b.add(DnsView::Internal, public, server, name, DnsData::A(a.ip));
            if let Some(ip6) = a.ip6 {
                b.add(DnsView::Internal, public, server, name, DnsData::Aaaa(ip6));
            }
        }
    };
    let apex = naming
        .public_apex
        .iter()
        .find_map(|p| published.iter().find(|(s, _)| &s.purpose == p));
    if let Some((_, h)) = apex {
        outside(&mut b, APEX, h);
        within(&mut b, APEX, h);
    }
    for (s, h) in &published {
        let Some(label) = label_in(&s.name, public) else {
            continue;
        };
        outside(&mut b, label, h);
        within(&mut b, label, h);
    }

    // Mail: inside, straight to the server; outside, to its published name.
    if let Some(mail) = first_of(HostRole::MailServer) {
        let data = DnsData::Mx {
            preference: naming.mx_preference,
            exchange: mail.fqdn.clone(),
        };
        b.add(DnsView::Internal, &w.domains.mail, server, APEX, data);
        if let Some((s, _)) = published
            .iter()
            .find(|(_, h)| h.id == mail.id && h.public_ip.is_some())
        {
            let data = DnsData::Mx {
                preference: naming.mx_preference,
                exchange: s.name.clone(),
            };
            b.add(DnsView::Public, &w.domains.mail, None, APEX, data);
        }
    }

    // Service location records.
    for s in &naming.services {
        let Some(h) = first_of(s.role) else { continue };
        if inside(&public_subnets, h).next().is_none() {
            continue;
        }
        let domain = match s.domain {
            DnsDomain::Internal => internal,
            DnsDomain::Mail => w.domains.mail.as_str(),
        };
        let data = DnsData::Srv {
            priority: 0,
            weight: 100,
            port: s.port,
            target: h.fqdn.clone(),
        };
        b.add(DnsView::Internal, domain, server, &s.name, data);
    }

    // Text records of the mail domain, inside and out.
    if first_of(HostRole::MailServer).is_some() {
        for t in &naming.texts {
            let value = t.value.replace("{domain}", &w.domains.mail);
            b.add(
                DnsView::Internal,
                &w.domains.mail,
                server,
                &t.name,
                DnsData::Txt(value.clone()),
            );
            b.add(
                DnsView::Public,
                &w.domains.mail,
                None,
                &t.name,
                DnsData::Txt(value),
            );
        }
    }

    // Service names.
    for (role, names) in &naming.aliases {
        let Some(h) = first_of(*role) else { continue };
        for name in names {
            let data = DnsData::Cname(h.fqdn.clone());
            b.add(DnsView::Internal, internal, server, name, data);
        }
    }

    // Each inside zone names its server.
    if naming.name_servers
        && let Some(dc) = first_of(HostRole::DomainController)
        && inside(&public_subnets, dc).next().is_some()
    {
        for z in b.zones.iter_mut().filter(|z| z.view == DnsView::Internal) {
            z.add(APEX, DnsData::Ns(dc.fqdn.clone()));
        }
    }
    b
}

/// The zones of the world, keeping those it already has: records are appended to them in the
/// order they appear, and nothing is removed or renumbered.
pub(crate) fn zones(w: &World, naming: &DnsNaming) -> Vec<DnsZone> {
    let mut zones = w.content.dns_zones.clone();
    let mut index: BTreeMap<(DnsView, String), usize> = zones
        .iter()
        .enumerate()
        .map(|(i, z)| ((z.view, z.name.clone()), i))
        .collect();
    let mut next = next_number(zones.iter().map(|z| z.id.number()));
    for wanted in desired(w, naming).zones {
        match index.get(&(wanted.view, wanted.name.clone())) {
            Some(&i) => {
                let Some(z) = zones.get_mut(i) else { continue };
                let mut merged = Pending::new(z.view, z.name.clone(), z.host.clone());
                for r in std::mem::take(&mut z.records) {
                    merged.add(&r.name, r.data);
                }
                for r in wanted.records {
                    merged.add(&r.name, r.data);
                }
                z.records = merged.records;
            }
            None => {
                index.insert((wanted.view, wanted.name.clone()), zones.len());
                zones.push(DnsZone {
                    id: DnsZoneId::new(next),
                    name: wanted.name,
                    view: wanted.view,
                    host: wanted.host,
                    records: wanted.records,
                });
                next = next.saturating_add(1);
            }
        }
    }
    zones
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(
            in_addr(Ipv4Addr::new(10, 20, 30, 40)),
            ("30.20.10.in-addr.arpa".into(), "40".into())
        );
        let (zone, name) = ip6_arpa("2001:db8:0:1::2a".parse().unwrap_or(Ipv6Addr::LOCALHOST));
        assert_eq!(zone, "1.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
        assert_eq!(name, "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0");
    }
}
