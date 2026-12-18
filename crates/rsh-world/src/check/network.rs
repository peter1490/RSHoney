//! Address-plan rules.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{CheckOptions, Rule, Sink, path};
use crate::model::{HostRole, World, Zone};
use crate::net::{AddressClass, Ipv4Net, classify};

fn class_of(net: &Ipv4Net) -> (AddressClass, AddressClass) {
    (classify(net.network()), classify(net.broadcast()))
}

pub(super) fn check(w: &World, options: &CheckOptions, sink: &mut Sink) {
    let plan = &w.address_plan;
    let (a, b) = class_of(&plan.private_supernet);
    let rfc1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .any(|r| r.contains_net(&plan.private_supernet));
    if a != AddressClass::Private || b != AddressClass::Private || !rfc1918 {
        sink.error(
            Rule::PrivateSupernet,
            "address_plan.private_supernet",
            format!(
                "{} is not inside the RFC 1918 ranges",
                plan.private_supernet
            ),
        );
    }
    for (i, r) in plan.public_ranges.iter().enumerate() {
        let at = format!("address_plan.public_ranges[{i}]");
        match class_of(r) {
            (AddressClass::Documentation, AddressClass::Documentation) => sink.warn(
                Rule::DocumentationRange,
                at.clone(),
                format!("{r} is a documentation range: supply the decoys' real public range"),
            ),
            (AddressClass::Public, AddressClass::Public) => {}
            _ => sink.error(
                Rule::ReservedRange,
                at.clone(),
                format!("{r} is not public address space"),
            ),
        }
        for d in &options.deny.address_ranges {
            if d.overlaps(r) {
                sink.error(
                    Rule::DenyListed,
                    at.clone(),
                    format!("{r} overlaps the deny-listed {d}"),
                );
            }
        }
    }
    for (i, s) in plan.subnets.iter().enumerate() {
        let at = |f: &str| path("address_plan.subnets", &s.id, f);
        if s.zone == Zone::Public {
            if !plan
                .public_ranges
                .iter()
                .any(|r| r.contains_net(&s.network))
            {
                sink.error(
                    Rule::AddressOutsidePlan,
                    at("network"),
                    format!("{} is in no public range", s.network),
                );
            }
        } else if !plan.private_supernet.contains_net(&s.network) {
            sink.error(
                Rule::AddressOutsidePlan,
                at("network"),
                format!(
                    "{} is outside the private supernet {}",
                    s.network, plan.private_supernet
                ),
            );
        }
        if !s.network.contains(s.gateway)
            || s.gateway == s.network.network()
            || s.gateway == s.network.broadcast()
        {
            sink.error(
                Rule::AddressOutsidePlan,
                at("gateway"),
                format!("{} is not a usable address of {}", s.gateway, s.network),
            );
        }
        for t in plan.subnets.iter().skip(i + 1) {
            if s.network.overlaps(&t.network) {
                sink.error(
                    Rule::AddressOverlap,
                    at("network"),
                    format!("{} overlaps {} ({})", s.network, t.network, t.id),
                );
            }
        }
        for d in &options.deny.address_ranges {
            if d.overlaps(&s.network) && s.zone == Zone::Public {
                sink.error(
                    Rule::DenyListed,
                    at("network"),
                    format!("{} overlaps the deny-listed {d}", s.network),
                );
            }
        }
    }
    let subnets: BTreeMap<&str, &crate::model::Subnet> =
        plan.subnets.iter().map(|s| (s.id.as_str(), s)).collect();
    let gateways: BTreeMap<Ipv4Addr, &str> = plan
        .subnets
        .iter()
        .map(|s| (s.gateway, s.id.as_str()))
        .collect();
    let mut used: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for h in &w.hosts {
        for (k, a) in h.addresses.iter().enumerate() {
            let at = path("hosts", &h.id, &format!("addresses[{k}]"));
            if let Some(s) = subnets.get(a.subnet.as_str())
                && (!s.network.contains(a.ip)
                    || a.ip == s.network.network()
                    || a.ip == s.network.broadcast())
            {
                sink.error(
                    Rule::AddressOutsidePlan,
                    at.clone(),
                    format!("{} is not a host address of {}", a.ip, s.network),
                );
            }
            if gateways.contains_key(&a.ip)
                && !matches!(h.role, HostRole::Firewall | HostRole::Router)
            {
                sink.error(
                    Rule::GatewayAssigned,
                    at.clone(),
                    format!("{} is a subnet gateway", a.ip),
                );
            }
            if let Some(first) = used.insert(a.ip, at.clone()) {
                sink.error(
                    Rule::DuplicateAddress,
                    at,
                    format!("{} is also used by {first}", a.ip),
                );
            }
        }
        if let Some(p) = h.public_ip {
            let at = path("hosts", &h.id, "public_ip");
            if !plan.public_ranges.iter().any(|r| r.contains(p)) {
                sink.error(
                    Rule::AddressOutsidePlan,
                    at.clone(),
                    format!("{p} is in no public range"),
                );
            }
            if let Some(first) = used.insert(p, at.clone()) {
                sink.error(
                    Rule::DuplicateAddress,
                    at,
                    format!("{p} is also used by {first}"),
                );
            }
        }
    }
    for d in &w.content.device_configs {
        for i in &d.interfaces {
            if let Some(s) = subnets.get(i.subnet.as_str())
                && (!s.network.contains(i.ip) || s.network.prefix() != i.prefix_len)
            {
                sink.error(
                    Rule::AddressOutsidePlan,
                    path("device_configs", &d.id, &format!("interfaces[{}]", i.name)),
                    format!("{}/{} disagrees with {}", i.ip, i.prefix_len, s.network),
                );
            }
            if let (Some(ip6), Some(s)) = (i.ip6, subnets.get(i.subnet.as_str()))
                && s.network6.is_some_and(|n| !n.contains(ip6))
            {
                sink.error(
                    Rule::AddressOutsidePlan,
                    path("device_configs", &d.id, &format!("interfaces[{}]", i.name)),
                    format!("{ip6} is outside the subnet's IPv6 prefix"),
                );
            }
        }
    }
    check_ipv6(w, sink);
}

/// Dual-stack rules: unique-local private prefix, subnet prefixes inside the plan's prefixes
/// and disjoint, interface addresses inside their subnet's prefix and unique.
fn check_ipv6(w: &World, sink: &mut Sink) {
    let plan = &w.address_plan;
    if let Some(p) = plan.prefix6
        && !p.is_unique_local()
    {
        sink.error(
            Rule::PrivateSupernet,
            "address_plan.prefix6",
            format!("{p} is not unique-local (fc00::/7)"),
        );
    }
    if let Some(p) = plan.public_prefix6 {
        if p.is_documentation() {
            sink.warn(
                Rule::DocumentationRange,
                "address_plan.public_prefix6",
                format!("{p} is a documentation prefix: supply the decoys' real public prefix"),
            );
        } else if p.is_unique_local() {
            sink.error(
                Rule::ReservedRange,
                "address_plan.public_prefix6",
                format!("{p} is not public address space"),
            );
        }
    }
    let nets: Vec<(&crate::model::Subnet, crate::net::Ipv6Net)> = plan
        .subnets
        .iter()
        .filter_map(|s| s.network6.map(|n| (s, n)))
        .collect();
    for (i, (s, n)) in nets.iter().enumerate() {
        let at = path("address_plan.subnets", &s.id, "network6");
        let parent = if s.zone == Zone::Public {
            plan.public_prefix6
        } else {
            plan.prefix6
        };
        if parent.is_none_or(|p| !p.contains_net(n)) {
            sink.error(
                Rule::AddressOutsidePlan,
                at.clone(),
                format!("{n} is outside the plan's IPv6 prefixes"),
            );
        }
        for (t, m) in nets.iter().skip(i + 1) {
            if n.overlaps(m) {
                sink.error(
                    Rule::AddressOverlap,
                    at.clone(),
                    format!("{n} overlaps {m} ({})", t.id),
                );
            }
        }
    }
    let by_id: BTreeMap<&str, &crate::model::Subnet> =
        plan.subnets.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut used: BTreeMap<Ipv6Addr, String> = BTreeMap::new();
    for h in &w.hosts {
        for (k, a) in h.addresses.iter().enumerate() {
            let Some(ip6) = a.ip6 else {
                continue;
            };
            let at = path("hosts", &h.id, &format!("addresses[{k}].ip6"));
            let inside = by_id
                .get(a.subnet.as_str())
                .and_then(|s| s.network6)
                .is_some_and(|n| n.contains(ip6) && n.network() != ip6);
            if !inside {
                sink.error(
                    Rule::AddressOutsidePlan,
                    at.clone(),
                    format!("{ip6} is not a host address of its subnet's IPv6 prefix"),
                );
            }
            if let Some(first) = used.insert(ip6, at.clone()) {
                sink.error(
                    Rule::DuplicateAddress,
                    at,
                    format!("{ip6} is also used by {first}"),
                );
            }
        }
        if let Some(p) = h.public_ip6 {
            let at = path("hosts", &h.id, "public_ip6");
            if plan.public_prefix6.is_none_or(|n| !n.contains(p)) {
                sink.error(
                    Rule::AddressOutsidePlan,
                    at.clone(),
                    format!("{p} is outside the public IPv6 prefix"),
                );
            }
            if let Some(first) = used.insert(p, at.clone()) {
                sink.error(
                    Rule::DuplicateAddress,
                    at,
                    format!("{p} is also used by {first}"),
                );
            }
        }
    }
}
