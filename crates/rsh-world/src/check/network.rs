//! Address-plan rules.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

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
        }
    }
}
