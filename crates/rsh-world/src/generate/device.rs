//! Network-device configuration models. Firewalls and VPN gateways: interfaces, zones,
//! address objects, policies derived from the world's flows, VPN users and groups, IPsec
//! tunnels between sites, directory servers, administrators, routes and management services.
//! Routers and switches, on request: interfaces, VLANs, routes and management services.
//! Secrets are honeytoken slots.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::calendar::{DAY, HOUR};
use crate::error::WorldError;
use crate::model::{
    AddressGroup, AddressObject, AddressObject6, AdminLevel, ConfigId, DeviceAdmin, DeviceConfig,
    DeviceInterface, DeviceVlan, DirectoryServer, FlowSource, Host, HostId, HostRole, IpsecTunnel,
    Person, Policy, PolicyAction, Route, Route6, SlotContext, SlotId, SlotLocation, SnmpConfig,
    TokenKind, TokenLedger, VpnGroup, VpnUser, World, Zone, next_number,
};
use crate::net::{Ipv4Net, Ipv6Net};
use crate::packs::ObjectNaming;
use crate::rng::Rng;
use crate::text::{Slots, alnum_lower};

use super::directory::{base_dn, service_dn};
use super::{Ctx, active_at, new_slot, org_slots, person, secs, ts};

/// Flows grouped by (source zone, destination zone, destination object).
type FlowKey = (String, String, String);

fn zone_name(z: Zone) -> &'static str {
    match z {
        Zone::Public => "wan",
        other => other.as_str(),
    }
}

fn site_code_of(w: &World, h: &Host) -> String {
    w.sites
        .iter()
        .find(|s| s.id == h.site)
        .map(|s| s.code.to_ascii_lowercase())
        .unwrap_or_default()
}

fn host32(ip: Ipv4Addr) -> Option<Ipv4Net> {
    Ipv4Net::new(ip, 32)
}

/// The WAN address of a device: an address in a public subnet, or its public IP.
fn wan_ip(w: &World, h: &Host) -> Option<Ipv4Addr> {
    h.addresses
        .iter()
        .find(|a| {
            w.address_plan
                .subnets
                .iter()
                .any(|s| s.id == a.subnet && s.zone == Zone::Public)
        })
        .map(|a| a.ip)
        .or(h.public_ip)
}

fn site_networks(w: &World, site: &crate::model::SiteId) -> Vec<Ipv4Net> {
    w.address_plan
        .subnets
        .iter()
        .filter(|s| &s.site == site && s.zone != Zone::Public)
        .map(|s| s.network)
        .collect()
}

struct SlotMaker<'a> {
    tokens: &'a mut TokenLedger,
    cfg: ConfigId,
    host: HostId,
    at: i64,
}

impl SlotMaker<'_> {
    fn make(&mut self, kind: TokenKind, field: String, context: SlotContext) -> SlotId {
        let mut context = context;
        context.planted_on = Some(self.host.clone());
        new_slot(
            self.tokens,
            kind,
            SlotLocation {
                collection: "device_configs".into(),
                entity: self.cfg.to_string(),
                field,
            },
            context,
            self.at,
        )
        .0
    }
}

/// Where the monitoring servers are: SNMP managers and syslog collectors.
fn monitoring_addresses(w: &World) -> Vec<Ipv4Addr> {
    w.hosts
        .iter()
        .filter(|h| h.role == HostRole::Monitoring)
        .filter_map(|h| h.addresses.first().map(|a| a.ip))
        .collect()
}

/// The address devices give as their contact: the administrators' list, else the head of IT.
fn it_contact(w: &World) -> String {
    w.groups
        .iter()
        .find(|g| g.purpose == "server_admins" || g.purpose == "network_admins")
        .and_then(|g| g.email.clone())
        .or_else(|| {
            w.departments
                .iter()
                .find(|d| d.it)
                .and_then(|d| d.head.as_ref())
                .and_then(|id| person(w, id))
                .map(|p| p.email.clone())
        })
        .unwrap_or_default()
}

/// Management subnets of the headquarters: where administrators connect from.
fn management_networks(w: &World, hq: Option<&crate::model::SiteId>) -> Vec<Ipv4Net> {
    w.address_plan
        .subnets
        .iter()
        .filter(|s| s.zone == Zone::Management && Some(&s.site) == hq)
        .map(|s| s.network)
        .collect()
}

/// Who runs a device: its administrators, or else every network administrator.
fn network_admins<'w>(w: &'w World, h: &Host) -> Vec<&'w Person> {
    let here: Vec<&Person> = w
        .admin_relations
        .iter()
        .filter(|r| r.host == h.id)
        .filter_map(|r| person(w, &r.person))
        .collect();
    if here.is_empty() {
        w.people
            .iter()
            .filter(|p| p.privileges.network_admin)
            .collect()
    } else {
        here
    }
}

/// The product's built-in account, then the people who run the device.
fn administrators(
    h: &Host,
    net_admins: &[&Person],
    trusted: &[Ipv4Net],
    now: i64,
    rng: &mut Rng,
    slots: &mut SlotMaker<'_>,
) -> Vec<DeviceAdmin> {
    let installed = secs(h.installed);
    let mut admins = Vec::new();
    if let Some(local) = &h.local_admin {
        let slot = slots.make(
            TokenKind::PasswordHash,
            format!("admins[{local}].password"),
            SlotContext {
                target_host: Some(h.id.clone()),
                service: Some("admin".into()),
                account: Some(local.clone()),
                purpose: "built-in administrator password hash".into(),
                ..SlotContext::default()
            },
        );
        admins.push(DeviceAdmin {
            name: local.clone(),
            person: None,
            level: AdminLevel::Full,
            trusted_hosts: trusted.to_vec(),
            password_slot: slot,
            created: h.installed,
        });
    }
    for (k, p) in net_admins
        .iter()
        .filter(|p| !p.disabled)
        .take(4)
        .enumerate()
    {
        let name = p.admin_account.clone().unwrap_or_else(|| p.account.clone());
        if admins
            .iter()
            .any(|a: &DeviceAdmin| a.name.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        let created = secs(p.hired).max(installed) + rng.range_i64(1, 30) * DAY;
        if created >= now - HOUR {
            continue;
        }
        let slot = slots.make(
            TokenKind::PasswordHash,
            format!("admins[{name}].password"),
            SlotContext {
                target_host: Some(h.id.clone()),
                service: Some("admin".into()),
                account: Some(name.clone()),
                person: Some(p.id.clone()),
                purpose: "administrator password hash".into(),
                ..SlotContext::default()
            },
        );
        admins.push(DeviceAdmin {
            name,
            person: Some(p.id.clone()),
            level: if k == 0 {
                AdminLevel::Full
            } else if rng.chance(600) {
                AdminLevel::Operator
            } else {
                AdminLevel::ReadOnly
            },
            trusted_hosts: trusted.to_vec(),
            password_slot: slot,
            created: ts(created),
        });
    }
    admins
}

/// SNMP settings, when something is there to poll the device.
fn snmp_config(
    w: &World,
    h: &Host,
    monitoring: &[Ipv4Addr],
    contact: &str,
    slots: &mut SlotMaker<'_>,
) -> Option<SnmpConfig> {
    if monitoring.is_empty() {
        return None;
    }
    let slot = slots.make(
        TokenKind::SnmpCommunity,
        "snmp.community".into(),
        SlotContext {
            target_host: Some(h.id.clone()),
            service: Some("snmp".into()),
            purpose: "SNMP read community".into(),
            ..SlotContext::default()
        },
    );
    Some(SnmpConfig {
        community_slot: slot,
        location: w
            .sites
            .iter()
            .find(|s| s.id == h.site)
            .map(|s| s.city.clone())
            .unwrap_or_default(),
        contact: contact.to_owned(),
        managers: monitoring.to_vec(),
    })
}

/// DNS (and NTP) servers of a device: the domain controllers, those of its site first.
fn name_servers(dcs: &[&Host], h: &Host) -> Vec<Ipv4Addr> {
    let mut dns: Vec<Ipv4Addr> = dcs
        .iter()
        .filter(|d| d.site == h.site)
        .chain(dcs.iter().filter(|d| d.site != h.site))
        .filter_map(|d| d.addresses.first().map(|a| a.ip))
        .take(2)
        .collect();
    dns.dedup();
    dns
}

/// IPv6 address objects, groups and policies of a firewall, mirroring its IPv4 ones.
struct Mirrored {
    addresses: Vec<AddressObject6>,
    groups: Vec<AddressGroup>,
    policies: Vec<Policy>,
}

/// Mirrors the IPv4 rules onto IPv6. The private prefix is unique-local, so nothing leaves
/// from it for the Internet: the policies that stay inside or come in from outside are
/// mirrored, those going out are not. A published server is reached at its public address.
/// Objects without an IPv6 form (VPN pools) drop out, and with them a policy left with
/// nothing to match.
fn mirror_ipv6(
    w: &World,
    addresses: &[AddressObject],
    groups: &[AddressGroup],
    policies: &[Policy],
    names: &ObjectNaming,
) -> Mirrored {
    let mut out = Mirrored {
        addresses: Vec::new(),
        groups: Vec::new(),
        policies: Vec::new(),
    };
    // IPv4 object name to IPv6 object name, inside and as published.
    let mut inside: BTreeMap<&str, String> = BTreeMap::new();
    let mut published: BTreeMap<&str, String> = BTreeMap::new();
    inside.insert("all", "all".to_owned());
    for a in addresses {
        let host = a
            .host
            .as_ref()
            .and_then(|id| w.hosts.iter().find(|h| &h.id == id));
        let (name, network) = match host {
            Some(h) => (
                format!(
                    "{}{}",
                    names.host6_prefix,
                    a.name.trim_start_matches(names.host_prefix.as_str())
                ),
                h.addresses
                    .first()
                    .and_then(|x| x.ip6)
                    .and_then(|ip| Ipv6Net::new(ip, 128)),
            ),
            None => (
                format!(
                    "{}{}",
                    names.network6_prefix,
                    a.name.trim_start_matches(names.network_prefix.as_str())
                ),
                a.subnet
                    .as_ref()
                    .and_then(|id| w.address_plan.subnets.iter().find(|s| &s.id == id))
                    .and_then(|s| s.network6),
            ),
        };
        if let Some(network) = network {
            inside.insert(&a.name, name.clone());
            out.addresses.push(AddressObject6 {
                name,
                network,
                host: a.host.clone(),
                subnet: a.subnet.clone(),
                comment: a.comment.clone(),
            });
        }
        let public = host
            .and_then(|h| h.public_ip6)
            .and_then(|ip| Ipv6Net::new(ip, 128));
        let from_outside = policies
            .iter()
            .any(|p| p.src_zone == "wan" && p.dst.contains(&a.name));
        if let Some(network) = public
            && from_outside
        {
            let name = format!(
                "{}{}{}",
                names.host6_prefix,
                a.name.trim_start_matches(names.host_prefix.as_str()),
                names.published6_suffix
            );
            published.insert(&a.name, name.clone());
            out.addresses.push(AddressObject6 {
                name,
                network,
                host: a.host.clone(),
                subnet: None,
                comment: a.comment.clone(),
            });
        }
    }
    for g in groups {
        let members: Vec<String> = g
            .members
            .iter()
            .filter_map(|m| inside.get(m.as_str()).cloned())
            .collect();
        if members.is_empty() {
            continue;
        }
        let name = format!("grp6-{}", g.name.trim_start_matches("grp-"));
        inside.insert(&g.name, name.clone());
        out.groups.push(AddressGroup { name, members });
    }
    let mut number = policies.iter().map(|p| p.number).max().unwrap_or(0);
    for p in policies.iter().filter(|p| p.dst_zone != "wan") {
        let src: Vec<String> = p
            .src
            .iter()
            .filter_map(|n| inside.get(n.as_str()).cloned())
            .collect();
        let dst: Vec<String> = p
            .dst
            .iter()
            .filter_map(|n| {
                let public = (p.src_zone == "wan")
                    .then(|| published.get(n.as_str()))
                    .flatten();
                public.or_else(|| inside.get(n.as_str())).cloned()
            })
            .collect();
        if src.is_empty() || dst.is_empty() {
            continue;
        }
        number = number.saturating_add(1);
        out.policies.push(Policy {
            number,
            src,
            dst,
            ..p.clone()
        });
    }
    out
}

/// The IPv6 form of the static routes: the default route and those to subnets with an IPv6
/// network, through the IPv6 address of the same gateway (the host that has the IPv4 one, else
/// the first address of the gateway's /64). A route with no IPv6 form is left out.
fn mirror_routes(w: &World, routes: &[Route]) -> Vec<Route6> {
    let gateway6 = |gateway: Ipv4Addr| -> Option<Ipv6Addr> {
        let peer = w.hosts.iter().find_map(|h| {
            h.addresses
                .iter()
                .find(|a| a.ip == gateway)
                .and_then(|a| a.ip6)
                .or_else(|| {
                    (h.public_ip == Some(gateway))
                        .then_some(h.public_ip6)
                        .flatten()
                })
        });
        peer.or_else(|| {
            let net6 = w
                .address_plan
                .subnets
                .iter()
                .find(|s| s.gateway == gateway)?
                .network6?;
            Some(Ipv6Addr::from(u128::from(net6.network()).saturating_add(1)))
        })
    };
    routes
        .iter()
        .filter_map(|r| {
            let destination = if r.destination.prefix() == 0 {
                Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0)?
            } else {
                w.address_plan
                    .subnets
                    .iter()
                    .find(|s| s.network == r.destination)?
                    .network6?
            };
            Some(Route6 {
                destination,
                gateway: gateway6(r.gateway)?,
                interface: r.interface.clone(),
                distance: r.distance,
                comment: r.comment.clone(),
            })
        })
        .collect()
}

/// Configurations for the routers and switches, appended to those of the firewalls.
pub(super) fn network_configs(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut tokens = w.tokens.clone();
    let hq = w.sites.first().map(|s| s.id.clone());
    let dcs: Vec<&Host> = w
        .hosts
        .iter()
        .filter(|h| h.role == HostRole::DomainController)
        .collect();
    let monitoring = monitoring_addresses(w);
    let contact = it_contact(w);
    let trusted = management_networks(w, hq.as_ref());
    let mut next = next_number(w.content.device_configs.iter().map(|d| d.id.number()));
    let mut configs = Vec::new();
    for h in w
        .hosts
        .iter()
        .filter(|h| matches!(h.role, HostRole::Router | HostRole::Switch))
    {
        let cfg_id = ConfigId::new(next);
        next = next.saturating_add(1);
        let mut rng = ctx.stream(&format!("device:{}", h.id));
        let mut slots = SlotMaker {
            tokens: &mut tokens,
            cfg: cfg_id.clone(),
            host: h.id.clone(),
            at: (secs(h.installed) + HOUR).min(now - HOUR),
        };
        let mut interfaces = Vec::new();
        for a in &h.addresses {
            let Some(s) = w.address_plan.subnets.iter().find(|s| s.id == a.subnet) else {
                continue;
            };
            let allow: &[&str] = if s.zone == Zone::Management {
                &["https", "ssh", "ping", "snmp"]
            } else {
                &["ping"]
            };
            interfaces.push(DeviceInterface {
                name: a.interface.clone(),
                zone: zone_name(s.zone).to_owned(),
                ip: a.ip,
                prefix_len: s.network.prefix(),
                ip6: a.ip6,
                vlan: s.vlan,
                subnet: s.id.clone(),
                allow_access: allow.iter().map(|x| (*x).to_owned()).collect(),
                description: s.description.clone(),
            });
        }
        let mut zones: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for i in &interfaces {
            zones
                .entry(i.zone.clone())
                .or_default()
                .push(i.name.clone());
        }

        // A switch carries the VLANs of its site.
        let vlans = if h.role == HostRole::Switch {
            w.address_plan
                .subnets
                .iter()
                .filter(|s| s.site == h.site && s.zone != Zone::Public)
                .map(|s| DeviceVlan {
                    id: s.vlan,
                    name: s.zone.as_str().to_owned(),
                    subnet: s.id.clone(),
                })
                .collect()
        } else {
            Vec::new()
        };

        // The default route leaves through the first subnet the device has an address in; a
        // router also knows the way to the other sites.
        let mut routes = Vec::new();
        if let Some(first) = interfaces.first()
            && let Some(own) = w.address_plan.subnets.iter().find(|s| s.id == first.subnet)
        {
            if let Some(default) = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0) {
                routes.push(Route {
                    destination: default,
                    gateway: own.gateway,
                    interface: first.name.clone(),
                    distance: 10,
                    comment: String::new(),
                });
            }
            if h.role == HostRole::Router {
                for s in w
                    .address_plan
                    .subnets
                    .iter()
                    .filter(|s| s.site != h.site && s.zone != Zone::Public)
                {
                    routes.push(Route {
                        destination: s.network,
                        gateway: own.gateway,
                        interface: first.name.clone(),
                        distance: 10,
                        comment: s.description.clone(),
                    });
                }
            }
        }

        let net_admins = network_admins(w, h);
        let admins = administrators(h, &net_admins, &trusted, now, &mut rng, &mut slots);
        let routes6 = if ctx.spec.ipv6.as_ref().is_some_and(|v| v.device_policies) {
            mirror_routes(w, &routes)
        } else {
            Vec::new()
        };
        let dns = name_servers(&dcs, h);
        let snmp = snmp_config(w, h, &monitoring, &contact, &mut slots);
        configs.push(DeviceConfig {
            id: cfg_id,
            host: h.id.clone(),
            hostname: h.hostname.clone(),
            interfaces,
            zones,
            addresses: Vec::new(),
            address_groups: Vec::new(),
            policies: Vec::new(),
            vpn_users: Vec::new(),
            vpn_groups: Vec::new(),
            tunnels: Vec::new(),
            directory_servers: Vec::new(),
            admins,
            routes,
            dns_servers: dns.clone(),
            ntp_servers: dns,
            syslog_servers: monitoring.clone(),
            snmp,
            vlans,
            addresses6: Vec::new(),
            address_groups6: Vec::new(),
            policies6: Vec::new(),
            routes6,
        });
    }
    let wm = ctx.wm()?;
    wm.content.device_configs.extend(configs);
    wm.tokens = tokens;
    Ok(())
}

pub(super) fn device_configs(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let object_names = ctx.packs.naming.firewall_objects.clone();
    let w = ctx.w()?;
    let now = ctx.now;
    let max_policies = usize::try_from(ctx.spec.limits.max_policies).unwrap_or(usize::MAX);
    let devices: Vec<&Host> = w
        .hosts
        .iter()
        .filter(|h| matches!(h.role, HostRole::Firewall | HostRole::VpnGateway))
        .collect();
    if devices.is_empty() {
        return Ok(());
    }
    let mut tokens = w.tokens.clone();
    let hq = w.sites.first().map(|s| s.id.clone());
    let firewalls: Vec<&Host> = devices
        .iter()
        .filter(|h| h.role == HostRole::Firewall)
        .copied()
        .collect();
    let hq_fw = firewalls
        .iter()
        .find(|h| Some(&h.site) == hq.as_ref())
        .copied();
    let vpn_host = devices
        .iter()
        .find(|h| h.role == HostRole::VpnGateway)
        .copied()
        .or(hq_fw);
    let cfg_id_of: BTreeMap<&HostId, ConfigId> = devices
        .iter()
        .enumerate()
        .map(|(i, h)| {
            (
                &h.id,
                ConfigId::new(u32::try_from(i + 1).unwrap_or(u32::MAX)),
            )
        })
        .collect();
    // One pre-shared key per site-to-site tunnel, planted in the headquarters configuration and
    // referenced from both ends.
    let mut psk: BTreeMap<HostId, SlotId> = BTreeMap::new();
    if let Some(hq_fw) = hq_fw {
        let cfg = cfg_id_of
            .get(&hq_fw.id)
            .cloned()
            .unwrap_or_else(|| ConfigId::new(1));
        for b in firewalls.iter().filter(|h| h.id != hq_fw.id) {
            let name = format!("to-{}", site_code_of(w, b));
            let at = secs(hq_fw.installed).max(secs(b.installed)) + DAY;
            let (slot, _) = new_slot(
                &mut tokens,
                TokenKind::PreSharedKey,
                SlotLocation {
                    collection: "device_configs".into(),
                    entity: cfg.to_string(),
                    field: format!("tunnels[{name}].psk"),
                },
                SlotContext {
                    planted_on: Some(hq_fw.id.clone()),
                    target_host: Some(b.id.clone()),
                    service: Some("ipsec".into()),
                    purpose: "site-to-site tunnel pre-shared key".into(),
                    ..SlotContext::default()
                },
                at.min(now - HOUR),
            );
            psk.insert(b.id.clone(), slot);
        }
    }
    let monitoring = monitoring_addresses(w);
    let dcs: Vec<&Host> = w
        .hosts
        .iter()
        .filter(|h| h.role == HostRole::DomainController)
        .collect();
    let it_mail = it_contact(w);

    let mut configs = Vec::new();
    for h in &devices {
        let Some(cfg_id) = cfg_id_of.get(&h.id).cloned() else {
            continue;
        };
        let mut rng = ctx.stream(&format!("device:{}", h.id));
        let installed = secs(h.installed);
        let product = ctx.catalog.product(&h.os.product);
        let mut slots_out = SlotMaker {
            tokens: &mut tokens,
            cfg: cfg_id.clone(),
            host: h.id.clone(),
            at: (installed + HOUR).min(now - HOUR),
        };

        // Interfaces and zones.
        let mut interfaces = Vec::new();
        for a in &h.addresses {
            let Some(s) = w.address_plan.subnets.iter().find(|s| s.id == a.subnet) else {
                continue;
            };
            let allow: &[&str] = match s.zone {
                Zone::Management => &["https", "ssh", "ping", "snmp"],
                Zone::Public => &[],
                _ => &["ping"],
            };
            interfaces.push(DeviceInterface {
                name: a.interface.clone(),
                zone: zone_name(s.zone).to_owned(),
                ip: a.ip,
                prefix_len: s.network.prefix(),
                ip6: a.ip6,
                vlan: s.vlan,
                subnet: s.id.clone(),
                allow_access: allow.iter().map(|x| (*x).to_owned()).collect(),
                description: s.description.clone(),
            });
        }
        if let Some(pip) = h.public_ip
            && let Some(s) = w
                .address_plan
                .subnets
                .iter()
                .find(|s| s.network.contains(pip))
        {
            let name = product
                .and_then(|p| p.interface_names.get(h.addresses.len()))
                .cloned()
                .unwrap_or_else(|| format!("if{}", h.addresses.len()));
            interfaces.push(DeviceInterface {
                name,
                zone: zone_name(s.zone).to_owned(),
                ip: pip,
                prefix_len: s.network.prefix(),
                ip6: h.public_ip6,
                vlan: s.vlan,
                subnet: s.id.clone(),
                allow_access: vec!["https".into()],
                description: s.description.clone(),
            });
        }
        let mut zones: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for i in &interfaces {
            zones
                .entry(i.zone.clone())
                .or_default()
                .push(i.name.clone());
        }

        // Address objects and groups.
        let mut addresses = Vec::new();
        let mut internal_names = Vec::new();
        for s in w
            .address_plan
            .subnets
            .iter()
            .filter(|s| s.zone != Zone::Public)
        {
            let code = w
                .sites
                .iter()
                .find(|x| x.id == s.site)
                .map(|x| x.code.to_ascii_lowercase())
                .unwrap_or_default();
            let name = format!("{}{code}-{}", object_names.network_prefix, s.zone.as_str());
            internal_names.push(name.clone());
            addresses.push(AddressObject {
                name,
                network: s.network,
                host: None,
                subnet: Some(s.id.clone()),
                comment: s.description.clone(),
            });
        }
        let mut server_names: BTreeMap<HostId, String> = BTreeMap::new();
        for s in w.hosts.iter().filter(|x| {
            !matches!(
                x.role,
                HostRole::Workstation
                    | HostRole::Switch
                    | HostRole::Router
                    | HostRole::AccessPoint
                    | HostRole::Printer
            ) && x.id != h.id
        }) {
            let (Some(a), name) = (
                s.addresses.first(),
                format!(
                    "{}{}",
                    object_names.host_prefix,
                    s.hostname.to_ascii_lowercase()
                ),
            ) else {
                continue;
            };
            let Some(net) = host32(a.ip) else {
                continue;
            };
            server_names.insert(s.id.clone(), name.clone());
            addresses.push(AddressObject {
                name,
                network: net,
                host: Some(s.id.clone()),
                subnet: Some(a.subnet.clone()),
                comment: s.description.clone(),
            });
        }
        let mut address_groups = vec![AddressGroup {
            name: "grp-internal".into(),
            members: internal_names.clone(),
        }];
        let dc_names: Vec<String> = dcs
            .iter()
            .filter_map(|d| server_names.get(&d.id).cloned())
            .collect();
        if !dc_names.is_empty() {
            address_groups.push(AddressGroup {
                name: "grp-dc".into(),
                members: dc_names.clone(),
            });
        }

        // Policies derived from the flows that cross this device.
        let net_admins = network_admins(w, h);
        let mut policies: Vec<Policy> = Vec::new();
        let mut add_policy = |rng: &mut Rng,
                              name: String,
                              src_zone: &str,
                              dst_zone: &str,
                              src: Vec<String>,
                              dst: Vec<String>,
                              services: Vec<String>,
                              action: PolicyAction|
         -> Result<(), WorldError> {
            if policies.len() >= max_policies {
                return Err(WorldError::Limit(format!(
                    "policies exceed max_policies {max_policies}"
                )));
            }
            let from = installed + DAY;
            let created = w
                .organisation
                .calendar
                .sample_working_instant(rng, from, (from + 400 * DAY).min(now - HOUR))
                .unwrap_or(from)
                .min(now - HOUR);
            let author = net_admins
                .iter()
                .filter(|p| active_at(p, created))
                .collect::<Vec<_>>();
            let author = rng.pick(&author).map(|p| (**p).clone());
            let mut slots = Slots::new();
            org_slots(w, ctx.lang, created, &mut slots);
            slots
                .set("count", rng.range_u32(1000, 99_999).to_string())
                .set(
                    "project",
                    rng.pick(&ctx.sector.projects).cloned().unwrap_or_default(),
                )
                .set(
                    "person.display_name",
                    author
                        .as_ref()
                        .map(|a| a.display_name.clone())
                        .unwrap_or_default(),
                );
            let comment = match rng.pick(&ctx.lang.policy_comments) {
                Some(c) => ctx.render("policy_comment", c, &slots, rng)?,
                None => String::new(),
            };
            policies.push(Policy {
                number: u32::try_from(policies.len() + 1).unwrap_or(u32::MAX),
                name,
                src_zone: src_zone.to_owned(),
                dst_zone: dst_zone.to_owned(),
                src,
                dst,
                services,
                action,
                log: action == PolicyAction::Deny || rng.chance(400),
                enabled: rng.chance(970),
                comment,
                created: ts(created),
                created_by: author.map(|a| a.id.clone()),
            });
            Ok(())
        };
        let site_subnets: BTreeSet<&crate::model::SubnetId> = w
            .address_plan
            .subnets
            .iter()
            .filter(|s| s.site == h.site)
            .map(|s| &s.id)
            .collect();
        // Group flows by (source zone, destination zone, destination object).
        let mut grouped: BTreeMap<FlowKey, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        for f in &w.flows {
            let Some(dst) = w.hosts.iter().find(|x| x.id == f.to) else {
                continue;
            };
            let Some(dst_addr) = dst.addresses.first() else {
                continue;
            };
            if !site_subnets.contains(&dst_addr.subnet) && h.role == HostRole::Firewall {
                continue;
            }
            let Some(dst_subnet) = w
                .address_plan
                .subnets
                .iter()
                .find(|s| s.id == dst_addr.subnet)
            else {
                continue;
            };
            let Some(dst_name) = server_names.get(&dst.id).cloned() else {
                continue;
            };
            let (src_zone, src_name) = match &f.from {
                FlowSource::Internet => ("wan".to_owned(), "all".to_owned()),
                FlowSource::Subnet(sid) => {
                    let Some(s) = w.address_plan.subnets.iter().find(|s| &s.id == sid) else {
                        continue;
                    };
                    let code = w
                        .sites
                        .iter()
                        .find(|x| x.id == s.site)
                        .map(|x| x.code.to_ascii_lowercase())
                        .unwrap_or_default();
                    (
                        zone_name(s.zone).to_owned(),
                        format!("{}{code}-{}", object_names.network_prefix, s.zone.as_str()),
                    )
                }
                FlowSource::Host(hid) => {
                    let Some(src) = w.hosts.iter().find(|x| &x.id == hid) else {
                        continue;
                    };
                    let Some(name) = server_names.get(&src.id).cloned() else {
                        continue;
                    };
                    let zone = src
                        .addresses
                        .first()
                        .and_then(|a| w.address_plan.subnets.iter().find(|s| s.id == a.subnet))
                        .map_or("servers", |s| zone_name(s.zone));
                    (zone.to_owned(), name)
                }
            };
            let dst_zone = zone_name(dst_subnet.zone).to_owned();
            if src_zone == dst_zone {
                continue;
            }
            let e = grouped
                .entry((src_zone, dst_zone, dst_name))
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            e.0.insert(src_name);
            e.1.insert(f.service.clone());
        }
        for ((src_zone, dst_zone, dst_name), (srcs, services)) in &grouped {
            add_policy(
                &mut rng,
                format!(
                    "{src_zone}-to-{}",
                    dst_name.trim_start_matches(object_names.host_prefix.as_str())
                ),
                src_zone,
                dst_zone,
                srcs.iter().cloned().collect(),
                vec![dst_name.clone()],
                services.iter().cloned().collect(),
                PolicyAction::Accept,
            )?;
        }
        if h.role == HostRole::Firewall {
            add_policy(
                &mut rng,
                "users-to-internet".into(),
                "users",
                "wan",
                vec!["grp-internal".into()],
                vec!["all".into()],
                vec!["http".into(), "https".into()],
                PolicyAction::Accept,
            )?;
            add_policy(
                &mut rng,
                "servers-to-internet".into(),
                "servers",
                "wan",
                vec!["grp-internal".into()],
                vec!["all".into()],
                vec!["http".into(), "https".into(), "ntp".into(), "dns".into()],
                PolicyAction::Accept,
            )?;
            add_policy(
                &mut rng,
                "management-to-all".into(),
                "management",
                "any",
                internal_names
                    .iter()
                    .filter(|n| n.ends_with("-management"))
                    .cloned()
                    .collect(),
                vec!["all".into()],
                vec!["ssh".into(), "https".into(), "snmp".into(), "rdp".into()],
                PolicyAction::Accept,
            )?;
            if rng.chance(500) {
                add_policy(
                    &mut rng,
                    "guest-to-internet".into(),
                    "guest",
                    "wan",
                    internal_names
                        .iter()
                        .filter(|n| n.ends_with("-guest"))
                        .cloned()
                        .collect(),
                    vec!["all".into()],
                    vec!["http".into(), "https".into(), "dns".into()],
                    PolicyAction::Accept,
                )?;
            }
        }
        let is_vpn_host = vpn_host.is_some_and(|v| v.id == h.id);
        if is_vpn_host {
            add_policy(
                &mut rng,
                "vpn-to-internal".into(),
                "vpn",
                "servers",
                vec!["vpn-staff".into(), "vpn-it".into()],
                vec!["grp-internal".into()],
                vec!["https".into(), "smb".into(), "rdp".into()],
                PolicyAction::Accept,
            )?;
        }
        add_policy(
            &mut rng,
            "deny-all".into(),
            "any",
            "any",
            vec!["all".into()],
            vec!["all".into()],
            vec!["all".into()],
            PolicyAction::Deny,
        )?;
        // Rules are reviewed over time: keep them numbered in creation order, deny-all last.
        let last = policies.pop();
        policies.sort_by(|a, b| a.created.cmp(&b.created).then(a.name.cmp(&b.name)));
        if let Some(mut l) = last {
            l.created = policies.first().map_or(l.created, |p| p.created);
            policies.push(l);
        }
        for (i, p) in policies.iter_mut().enumerate() {
            p.number = u32::try_from(i + 1).unwrap_or(u32::MAX);
        }

        // VPN groups and users.
        let mut vpn_groups = Vec::new();
        let mut vpn_users = Vec::new();
        if is_vpn_host {
            let group_id = |purpose: &str| {
                w.groups
                    .iter()
                    .find(|g| g.purpose == purpose)
                    .map(|g| g.id.clone())
            };
            vpn_groups.push(VpnGroup {
                name: "vpn-staff".into(),
                directory_group: group_id("vpn"),
                destinations: vec!["grp-internal".into()],
            });
            vpn_groups.push(VpnGroup {
                name: "vpn-it".into(),
                directory_group: group_id("server_admins").or_else(|| group_id("network_admins")),
                destinations: vec!["all".into()],
            });
            let app_targets: Vec<String> = w
                .hosts
                .iter()
                .filter(|x| matches!(x.role, HostRole::AppServer | HostRole::Database))
                .filter_map(|x| server_names.get(&x.id).cloned())
                .take(3)
                .collect();
            vpn_groups.push(VpnGroup {
                name: "vpn-contractors".into(),
                directory_group: None,
                destinations: if app_targets.is_empty() {
                    vec!["grp-internal".into()]
                } else {
                    app_targets
                },
            });
            for p in w.people.iter().filter(|p| p.privileges.vpn && !p.disabled) {
                let created = secs(p.account_created).max(installed) + rng.range_i64(1, 40) * DAY;
                if created >= now - HOUR {
                    continue;
                }
                vpn_users.push(VpnUser {
                    name: p.account.clone(),
                    person: Some(p.id.clone()),
                    group: if p.privileges.it_staff {
                        "vpn-it"
                    } else {
                        "vpn-staff"
                    }
                    .into(),
                    password_slot: None,
                    created: ts(created),
                });
            }
            for k in 0..rng.range_u32(1, 3) {
                let surname = rng.pick(&ctx.country.surnames).cloned().unwrap_or_default();
                let name = format!(
                    "ext-{}",
                    alnum_lower(&surname).chars().take(12).collect::<String>()
                );
                if vpn_users.iter().any(|u: &VpnUser| u.name == name) {
                    continue;
                }
                let created = w
                    .organisation
                    .calendar
                    .sample_working_instant(&mut rng, installed + DAY, now - 2 * DAY)
                    .unwrap_or(installed + DAY)
                    .min(now - HOUR);
                let slot = slots_out.make(
                    TokenKind::Password,
                    format!("vpn_users[{name}].password"),
                    SlotContext {
                        target_host: Some(h.id.clone()),
                        service: Some("vpn".into()),
                        account: Some(name.clone()),
                        purpose: format!("local VPN account for a contractor ({k})"),
                        ..SlotContext::default()
                    },
                );
                vpn_users.push(VpnUser {
                    name,
                    person: None,
                    group: "vpn-contractors".into(),
                    password_slot: Some(slot),
                    created: ts(created),
                });
            }
        }

        // Directory servers, bound with the device's lookup account.
        let mut directory_servers = Vec::new();
        let bind = w
            .service_accounts
            .iter()
            .find(|s| s.host.as_ref() == Some(&h.id) && s.purpose == "ldapbind");
        if let Some(bind) = bind {
            let slot = slots_out.make(
                TokenKind::Password,
                "directory_servers[*].password".into(),
                SlotContext {
                    target_host: dcs.first().map(|d| d.id.clone()),
                    service: Some("ldap".into()),
                    account: Some(bind.name.clone()),
                    purpose: "directory bind account password".into(),
                    ..SlotContext::default()
                },
            );
            for dc in dcs.iter().filter(|d| Some(&d.site) == hq.as_ref()).take(2) {
                let Some(ip) = dc.addresses.first().map(|a| a.ip) else {
                    continue;
                };
                directory_servers.push(DirectoryServer {
                    name: format!("dir-{}", dc.hostname.to_ascii_lowercase()),
                    host: dc.id.clone(),
                    server: ip,
                    port: 389,
                    base_dn: base_dn(&w.domains.internal),
                    bind_account: bind.id.clone(),
                    bind_dn: service_dn(w, bind),
                    password_slot: slot.clone(),
                });
            }
        }

        // Administrators: the product's built-in account, then the people who run the device.
        let trusted = management_networks(w, hq.as_ref());
        let admins = administrators(h, &net_admins, &trusted, now, &mut rng, &mut slots_out);

        // Tunnels and routes.
        let mut tunnels = Vec::new();
        let mut routes = Vec::new();
        let wan_if = interfaces.iter().find(|i| i.zone == "wan");
        if let Some(wan) = wan_if
            && let Some(s) = w.address_plan.subnets.iter().find(|s| s.id == wan.subnet)
            && let Some(default) = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
        {
            routes.push(Route {
                destination: default,
                gateway: s.gateway,
                interface: wan.name.clone(),
                distance: 10,
                comment: String::new(),
            });
        }
        if h.role == HostRole::Firewall
            && let Some(hq_fw) = hq_fw
        {
            let peers: Vec<&Host> = if h.id == hq_fw.id {
                firewalls
                    .iter()
                    .filter(|b| b.id != hq_fw.id)
                    .copied()
                    .collect()
            } else {
                vec![hq_fw]
            };
            for peer in peers {
                let branch = if h.id == hq_fw.id { peer } else { *h };
                let Some(slot) = psk.get(&branch.id).cloned() else {
                    continue;
                };
                let Some(remote) = wan_ip(w, peer) else {
                    continue;
                };
                let name = format!("to-{}", site_code_of(w, peer));
                let remote_networks = site_networks(w, &peer.site);
                for net in &remote_networks {
                    routes.push(Route {
                        destination: *net,
                        gateway: remote,
                        interface: name.clone(),
                        distance: 10,
                        comment: peer.hostname.clone(),
                    });
                }
                tunnels.push(IpsecTunnel {
                    name,
                    peer: peer.id.clone(),
                    remote_gateway: remote,
                    local_networks: site_networks(w, &h.site),
                    remote_networks,
                    psk_slot: slot,
                });
            }
        }

        // Management services.
        let routes6 = if ctx.spec.ipv6.as_ref().is_some_and(|v| v.device_policies) {
            mirror_routes(w, &routes)
        } else {
            Vec::new()
        };
        let dns = name_servers(&dcs, h);
        let snmp = snmp_config(w, h, &monitoring, &it_mail, &mut slots_out);
        let mirrored = if ctx.spec.ipv6.as_ref().is_some_and(|v| v.device_policies) {
            mirror_ipv6(w, &addresses, &address_groups, &policies, &object_names)
        } else {
            Mirrored {
                addresses: Vec::new(),
                groups: Vec::new(),
                policies: Vec::new(),
            }
        };
        configs.push(DeviceConfig {
            id: cfg_id,
            host: h.id.clone(),
            hostname: h.hostname.clone(),
            interfaces,
            zones,
            addresses,
            address_groups,
            policies,
            vpn_users,
            vpn_groups,
            tunnels,
            directory_servers,
            admins,
            routes,
            dns_servers: dns.clone(),
            ntp_servers: dns,
            syslog_servers: monitoring.clone(),
            snmp,
            vlans: Vec::new(),
            addresses6: mirrored.addresses,
            address_groups6: mirrored.groups,
            policies6: mirrored.policies,
            routes6,
        });
    }
    let wm = ctx.wm()?;
    wm.content.device_configs = configs;
    wm.tokens = tokens;
    Ok(())
}

/// What changes in the device configurations when time passes: people who left lose their
/// remote access and the arrivals who are entitled to it get it. Everything else stays.
/// Returns the number of configurations changed.
pub(crate) fn refresh_configs(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let mut updates: Vec<(usize, Vec<VpnUser>)> = Vec::new();
    for (i, config) in w.content.device_configs.iter().enumerate() {
        if config.vpn_groups.is_empty() {
            continue;
        }
        let mut users = config.vpn_users.clone();
        users.retain(|u| {
            u.person
                .as_ref()
                .and_then(|id| person(w, id))
                .and_then(|p| p.left)
                .is_none_or(|left| secs(left) <= from)
        });
        let mut rng = ctx.stream(&format!("{label}:vpn:{}", config.id));
        for p in w.people.iter().filter(|p| {
            p.privileges.vpn && !p.disabled && p.left.is_none() && secs(p.account_created) > from
        }) {
            if users.iter().any(|u| u.name == p.account) {
                continue;
            }
            let created = secs(p.account_created) + rng.range_i64(1, 72) * HOUR;
            if created >= to - HOUR {
                continue;
            }
            users.push(VpnUser {
                name: p.account.clone(),
                person: Some(p.id.clone()),
                group: if p.privileges.it_staff {
                    "vpn-it"
                } else {
                    "vpn-staff"
                }
                .into(),
                password_slot: None,
                created: ts(created),
            });
        }
        if users != config.vpn_users {
            updates.push((i, users));
        }
    }
    let changed = updates.len();
    let wm = ctx.wm()?;
    for (i, users) in updates {
        if let Some(c) = wm.content.device_configs.get_mut(i) {
            c.vpn_users = users;
        }
    }
    Ok(changed)
}
