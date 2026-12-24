//! Hosts, administration relations, published names, certificates and flows.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::calendar::{DAY, Date, HOUR, MINUTE};
use crate::catalog::{
    CertPractice, PatchRelease, PracticeIssuer, ProductDescriptor, ProductKind, Release,
};
use crate::error::WorldError;
use crate::model::{
    AdminId, AdminLevel, AdminRelation, CertId, Certificate, Flow, FlowId, FlowSource, Host,
    HostAddress, HostId, HostRole, InstalledSoftware, Issuer, PatchState, PersonId, SubDomain,
    SubnetId, World, Zone,
};
use crate::naming::NameValues;
use crate::net::{Ipv6Net, Mac, eui64};
use crate::packs::AdminTeam;
use crate::rng::Rng;
use crate::spec::InterfaceIdScheme;
use crate::text::Slots;

use super::{Ctx, secs, ts};

struct Planned {
    role: HostRole,
    site: usize,
    product: Option<String>,
    decoy: bool,
    exposed: bool,
    owner: Option<PersonId>,
}

fn count_for(rows: &[[u32; 2]], n: u32) -> u32 {
    rows.iter()
        .rfind(|[min, _]| n >= *min)
        .map(|[_, c]| *c)
        .unwrap_or(0)
}

/// Allocates addresses subnet by subnet.
#[derive(Default)]
pub(crate) struct Allocator {
    next: BTreeMap<String, u64>,
    used: BTreeSet<Ipv4Addr>,
}

impl Allocator {
    /// An allocator that never hands out the addresses already in use.
    pub(crate) fn with_used(used: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        Self {
            next: BTreeMap::new(),
            used: used.into_iter().collect(),
        }
    }

    pub(crate) fn alloc(
        &mut self,
        w: &World,
        subnet: &SubnetId,
        rng: &mut Rng,
    ) -> Result<Ipv4Addr, WorldError> {
        let s = w
            .address_plan
            .subnets
            .iter()
            .find(|s| &s.id == subnet)
            .ok_or_else(|| WorldError::UnknownEntity {
                kind: "subnet",
                id: subnet.to_string(),
            })?;
        let start = match s.zone {
            Zone::Users => 20 + rng.below(10),
            Zone::Public => 2 + rng.below(4),
            _ => 10 + rng.below(10),
        };
        let cursor = self.next.entry(subnet.to_string()).or_insert(start);
        let last = s.network.size().saturating_sub(1);
        while *cursor < last {
            let candidate = s.network.nth(*cursor);
            *cursor += if rng.chance(80) { 2 } else { 1 };
            if let Some(ip) = candidate
                && ip != s.gateway
                && self.used.insert(ip)
            {
                return Ok(ip);
            }
        }
        Err(WorldError::AddressSpace(format!(
            "subnet {} ({}) is full",
            s.id, s.network
        )))
    }
}

pub(crate) fn subnet_of(w: &World, site: usize, zone: Zone) -> Option<SubnetId> {
    let site_id = &w.sites.get(site)?.id;
    w.address_plan
        .subnets
        .iter()
        .find(|s| &s.site == site_id && s.zone == zone)
        .map(|s| s.id.clone())
}

fn public_subnet(w: &World) -> Option<SubnetId> {
    w.address_plan
        .subnets
        .iter()
        .find(|s| s.zone == Zone::Public)
        .map(|s| s.id.clone())
}

pub(crate) fn software(
    p: &ProductDescriptor,
    release: &crate::catalog::Release,
    installed: i64,
) -> InstalledSoftware {
    InstalledSoftware {
        product: p.id.clone(),
        family: p.family.clone(),
        name: p.name.clone(),
        edition: p.edition.clone(),
        version: release.version.clone(),
        build: release.build.clone(),
        released: release.released,
        installed: ts(installed),
        first_installed: None,
    }
}

/// The level an upgrade done on `date` leaves: on a captured system it installs what is
/// published that day, which can be newer than the point release that made it due.
pub(super) fn level_on<'r>(
    release: &'r Release,
    due: &'r PatchRelease,
    date: Date,
) -> &'r PatchRelease {
    release
        .patches
        .iter()
        .rev()
        .find(|p| p.released <= date && p.released > due.released)
        .unwrap_or(due)
}

pub(super) fn hosts(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let people = ctx.spec.people;
    let mut plan: Vec<Planned> = Vec::new();
    let mut notes = Vec::new();
    for rp in &ctx.packs.roles {
        if matches!(rp.role, HostRole::Workstation | HostRole::Cms) {
            continue;
        }
        let has_os = ctx
            .catalog
            .role_defaults
            .get(&rp.role)
            .is_some_and(|v| !v.is_empty());
        for (site, _) in w.sites.iter().enumerate() {
            let count = if site == 0 {
                count_for(&rp.hq, people)
            } else {
                count_for(
                    &rp.branch,
                    ctx.site_headcounts.get(site).copied().unwrap_or(0),
                )
            };
            if count > 0 && !has_os {
                notes.push(format!(
                    "role `{}` skipped: the catalogue names no operating system for it",
                    rp.role
                ));
                break;
            }
            for _ in 0..count {
                plan.push(Planned {
                    role: rp.role,
                    site,
                    product: None,
                    decoy: false,
                    exposed: false,
                    owner: None,
                });
            }
        }
    }
    for p in &ctx.spec.products {
        if ctx.catalog.product(&p.product).is_none() {
            return Err(WorldError::Catalog(format!(
                "unknown product `{}`",
                p.product
            )));
        }
        let mut site = usize::from(p.site.unwrap_or(0));
        if site >= w.sites.len() {
            return Err(WorldError::InvalidSpec(format!(
                "product `{}` placed on site {site}, the world has {}",
                p.product,
                w.sites.len()
            )));
        }
        if p.exposed && site != 0 {
            notes.push(format!(
                "exposed product `{}` moved to headquarters, where the DMZ is",
                p.product
            ));
            site = 0;
        }
        for _ in 0..p.count {
            plan.push(Planned {
                role: p.role,
                site,
                product: Some(p.product.clone()),
                decoy: true,
                exposed: p.exposed,
                owner: None,
            });
        }
    }
    if ctx.spec.content.workstations {
        let has_ws = ctx
            .catalog
            .role_defaults
            .get(&HostRole::Workstation)
            .is_some_and(|v| !v.is_empty());
        if has_ws {
            for person in w.people.iter().filter(|p| !p.disabled) {
                let site = w
                    .sites
                    .iter()
                    .position(|s| s.id == person.site)
                    .unwrap_or(0);
                plan.push(Planned {
                    role: HostRole::Workstation,
                    site,
                    product: None,
                    decoy: false,
                    exposed: false,
                    owner: Some(person.id.clone()),
                });
            }
        } else {
            notes.push("workstations skipped: the catalogue names no operating system".into());
        }
    }
    if plan.len() > usize::try_from(ctx.spec.limits.max_hosts).unwrap_or(usize::MAX) {
        return Err(WorldError::Limit(format!(
            "{} hosts exceed max_hosts {}",
            plan.len(),
            ctx.spec.limits.max_hosts
        )));
    }

    let cal = w.organisation.calendar.clone();
    let founded = Date::new(w.organisation.founded, 1, 1)
        .map(Date::midnight_utc)
        .unwrap_or(0);
    let mut alloc = Allocator::default();
    let mut macs = BTreeSet::new();
    let mut seqs: BTreeMap<(usize, HostRole), u32> = BTreeMap::new();
    let mut hosts: Vec<Host> = Vec::new();
    for (index, planned) in plan.iter().enumerate() {
        let mut hrng = ctx.stream(&format!("host:{index}"));
        let rp = ctx
            .packs
            .role(planned.role)
            .ok_or_else(|| WorldError::Pack(format!("no role profile for `{}`", planned.role)))?;
        let site = w
            .sites
            .get(planned.site)
            .ok_or_else(|| WorldError::Generation("site".into()))?;
        // Products.
        let (os, app): (&ProductDescriptor, Option<&ProductDescriptor>) = match &planned.product {
            Some(pid) => {
                let p = ctx
                    .catalog
                    .product(pid)
                    .ok_or_else(|| WorldError::Catalog(format!("unknown product `{pid}`")))?;
                if p.kind == ProductKind::Application {
                    let os_id = hrng.pick(&p.runs_on).ok_or_else(|| {
                        WorldError::Catalog(format!("application `{pid}` has no runs_on"))
                    })?;
                    let os = ctx
                        .catalog
                        .product(os_id)
                        .ok_or_else(|| WorldError::Catalog(format!("unknown product `{os_id}`")))?;
                    (os, Some(p))
                } else {
                    (p, None)
                }
            }
            None => {
                let ids = ctx
                    .catalog
                    .role_defaults
                    .get(&planned.role)
                    .ok_or_else(|| WorldError::Catalog(format!("no OS for `{}`", planned.role)))?;
                let id = hrng
                    .pick(ids)
                    .ok_or_else(|| WorldError::Catalog(format!("no OS for `{}`", planned.role)))?;
                let p = ctx
                    .catalog
                    .product(id)
                    .ok_or_else(|| WorldError::Catalog(format!("unknown product `{id}`")))?;
                // One application for the role, among those that run on the system. Nothing
                // is drawn when the catalogue names none, so that such worlds do not change.
                let candidates: Vec<&ProductDescriptor> = ctx
                    .catalog
                    .role_applications
                    .get(&planned.role)
                    .into_iter()
                    .flatten()
                    .filter_map(|a| ctx.catalog.product(a))
                    .filter(|a| a.runs_on.contains(&p.id))
                    .collect();
                let app = if candidates.is_empty() {
                    None
                } else {
                    hrng.pick(&candidates).copied()
                };
                (p, app)
            }
        };
        // Installation date: within the role's age range, after the site opened, and after a
        // release of every product existed.
        let age = i64::from(hrng.range_u32(rp.install_age_days[0], rp.install_age_days[1]));
        let mut target = (now - age * DAY).max(secs(site.opened)).max(founded);
        for p in std::iter::once(os).chain(app) {
            let first = p
                .releases
                .first()
                .map(|r| r.released.midnight_utc())
                .unwrap_or(i64::MAX);
            if target < first + 14 * DAY {
                target = first + hrng.range_i64(30, 120) * DAY;
            }
        }
        if target > now - 3 * DAY {
            target = now - 3 * DAY;
            let latest_first = std::iter::once(os)
                .chain(app)
                .filter_map(|p| p.releases.first())
                .map(|r| r.released.midnight_utc())
                .max()
                .unwrap_or(0);
            if target < latest_first {
                return Err(WorldError::Catalog(format!(
                    "`{}` has no release before the reference time",
                    app.map_or(&os.id, |a| &a.id)
                )));
            }
        }
        let installed = cal
            .sample_working_instant(&mut hrng, target - 5 * DAY, target)
            .unwrap_or(target);
        let install_date = cal.zone.local_date(installed);
        let release = os
            .release_at(install_date)
            .or_else(|| os.releases.first())
            .ok_or_else(|| WorldError::Catalog(format!("`{}` has no release", os.id)))?;
        // Patch level: the newest patch of the release line installed in a maintenance window
        // after its release, the role's lag and the installation.
        let lag = i64::from(hrng.range_u32(rp.patch_lag_days[0], rp.patch_lag_days[1])) * DAY;
        let mut patch = None;
        for p in release.patches.iter().rev() {
            let released = p.released.midnight_utc();
            if released + lag > now {
                continue;
            }
            let at =
                cal.maintenance_after(&mut hrng, (released + lag).max(installed + 2 * HOUR), 0);
            if at <= now - HOUR && at > installed {
                let p = if os.image.is_some() {
                    level_on(release, p, cal.zone.local_date(at))
                } else {
                    p
                };
                patch = Some(PatchState {
                    level: p.level.clone(),
                    build: p.build.clone(),
                    released: p.released,
                    installed: ts(at),
                });
                break;
            }
        }
        let base = patch.as_ref().map_or(installed, |p| secs(p.installed));
        let mut last_boot = base + hrng.range_i64(2, 12) * MINUTE;
        if planned.role == HostRole::Workstation {
            if let Some(t) =
                cal.sample_working_instant(&mut hrng, (now - 4 * DAY).max(last_boot), now - HOUR)
            {
                last_boot = t;
            }
        } else if hrng.chance(200) && now - HOUR > last_boot + DAY {
            let d = Date::from_days(hrng.range_i64(last_boot / DAY + 1, (now - HOUR) / DAY));
            let t = cal.maintenance_instant(&mut hrng, d);
            if t > last_boot && t < now - HOUR {
                last_boot = t;
            }
        }
        last_boot = last_boot.min(now - MINUTE);
        let applications = match app {
            Some(a) => {
                let app_at = installed + hrng.range_i64(1, 48) * HOUR;
                // On a captured system the package manager upgrades applications together
                // with the system, so the upgrade moves their version too.
                let upgraded = patch
                    .as_ref()
                    .filter(|_| os.image.is_some())
                    .map(|p| secs(p.installed))
                    .filter(|t| *t > app_at);
                let r = a
                    .release_at(cal.zone.local_date(upgraded.unwrap_or(app_at)))
                    .or_else(|| a.releases.first())
                    .ok_or_else(|| WorldError::Catalog(format!("`{}` has no release", a.id)))?;
                let at = match upgraded {
                    Some(t) if r.released > cal.zone.local_date(app_at) => t,
                    _ => app_at,
                };
                let at = at.min(now - HOUR);
                let mut installed_app = software(a, r, at);
                if os.image.is_some() && at > app_at {
                    installed_app.first_installed = Some(ts(app_at.min(now - HOUR)));
                }
                vec![installed_app]
            }
            None => Vec::new(),
        };

        // Name.
        let code = rp.code.clone();
        let seq_entry = seqs.entry((planned.site, planned.role)).or_insert(0);
        if planned.role == HostRole::Workstation {
            *seq_entry += if *seq_entry == 0 {
                hrng.range_u32(1, 30)
            } else if hrng.chance(200) {
                hrng.range_u32(2, 4)
            } else {
                1
            };
        } else {
            *seq_entry += 1;
        }
        let seq = *seq_entry;
        let pattern = if planned.role == HostRole::Workstation {
            &w.naming.workstation
        } else {
            &w.naming.server
        };
        let hostname = pattern.render(&NameValues {
            site: Some(&site.code),
            role: Some(&code),
            seq: Some(seq),
            ..NameValues::default()
        })?;

        // Addresses.
        let mut zone = if planned.exposed { Zone::Dmz } else { rp.zone };
        if zone == Zone::Dmz && planned.site != 0 {
            zone = Zone::Servers;
        }
        let mac_ouis: Vec<[u8; 3]> = os
            .mac_ouis
            .iter()
            .chain(if os.mac_ouis.is_empty() {
                ctx.catalog.default_mac_ouis.iter()
            } else {
                [].iter()
            })
            .filter_map(|o| Mac::parse_oui(o))
            .collect();
        let mut next_mac = |rng: &mut Rng| -> Mac {
            loop {
                let m = Mac::from_parts(rng.pick(&mac_ouis).copied(), rng.range_u32(1, 0xff_fffe));
                if macs.insert(m) {
                    return m;
                }
            }
        };
        let iface_name = |i: usize| -> String {
            os.interface_names
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("if{i}"))
        };
        let mut addresses = Vec::new();
        let mut public_ip = None;
        if planned.role == HostRole::Firewall {
            let pub_net = public_subnet(w)
                .ok_or_else(|| WorldError::AddressSpace("no public range".into()))?;
            let wan = alloc.alloc(w, &pub_net, &mut hrng)?;
            addresses.push(HostAddress {
                subnet: pub_net,
                ip: wan,
                interface: iface_name(0),
                mac: next_mac(&mut hrng),
                ip6: None,
            });
            let site_id = &site.id;
            for (k, s) in w
                .address_plan
                .subnets
                .iter()
                .filter(|s| &s.site == site_id && s.zone != Zone::Public)
                .enumerate()
            {
                alloc.used.insert(s.gateway);
                addresses.push(HostAddress {
                    subnet: s.id.clone(),
                    ip: s.gateway,
                    interface: iface_name(k + 1),
                    mac: next_mac(&mut hrng),
                    ip6: None,
                });
            }
        } else {
            let subnet = subnet_of(w, planned.site, zone)
                .or_else(|| subnet_of(w, planned.site, Zone::Servers))
                .ok_or_else(|| WorldError::AddressSpace(format!("no {} subnet", zone.as_str())))?;
            let ip = alloc.alloc(w, &subnet, &mut hrng)?;
            addresses.push(HostAddress {
                subnet,
                ip,
                interface: iface_name(0),
                mac: next_mac(&mut hrng),
                ip6: None,
            });
            if planned.exposed || planned.role == HostRole::VpnGateway {
                let pub_net = public_subnet(w)
                    .ok_or_else(|| WorldError::AddressSpace("no public range".into()))?;
                public_ip = Some(alloc.alloc(w, &pub_net, &mut hrng)?);
            }
        }
        let in_dmz = zone == Zone::Dmz;
        let domain_joined = os.domain_joinable && !in_dmz;
        let dns_domain = if in_dmz {
            w.domains.public.clone()
        } else {
            w.domains.internal.clone()
        };
        let fqdn = format!("{}.{dns_domain}", hostname.to_ascii_lowercase());
        let netbios_name = os
            .netbios
            .then(|| hostname.to_ascii_uppercase().chars().take(15).collect());
        let serial = os.serial.as_ref().map(|f| {
            let alphabet: Vec<char> = f.alphabet.chars().collect();
            let tail: String = (0..f.length)
                .filter_map(|_| hrng.pick(&alphabet).copied())
                .collect();
            format!("{}{tail}", f.prefix)
        });
        let mut slots = Slots::new();
        slots.set("site.city", site.city.clone());
        let description = match ctx.lang.host_descriptions.get(&planned.role) {
            Some(t) => ctx.render("host_description", t, &slots, &mut hrng)?,
            None => String::new(),
        };
        let os_sw = software(os, release, installed);
        hosts.push(Host {
            id: HostId::new(u32::try_from(index + 1).unwrap_or(u32::MAX)),
            hostname,
            fqdn,
            dns_domain,
            netbios_name,
            domain_joined,
            site: site.id.clone(),
            role: planned.role,
            seq,
            os: os_sw,
            patch,
            applications,
            addresses,
            public_ip,
            public_ip6: None,
            public_names: Vec::new(),
            installed: ts(installed),
            last_boot: ts(last_boot),
            decoy: planned.decoy,
            exposed: planned.exposed || planned.role == HostRole::VpnGateway,
            owner: planned.owner.clone(),
            description,
            serial,
            local_admin: app
                .and_then(|a| a.local_admin.clone())
                .or_else(|| os.local_admin.clone()),
        });
    }

    // Published names.
    let mut subdomains = Vec::new();
    let mut taken = BTreeSet::new();
    for h in hosts.iter_mut().filter(|h| h.exposed) {
        let label = match h.role {
            HostRole::Cms => "www",
            HostRole::WebServer => "web",
            HostRole::MailServer => "mail",
            HostRole::VpnGateway => "vpn",
            HostRole::AppServer => "portal",
            _ => ctx.packs.role(h.role).map_or("host", |r| r.code.as_str()),
        };
        let mut name = format!("{label}.{}", w.domains.public);
        let mut n = 2;
        while !taken.insert(name.clone()) {
            name = format!("{label}{n}.{}", w.domains.public);
            n += 1;
        }
        h.public_names.push(name.clone());
        subdomains.push(SubDomain {
            name,
            purpose: label.to_owned(),
            host: Some(h.id.clone()),
        });
    }

    // Administration relations.
    let mut relations = Vec::new();
    let mut arng = ctx.stream("admins");
    let it_head = w
        .departments
        .iter()
        .find(|d| d.it)
        .and_then(|d| d.head.clone());
    for h in &hosts {
        let team = ctx.packs.role(h.role).map_or(AdminTeam::None, |r| r.admins);
        let candidates: Vec<&crate::model::Person> = w
            .people
            .iter()
            .filter(|p| !p.disabled)
            .filter(|p| match team {
                AdminTeam::Server => {
                    p.privileges.server_admin
                        || (h.role == HostRole::DomainController && p.privileges.domain_admin)
                }
                AdminTeam::Network => p.privileges.network_admin,
                AdminTeam::None => false,
            })
            .collect();
        if team == AdminTeam::None {
            continue;
        }
        let chosen: Vec<PersonId> = if candidates.is_empty() {
            it_head.iter().cloned().collect()
        } else {
            let k = arng.range_u32(1, 3) as usize;
            arng.sample_indices(candidates.len(), k)
                .into_iter()
                .filter_map(|i| candidates.get(i).map(|p| p.id.clone()))
                .collect()
        };
        for (k, pid) in chosen.into_iter().enumerate() {
            let Some(p) = super::person(w, &pid) else {
                continue;
            };
            let since = secs(h.installed).max(secs(p.hired) + arng.range_i64(5, 60) * DAY);
            if since > now - HOUR {
                continue;
            }
            let since = cal
                .sample_working_instant(&mut arng, since, (since + 10 * DAY).min(now - HOUR))
                .unwrap_or(since);
            relations.push(AdminRelation {
                id: AdminId::new(u32::try_from(relations.len() + 1).unwrap_or(u32::MAX)),
                person: pid,
                host: h.id.clone(),
                level: if k == 0 || arng.chance(600) {
                    AdminLevel::Full
                } else {
                    AdminLevel::Operator
                },
                since: ts(since),
            });
        }
    }
    for n in notes {
        ctx.note(n);
    }
    let wm = ctx.wm()?;
    wm.hosts = hosts;
    wm.domains.subdomains = subdomains;
    wm.admin_relations = relations;
    Ok(())
}

/// Hexadecimal digits that read as the decimal value (`25` gives `0x25`): how administrators
/// number static IPv6 addresses after the IPv4 ones.
fn decimal_looking(v: u8) -> u64 {
    let mut out = 0u64;
    for d in v.to_string().bytes() {
        out = (out << 4) | u64::from(d.saturating_sub(b'0'));
    }
    out
}

/// The interface identifier of `ip` in a subnet of length `prefix` under the `V4Suffix`
/// scheme: one 16-bit group per octet of the IPv4 host part (at most the last two).
fn v4_suffix(ip: Ipv4Addr, prefix: u8) -> u64 {
    let o = ip.octets();
    let last = decimal_looking(o[3]);
    if prefix < 24 {
        (decimal_looking(o[2]) << 16) | last
    } else {
        last
    }
}

/// An unused IPv6 address in `net` for an interface with IPv4 address `ip` (in a subnet of
/// length `p4`) and MAC `mac`, under `scheme`; random identifiers on collision.
pub(crate) fn pick_ip6(
    net: Ipv6Net,
    scheme: InterfaceIdScheme,
    ip: Ipv4Addr,
    p4: u8,
    mac: Option<Mac>,
    rng: &mut Rng,
    used: &mut BTreeSet<Ipv6Addr>,
) -> Option<Ipv6Addr> {
    let mut iid = match (scheme, mac) {
        (InterfaceIdScheme::V4Suffix, _) => v4_suffix(ip, p4),
        (InterfaceIdScheme::Eui64, Some(m)) => eui64(m),
        _ => rng.next_u64(),
    };
    for _ in 0..64 {
        if (iid > 1 || (iid == 1 && scheme == InterfaceIdScheme::V4Suffix))
            && let Some(a) = net.nth(u128::from(iid))
            && used.insert(a)
        {
            return Some(a);
        }
        iid = rng.next_u64() | 0x0200_0000_0000_0000;
    }
    None
}

/// Dual-stack addressing: a /64 per subnet carved from the private and public prefixes, and an
/// IPv6 address on every interface and public address. Drawn after the IPv4 plan from a stream
/// of its own, so that turning IPv6 on changes nothing else in the world.
pub(super) fn ipv6(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let Some(v6) = ctx.spec.ipv6.clone() else {
        return Ok(());
    };
    let mut rng = ctx.stream("ipv6");
    let prefix = match v6.prefix {
        Some(p) => p,
        None => {
            // RFC 4193: fd00::/8 followed by a 40-bit random global identifier.
            let global = u128::from(rng.next_u64() & 0xff_ffff_ffff);
            Ipv6Net::new(Ipv6Addr::from((0xfd_u128 << 120) | (global << 80)), 48)
                .ok_or_else(|| WorldError::Generation("unique-local prefix".into()))?
        }
    };
    let public = match v6.public_prefix {
        Some(p) => p,
        None => {
            // A /48 of the documentation prefix (RFC 3849): never routed.
            let site = u128::from(rng.range_u32(1, 0xffff));
            Ipv6Net::new(Ipv6Addr::from((0x2001_0db8_u128 << 96) | (site << 80)), 48)
                .ok_or_else(|| WorldError::Generation("documentation prefix".into()))?
        }
    };
    let w = ctx.w()?;
    // One /64 per subnet: sixteen per site in the private prefix, in plan order.
    let mut per_site: BTreeMap<String, u64> = BTreeMap::new();
    let mut public_index = 0u64;
    let mut nets: Vec<Option<Ipv6Net>> = Vec::with_capacity(w.address_plan.subnets.len());
    for s in &w.address_plan.subnets {
        let net = if s.zone == Zone::Public {
            let n = public.subnet(64, public_index);
            public_index += 1;
            n
        } else {
            let site_index = w.sites.iter().position(|x| x.id == s.site).unwrap_or(0) as u64;
            let k = per_site.entry(s.site.to_string()).or_insert(0);
            let n = if *k < 16 {
                site_index
                    .checked_mul(16)
                    .and_then(|b| b.checked_add(*k))
                    .and_then(|i| prefix.subnet(64, i))
            } else {
                None
            };
            *k += 1;
            n
        };
        nets.push(net);
    }
    let net_of = |id: &SubnetId| -> Option<(Ipv6Net, u8)> {
        let i = w.address_plan.subnets.iter().position(|s| &s.id == id)?;
        let net = nets.get(i).copied().flatten()?;
        let p4 = w.address_plan.subnets.get(i)?.network.prefix();
        Some((net, p4))
    };
    let mut used: BTreeSet<Ipv6Addr> = BTreeSet::new();
    let mut pick = |net: Ipv6Net,
                    scheme: InterfaceIdScheme,
                    ip: Ipv4Addr,
                    p4: u8,
                    mac: Option<Mac>,
                    rng: &mut Rng|
     -> Option<Ipv6Addr> { pick_ip6(net, scheme, ip, p4, mac, rng, &mut used) };
    let mut updates: Vec<(usize, Vec<Option<Ipv6Addr>>, Option<Ipv6Addr>)> = Vec::new();
    for (hi, h) in w.hosts.iter().enumerate() {
        let scheme = if h.role == HostRole::Workstation {
            v6.workstations
        } else {
            v6.servers
        };
        let mut addrs = Vec::with_capacity(h.addresses.len());
        for a in &h.addresses {
            addrs.push(
                net_of(&a.subnet)
                    .and_then(|(net, p4)| pick(net, scheme, a.ip, p4, Some(a.mac), &mut rng)),
            );
        }
        let public6 = h.public_ip.and_then(|pip| {
            let i = w
                .address_plan
                .subnets
                .iter()
                .position(|s| s.zone == Zone::Public && s.network.contains(pip))?;
            let net = nets.get(i).copied().flatten()?;
            let p4 = w.address_plan.subnets.get(i)?.network.prefix();
            pick(net, InterfaceIdScheme::V4Suffix, pip, p4, None, &mut rng)
        });
        updates.push((hi, addrs, public6));
    }
    let wm = ctx.wm()?;
    wm.address_plan.prefix6 = Some(prefix);
    wm.address_plan.public_prefix6 = Some(public);
    for (s, n) in wm.address_plan.subnets.iter_mut().zip(nets) {
        s.network6 = n;
    }
    for (hi, addrs, public6) in updates {
        if let Some(h) = wm.hosts.get_mut(hi) {
            for (a, v) in h.addresses.iter_mut().zip(addrs) {
                a.ip6 = v;
            }
            h.public_ip6 = public6;
        }
    }
    Ok(())
}

/// The certificate practice of a host: its product's, else its role's; exposed hosts use the
/// public CA practice when the specification has one.
pub(crate) fn practice_for(ctx: &Ctx<'_>, h: &Host) -> Option<CertPractice> {
    let products = h
        .applications
        .iter()
        .rev()
        .chain(std::iter::once(&h.os))
        .filter_map(|s| ctx.catalog.product(&s.product));
    let product_practice = products.filter_map(|p| p.certificate.clone()).next();
    let practice =
        product_practice.or_else(|| ctx.packs.role(h.role).and_then(|r| r.certificate.clone()))?;
    if h.exposed
        && practice.issuer == PracticeIssuer::InternalCa
        && let Some(public) = &ctx.spec.public_ca
    {
        return Some(CertPractice {
            id: "public-ca".into(),
            issuer: PracticeIssuer::Public,
            validity_days: public.validity_days,
            renew_before_days: public.renew_before_days,
            key_algorithm: public.key_algorithm.clone(),
            key_bits: public.key_bits,
            usage: practice.usage.clone(),
            subject_org: false,
            common_name: "fqdn".into(),
        });
    }
    Some(practice)
}

/// Everything a host's certificates share under one practice.
pub(crate) struct ChainParams<'p> {
    pub practice: &'p CertPractice,
    pub issuer: Issuer,
    pub issuer_cn: String,
    pub cap: Option<i64>,
    pub subject_cn: String,
    pub sans: Vec<String>,
    pub subject_org: Option<String>,
    pub is_ca: bool,
}

pub(crate) fn renewal_at(
    cal: &crate::calendar::WorkCalendar,
    rng: &mut Rng,
    practice: &CertPractice,
    prev_not_before: i64,
    prev_not_after: i64,
) -> i64 {
    let due =
        prev_not_after - i64::from(practice.renew_before_days) * DAY + rng.range_i64(-3, 2) * DAY;
    let due = due.max(prev_not_before + DAY);
    match practice.issuer {
        PracticeIssuer::Public => due + rng.range_i64(0, 23 * 60) * MINUTE,
        _ => cal
            .sample_working_instant(rng, due, due + 4 * DAY)
            .unwrap_or(due),
    }
}

pub(crate) fn make_cert(
    id: CertId,
    host: &Host,
    p: &ChainParams<'_>,
    not_before: i64,
    rng: &mut Rng,
    predecessor: Option<CertId>,
) -> Certificate {
    let mut not_after = not_before + i64::from(p.practice.validity_days.max(1)) * DAY;
    if let Some(cap) = p.cap
        && cap > not_before + DAY
    {
        not_after = not_after.min(cap);
    }
    Certificate {
        id,
        host: host.id.clone(),
        usage: p.practice.usage.clone(),
        practice: p.practice.id.clone(),
        subject_cn: p.subject_cn.clone(),
        subject_alt_names: p.sans.clone(),
        subject_org: p.subject_org.clone(),
        issuer: p.issuer.clone(),
        issuer_cn: p.issuer_cn.clone(),
        not_before: ts(not_before),
        not_after: ts(not_after),
        key_algorithm: p.practice.key_algorithm.clone(),
        key_bits: p.practice.key_bits,
        serial: rng.hex(16),
        predecessor,
        is_ca: p.is_ca,
        renew_before_days: p.practice.renew_before_days,
    }
}

/// The newest CA certificate of the world, if any.
pub(crate) fn ca_cert(w: &World) -> Option<&Certificate> {
    w.certificates.iter().rfind(|c| c.is_ca)
}

/// Subject, issuer and cap of a host's certificates under `practice`, issued by `ca` when the
/// practice uses the internal CA.
pub(crate) fn params_for<'p>(
    w: &World,
    ca: Option<&Certificate>,
    h: &Host,
    practice: &'p CertPractice,
) -> ChainParams<'p> {
    let (issuer, issuer_cn, cap) = match (practice.issuer, ca) {
        (PracticeIssuer::InternalCa, Some(ca)) => (
            Issuer::InternalCa { ca: ca.id.clone() },
            ca.subject_cn.clone(),
            Some(secs(ca.not_after)),
        ),
        (PracticeIssuer::Public, _) => (
            Issuer::Public,
            w.meta
                .spec
                .public_ca
                .as_ref()
                .map(|p| p.issuer_cn.clone())
                .unwrap_or_default(),
            None,
        ),
        _ => (Issuer::SelfSigned, String::new(), None),
    };
    let is_ca = practice.common_name == "organisation";
    let primary = h
        .public_names
        .first()
        .cloned()
        .unwrap_or_else(|| h.fqdn.clone());
    let subject_cn = match practice.common_name.as_str() {
        "hostname" => h.hostname.clone(),
        "organisation" => format!("{} Root CA", w.organisation.name),
        _ => primary,
    };
    let issuer_cn = if issuer == Issuer::SelfSigned {
        subject_cn.clone()
    } else {
        issuer_cn
    };
    let mut sans: Vec<String> = Vec::new();
    if !is_ca {
        sans.extend(h.public_names.iter().cloned());
        if !sans.contains(&h.fqdn) {
            sans.push(h.fqdn.clone());
        }
    }
    ChainParams {
        practice,
        issuer,
        issuer_cn,
        cap,
        subject_cn,
        sans,
        subject_org: practice.subject_org.then(|| w.organisation.name.clone()),
        is_ca,
    }
}

/// Issues a host's certificates from `first` on, renewing until the reference time.
#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_chain(
    certs: &mut Vec<Certificate>,
    max: usize,
    cal: &crate::calendar::WorkCalendar,
    rng: &mut Rng,
    h: &Host,
    params: &ChainParams<'_>,
    first: i64,
    predecessor: Option<CertId>,
    now: i64,
) -> Result<(), WorldError> {
    let mut prev = predecessor;
    let mut nb = first;
    loop {
        if certs.len() >= max {
            return Err(WorldError::Limit(format!(
                "certificates exceed max_certificates {max}"
            )));
        }
        let n = crate::model::next_number(certs.iter().map(|c| c.id.number()));
        let id = CertId::new(n);
        let cert = make_cert(id.clone(), h, params, nb, rng, prev.clone());
        let na = secs(cert.not_after);
        certs.push(cert);
        if params.practice.renew_before_days == 0 {
            return Ok(());
        }
        let next = renewal_at(cal, rng, params.practice, nb, na);
        if next > now - MINUTE || next <= nb {
            return Ok(());
        }
        prev = Some(id);
        nb = next;
    }
}

pub(super) fn certificates(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let mut rng = ctx.stream("certificates");
    let now = ctx.now;
    let max = usize::try_from(ctx.spec.limits.max_certificates).unwrap_or(usize::MAX);
    let w = ctx.w()?;
    let cal = &w.organisation.calendar;
    let mut certs: Vec<Certificate> = Vec::new();

    // The organisation's certificate authority: the PKI host, or the first domain controller.
    let ca_host = w
        .hosts
        .iter()
        .find(|h| h.role == HostRole::Pki)
        .or_else(|| {
            w.hosts
                .iter()
                .find(|h| h.role == HostRole::DomainController)
        });
    let ca_practice = ctx
        .packs
        .role(HostRole::Pki)
        .and_then(|r| r.certificate.as_ref());
    let mut ca: Option<Certificate> = None;
    if let (Some(host), Some(practice)) = (ca_host, ca_practice) {
        let params = params_for(w, None, host, practice);
        let installed = secs(host.installed);
        let at = cal
            .sample_working_instant(&mut rng, installed + HOUR, installed + 3 * DAY)
            .unwrap_or(installed + HOUR)
            .min(now - HOUR)
            .max(installed);
        let cert = make_cert(CertId::new(1), host, &params, at, &mut rng, None);
        certs.push(cert.clone());
        ca = Some(cert);
    }

    for h in &w.hosts {
        if h.role == HostRole::Workstation {
            continue;
        }
        let Some(practice) = practice_for(ctx, h) else {
            continue;
        };
        if practice.common_name == "organisation" {
            // The CA's own certificate is issued above.
            continue;
        }
        let params = params_for(w, ca.as_ref(), h, &practice);
        let installed = secs(h.installed);
        let first = match params.issuer {
            Issuer::SelfSigned => installed + rng.range_i64(3, 40) * MINUTE,
            Issuer::Public => installed + rng.range_i64(30, 600) * MINUTE,
            Issuer::InternalCa { .. } => {
                let ca_start = ca.as_ref().map_or(installed, |c| secs(c.not_before));
                let from = installed.max(ca_start) + HOUR;
                cal.sample_working_instant(&mut rng, from, from + 3 * DAY)
                    .unwrap_or(from)
            }
        };
        let first = first.min(now - MINUTE).max(installed);
        issue_chain(&mut certs, max, cal, &mut rng, h, &params, first, None, now)?;
    }
    ctx.wm()?.certificates = certs;
    Ok(())
}

pub(super) fn flows(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let mut flows: Vec<Flow> = Vec::new();
    let mut push = |from: FlowSource, to: &HostId, service: &str, transport: &str, port: u16| {
        let id = FlowId::new(u32::try_from(flows.len() + 1).unwrap_or(u32::MAX));
        flows.push(Flow {
            id,
            from,
            to: to.clone(),
            service: service.to_owned(),
            transport: transport.to_owned(),
            port,
        });
    };
    let monitoring = w.hosts.iter().find(|h| h.role == HostRole::Monitoring);
    let backup = w.hosts.iter().find(|h| h.role == HostRole::Backup);
    for h in &w.hosts {
        if h.role == HostRole::Workstation {
            continue;
        }
        let Some(rp) = ctx.packs.role(h.role) else {
            continue;
        };
        let mut services: Vec<(String, String, u16)> = Vec::new();
        let products = std::iter::once(&h.os)
            .chain(&h.applications)
            .filter_map(|s| ctx.catalog.product(&s.product));
        for s in products.flat_map(|p| p.services.iter()).chain(&rp.services) {
            let key = (s.name.clone(), s.transport.clone(), s.port);
            if !services.contains(&key) {
                services.push(key);
            }
        }
        for zone in &rp.clients {
            for s in w.address_plan.subnets.iter().filter(|s| s.zone == *zone) {
                for (name, transport, port) in &services {
                    push(
                        FlowSource::Subnet(s.id.clone()),
                        &h.id,
                        name,
                        transport,
                        *port,
                    );
                }
            }
        }
        if h.exposed {
            for (name, transport, port) in &services {
                push(FlowSource::Internet, &h.id, name, transport, *port);
            }
        }
        if !h.role.is_network_device() {
            if let Some(m) = monitoring.filter(|m| m.id != h.id) {
                push(FlowSource::Host(m.id.clone()), &h.id, "snmp", "udp", 161);
            }
            if let Some(b) = backup.filter(|b| b.id != h.id && !h.role.is_embedded()) {
                push(FlowSource::Host(b.id.clone()), &h.id, "smb", "tcp", 445);
            }
        }
    }
    ctx.wm()?.flows = flows;
    Ok(())
}
