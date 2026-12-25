//! What time does to an organisation between two reference times: people leave and are
//! hired, everyone keeps logging on and rotating passwords, hosts are patched and rebooted.
//!
//! Every change happens strictly after the previous reference time, so nothing an attacker
//! saw before it is contradicted; [`crate::refresh`] verifies the fields that may change.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::catalog::ProductDescriptor;
use crate::error::WorldError;
use crate::model::{
    GroupKind, Host, HostAddress, HostId, HostRole, InstalledSoftware, Mailbox, MailboxId,
    PatchState, Person, PersonId, Principal, Privileges, World, Zone, next_number,
};
use crate::naming::NameValues;
use crate::net::Mac;
use crate::packs::DepartmentTemplate;
use crate::rng::Rng;
use crate::spec::InterfaceIdScheme;
use crate::text::Slots;

use super::hosts::{Allocator, pick_ip6, software, subnet_of};
use super::people::{ALL_DEPARTMENTS_CODE, extension, unique_name};
use super::{Ctx, hosts_of_role, secs, ts};

/// People who left and joined during a refresh.
#[derive(Debug, Default)]
pub(crate) struct StaffChanges {
    /// People who left.
    pub left: Vec<PersonId>,
    /// People hired.
    pub hired: Vec<PersonId>,
    /// Workstations added for the new hires.
    pub workstations: usize,
}

/// A count drawn so that its expectation is `expected_milli / 1000`.
fn draw_count(rng: &mut Rng, expected_milli: i64) -> usize {
    let whole = usize::try_from(expected_milli.max(0) / 1000).unwrap_or(0);
    let rest = u32::try_from(expected_milli.max(0) % 1000).unwrap_or(0);
    whole + usize::from(rng.chance(rest))
}

/// Departures, hires (with their workstations and group memberships), logons and password
/// changes between `from` and `to`.
pub(crate) fn staff(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<StaffChanges, WorldError> {
    let mut changes = StaffChanges::default();
    // Changes need room after the previous reference time.
    if to - from < 2 * DAY {
        logons(ctx, from, to, label)?;
        return Ok(changes);
    }
    let mut accounts = std::mem::take(&mut ctx.accounts);
    let w = ctx.w()?;
    let cal = w.organisation.calendar.clone();
    let mut rng = ctx.stream(&format!("{label}:staff"));
    let active = w.people.iter().filter(|p| !p.disabled).count();
    let expected = i128::from(ctx.spec.content.turnover_permille_per_year)
        * i128::try_from(active).unwrap_or(0)
        * i128::from(to - from)
        / i128::from(365 * DAY);
    let expected = i64::try_from(expected.clamp(0, 1_000_000_000)).unwrap_or(0);
    let leaving = draw_count(&mut rng, expected);
    let hiring = draw_count(&mut rng, expected);

    // Departures: ordinary staff with no administrative duty, no service account and no
    // department to run, employed for at least three months.
    let heads: BTreeSet<&PersonId> = w
        .departments
        .iter()
        .filter_map(|d| d.head.as_ref())
        .collect();
    let admins: BTreeSet<&PersonId> = w.admin_relations.iter().map(|r| &r.person).collect();
    let owners: BTreeSet<&PersonId> = w.service_accounts.iter().map(|s| &s.owner).collect();
    let candidates: Vec<usize> = w
        .people
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            !p.disabled
                && p.left.is_none()
                && !p.privileges.it_staff
                && !p.privileges.executive
                && !heads.contains(&p.id)
                && !admins.contains(&p.id)
                && !owners.contains(&p.id)
                && secs(p.hired) < from - 90 * DAY
        })
        .map(|(i, _)| i)
        .collect();
    let mut departures: Vec<(usize, i64, Option<i64>)> = Vec::new();
    for k in rng.sample_indices(candidates.len(), leaving.min(candidates.len())) {
        let Some(&i) = candidates.get(k) else {
            continue;
        };
        let Some(p) = w.people.get(i) else {
            continue;
        };
        let Some(left) = cal.sample_working_instant(&mut rng, from + HOUR, to - HOUR) else {
            continue;
        };
        // The last logon of the last days, if any came after the previous one.
        let prev = p.last_logon.map_or(i64::MIN, secs);
        let lo = (left - 3 * DAY).max(from + MINUTE).max(prev + MINUTE);
        let logon = if left - 10 * MINUTE > lo {
            cal.sample_working_instant(&mut rng, lo, left - 10 * MINUTE)
        } else {
            None
        };
        departures.push((i, left, logon));
    }

    // Hires.
    let templates: Vec<&DepartmentTemplate> = ctx
        .packs
        .sectors
        .common_departments
        .iter()
        .chain(&ctx.sector.departments)
        .collect();
    let lang = ctx.lang.language.clone();
    let given = ctx.country.given_names.clone();
    let surnames = ctx.country.surnames.clone();
    let digits = usize::from(ctx.country.phone_extension_digits);
    let mut mail_locals: BTreeSet<String> = w
        .people
        .iter()
        .filter_map(|p| p.email.split('@').next())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut extensions: BTreeSet<String> = w.people.iter().map(|p| p.phone_ext.clone()).collect();
    let mut names_at_site: BTreeSet<(String, String)> = w
        .people
        .iter()
        .map(|p| (p.display_name.to_lowercase(), p.site.to_string()))
        .collect();
    // Colleagues to model a hire on: their department, site and manager.
    let models: Vec<&Person> = w
        .people
        .iter()
        .filter(|p| !p.disabled && !p.privileges.executive && !heads.contains(&p.id))
        .collect();
    let mut hires: Vec<Person> = Vec::new();
    let mut next_id = next_number(w.people.iter().map(|p| p.id.number()));
    for _ in 0..hiring {
        let Some(model) = rng.pick(&models).copied() else {
            break;
        };
        let Some(dept) = w.departments.iter().find(|d| d.id == model.department) else {
            continue;
        };
        let Some(site_index) = w.sites.iter().position(|s| s.id == model.site) else {
            continue;
        };
        let Some(site) = w.sites.get(site_index) else {
            continue;
        };
        // A name not already shown at the site (directory names stay unique).
        let mut name = None;
        for _ in 0..32 {
            let g = rng.pick(&given).cloned().unwrap_or_default();
            let s = rng.pick(&surnames).cloned().unwrap_or_default();
            let key = (format!("{g} {s}").to_lowercase(), site.id.to_string());
            if !g.is_empty() && !s.is_empty() && names_at_site.insert(key) {
                name = Some((g, s));
                break;
            }
        }
        let Some((given_name, surname)) = name else {
            continue;
        };
        // Account created a few days before the first day, both inside the window.
        let Some(hired) = cal.sample_working_instant(&mut rng, from + DAY, to - 2 * HOUR) else {
            continue;
        };
        let account_created = if hired - HOUR > from + MINUTE {
            cal.sample_working_instant(
                &mut rng,
                (hired - 10 * DAY).max(from + MINUTE),
                hired - HOUR,
            )
            .unwrap_or(from + MINUTE)
        } else {
            from + MINUTE
        };
        let password_last_set = hired + rng.range_i64(5, 50) * MINUTE;
        let last_logon = if to - 10 * MINUTE > password_last_set {
            cal.sample_working_instant(
                &mut rng,
                password_last_set.max(to - 6 * DAY),
                to - 10 * MINUTE,
            )
        } else {
            None
        };
        let template = templates.iter().find(|t| t.key == dept.key).copied();
        let title = template
            .and_then(|t| t.titles.get(&lang).or_else(|| t.titles.values().next()))
            .and_then(|t| rng.pick(t))
            .cloned()
            .unwrap_or_else(|| model.title.clone());
        let account =
            match unique_name(&w.naming.user_account, &given_name, &surname, &mut accounts) {
                Ok(a) => a,
                Err(e) => {
                    ctx.accounts = accounts;
                    return Err(e);
                }
            };
        let local = unique_name(
            &w.naming.mail_local,
            &given_name,
            &surname,
            &mut mail_locals,
        )?;
        let headcount = u32::try_from(w.people.iter().filter(|p| p.site == site.id).count())
            .unwrap_or(u32::MAX);
        let phone_ext = extension(
            &mut rng,
            &site.phone_prefix,
            digits,
            headcount,
            &mut extensions,
        );
        let sales = dept.key == "sales";
        let privileges = Privileges {
            vpn: rng.chance(if sales { 350 } else { 90 }),
            ..Privileges::default()
        };
        let manager = model.manager.clone().or_else(|| dept.head.clone());
        hires.push(Person {
            id: PersonId::new(next_id),
            given_name: given_name.clone(),
            surname: surname.clone(),
            display_name: format!("{given_name} {surname}"),
            title,
            department: dept.id.clone(),
            site: site.id.clone(),
            manager,
            account: account.clone(),
            admin_account: None,
            upn: format!("{account}@{}", w.domains.internal),
            email: format!("{local}@{}", w.domains.mail),
            phone_ext,
            hired: ts(hired),
            left: None,
            account_created: ts(account_created),
            password_last_set: ts(password_last_set),
            last_logon: last_logon.map(ts),
            disabled: false,
            privileges,
            language: lang.clone(),
        });
        next_id += 1;
    }
    ctx.accounts = accounts;

    // Apply.
    let wm = ctx.wm()?;
    for (i, left, logon) in departures {
        if let Some(p) = wm.people.get_mut(i) {
            p.left = Some(ts(left));
            p.disabled = true;
            if let Some(l) = logon {
                p.last_logon = Some(ts(l));
            }
            changes.left.push(p.id.clone());
        }
    }
    changes.hired = hires.iter().map(|p| p.id.clone()).collect();
    wm.people.extend(hires);
    memberships(ctx, &changes)?;
    if ctx.spec.content.workstations {
        changes.workstations = workstations(ctx, &changes.hired, label)?;
    }
    logons(ctx, from, to, label)?;
    Ok(changes)
}

/// How many of the colleagues of one standing have something, among those who were there
/// before this window: the share in which new hires get it too.
pub(crate) struct Share {
    with: [u64; 2],
    of: [u64; 2],
}

impl Share {
    /// `has` says who holds the thing, `key` who counts as key staff.
    pub(crate) fn among_veterans(
        w: &World,
        hired: &[PersonId],
        has: impl Fn(&Person) -> bool,
        key: impl Fn(&Person) -> bool,
    ) -> Self {
        let new: BTreeSet<&PersonId> = hired.iter().collect();
        let mut share = Share {
            with: [0; 2],
            of: [0; 2],
        };
        for p in &w.people {
            if p.disabled || p.left.is_some() || new.contains(&p.id) {
                continue;
            }
            let class = usize::from(key(p));
            if let (Some(of), Some(with)) = (share.of.get_mut(class), share.with.get_mut(class)) {
                *of += 1;
                *with += u64::from(has(p));
            }
        }
        share
    }

    /// Draws whether a hire of standing `key` gets it.
    pub(crate) fn draw(&self, rng: &mut Rng, key: bool) -> bool {
        let class = usize::from(key);
        let of = self.of.get(class).copied().unwrap_or(0);
        let with = self.with.get(class).copied().unwrap_or(0);
        of > 0 && rng.below(of) < with
    }
}

/// Mailboxes for the people hired in the window, on the organisation's mail server, in the
/// share their colleagues of the same standing have one. They exist before the window's
/// threads are written, so the new colleagues receive and send mail.
pub(crate) fn hire_mailboxes(
    ctx: &mut Ctx<'_>,
    hired: &[PersonId],
    to: i64,
    label: &str,
) -> Result<(), WorldError> {
    let w = ctx.w()?;
    if ctx.spec.content.mailboxes == 0 {
        return Ok(());
    }
    let servers = hosts_of_role(w, HostRole::MailServer);
    let Some(host) = servers.first().and_then(|&i| w.hosts.get(i)) else {
        return Ok(());
    };
    let mut next_id = next_number(w.content.mailboxes.iter().map(|m| m.id.number()));
    let mut new = Vec::new();
    let owners: BTreeSet<&PersonId> = w.content.mailboxes.iter().map(|m| &m.owner).collect();
    let heads: BTreeSet<&PersonId> = w
        .departments
        .iter()
        .filter_map(|d| d.head.as_ref())
        .collect();
    let key = |p: &Person| {
        p.privileges.executive
            || p.privileges.server_admin
            || p.privileges.network_admin
            || heads.contains(&p.id)
    };
    let share = Share::among_veterans(w, hired, |p| owners.contains(&p.id), key);
    for pid in hired {
        let Some(p) = w.people.iter().find(|x| &x.id == pid) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:mailbox:{pid}"));
        if !share.draw(&mut rng, key(p)) {
            continue;
        }
        let earliest = secs(p.account_created).max(secs(host.installed));
        let created = (earliest + rng.range_i64(10, 600) * MINUTE)
            .min(to - MINUTE)
            .max(earliest);
        if created >= to {
            continue;
        }
        new.push(Mailbox {
            id: MailboxId::new(next_id),
            owner: p.id.clone(),
            address: p.email.clone(),
            custom_folders: Vec::new(),
            created: ts(created),
            host: host.id.clone(),
        });
        next_id += 1;
    }
    ctx.wm()?.content.mailboxes.extend(new);
    Ok(())
}

/// Removes the people who left from every group and adds the new hires to the groups of
/// their department, their site and the whole staff (and to the remote-access group when
/// they have that privilege).
fn memberships(ctx: &mut Ctx<'_>, changes: &StaffChanges) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let left: BTreeSet<&PersonId> = changes.left.iter().collect();
    let site_groups: Vec<(String, crate::model::SiteId)> = w
        .sites
        .iter()
        .filter_map(|s| {
            w.naming
                .group
                .render(&NameValues {
                    department: Some(ALL_DEPARTMENTS_CODE),
                    word: Some(&s.code.to_ascii_lowercase()),
                    ..NameValues::default()
                })
                .ok()
                .map(|n| (n.to_ascii_lowercase(), s.id.clone()))
        })
        .collect();
    let hires: Vec<&Person> = changes
        .hired
        .iter()
        .filter_map(|id| w.people.iter().find(|p| &p.id == id))
        .collect();
    let mut members: Vec<Vec<Principal>> = Vec::with_capacity(w.groups.len());
    for g in &w.groups {
        let mut m: Vec<Principal> = g
            .members
            .iter()
            .filter(|x| !matches!(x, Principal::Person(p) if left.contains(p)))
            .cloned()
            .collect();
        for p in &hires {
            let joins = match g.purpose.as_str() {
                "department" => g.department.as_ref() == Some(&p.department),
                "site" => {
                    g.kind == GroupKind::Distribution
                        && site_groups
                            .iter()
                            .any(|(n, s)| *n == g.name.to_ascii_lowercase() && *s == p.site)
                }
                "all_staff" => true,
                "vpn" => p.privileges.vpn,
                _ => false,
            };
            let principal = Principal::Person(p.id.clone());
            if joins && !m.contains(&principal) {
                m.push(principal);
            }
        }
        members.push(m);
    }
    let wm = ctx.wm()?;
    for (g, m) in wm.groups.iter_mut().zip(members) {
        g.members = m;
    }
    Ok(())
}

/// Logons and password rotations of everyone still employed, between `from` and `to`.
fn logons(ctx: &mut Ctx<'_>, from: i64, to: i64, label: &str) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let cal = w.organisation.calendar.clone();
    let max_age = i64::from(w.organisation.password_max_age_days.max(1)) * DAY;
    let mut updates: Vec<(usize, Option<i64>, Option<i64>)> = Vec::new();
    for (i, p) in w.people.iter().enumerate() {
        if p.disabled || p.left.is_some() || secs(p.account_created) > from {
            continue;
        }
        let mut rng = ctx.stream(&format!("{label}:logon:{}", p.id));
        // Passwords expire: a change near the expiry date when it falls inside the window.
        let pls = secs(p.password_last_set);
        let expiry = pls.saturating_add(max_age);
        let password = if expiry < to - HOUR {
            let lo = (expiry - 14 * DAY).max(from + MINUTE);
            let hi = expiry.max(lo + 3 * DAY).min(to - HOUR);
            if hi > lo {
                cal.sample_working_instant(&mut rng, lo, hi)
            } else {
                None
            }
        } else {
            None
        };
        // Most people log on in the last working days.
        let prev = p.last_logon.map_or(i64::MIN, secs);
        let lo = (to - 6 * DAY)
            .max(from + MINUTE)
            .max(prev.saturating_add(MINUTE))
            .max(password.unwrap_or(i64::MIN));
        let logon = if rng.chance(920) && to - 10 * MINUTE > lo {
            cal.sample_working_instant(&mut rng, lo, to - 10 * MINUTE)
        } else {
            None
        };
        if password.is_some() || logon.is_some() {
            updates.push((i, password, logon));
        }
    }
    let wm = ctx.wm()?;
    for (i, password, logon) in updates {
        if let Some(p) = wm.people.get_mut(i) {
            if let Some(t) = password {
                p.password_last_set = ts(t);
                if p.last_logon.is_none_or(|l| secs(l) < t) {
                    p.last_logon = Some(ts(t + MINUTE));
                }
            }
            if let Some(t) = logon
                && p.last_logon.is_none_or(|l| secs(l) < t)
            {
                p.last_logon = Some(ts(t));
            }
        }
    }
    Ok(())
}

/// A workstation for each new hire, installed before their first day.
fn workstations(ctx: &mut Ctx<'_>, hired: &[PersonId], label: &str) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let Some(ids) = ctx
        .catalog
        .role_defaults
        .get(&HostRole::Workstation)
        .filter(|v| !v.is_empty())
    else {
        return Ok(0);
    };
    let max_hosts = usize::try_from(ctx.spec.limits.max_hosts).unwrap_or(usize::MAX);
    let cal = w.organisation.calendar.clone();
    let mut alloc = Allocator::with_used(
        w.hosts
            .iter()
            .flat_map(|h| h.addresses.iter().map(|a| a.ip))
            .chain(w.address_plan.subnets.iter().map(|s| s.gateway)),
    );
    let mut macs: BTreeSet<Mac> = w
        .hosts
        .iter()
        .flat_map(|h| h.addresses.iter().map(|a| a.mac))
        .collect();
    let mut used6: BTreeSet<Ipv6Addr> = w
        .hosts
        .iter()
        .flat_map(|h| h.addresses.iter().filter_map(|a| a.ip6).chain(h.public_ip6))
        .collect();
    let scheme6 = ctx
        .spec
        .ipv6
        .as_ref()
        .map_or(InterfaceIdScheme::Random, |v| v.workstations);
    let mut next_id = next_number(w.hosts.iter().map(|h| h.id.number()));
    let mut new_hosts: Vec<Host> = Vec::new();
    let mut notes = Vec::new();
    for pid in hired {
        if w.hosts.len() + new_hosts.len() >= max_hosts {
            notes.push(format!(
                "no workstation for {pid}: max_hosts {max_hosts} reached"
            ));
            break;
        }
        let Some(p) = w.people.iter().find(|x| &x.id == pid) else {
            continue;
        };
        let Some(site_index) = w.sites.iter().position(|s| s.id == p.site) else {
            continue;
        };
        let Some(site) = w.sites.get(site_index) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:workstation:{pid}"));
        let Some(os) = rng
            .pick(ids)
            .and_then(|id| ctx.catalog.product(id))
            .filter(|p| !p.releases.is_empty())
        else {
            continue;
        };
        let hired_at = secs(p.hired);
        let lo = secs(p.account_created);
        let installed = cal
            .sample_working_instant(&mut rng, lo, (hired_at - HOUR).max(lo + MINUTE))
            .unwrap_or(lo + MINUTE);
        let Some(release) = os
            .release_at(cal.zone.local_date(installed))
            .or_else(|| os.releases.first())
        else {
            continue;
        };
        // Imaged with the newest patch of its release line.
        let patch = release
            .patches
            .iter()
            .rev()
            .find(|x| x.released.midnight_utc() + DAY <= installed)
            .map(|x| PatchState {
                level: x.level.clone(),
                build: x.build.clone(),
                released: x.released,
                installed: ts(installed + rng.range_i64(20, 90) * MINUTE),
            });
        let base = patch.as_ref().map_or(installed, |x| secs(x.installed));
        let last_boot = cal
            .sample_working_instant(
                &mut rng,
                (ctx.now - 4 * DAY).max(base + MINUTE),
                ctx.now - HOUR,
            )
            .unwrap_or(base + 5 * MINUTE)
            .min(ctx.now - MINUTE)
            .max(base + MINUTE);
        // Name: the next number at the site.
        let code = ctx
            .packs
            .role(HostRole::Workstation)
            .map_or_else(|| "pc".to_owned(), |r| r.code.clone());
        let seq = w
            .hosts
            .iter()
            .chain(&new_hosts)
            .filter(|h| h.role == HostRole::Workstation && h.site == site.id)
            .map(|h| h.seq)
            .max()
            .unwrap_or(0)
            + 1;
        let hostname = w.naming.workstation.render(&NameValues {
            site: Some(&site.code),
            role: Some(&code),
            seq: Some(seq),
            ..NameValues::default()
        })?;
        // Address.
        let subnet = subnet_of(w, site_index, Zone::Users)
            .or_else(|| subnet_of(w, site_index, Zone::Servers))
            .ok_or_else(|| WorldError::AddressSpace("no users subnet".into()))?;
        let ip = alloc.alloc(w, &subnet, &mut rng)?;
        let ouis: Vec<[u8; 3]> = mac_ouis(ctx, os);
        let mac = loop {
            let m = Mac::from_parts(rng.pick(&ouis).copied(), rng.range_u32(1, 0xff_fffe));
            if macs.insert(m) {
                break m;
            }
        };
        let ip6 = w
            .address_plan
            .subnets
            .iter()
            .find(|s| s.id == subnet)
            .and_then(|s| s.network6.map(|n| (n, s.network.prefix())))
            .and_then(|(n, p4)| pick_ip6(n, scheme6, ip, p4, Some(mac), &mut rng, &mut used6));
        let mut slots = Slots::new();
        slots.set("site.city", site.city.clone());
        let description = match ctx.lang.host_descriptions.get(&HostRole::Workstation) {
            Some(t) => ctx.render("host_description", t, &slots, &mut rng)?,
            None => String::new(),
        };
        let serial = os.serial.as_ref().map(|f| {
            let alphabet: Vec<char> = f.alphabet.chars().collect();
            let tail: String = (0..f.length)
                .filter_map(|_| rng.pick(&alphabet).copied())
                .collect();
            format!("{}{tail}", f.prefix)
        });
        new_hosts.push(Host {
            id: HostId::new(next_id),
            fqdn: format!("{}.{}", hostname.to_ascii_lowercase(), w.domains.internal),
            netbios_name: os
                .netbios
                .then(|| hostname.to_ascii_uppercase().chars().take(15).collect()),
            hostname,
            dns_domain: w.domains.internal.clone(),
            domain_joined: os.domain_joinable,
            site: site.id.clone(),
            role: HostRole::Workstation,
            seq,
            os: software(os, release, installed),
            patch,
            applications: Vec::new(),
            addresses: vec![HostAddress {
                subnet,
                ip,
                interface: os
                    .interface_names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "if0".into()),
                mac,
                ip6,
            }],
            public_ip: None,
            public_ip6: None,
            public_names: Vec::new(),
            installed: ts(installed),
            last_boot: ts(last_boot),
            decoy: false,
            exposed: false,
            owner: Some(pid.clone()),
            description,
            serial,
            local_admin: os.local_admin.clone(),
        });
        next_id += 1;
    }
    let n = new_hosts.len();
    for note in notes {
        ctx.note(note);
    }
    ctx.wm()?.hosts.extend(new_hosts);
    Ok(n)
}

fn mac_ouis(ctx: &Ctx<'_>, os: &ProductDescriptor) -> Vec<[u8; 3]> {
    let list = if os.mac_ouis.is_empty() {
        &ctx.catalog.default_mac_ouis
    } else {
        &os.mac_ouis
    };
    list.iter().filter_map(|o| Mac::parse_oui(o)).collect()
}

/// Patches and reboots between `from` and `to`: each host installs the newest patch of its
/// release line once the role's patch lag has passed, in a maintenance window, and reboots;
/// workstations also reboot on working days. Returns the number of hosts patched.
pub(crate) fn maintain_hosts(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let cal = w.organisation.calendar.clone();
    let mut updates: Vec<(usize, Option<PatchState>, i64)> = Vec::new();
    for (i, h) in w.hosts.iter().enumerate() {
        // Hosts installed during this window were set up as they are.
        if secs(h.installed) > from {
            continue;
        }
        let Some(os) = ctx.catalog.product(&h.os.product) else {
            continue;
        };
        let Some(release) = os.releases.iter().find(|r| r.version == h.os.version) else {
            continue;
        };
        let Some(rp) = ctx.packs.role(h.role) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:maintenance:{}", h.id));
        let lag = i64::from(rng.range_u32(rp.patch_lag_days[0], rp.patch_lag_days[1])) * DAY;
        let current = h.patch.as_ref().map(|p| p.released.midnight_utc());
        let mut patch = None;
        for p in release.patches.iter().rev() {
            let released = p.released.midnight_utc();
            if current.is_some_and(|c| released <= c) {
                break;
            }
            if released + lag > to {
                continue;
            }
            let at = cal.maintenance_after(&mut rng, (released + lag).max(from + HOUR), 0);
            if at > from && at <= to - HOUR {
                let p = if os.image.is_some() {
                    super::hosts::level_on(release, p, cal.zone.local_date(at))
                } else {
                    p
                };
                patch = Some(PatchState {
                    level: p.level.clone(),
                    build: p.build.clone(),
                    released: p.released,
                    installed: ts(at),
                });
            }
            break;
        }
        let old_boot = secs(h.last_boot);
        let mut boot = patch
            .as_ref()
            .map(|p| secs(p.installed) + rng.range_i64(2, 12) * MINUTE);
        if h.role == HostRole::Workstation {
            let lo = (to - 4 * DAY)
                .max(from + MINUTE)
                .max(boot.unwrap_or(i64::MIN));
            if let Some(t) = cal.sample_working_instant(&mut rng, lo, to - HOUR) {
                boot = Some(t);
            }
        }
        let Some(boot) = boot.map(|b| b.min(to - MINUTE)) else {
            continue;
        };
        if boot <= old_boot.max(from) {
            continue;
        }
        updates.push((i, patch, boot));
    }
    // On a captured system the upgrade moves the applications forward too.
    let mut upgrades: Vec<(usize, Vec<InstalledSoftware>)> = Vec::new();
    for (i, patch, _) in &updates {
        let (Some(patch), Some(h)) = (patch, w.hosts.get(*i)) else {
            continue;
        };
        if ctx
            .catalog
            .product(&h.os.product)
            .is_none_or(|p| p.image.is_none())
        {
            continue;
        }
        let at = secs(patch.installed);
        let date = cal.zone.local_date(at);
        let apps: Vec<InstalledSoftware> = h
            .applications
            .iter()
            .map(|a| {
                ctx.catalog
                    .product(&a.product)
                    .and_then(|p| p.release_at(date).map(|r| (p, r)))
                    .filter(|(_, r)| r.released > a.released)
                    .map_or_else(
                        || a.clone(),
                        |(p, r)| {
                            let mut new = software(p, r, at);
                            new.first_installed = Some(a.first_installed.unwrap_or(a.installed));
                            new
                        },
                    )
            })
            .collect();
        if apps != h.applications {
            upgrades.push((*i, apps));
        }
    }
    let mut patched = 0;
    let wm = ctx.wm()?;
    for (i, patch, boot) in updates {
        if let Some(h) = wm.hosts.get_mut(i) {
            if patch.is_some() {
                h.patch = patch;
                patched += 1;
            }
            h.last_boot = ts(boot);
        }
    }
    for (i, apps) in upgrades {
        if let Some(h) = wm.hosts.get_mut(i) {
            h.applications = apps;
        }
    }
    Ok(patched)
}

/// Rebuilds the directory from the world when the world has one: entries of unchanged
/// entities come out identical, those of changed ones differ in their attributes, and new
/// people and computers get new entries.
pub(crate) fn rebuild_directory(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    if ctx.w()?.content.directory.is_empty() {
        return Ok(());
    }
    super::directory::directory(ctx)
}
