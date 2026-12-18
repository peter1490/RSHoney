//! People, the organisation chart, service accounts and groups.

use std::collections::BTreeSet;

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::error::WorldError;
use crate::model::{
    Group, GroupId, GroupKind, HostRole, Person, PersonId, Principal, Privileges, ServiceAccount,
    ServiceAccountId, World,
};
use crate::naming::{NamePattern, NameValues};
use crate::packs::DepartmentTemplate;
use crate::text::{Slots, alnum_lower};

use super::{Ctx, secs, ts};

/// Pseudo-department code used in names of organisation-wide groups.
pub(crate) const ALL_DEPARTMENTS_CODE: &str = "ALL";

pub(super) fn people(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let mut rng = ctx.stream("people");
    let n = ctx.spec.people;
    let lang = ctx.lang.language.clone();
    let templates: Vec<&DepartmentTemplate> = ctx
        .packs
        .sectors
        .common_departments
        .iter()
        .chain(&ctx.sector.departments)
        .collect();
    let counts = allocate(n, &templates);
    let w = ctx.w()?;
    let now = ctx.now;
    let cal = w.organisation.calendar.clone();
    let founded = crate::calendar::Date::new(w.organisation.founded, 1, 1)
        .map(crate::calendar::Date::midnight_utc)
        .unwrap_or(0);
    let max_age = i64::from(w.organisation.password_max_age_days.max(1));
    let sites = w.sites.clone();
    let depts = w.departments.clone();
    let naming = w.naming.clone();
    let mail_domain = w.domains.mail.clone();
    let upn_domain = w.domains.internal.clone();

    // Site pool: one entry per person according to the site headcounts.
    let mut pool: Vec<usize> = Vec::new();
    for (i, &c) in ctx.site_headcounts.iter().enumerate() {
        pool.extend(std::iter::repeat_n(i, usize::try_from(c).unwrap_or(0)));
    }
    rng.shuffle(&mut pool);
    let head_count = counts.iter().filter(|&&c| c > 0).count();
    // Heads sit at headquarters: take that many headquarters entries out of the pool.
    let mut taken = 0;
    pool.retain(|&s| {
        if s == 0 && taken < head_count {
            taken += 1;
            false
        } else {
            true
        }
    });
    let mut pool = pool.into_iter();

    let digits = usize::from(ctx.country.phone_extension_digits);
    let mut extensions = BTreeSet::new();
    let mut mail_locals: BTreeSet<String> = BTreeSet::new();
    let mut people: Vec<Person> = Vec::new();
    let mut heads: Vec<Option<PersonId>> = vec![None; depts.len()];
    let mut ceo: Option<PersonId> = None;
    let given = ctx.country.given_names.clone();
    let surnames = ctx.country.surnames.clone();

    for (d_index, (dept, template)) in depts.iter().zip(&templates).enumerate() {
        let count = counts.get(d_index).copied().unwrap_or(0);
        for k in 0..count {
            let is_head = k == 0;
            let site_index = if is_head { 0 } else { pool.next().unwrap_or(0) };
            let site = sites
                .get(site_index)
                .or_else(|| sites.first())
                .ok_or_else(|| WorldError::Generation("no site".into()))?;
            let given_name = rng.pick(&given).cloned().unwrap_or_default();
            let surname = rng.pick(&surnames).cloned().unwrap_or_default();
            let id = PersonId::new(u32::try_from(people.len() + 1).unwrap_or(u32::MAX));

            // Hire date.
            let lower = founded.max(secs(site.opened));
            let span = (now - lower).max(DAY);
            let target = if template.executive && is_head {
                lower + rng.range_i64(0, (span / 3).max(DAY))
            } else if is_head {
                now - rng.range_i64(120 * DAY, span.max(121 * DAY))
            } else {
                now - rng.skewed(14 * DAY, span.clamp(15 * DAY, 20 * 365 * DAY), 2)
            };
            let target = target.clamp(lower, now - DAY);
            let hired = cal
                .sample_working_instant(&mut rng, (target - 7 * DAY).max(lower), target)
                .unwrap_or(target);
            let left = if !is_head && hired < now - 150 * DAY && rng.chance(60) {
                cal.sample_working_instant(&mut rng, hired + 90 * DAY, now - 7 * DAY)
            } else {
                None
            };
            let created_hi = hired - HOUR;
            let created_lo = founded.max(hired - 14 * DAY);
            let account_created = if created_hi > created_lo {
                cal.sample_working_instant(&mut rng, created_lo, created_hi)
                    .unwrap_or(created_lo)
            } else {
                hired.min(created_lo.max(hired - HOUR))
            };
            let end = left.unwrap_or(now);
            let pwd_lo = account_created.max(end - max_age * DAY + DAY);
            let pwd_hi = end - HOUR;
            let password_last_set = if pwd_hi > pwd_lo {
                cal.sample_working_instant(&mut rng, pwd_lo, pwd_hi)
                    .unwrap_or(account_created)
            } else {
                account_created
            };
            let logon_lo = password_last_set.max(end - 6 * DAY).max(hired);
            let last_logon = if end - 10 * MINUTE > logon_lo {
                cal.sample_working_instant(&mut rng, logon_lo, end - 10 * MINUTE)
            } else {
                None
            };

            let title = if is_head {
                template
                    .head_title
                    .get(&lang)
                    .or_else(|| template.head_title.values().next())
                    .cloned()
                    .unwrap_or_default()
            } else {
                template
                    .titles
                    .get(&lang)
                    .or_else(|| template.titles.values().next())
                    .and_then(|t| rng.pick(t))
                    .cloned()
                    .unwrap_or_default()
            };

            let account = unique_name(
                &naming.user_account,
                &given_name,
                &surname,
                &mut ctx.accounts,
            )?;
            let local = unique_name(&naming.mail_local, &given_name, &surname, &mut mail_locals)?;
            let ext = extension(
                &mut rng,
                &site.phone_prefix,
                digits,
                ctx.site_headcounts.get(site_index).copied().unwrap_or(0),
                &mut extensions,
            );
            let privileges = Privileges {
                it_staff: dept.it,
                executive: template.executive || is_head,
                ..Privileges::default()
            };
            if is_head {
                if let Some(h) = heads.get_mut(d_index) {
                    *h = Some(id.clone());
                }
                if template.executive {
                    ceo = Some(id.clone());
                }
            }
            people.push(Person {
                id,
                given_name: given_name.clone(),
                surname: surname.clone(),
                display_name: format!("{given_name} {surname}"),
                title,
                department: dept.id.clone(),
                site: site.id.clone(),
                manager: None,
                account: account.clone(),
                admin_account: None,
                upn: format!("{account}@{upn_domain}"),
                email: format!("{local}@{mail_domain}"),
                phone_ext: ext,
                hired: ts(hired),
                left: left.map(ts),
                account_created: ts(account_created),
                password_last_set: ts(password_last_set),
                last_logon: last_logon.map(ts),
                disabled: left.is_some(),
                privileges,
                language: lang.clone(),
            });
        }
    }

    // Managers and IT privileges.
    for (d_index, dept) in depts.iter().enumerate() {
        let head = heads.get(d_index).cloned().flatten();
        let members: Vec<usize> = people
            .iter()
            .enumerate()
            .filter(|(_, p)| p.department == dept.id && Some(&p.id) != head.as_ref())
            .map(|(i, _)| i)
            .collect();
        let lead_count = if members.len() > 10 {
            members.len().div_ceil(8)
        } else {
            0
        };
        let leads: Vec<PersonId> = members
            .iter()
            .take(lead_count)
            .filter_map(|&i| people.get(i).map(|p| p.id.clone()))
            .collect();
        for (k, &i) in members.iter().enumerate() {
            let manager = if k < lead_count || leads.is_empty() {
                head.clone()
            } else {
                leads.get((k - lead_count) % leads.len()).cloned()
            };
            if let Some(p) = people.get_mut(i) {
                p.manager = manager;
            }
        }
        if let Some(h) = &head
            && let Some(p) = people.iter_mut().find(|p| &p.id == h)
            && ceo.as_ref() != Some(h)
        {
            p.manager = ceo.clone();
        }
        if dept.it {
            let cycle: [(bool, bool, bool, bool); 8] = [
                (true, true, false, false),
                (false, false, true, false),
                (false, false, false, true),
                (true, true, false, false),
                (false, false, false, true),
                (false, false, true, false),
                (true, false, false, false),
                (false, false, false, true),
            ];
            if let Some(h) = &head
                && let Some(p) = people.iter_mut().find(|p| &p.id == h)
            {
                p.privileges.domain_admin = true;
                p.privileges.server_admin = true;
                p.privileges.network_admin = members.len() < 2;
                p.privileges.vpn = true;
            }
            for (k, &i) in members.iter().enumerate() {
                let (server, domain, network, helpdesk) = cycle[k % cycle.len()];
                if let Some(p) = people.get_mut(i) {
                    p.privileges.server_admin = server;
                    p.privileges.domain_admin = domain;
                    p.privileges.network_admin = network;
                    p.privileges.helpdesk = helpdesk;
                    p.privileges.vpn = true;
                }
            }
        }
    }
    let sales = depts
        .iter()
        .find(|d| d.key == "sales")
        .map(|d| d.id.clone());
    for p in &mut people {
        if !p.privileges.vpn {
            let permille = if p.privileges.executive {
                900
            } else if Some(&p.department) == sales.as_ref() {
                350
            } else {
                90
            };
            p.privileges.vpn = rng.chance(permille);
        }
    }
    // Separate administrative accounts.
    if let Some(pattern) = &naming.admin_account {
        for p in &mut people {
            let pr = &p.privileges;
            if pr.domain_admin || pr.server_admin || pr.network_admin {
                p.admin_account = Some(unique_name(
                    pattern,
                    &p.given_name,
                    &p.surname,
                    &mut ctx.accounts,
                )?);
            }
        }
    }
    let wm = ctx.wm()?;
    for (d, h) in wm.departments.iter_mut().zip(heads) {
        d.head = h;
    }
    wm.people = people;
    Ok(())
}

/// Splits `n` people across departments by weight: the executive and IT departments get at
/// least one person, the rest by largest remainder.
fn allocate(n: u32, templates: &[&DepartmentTemplate]) -> Vec<u32> {
    let mut counts = vec![0u32; templates.len()];
    let mut remaining = n;
    for (i, t) in templates.iter().enumerate() {
        if (t.executive || t.it) && remaining > 0 {
            if let Some(c) = counts.get_mut(i) {
                *c = 1;
            }
            remaining -= 1;
        }
    }
    let total: u64 = templates
        .iter()
        .map(|t| u64::from(t.weight))
        .sum::<u64>()
        .max(1);
    let mut remainders: Vec<(u64, usize)> = Vec::new();
    let mut given = 0u32;
    for (i, t) in templates.iter().enumerate() {
        let exact = u64::from(remaining) * u64::from(t.weight);
        let share = u32::try_from(exact / total).unwrap_or(0);
        if let Some(c) = counts.get_mut(i) {
            *c += share;
        }
        given += share;
        remainders.push((exact % total, i));
    }
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for (_, i) in remainders
        .into_iter()
        .take(usize::try_from(remaining.saturating_sub(given)).unwrap_or(0))
    {
        if let Some(c) = counts.get_mut(i) {
            *c += 1;
        }
    }
    counts
}

/// Renders a person-name pattern, adding a disambiguator until the name is free in `used`.
pub(crate) fn unique_name(
    pattern: &NamePattern,
    given: &str,
    surname: &str,
    used: &mut BTreeSet<String>,
) -> Result<String, WorldError> {
    for n in 0..1000u32 {
        let name = pattern.render(&NameValues {
            given: Some(given),
            surname: Some(surname),
            disambiguator: if n == 0 { 0 } else { n + 1 },
            ..NameValues::default()
        })?;
        if used.insert(name.to_ascii_lowercase()) {
            return Ok(name);
        }
    }
    Err(WorldError::Generation(format!(
        "no free name for {given} {surname} with `{pattern}`"
    )))
}

/// A unique phone extension starting with the site prefix.
pub(crate) fn extension(
    rng: &mut crate::rng::Rng,
    prefix: &str,
    digits: usize,
    site_people: u32,
    used: &mut BTreeSet<String>,
) -> String {
    let needed = (u64::from(site_people) * 3).max(10).to_string().len();
    let rest = digits.saturating_sub(prefix.len()).max(needed).max(2);
    let space = 10u64.saturating_pow(u32::try_from(rest).unwrap_or(9).min(9));
    for _ in 0..64 {
        let candidate = format!("{prefix}{:0rest$}", rng.below(space));
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    let mut k = 0u64;
    loop {
        let candidate = format!("{prefix}{k:0rest$}");
        if used.insert(candidate.clone()) || k > space * 10 {
            return candidate;
        }
        k += 1;
    }
}

pub(super) fn service_accounts(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let mut rng = ctx.stream("service-accounts");
    let mut taken = std::mem::take(&mut ctx.accounts);
    let w = ctx.w()?;
    let cal = w.organisation.calendar.clone();
    let now = ctx.now;
    let pattern = w.naming.service_account.clone();
    let it_head = w
        .departments
        .iter()
        .find(|d| d.it)
        .and_then(|d| d.head.clone());
    let mut plan: Vec<(usize, String)> = Vec::new();
    for (i, h) in w.hosts.iter().enumerate() {
        if let Some(purpose) = ctx
            .packs
            .role(h.role)
            .and_then(|r| r.service_account.clone())
        {
            plan.push((i, purpose));
        }
        let hq = w.sites.first().map(|s| &s.id) == Some(&h.site);
        if h.role == HostRole::VpnGateway || (h.role == HostRole::Firewall && hq) {
            plan.push((i, "ldapbind".into()));
        }
    }
    let mut accounts = Vec::new();
    let mut per_purpose: std::collections::BTreeMap<String, u32> = Default::default();
    for (i, purpose) in plan {
        let Some(host) = w.hosts.get(i) else { continue };
        let k = per_purpose.entry(purpose.clone()).or_insert(0);
        *k += 1;
        let word = match (purpose.as_str(), *k) {
            ("ldapbind", _) => format!("ldap{}", alnum_lower(&host.hostname)),
            (p, 1) => p.to_owned(),
            (p, n) => format!("{p}{n}"),
        };
        let mut name = pattern.render(&NameValues {
            word: Some(&word),
            ..NameValues::default()
        })?;
        let mut extra = 2;
        while !taken.insert(name.to_ascii_lowercase()) {
            name = pattern.render(&NameValues {
                word: Some(&format!("{word}{extra}")),
                ..NameValues::default()
            })?;
            extra += 1;
            if extra > 999 {
                return Err(WorldError::Generation(
                    "no free service account name".into(),
                ));
            }
        }
        let installed = secs(host.installed);
        let created = cal
            .sample_working_instant(
                &mut rng,
                installed + HOUR,
                (installed + 5 * DAY).min(now - HOUR),
            )
            .unwrap_or(installed + HOUR)
            .min(now - HOUR)
            .max(installed);
        let password_last_set = if rng.chance(500) || now - 30 * DAY <= created {
            created
        } else {
            cal.sample_working_instant(&mut rng, created, now - 30 * DAY)
                .unwrap_or(created)
        };
        let owner = w
            .admin_relations
            .iter()
            .find(|a| a.host == host.id)
            .map(|a| a.person.clone())
            .or_else(|| it_head.clone())
            .or_else(|| w.people.first().map(|p| p.id.clone()))
            .ok_or_else(|| WorldError::Generation("no owner for a service account".into()))?;
        let mut slots = Slots::new();
        slots.set("host.hostname", host.hostname.clone());
        let template = ctx
            .lang
            .service_descriptions
            .get(&purpose)
            .or_else(|| ctx.lang.service_descriptions.get("default"))
            .cloned()
            .unwrap_or_else(|| "{host.hostname}".into());
        let description = ctx.render("service_description", &template, &slots, &mut rng)?;
        let n = u32::try_from(accounts.len() + 1).unwrap_or(u32::MAX);
        accounts.push(ServiceAccount {
            id: ServiceAccountId::new(n),
            upn: format!("{name}@{}", w.domains.internal),
            name,
            purpose: purpose.clone(),
            description,
            host: Some(host.id.clone()),
            owner,
            created: ts(created),
            password_last_set: ts(password_last_set),
            privileged: purpose == "backup",
        });
    }
    ctx.accounts = taken;
    ctx.wm()?.service_accounts = accounts;
    Ok(())
}

pub(super) fn groups(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let mut rng = ctx.stream("groups");
    let w = ctx.w()?;
    let founded = crate::calendar::Date::new(w.organisation.founded, 1, 1)
        .map(crate::calendar::Date::midnight_utc)
        .unwrap_or(0);
    let pattern = w.naming.group.clone();
    let it_code = w
        .departments
        .iter()
        .find(|d| d.it)
        .map(|d| d.code.clone())
        .unwrap_or_else(|| ALL_DEPARTMENTS_CODE.into());
    let mut groups: Vec<Group> = Vec::new();
    let mut names = BTreeSet::new();
    let make = |groups: &mut Vec<Group>,
                names: &mut BTreeSet<String>,
                ctx: &Ctx<'_>,
                w: &World,
                rng: &mut crate::rng::Rng,
                dept_code: &str,
                word: &str,
                purpose: &str,
                kind: GroupKind,
                department: Option<crate::model::DeptId>,
                members: Vec<Principal>,
                slots: &Slots|
     -> Result<(), WorldError> {
        let name = pattern.render(&NameValues {
            department: Some(dept_code),
            word: Some(word),
            ..NameValues::default()
        })?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Ok(());
        }
        let earliest = members
            .iter()
            .filter_map(|m| match m {
                Principal::Person(p) => super::person(w, p).map(|p| secs(p.account_created)),
                _ => None,
            })
            .min()
            .unwrap_or(founded + 30 * DAY);
        let created = (earliest - rng.range_i64(DAY, 10 * DAY)).max(founded);
        let description = match ctx.lang.group_descriptions.get(purpose) {
            Some(t) => ctx.render("group_description", t, slots, rng)?,
            None => String::new(),
        };
        let email = (kind == GroupKind::Distribution)
            .then(|| format!("{}@{}", crate::text::slug(&name), w.domains.mail));
        let n = u32::try_from(groups.len() + 1).unwrap_or(u32::MAX);
        groups.push(Group {
            id: GroupId::new(n),
            name,
            kind,
            purpose: purpose.to_owned(),
            description,
            department,
            members,
            created: super::ts(created),
            email,
        });
        Ok(())
    };
    let active = |p: &Person| !p.disabled;
    for d in &w.departments {
        let members: Vec<Principal> = w
            .people
            .iter()
            .filter(|p| p.department == d.id && active(p))
            .map(|p| Principal::Person(p.id.clone()))
            .collect();
        if members.is_empty() {
            continue;
        }
        let mut slots = Slots::new();
        slots.set("dept.name", d.name.clone());
        make(
            &mut groups,
            &mut names,
            ctx,
            w,
            &mut rng,
            &d.code,
            "users",
            "department",
            GroupKind::Security,
            Some(d.id.clone()),
            members,
            &slots,
        )?;
    }
    // Share groups nest the department groups.
    let dept_groups: Vec<(crate::model::DeptId, GroupId, String)> = groups
        .iter()
        .filter_map(|g| {
            g.department
                .clone()
                .map(|d| (d, g.id.clone(), g.name.clone()))
        })
        .collect();
    for (d, gid, _) in dept_groups {
        let Some(dept) = w.departments.iter().find(|x| x.id == d) else {
            continue;
        };
        let mut slots = Slots::new();
        slots.set("dept.name", dept.name.clone());
        make(
            &mut groups,
            &mut names,
            ctx,
            w,
            &mut rng,
            &dept.code,
            "share",
            "share",
            GroupKind::Security,
            Some(d.clone()),
            vec![Principal::Group(gid)],
            &slots,
        )?;
    }
    for s in &w.sites {
        let members: Vec<Principal> = w
            .people
            .iter()
            .filter(|p| p.site == s.id && active(p))
            .map(|p| Principal::Person(p.id.clone()))
            .collect();
        if members.is_empty() {
            continue;
        }
        let mut slots = Slots::new();
        slots.set("site.city", s.city.clone());
        make(
            &mut groups,
            &mut names,
            ctx,
            w,
            &mut rng,
            ALL_DEPARTMENTS_CODE,
            &s.code.to_ascii_lowercase(),
            "site",
            GroupKind::Distribution,
            None,
            members,
            &slots,
        )?;
    }
    let all: Vec<Principal> = w
        .people
        .iter()
        .filter(|p| active(p))
        .map(|p| Principal::Person(p.id.clone()))
        .collect();
    make(
        &mut groups,
        &mut names,
        ctx,
        w,
        &mut rng,
        ALL_DEPARTMENTS_CODE,
        "staff",
        "all_staff",
        GroupKind::Distribution,
        None,
        all,
        &Slots::new(),
    )?;
    type Flag = fn(&Privileges) -> bool;
    let flagged: [(&str, &str, Flag); 4] = [
        ("vpn", "vpn", |p| p.vpn),
        ("srvadmins", "server_admins", |p| p.server_admin),
        ("netadmins", "network_admins", |p| p.network_admin),
        ("helpdesk", "helpdesk", |p| p.helpdesk),
    ];
    for (word, purpose, flag) in flagged {
        let members: Vec<Principal> = w
            .people
            .iter()
            .filter(|p| active(p) && flag(&p.privileges))
            .map(|p| Principal::Person(p.id.clone()))
            .collect();
        if members.is_empty() {
            continue;
        }
        make(
            &mut groups,
            &mut names,
            ctx,
            w,
            &mut rng,
            &it_code,
            word,
            purpose,
            GroupKind::Security,
            None,
            members,
            &Slots::new(),
        )?;
    }
    ctx.wm()?.groups = groups;
    Ok(())
}
