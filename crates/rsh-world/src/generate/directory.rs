//! Directory entries: the domain, organisational units, users, groups, computers and service
//! accounts, with neutral attribute keys that protocol crates map to their own schema.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::WorldError;
use crate::model::{
    AttrValue, DirectoryEntry, DirectoryKind, Group, GroupKind, Host, HostRole, Person, Principal,
    ServiceAccount, World,
};

use super::{Ctx, secs};

/// Escapes a relative distinguished name value (RFC 4514).
pub(crate) fn escape_rdn(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for (i, c) in value.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '#' | ' ' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    if out.ends_with(' ') {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

/// `DC=` components of a DNS domain.
pub(crate) fn base_dn(domain: &str) -> String {
    domain
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| format!("DC={}", escape_rdn(l)))
        .collect::<Vec<_>>()
        .join(",")
}

fn site_code<'w>(w: &'w World, site: &crate::model::SiteId) -> &'w str {
    w.sites
        .iter()
        .find(|s| &s.id == site)
        .map_or("HQ", |s| s.code.as_str())
}

/// Display names shared by several people of the same site (their entries need the account
/// in the common name to stay unique).
pub(crate) fn shared_names(w: &World) -> BTreeSet<(String, String)> {
    let mut seen = BTreeSet::new();
    let mut dup = BTreeSet::new();
    for p in &w.people {
        let key = (p.display_name.to_lowercase(), p.site.to_string());
        if !seen.insert(key.clone()) {
            dup.insert(key);
        }
    }
    dup
}

/// Distinguished name of a person's account.
pub(crate) fn person_dn(w: &World, p: &Person, shared: &BTreeSet<(String, String)>) -> String {
    let key = (p.display_name.to_lowercase(), p.site.to_string());
    let cn = if shared.contains(&key) {
        format!("{} ({})", p.display_name, p.account)
    } else {
        p.display_name.clone()
    };
    format!(
        "CN={},OU=Users,OU={},{}",
        escape_rdn(&cn),
        escape_rdn(site_code(w, &p.site)),
        base_dn(&w.domains.internal)
    )
}

/// Distinguished name of a service account.
pub(crate) fn service_dn(w: &World, s: &ServiceAccount) -> String {
    format!(
        "CN={},OU=Service Accounts,{}",
        escape_rdn(&s.name),
        base_dn(&w.domains.internal)
    )
}

/// Distinguished name of a group.
pub(crate) fn group_dn(w: &World, g: &Group) -> String {
    format!(
        "CN={},OU=Groups,{}",
        escape_rdn(&g.name),
        base_dn(&w.domains.internal)
    )
}

/// Distinguished name of a domain-joined computer.
pub(crate) fn computer_dn(w: &World, h: &Host) -> String {
    let base = base_dn(&w.domains.internal);
    let cn = escape_rdn(h.netbios_name.as_deref().unwrap_or(&h.hostname));
    match h.role {
        HostRole::DomainController => format!("CN={cn},OU=Domain Controllers,{base}"),
        HostRole::Workstation => format!(
            "CN={cn},OU=Workstations,OU={},{base}",
            escape_rdn(site_code(w, &h.site))
        ),
        _ => format!("CN={cn},OU=Servers,{base}"),
    }
}

fn text(v: impl Into<String>) -> Vec<AttrValue> {
    vec![AttrValue::Text(v.into())]
}

fn entry(
    dn: String,
    kind: DirectoryKind,
    entity: Option<String>,
    attrs: Vec<(&str, Vec<AttrValue>)>,
) -> DirectoryEntry {
    let attributes: BTreeMap<String, Vec<AttrValue>> = attrs
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    DirectoryEntry {
        dn,
        kind,
        entity,
        attributes,
    }
}

pub(super) fn directory(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let base = base_dn(&w.domains.internal);
    let shared = shared_names(w);
    let founded = w
        .hosts
        .iter()
        .filter(|h| h.role == HostRole::DomainController)
        .map(|h| h.installed)
        .min();
    let Some(domain_created) = founded else {
        ctx.note("directory skipped: the world has no domain controller".into());
        return Ok(());
    };
    let mut out = Vec::new();
    out.push(entry(
        base.clone(),
        DirectoryKind::Domain,
        None,
        vec![
            ("dns_name", text(w.domains.internal.clone())),
            ("netbios_name", text(w.domains.netbios.clone())),
            ("forest", text(w.domains.forest.clone())),
            ("created", vec![AttrValue::Time(domain_created)]),
            (
                "password_max_age_days",
                vec![AttrValue::Int(i64::from(
                    w.organisation.password_max_age_days,
                ))],
            ),
        ],
    ));
    let mut ous: Vec<String> = vec![
        format!("OU=Domain Controllers,{base}"),
        format!("OU=Servers,{base}"),
        format!("OU=Groups,{base}"),
        format!("OU=Service Accounts,{base}"),
    ];
    for s in &w.sites {
        let site = format!("OU={},{base}", escape_rdn(&s.code));
        ous.push(format!("OU=Users,{site}"));
        ous.push(format!("OU=Workstations,{site}"));
        ous.push(site);
    }
    ous.sort();
    for ou in ous {
        out.push(entry(
            ou,
            DirectoryKind::OrganizationalUnit,
            None,
            vec![("created", vec![AttrValue::Time(domain_created)])],
        ));
    }
    let groups_of = |principal: &Principal| -> Vec<AttrValue> {
        w.groups
            .iter()
            .filter(|g| g.kind == GroupKind::Security && g.members.contains(principal))
            .map(|g| AttrValue::Dn(group_dn(w, g)))
            .collect()
    };
    for p in &w.people {
        let dept = w
            .departments
            .iter()
            .find(|d| d.id == p.department)
            .map(|d| d.name.clone())
            .unwrap_or_default();
        let manager = p
            .manager
            .as_ref()
            .and_then(|m| super::person(w, m))
            .map(|m| vec![AttrValue::Dn(person_dn(w, m, &shared))])
            .unwrap_or_default();
        let city = w
            .sites
            .iter()
            .find(|s| s.id == p.site)
            .map(|s| s.city.clone())
            .unwrap_or_default();
        let created = secs(p.account_created).max(secs(domain_created));
        out.push(entry(
            person_dn(w, p, &shared),
            DirectoryKind::User,
            Some(p.id.to_string()),
            vec![
                ("account", text(p.account.clone())),
                ("upn", text(p.upn.clone())),
                ("given_name", text(p.given_name.clone())),
                ("surname", text(p.surname.clone())),
                ("display_name", text(p.display_name.clone())),
                ("title", text(p.title.clone())),
                ("department", text(dept)),
                ("office", text(city)),
                ("mail", text(p.email.clone())),
                ("phone", text(p.phone_ext.clone())),
                ("manager", manager),
                ("member_of", groups_of(&Principal::Person(p.id.clone()))),
                ("created", vec![AttrValue::Time(super::ts(created))]),
                (
                    "password_last_set",
                    vec![AttrValue::Time(p.password_last_set)],
                ),
                (
                    "last_logon",
                    p.last_logon
                        .map(|t| vec![AttrValue::Time(t)])
                        .unwrap_or_default(),
                ),
                ("disabled", vec![AttrValue::Bool(p.disabled)]),
            ],
        ));
    }
    for s in &w.service_accounts {
        let created = secs(s.created).max(secs(domain_created));
        out.push(entry(
            service_dn(w, s),
            DirectoryKind::ServiceAccount,
            Some(s.id.to_string()),
            vec![
                ("account", text(s.name.clone())),
                ("upn", text(s.upn.clone())),
                ("description", text(s.description.clone())),
                ("member_of", groups_of(&Principal::Service(s.id.clone()))),
                ("created", vec![AttrValue::Time(super::ts(created))]),
                (
                    "password_last_set",
                    vec![AttrValue::Time(s.password_last_set)],
                ),
                ("password_never_expires", vec![AttrValue::Bool(true)]),
                ("disabled", vec![AttrValue::Bool(false)]),
            ],
        ));
    }
    for g in &w.groups {
        let members: Vec<AttrValue> = g
            .members
            .iter()
            .filter_map(|m| match m {
                Principal::Person(id) => super::person(w, id).map(|p| person_dn(w, p, &shared)),
                Principal::Service(id) => w
                    .service_accounts
                    .iter()
                    .find(|s| &s.id == id)
                    .map(|s| service_dn(w, s)),
                Principal::Group(id) => w
                    .groups
                    .iter()
                    .find(|x| &x.id == id)
                    .map(|x| group_dn(w, x)),
                Principal::Host(id) => w
                    .hosts
                    .iter()
                    .find(|h| &h.id == id)
                    .map(|h| computer_dn(w, h)),
            })
            .map(AttrValue::Dn)
            .collect();
        let created = secs(g.created).max(secs(domain_created));
        out.push(entry(
            group_dn(w, g),
            DirectoryKind::Group,
            Some(g.id.to_string()),
            vec![
                ("account", text(g.name.clone())),
                ("description", text(g.description.clone())),
                (
                    "group_kind",
                    text(match g.kind {
                        GroupKind::Security => "security",
                        GroupKind::Distribution => "distribution",
                    }),
                ),
                ("mail", g.email.clone().map(text).unwrap_or_default()),
                ("member", members),
                ("created", vec![AttrValue::Time(super::ts(created))]),
            ],
        ));
    }
    for h in w.hosts.iter().filter(|h| h.domain_joined) {
        let created = secs(h.installed).max(secs(domain_created));
        out.push(entry(
            computer_dn(w, h),
            DirectoryKind::Computer,
            Some(h.id.to_string()),
            vec![
                (
                    "account",
                    text(format!(
                        "{}$",
                        h.netbios_name.as_deref().unwrap_or(&h.hostname)
                    )),
                ),
                ("dns_name", text(h.fqdn.clone())),
                ("os", text(h.os.name.clone())),
                ("os_version", text(h.os.version.clone())),
                ("description", text(h.description.clone())),
                ("created", vec![AttrValue::Time(super::ts(created))]),
                ("last_logon", vec![AttrValue::Time(h.last_boot)]),
            ],
        ));
    }
    out.sort_by(|a, b| a.dn.cmp(&b.dn));
    ctx.wm()?.content.directory = out;
    Ok(())
}
