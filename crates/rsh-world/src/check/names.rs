//! Naming rules: the naming convention, unique names, host identity, mail domains.

use std::collections::BTreeMap;

use super::{CheckOptions, Rule, Sink, path, within};
use crate::model::{HostRole, World};
use crate::naming::MatchContext;

fn unique<'a>(sink: &mut Sink, what: &str, items: impl Iterator<Item = (String, &'a str)>) {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for (at, name) in items {
        let key = name.to_lowercase();
        if let Some(first) = seen.get(&key) {
            sink.error(
                Rule::DuplicateName,
                at,
                format!("{what} `{name}` is already used by {first}"),
            );
        } else {
            seen.insert(key, at);
        }
    }
}

pub(super) fn check(w: &World, options: &CheckOptions, sink: &mut Sink) {
    let mut departments: Vec<String> = w.departments.iter().map(|d| d.code.clone()).collect();
    departments.push(crate::generate::ALL_DEPARTMENTS_CODE.to_owned());
    let ctx = MatchContext {
        sites: w.sites.iter().map(|s| s.code.clone()).collect(),
        roles: options.role_codes.clone(),
        departments,
    };
    let n = &w.naming;

    // Naming convention.
    for h in &w.hosts {
        let pattern = if h.role == HostRole::Workstation {
            &n.workstation
        } else {
            &n.server
        };
        if !pattern.matches(&h.hostname, &ctx) {
            sink.error(
                Rule::NamingConvention,
                path("hosts", &h.id, "hostname"),
                format!("`{}` does not match `{}`", h.hostname, pattern.source()),
            );
        }
    }
    for p in &w.people {
        if !n.user_account.matches(&p.account, &ctx) {
            sink.error(
                Rule::NamingConvention,
                path("people", &p.id, "account"),
                format!(
                    "`{}` does not match `{}`",
                    p.account,
                    n.user_account.source()
                ),
            );
        }
        if let Some(a) = &p.admin_account {
            match &n.admin_account {
                Some(pattern) if pattern.matches(a, &ctx) => {}
                Some(pattern) => sink.error(
                    Rule::NamingConvention,
                    path("people", &p.id, "admin_account"),
                    format!("`{a}` does not match `{}`", pattern.source()),
                ),
                None => sink.error(
                    Rule::NamingConvention,
                    path("people", &p.id, "admin_account"),
                    "the convention has no administrative accounts",
                ),
            }
        }
        let local = p
            .email
            .rsplit_once('@')
            .map_or(p.email.as_str(), |(l, _)| l);
        if !n.mail_local.matches(local, &ctx) {
            sink.error(
                Rule::NamingConvention,
                path("people", &p.id, "email"),
                format!("`{local}` does not match `{}`", n.mail_local.source()),
            );
        }
    }
    for s in &w.service_accounts {
        if !n.service_account.matches(&s.name, &ctx) {
            sink.error(
                Rule::NamingConvention,
                path("service_accounts", &s.id, "name"),
                format!(
                    "`{}` does not match `{}`",
                    s.name,
                    n.service_account.source()
                ),
            );
        }
    }
    for g in &w.groups {
        if !n.group.matches(&g.name, &ctx) {
            sink.error(
                Rule::NamingConvention,
                path("groups", &g.id, "name"),
                format!("`{}` does not match `{}`", g.name, n.group.source()),
            );
        }
    }

    // Unique names.
    unique(
        sink,
        "host name",
        w.hosts
            .iter()
            .map(|h| (path("hosts", &h.id, "hostname"), h.hostname.as_str())),
    );
    unique(
        sink,
        "account",
        w.people
            .iter()
            .map(|p| (path("people", &p.id, "account"), p.account.as_str()))
            .chain(w.people.iter().filter_map(|p| {
                p.admin_account
                    .as_deref()
                    .map(|a| (path("people", &p.id, "admin_account"), a))
            }))
            .chain(
                w.service_accounts
                    .iter()
                    .map(|s| (path("service_accounts", &s.id, "name"), s.name.as_str())),
            )
            .chain(
                w.groups
                    .iter()
                    .map(|g| (path("groups", &g.id, "name"), g.name.as_str())),
            ),
    );
    unique(
        sink,
        "mail address",
        w.people
            .iter()
            .map(|p| (path("people", &p.id, "email"), p.email.as_str()))
            .chain(w.groups.iter().filter_map(|g| {
                g.email
                    .as_deref()
                    .map(|e| (path("groups", &g.id, "email"), e))
            })),
    );
    unique(
        sink,
        "site code",
        w.sites
            .iter()
            .map(|s| (path("sites", &s.id, "code"), s.code.as_str())),
    );
    unique(
        sink,
        "partner",
        w.partners
            .iter()
            .map(|p| (path("partners", &p.id, "name"), p.name.as_str())),
    );
    unique(
        sink,
        "published name",
        w.domains
            .subdomains
            .iter()
            .map(|d| (path("domains.subdomains", &d.name, ""), d.name.as_str())),
    );

    // Host identity.
    for h in &w.hosts {
        let at = |f: &str| path("hosts", &h.id, f);
        let expected = format!("{}.{}", h.hostname.to_ascii_lowercase(), h.dns_domain);
        if !h.fqdn.eq_ignore_ascii_case(&expected) {
            sink.error(
                Rule::FqdnMismatch,
                at("fqdn"),
                format!("`{}` is not `{expected}`", h.fqdn),
            );
        }
        if !within(&h.dns_domain, &w.domains.internal) && !within(&h.dns_domain, &w.domains.public)
        {
            sink.error(
                Rule::FqdnMismatch,
                at("dns_domain"),
                format!(
                    "`{}` is neither the internal nor the public domain",
                    h.dns_domain
                ),
            );
        }
        if h.domain_joined && !h.dns_domain.eq_ignore_ascii_case(&w.domains.internal) {
            sink.error(
                Rule::FqdnMismatch,
                at("dns_domain"),
                "a domain member must be in the internal domain",
            );
        }
        if let Some(nb) = &h.netbios_name {
            let expected: String = h.hostname.to_ascii_uppercase().chars().take(15).collect();
            if nb != &expected {
                sink.error(
                    Rule::FqdnMismatch,
                    at("netbios_name"),
                    format!("`{nb}` is not `{expected}`"),
                );
            }
        }
        for name in &h.public_names {
            if !within(name, &w.domains.public) {
                sink.error(
                    Rule::FqdnMismatch,
                    at("public_names"),
                    format!("`{name}` is outside `{}`", w.domains.public),
                );
            }
        }
    }
    // Certificates name their host.
    for c in w.certificates.iter().filter(|c| !c.is_ca) {
        let Some(h) = w.hosts.iter().find(|h| h.id == c.host) else {
            continue;
        };
        let names: Vec<&str> = [h.hostname.as_str(), h.fqdn.as_str()]
            .into_iter()
            .chain(h.public_names.iter().map(String::as_str))
            .collect();
        let covers = |pattern: &str| {
            names.iter().any(|n| {
                pattern.eq_ignore_ascii_case(n)
                    || pattern.strip_prefix("*.").is_some_and(|d| {
                        n.split_once('.')
                            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(d))
                    })
            })
        };
        if !std::iter::once(&c.subject_cn)
            .chain(&c.subject_alt_names)
            .any(|p| covers(p))
        {
            sink.warn(
                Rule::CertificateName,
                path("certificates", &c.id, "subject_cn"),
                format!(
                    "`{}` names neither {} nor its published names",
                    c.subject_cn, h.fqdn
                ),
            );
        }
    }
    let netbios: String = w
        .domains
        .internal
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase()
        .chars()
        .take(15)
        .collect();
    if w.domains.netbios != netbios {
        sink.error(
            Rule::FqdnMismatch,
            "domains.netbios",
            format!("`{}` is not `{netbios}`", w.domains.netbios),
        );
    }
    if !within(&w.domains.internal, &w.domains.forest) {
        sink.error(
            Rule::FqdnMismatch,
            "domains.forest",
            "the internal domain is not in the forest",
        );
    }

    // Mail domains.
    for p in &w.people {
        if !p
            .email
            .to_ascii_lowercase()
            .ends_with(&format!("@{}", w.domains.mail.to_ascii_lowercase()))
        {
            sink.error(
                Rule::MailDomain,
                path("people", &p.id, "email"),
                format!("`{}` is not under `{}`", p.email, w.domains.mail),
            );
        }
        if !p
            .upn
            .to_ascii_lowercase()
            .ends_with(&format!("@{}", w.domains.internal.to_ascii_lowercase()))
        {
            sink.error(
                Rule::MailDomain,
                path("people", &p.id, "upn"),
                format!("`{}` is not under `{}`", p.upn, w.domains.internal),
            );
        }
    }
    for m in &w.content.mailboxes {
        if let Some(p) = w.people.iter().find(|p| p.id == m.owner)
            && !m.address.eq_ignore_ascii_case(&p.email)
        {
            sink.error(
                Rule::MailDomain,
                path("mailboxes", &m.id, "address"),
                "the address is not its owner's",
            );
        }
    }
}
