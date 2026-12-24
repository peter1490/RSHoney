//! Persona derivation: a world and one of its hosts give an `rsh-core` persona fact sheet.
//!
//! The persona carries the host's identity, operating system, addresses, install and patch
//! dates, last boot, current certificates, the accounts that exist on it (local
//! administrator, domain administrators, service accounts) and the honey accounts whose
//! credentials were planted elsewhere in the world for this host, plus content roots pointing
//! back at the world's file trees, mailboxes, CMS sites, shells and logs.

use std::collections::BTreeSet;

use rsh_core::persona::{
    Account, AccountRole, AddressSpec, CertificateSpec, ContentRoot, HostIdentity, OsInfo,
    PatchLevel, Persona, WorldRef,
};
use serde_json::{Map, Value, json};

use crate::error::WorldError;
use crate::generate::{secs, ts};
use crate::model::{AdminLevel, HostId, HostRole, Issuer, TokenKind, World};
use crate::text::slug;
use crate::tokens::slot_value;

fn persona_slug(world: &World, hostname: &str) -> String {
    let s = slug(&format!("{}-{}", world.meta.id, hostname));
    let s: String = s.chars().take(64).collect();
    s.trim_end_matches('-').to_owned()
}

/// Derives the persona of host `host` of `world`.
pub fn derive_persona(world: &World, host: &HostId) -> Result<Persona, WorldError> {
    let h =
        world
            .hosts
            .iter()
            .find(|h| &h.id == host)
            .ok_or_else(|| WorldError::UnknownEntity {
                kind: "host",
                id: host.to_string(),
            })?;
    let now = secs(world.meta.reference_time);
    let joined = h.domain_joined;
    let identity = HostIdentity {
        hostname: h.hostname.to_ascii_lowercase(),
        fqdn: Some(h.fqdn.clone()),
        netbios_name: h.netbios_name.clone(),
        dns_domain: Some(h.dns_domain.clone()),
        netbios_domain: joined.then(|| world.domains.netbios.clone()),
        forest: joined.then(|| world.domains.forest.clone()),
    };
    let os = OsInfo {
        family: {
            let f = slug(&h.os.family);
            if f.is_empty() {
                "unknown".into()
            } else {
                f.chars().take(32).collect()
            }
        },
        name: h.os.name.clone(),
        version: h.os.version.clone(),
        build: h.os.build.clone(),
        edition: h.os.edition.clone(),
        release_date: Some(ts(h.os.released.midnight_utc())),
    };
    let mut addresses = Vec::new();
    for a in &h.addresses {
        let prefix = world
            .address_plan
            .subnets
            .iter()
            .find(|s| s.id == a.subnet)
            .map(|s| s.network.prefix());
        addresses.push(AddressSpec {
            ip: a.ip.into(),
            interface: Some(a.interface.clone()),
            prefix_len: prefix,
            mac: Some(a.mac.to_string()),
        });
        if let Some(ip6) = a.ip6 {
            addresses.push(AddressSpec {
                ip: ip6.into(),
                interface: Some(a.interface.clone()),
                prefix_len: Some(64),
                mac: Some(a.mac.to_string()),
            });
        }
    }
    if h.role.is_network_device()
        && let Some(pip) = h.public_ip
        && !addresses.iter().any(|a| a.ip == std::net::IpAddr::V4(pip))
    {
        addresses.push(AddressSpec {
            ip: pip.into(),
            interface: None,
            prefix_len: world
                .address_plan
                .subnets
                .iter()
                .find(|s| s.network.contains(pip))
                .map(|s| s.network.prefix()),
            mac: None,
        });
    }

    // Current certificates: the newest of each chain, valid at the reference time or the most
    // recent if none is.
    let successors: BTreeSet<&crate::model::CertId> = world
        .certificates
        .iter()
        .filter_map(|c| c.predecessor.as_ref())
        .collect();
    let mut certificates = Vec::new();
    for c in world
        .certificates
        .iter()
        .filter(|c| &c.host == host && !c.is_ca && !successors.contains(&c.id))
        .filter(|c| secs(c.not_before) <= now)
    {
        let mut parameters = Map::new();
        parameters.insert("world_certificate".into(), json!(c.id.as_str()));
        parameters.insert(
            "issuer_kind".into(),
            json!(match &c.issuer {
                Issuer::SelfSigned => "self_signed",
                Issuer::InternalCa { .. } => "internal_ca",
                Issuer::Public => "public",
            }),
        );
        if let Some(org) = &c.subject_org {
            parameters.insert("subject_o".into(), json!(org));
        }
        certificates.push(CertificateSpec {
            id: c.id.to_string(),
            usage: c.usage.clone(),
            reference: None,
            template: Some(c.practice.clone()),
            subject_cn: c.subject_cn.clone(),
            subject_alt_names: c.subject_alt_names.clone(),
            issuer_cn: Some(c.issuer_cn.clone()),
            self_signed: c.issuer == Issuer::SelfSigned,
            not_before: c.not_before,
            not_after: c.not_after,
            key_algorithm: Some(c.key_algorithm.clone()),
            key_bits: Some(c.key_bits),
            serial: Some(c.serial.clone()),
            parameters,
        });
    }

    // Accounts.
    let domain = joined.then(|| world.domains.netbios.clone());
    let mut accounts: Vec<Account> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut push = |accounts: &mut Vec<Account>, a: Account| {
        let key = (
            a.domain.clone().unwrap_or_default().to_ascii_lowercase(),
            a.username.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            accounts.push(a);
        }
    };
    if let Some(local) = &h.local_admin {
        push(
            &mut accounts,
            Account {
                username: local.clone(),
                domain: None,
                password: None,
                role: AccountRole::Administrator,
                honey: false,
                services: Vec::new(),
                display_name: None,
                email: None,
                created: Some(h.installed),
                disabled: false,
            },
        );
    }
    for r in world.admin_relations.iter().filter(|r| &r.host == host) {
        let Some(p) = world.people.iter().find(|p| p.id == r.person) else {
            continue;
        };
        let username = p.admin_account.clone().unwrap_or_else(|| p.account.clone());
        push(
            &mut accounts,
            Account {
                username,
                domain: domain.clone(),
                password: None,
                role: match r.level {
                    AdminLevel::Full => AccountRole::Administrator,
                    AdminLevel::Operator => AccountRole::Operator,
                    AdminLevel::ReadOnly => AccountRole::ReadOnly,
                },
                honey: false,
                services: Vec::new(),
                display_name: Some(p.display_name.clone()),
                email: joined.then(|| p.email.clone()),
                // A domain account predates the host; a local one is created on it.
                created: Some(if joined { p.account_created } else { r.since }),
                disabled: p.disabled,
            },
        );
    }
    for s in world
        .service_accounts
        .iter()
        .filter(|s| s.host.as_ref() == Some(host))
    {
        push(
            &mut accounts,
            Account {
                username: s.name.clone(),
                domain: domain.clone(),
                password: None,
                role: AccountRole::Service,
                honey: false,
                services: Vec::new(),
                display_name: None,
                email: None,
                created: Some(s.created),
                disabled: false,
            },
        );
    }
    // Honey accounts: credentials planted elsewhere for this host, once minted.
    for slot in world.tokens.slots.iter().filter(|s| {
        s.context.target_host.as_ref() == Some(host)
            && s.kind == TokenKind::Password
            && s.context.account.is_some()
    }) {
        let (Some(account), Some(value)) = (&slot.context.account, slot_value(world, &slot.id))
        else {
            continue;
        };
        let service = slot.context.service.clone().unwrap_or_else(|| "*".into());
        let key = (String::new(), account.to_ascii_lowercase());
        // A honey credential replaces the plain local entry of the same name.
        if let Some(existing) = accounts.iter_mut().find(|a| {
            (
                a.domain.clone().unwrap_or_default().to_ascii_lowercase(),
                a.username.to_ascii_lowercase(),
            ) == key
                || a.username.eq_ignore_ascii_case(account)
        }) {
            existing.password = Some(value.to_owned());
            existing.honey = true;
            if !existing.services.contains(&service) {
                existing.services.push(service);
            }
            continue;
        }
        push(
            &mut accounts,
            Account {
                username: account.clone(),
                domain: None,
                password: Some(value.to_owned()),
                role: AccountRole::User,
                honey: true,
                services: vec![service],
                display_name: None,
                email: None,
                created: Some(slot.created.max(h.installed)),
                disabled: false,
            },
        );
    }

    // Content roots pointing back into the world.
    let source = |collection: &str, id: &str| format!("world:{}/{collection}/{id}", world.meta.id);
    let mut content_roots = Vec::new();
    for t in world.content.file_trees.iter().filter(|t| &t.host == host) {
        content_roots.push(ContentRoot {
            name: t.name.clone(),
            source: source("file_trees", t.id.as_str()),
            mount: None,
        });
    }
    if world.content.mailboxes.iter().any(|m| &m.host == host) {
        content_roots.push(ContentRoot {
            name: "mailboxes".into(),
            source: source("mailboxes", "*"),
            mount: None,
        });
    }
    for c in world.content.cms_sites.iter().filter(|c| &c.host == host) {
        content_roots.push(ContentRoot {
            name: "cms".into(),
            source: source("cms_sites", c.id.as_str()),
            mount: None,
        });
    }
    for c in world
        .content
        .device_configs
        .iter()
        .filter(|c| &c.host == host)
    {
        content_roots.push(ContentRoot {
            name: "config".into(),
            source: source("device_configs", c.id.as_str()),
            mount: None,
        });
    }
    for z in world
        .content
        .dns_zones
        .iter()
        .filter(|z| z.host.as_ref() == Some(host))
    {
        content_roots.push(ContentRoot {
            name: format!("dns-{}", z.name),
            source: source("dns_zones", z.id.as_str()),
            mount: None,
        });
    }
    for s in world.content.shells.iter().filter(|s| &s.host == host) {
        content_roots.push(ContentRoot {
            name: "shell".into(),
            source: source("shells", s.id.as_str()),
            mount: None,
        });
    }
    for l in world.content.log_streams.iter().filter(|l| &l.host == host) {
        content_roots.push(ContentRoot {
            name: format!("log-{}", l.name),
            source: source("log_streams", l.id.as_str()),
            mount: Some(l.path.clone()),
        });
    }
    let system = world.content.host_systems.iter().find(|s| &s.host == host);
    if let Some(system) = system {
        content_roots.push(ContentRoot {
            name: "system".into(),
            source: source("host_systems", system.id.as_str()),
            mount: Some("/".into()),
        });
    }

    let mut facts = Map::new();
    let site = world.sites.iter().find(|s| s.id == h.site);
    facts.insert("world_host".into(), json!(h.id.as_str()));
    facts.insert("role".into(), json!(h.role.as_str()));
    facts.insert("decoy".into(), json!(h.decoy));
    facts.insert("exposed".into(), json!(h.exposed));
    if let Some(site) = site {
        facts.insert(
            "site".into(),
            json!({ "code": site.code, "city": site.city }),
        );
    }
    facts.insert("organisation".into(), json!(world.organisation.name));
    if !h.description.is_empty() {
        facts.insert("description".into(), json!(h.description));
    }
    if let Some(serial) = &h.serial {
        facts.insert("serial".into(), json!(serial));
    }
    if let Some(p) = h.public_ip {
        facts.insert("public_ip".into(), json!(p.to_string()));
    }
    if let Some(p) = h.public_ip6 {
        facts.insert("public_ip6".into(), json!(p.to_string()));
    }
    if !h.public_names.is_empty() {
        facts.insert("public_names".into(), json!(h.public_names));
    }
    if !h.applications.is_empty() {
        facts.insert(
            "applications".into(),
            Value::Array(
                h.applications
                    .iter()
                    .map(|a| json!({ "product": a.product, "name": a.name, "version": a.version, "installed": a.installed.to_string() }))
                    .collect(),
            ),
        );
    }
    if let Some(system) = system {
        let banners = captured_banners(world, system, &h.fqdn);
        if !banners.is_empty() {
            facts.insert("banners".into(), Value::Object(banners));
        }
    }
    if h.role == HostRole::DomainController {
        facts.insert(
            "domain".into(),
            json!({ "dns": world.domains.internal, "netbios": world.domains.netbios }),
        );
    }

    let patch = h.patch.as_ref().map(|p| PatchLevel {
        level: p.level.clone(),
        installed: p.installed,
        released: Some(ts(p.released.midnight_utc())),
    });
    Ok(Persona {
        persona: persona_slug(world, &h.hostname),
        id: None,
        world: Some(WorldRef {
            id: world.meta.id.clone(),
            organisation: Some(world.organisation.name.clone()),
        }),
        host: identity,
        os,
        addresses,
        timezone: world.organisation.calendar.zone.iana.clone(),
        install_date: h.installed,
        patch,
        last_boot: h.last_boot,
        certificates,
        accounts,
        content_roots,
        facts,
    })
}

/// The first lines the host's services send, as captured, for those whose package the host
/// has in the captured version (another version may greet differently).
fn captured_banners(
    world: &World,
    system: &crate::system::HostSystem,
    fqdn: &str,
) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(image) = world
        .content
        .system_images
        .iter()
        .find(|i| i.id == system.image)
    else {
        return out;
    };
    for banner in &image.image.banners {
        if system.version_of(image, &banner.package, world.meta.reference_time)
            == Some(banner.version.as_str())
        {
            out.insert(
                banner.service.clone(),
                json!(banner.text.replace("@HOST@", fqdn)),
            );
        }
    }
    out
}

/// The persona of `host` as YAML (the exported fact sheet).
pub fn persona_yaml(world: &World, host: &HostId) -> Result<String, WorldError> {
    let p = derive_persona(world, host)?;
    p.to_yaml_string()
        .map_err(|e| WorldError::Generation(format!("persona export: {e}")))
}

/// Personas of every decoy host of the world.
pub fn decoy_personas(world: &World) -> Result<Vec<Persona>, WorldError> {
    world
        .hosts
        .iter()
        .filter(|h| h.decoy)
        .map(|h| derive_persona(world, &h.id))
        .collect()
}
