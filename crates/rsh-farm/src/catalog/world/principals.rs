//! The principals of a world in a decoy's Kerberos realm: its people, service accounts and
//! domain-joined computers, and the persona's accounts.
//!
//! Name types, encryption types and SPN forms are the KDC product's, so the descriptor gives
//! them ([`WorldPrincipals`]). Principals the descriptor's directory writes itself keep
//! priority. A persona honey account becomes a principal with a planted key, taken from the
//! decoy's policy, never written here.

use std::collections::{BTreeMap, BTreeSet};

use rsh_proto_kerberos::crypto::Etype;
use rsh_proto_kerberos::principal::{
    BaitDescriptor, BaitRole, DirectoryDescriptor, PrincipalDescriptor, PrincipalKind,
    PrincipalState,
};
use serde::{Deserialize, Serialize};

use super::{Collection, DecoyWorld};

/// Most principals a world adds.
pub const MAX_WORLD_PRINCIPALS: usize = 100_000;

/// What a realm takes from the world.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorldPrincipals {
    /// Roots: `principals`.
    pub roots: Vec<String>,
    /// People (and administration accounts, and the persona's accounts). Absent: none.
    #[serde(default)]
    pub users: Option<Template>,
    /// Service accounts. Absent: none.
    #[serde(default)]
    pub services: Option<Template>,
    /// Domain-joined computers (`HOST$`). Absent: none.
    #[serde(default)]
    pub computers: Option<Template>,
}

/// What the principals of one kind have in common.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    /// name-type written when the canonical name is returned.
    pub name_type: i32,
    /// Whether an AS-REQ must carry pre-authentication.
    pub preauth_required: bool,
    /// Encryption types it has keys for.
    pub etypes: Vec<Etype>,
    /// Key version number.
    pub kvno: u32,
    /// Service principal names (`{name}`, `{fqdn}`, `{hostname}`, `{dns_domain}`).
    #[serde(default)]
    pub spns: Vec<String>,
}

struct Adding<'d> {
    descriptor: &'d mut DirectoryDescriptor,
    names: BTreeSet<String>,
    spns: BTreeSet<String>,
    added: usize,
}

impl Adding<'_> {
    fn push(
        &mut self,
        name: &str,
        kind: PrincipalKind,
        state: PrincipalState,
        t: &Template,
        spns: Vec<String>,
        bait: Option<BaitDescriptor>,
    ) -> Result<(), String> {
        if name.is_empty()
            || name.len() > 255
            || name.contains('/')
            || !self.names.insert(name.to_lowercase())
        {
            return Ok(());
        }
        let spns = spns
            .into_iter()
            .filter(|s| !s.split('/').any(str::is_empty) && self.spns.insert(s.to_lowercase()))
            .collect();
        self.added = self.added.saturating_add(1);
        if self.added > MAX_WORLD_PRINCIPALS {
            return Err(format!(
                "the world has more than {MAX_WORLD_PRINCIPALS} principals"
            ));
        }
        self.descriptor.principals.push(PrincipalDescriptor {
            name: vec![name.to_owned()],
            name_type: t.name_type,
            kind,
            state,
            preauth_required: t.preauth_required,
            spns,
            salt: None,
            etypes: t.etypes.clone(),
            iterations: None,
            kvno: t.kvno,
            bait,
            pac: None,
        });
        Ok(())
    }
}

fn spns_of(t: &Template, name: &str, fqdn: &str, hostname: &str, domain: &str) -> Vec<String> {
    t.spns
        .iter()
        .map(|s| {
            s.replace("{name}", name)
                .replace("{fqdn}", fqdn)
                .replace("{hostname}", hostname)
                .replace("{dns_domain}", domain)
        })
        .collect()
}

/// Adds the world's principals to `descriptor`; the number added.
pub fn merge(
    view: &DecoyWorld,
    spec: &WorldPrincipals,
    descriptor: &mut DirectoryDescriptor,
) -> Result<usize, String> {
    let selection = view.select(&spec.roots, &[Collection::Principals])?;
    if !selection.principals {
        return Err("world.roots does not take `principals`".into());
    }
    let mut a = Adding {
        names: descriptor
            .principals
            .iter()
            .map(|p| p.name.join("/").to_lowercase())
            .collect(),
        spns: descriptor
            .principals
            .iter()
            .flat_map(|p| p.spns.iter().map(|s| s.to_lowercase()))
            .collect(),
        descriptor,
        added: 0,
    };
    // The KDC has keys only for planted principals: each honey account that may use
    // Kerberos gets them from its password, so that what opens SMB or LDAP also gets a
    // ticket. Its token is the planted value's, else one named after the account.
    let tokens = view.password_tokens();
    let keyed: BTreeMap<String, String> = view
        .persona()
        .accounts
        .iter()
        .filter(|a| {
            a.honey
                && !a.disabled
                && a.password.is_some()
                && a.services.iter().any(|s| s == "*" || s == "kerberos")
        })
        .map(|a| {
            let name = a.username.to_lowercase();
            let id = tokens
                .get(&name)
                .cloned()
                .unwrap_or_else(|| format!("ht-krb-{name}"));
            (name, id)
        })
        .collect();
    let bait = |name: &str| {
        keyed.get(&name.to_lowercase()).map(|id| BaitDescriptor {
            role: BaitRole::HoneyAccount,
            honeytoken_id: id.clone(),
            password: None,
            password_from_auth_policy: true,
        })
    };
    let world = view.world();
    let domain = world.domains.internal.clone();
    if let Some(t) = &spec.users {
        for p in &world.people {
            let state = if p.disabled || p.left.is_some() {
                PrincipalState::Disabled
            } else {
                PrincipalState::Active
            };
            for account in std::iter::once(&p.account).chain(p.admin_account.iter()) {
                let spns = spns_of(t, account, "", "", &domain);
                a.push(account, PrincipalKind::User, state, t, spns, bait(account))?;
            }
        }
        for account in view
            .persona()
            .accounts
            .iter()
            .filter(|x| x.services.iter().any(|s| s == "*" || s == "kerberos"))
        {
            let state = if account.disabled {
                PrincipalState::Disabled
            } else {
                PrincipalState::Active
            };
            let name = &account.username;
            let spns = spns_of(t, name, "", "", &domain);
            a.push(name, PrincipalKind::User, state, t, spns, bait(name))?;
        }
    }
    if let Some(t) = &spec.services {
        for s in &world.service_accounts {
            let host = s
                .host
                .as_ref()
                .and_then(|id| world.hosts.iter().find(|h| &h.id == id));
            let spns = host.map_or_else(Vec::new, |h| {
                spns_of(
                    t,
                    &s.name,
                    &h.fqdn,
                    &h.hostname.to_lowercase(),
                    &h.dns_domain,
                )
            });
            a.push(
                &s.name,
                PrincipalKind::Service,
                PrincipalState::Active,
                t,
                spns,
                bait(&s.name),
            )?;
        }
    }
    if let Some(t) = &spec.computers {
        for h in world.hosts.iter().filter(|h| h.domain_joined) {
            let short = h
                .netbios_name
                .clone()
                .unwrap_or_else(|| h.hostname.to_uppercase());
            let name = format!("{short}$");
            let spns = spns_of(t, &name, &h.fqdn, &h.hostname.to_lowercase(), &h.dns_domain);
            a.push(
                &name,
                PrincipalKind::Machine,
                PrincipalState::Active,
                t,
                spns,
                None,
            )?;
        }
    }
    Ok(a.added)
}
