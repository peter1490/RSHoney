//! Bind decisions: the decoy persona's accounts ([`HoneyAuth`]) seen through the directory.
//!
//! The engine captures a bind name as the client wrote it: a DN, `DOMAIN\user`,
//! `user@domain` or a bare name. [`LdapAuth`] maps it to an account of the persona — a DN
//! through `accounts.names` or the directory entry it names and the descriptor's
//! `accounts.dn_attribute`, a domain through `accounts.domains` — and asks [`HoneyAuth`]. It
//! never reads a password itself.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo};
use rsh_proto_ldap::DirectoryStore;

use crate::shared::auth::HoneyAuth;

/// Engine service name (credential events, account `services`).
pub const SERVICE: &str = "ldap";

/// The decoy's accept/reject policy for directory binds.
pub struct LdapAuth {
    inner: HoneyAuth,
    directory: Arc<dyn DirectoryStore>,
    dn_attribute: Option<String>,
    /// Normalised DN → account, for DNs that are not entries.
    names: BTreeMap<String, String>,
    /// Lower-cased client domain → account domain (`None`: accounts without a domain).
    domains: BTreeMap<String, Option<String>>,
}

impl std::fmt::Debug for LdapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapAuth")
            .field("dn_attribute", &self.dn_attribute)
            .field("domains", &self.domains)
            .finish_non_exhaustive()
    }
}

impl LdapAuth {
    /// The policy of one decoy: `domains` maps client domains to account domains (an empty
    /// value: no domain).
    pub fn new(
        inner: HoneyAuth,
        directory: Arc<dyn DirectoryStore>,
        dn_attribute: Option<String>,
        names: &BTreeMap<String, String>,
        domains: &BTreeMap<String, String>,
    ) -> Self {
        let canonical = dn_attribute.map(|a| directory.schema().canonical(&a));
        let names = names
            .iter()
            .map(|(dn, account)| {
                let ndn = directory
                    .schema()
                    .normalize_dn(dn.as_bytes())
                    .unwrap_or_else(|_| dn.clone());
                (ndn, account.clone())
            })
            .collect();
        Self {
            inner,
            directory,
            dn_attribute: canonical,
            names,
            domains: domains
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_lowercase(),
                        (!v.trim().is_empty()).then(|| v.trim().to_owned()),
                    )
                })
                .collect(),
        }
    }

    /// The accounts table.
    pub fn honey(&self) -> &HoneyAuth {
        &self.inner
    }

    /// The account name a DN designates: `names`, else the entry it names through
    /// `dn_attribute`.
    fn account_of_dn(&self, dn: &str) -> Option<String> {
        let ndn = self.directory.schema().normalize_dn(dn.as_bytes()).ok()?;
        if let Some(name) = self.names.get(&ndn) {
            return Some(name.clone());
        }
        let key = self.dn_attribute.as_deref()?;
        let id = self.directory.lookup(&ndn)?;
        let entry = self.directory.entry(id)?;
        let value = entry.get(key)?.values.first()?;
        let name = std::str::from_utf8(&value.bytes).ok()?.trim();
        (!name.is_empty()).then(|| name.to_owned())
    }

    fn map_domain(&self, domain: Option<&str>) -> Option<String> {
        let d = domain?;
        match self.domains.get(&d.to_lowercase()) {
            Some(mapped) => mapped.clone(),
            None => Some(d.to_owned()),
        }
    }

    /// The credential as the account table sees it: same secret, the account's name and
    /// domain.
    pub fn map(&self, cred: &CapturedCredential) -> CapturedCredential {
        let mut out = cred.clone();
        if let Some(user) = cred.username.as_deref()
            && user.contains('=')
        {
            out.username = self.account_of_dn(user);
            out.domain = None;
            return out;
        }
        out.domain = self.map_domain(cred.domain.as_deref());
        out
    }

    /// The verdict on `cred`. A DN bind's identity is the DN as the client wrote it, not the
    /// account name: personas name privileged identities by DN.
    pub fn decide(&self, service: &str, cred: &CapturedCredential) -> AuthDecision {
        let decision = self.inner.decide(service, &self.map(cred));
        match (decision, cred.username.as_deref()) {
            (AuthDecision::Accept { .. }, Some(dn)) if dn.contains('=') => AuthDecision::Accept {
                principal: dn.to_owned(),
            },
            (decision, _) => decision,
        }
    }

    /// Whether `cred` names a honey account.
    pub fn is_honey(&self, cred: &CapturedCredential) -> bool {
        self.inner.is_honey_credential(&self.map(cred))
    }

    /// The account name `cred` designates, when it maps to a different name (a DN bind).
    pub fn account_name(&self, cred: &CapturedCredential) -> Option<String> {
        let mapped = self.map(cred);
        (mapped.username != cred.username)
            .then_some(mapped.username)
            .flatten()
    }
}

impl AuthPolicy for LdapAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(service, credential);
        Box::pin(async move { d })
    }

    // Engines (the NTLM exchange) derive keys from it; the farm's own code never calls it.
    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        if user.contains('=') {
            let account = self.account_of_dn(user)?;
            return self.inner.known_password(service, &account, None);
        }
        let domain = self.map_domain(domain);
        self.inner.known_password(service, user, domain.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::CapturedSecret;
    use rsh_proto_ldap::MemDirectory;

    const DIRECTORY: &str = r#"
schema:
  default_syntax: case_ignore
  attributes:
    - { name: objectClass }
    - { name: uid }
    - { name: dc }
naming_contexts: ["dc=corp,dc=example"]
entries:
  - dn: dc=corp,dc=example
    attributes: { objectClass: [top, domain], dc: corp }
  - dn: uid=alice,dc=corp,dc=example
    attributes: { objectClass: [top, person], uid: alice }
"#;

    fn policy() -> LdapAuth {
        let persona: rsh_core::persona::Persona = serde_yaml_ng::from_str(
            r"
persona: dc-test
host: { hostname: dc01, dns_domain: corp.example, netbios_domain: CORP }
os: { family: windows, name: Illustrative, version: '1' }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: alice, domain: CORP, password: pw-alice, role: user, honey: true, services: [ldap] }
",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let dir = MemDirectory::from_yaml(DIRECTORY).unwrap_or_else(|e| panic!("{e}"));
        let mut domains = BTreeMap::new();
        domains.insert("corp.example".to_owned(), "CORP".to_owned());
        let mut names = BTreeMap::new();
        names.insert(
            "CN=Manager, DC=corp,DC=example".to_owned(),
            "alice".to_owned(),
        );
        LdapAuth::new(
            HoneyAuth::from_persona(&persona),
            Arc::new(dir),
            Some("UID".into()),
            &names,
            &domains,
        )
    }

    fn cred(user: &str, domain: Option<&str>, pw: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "simple-bind".into(),
            username: Some(user.into()),
            domain: domain.map(str::to_owned),
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: pw.into(),
            },
        }
    }

    #[test]
    fn dn_upn_and_down_level_names_reach_the_account() {
        let p = policy();
        let ok =
            |c: &CapturedCredential| matches!(p.decide(SERVICE, c), AuthDecision::Accept { .. });
        assert!(ok(&cred("uid=alice,dc=corp,dc=example", None, "pw-alice")));
        assert!(ok(&cred(
            "UID=Alice, DC=corp, DC=example",
            None,
            "pw-alice"
        )));
        assert!(ok(&cred("alice", Some("corp.example"), "pw-alice")));
        assert!(ok(&cred("alice", Some("CORP"), "pw-alice")));
        assert!(ok(&cred("alice", None, "pw-alice")));
        assert!(!ok(&cred("alice", Some("OTHER"), "pw-alice")));
        assert!(!ok(&cred("uid=alice,dc=corp,dc=example", None, "wrong")));
        // The identity of a DN bind is the DN.
        assert_eq!(
            p.decide(
                SERVICE,
                &cred("UID=Alice,DC=Corp,DC=Example", None, "pw-alice")
            ),
            AuthDecision::Accept {
                principal: "UID=Alice,DC=Corp,DC=Example".into()
            }
        );
        // A DN that is no entry, named by `accounts.names`, however it is written.
        assert!(ok(&cred("cn=manager,dc=corp,dc=example", None, "pw-alice")));
        assert!(!ok(&cred("cn=manager,dc=corp,dc=example", None, "wrong")));
        assert!(!ok(&cred(
            "uid=nobody,dc=corp,dc=example",
            None,
            "pw-alice"
        )));
        assert!(!ok(&cred("uid=alice,dc=", None, "pw-alice")));
        assert!(p.is_honey(&cred("uid=alice,dc=corp,dc=example", None, "")));
        assert_eq!(
            p.account_name(&cred("uid=alice,dc=corp,dc=example", None, "")),
            Some("alice".into())
        );
        assert_eq!(p.account_name(&cred("alice", None, "")), None);
    }
}
