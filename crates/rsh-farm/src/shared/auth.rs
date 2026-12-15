//! The authentication policy built from a persona's accounts.
//!
//! An account accepts a service when it lists it (or `*`) and is not disabled. A credential
//! is accepted when its user name (case-insensitive) and domain (when both sides give one)
//! match and the plain-text password is the account's. Decisions are immediate (an
//! in-memory table), which NTLM verification requires.

use std::sync::Arc;

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_core::persona::Persona;

#[derive(Clone, Debug)]
struct Entry {
    username: String,
    domain: Option<String>,
    password: Option<String>,
    honey: bool,
    services: Vec<String>,
}

/// Accept/reject verdicts from the persona's account table.
#[derive(Clone, Debug, Default)]
pub struct HoneyAuth {
    accounts: Arc<Vec<Entry>>,
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

impl HoneyAuth {
    /// The table of `persona`'s enabled accounts.
    pub fn from_persona(persona: &Persona) -> Self {
        let accounts = persona
            .accounts
            .iter()
            .filter(|a| !a.disabled)
            .map(|a| Entry {
                username: a.username.clone(),
                domain: a.domain.clone(),
                password: a.password.clone(),
                honey: a.honey,
                services: a.services.clone(),
            })
            .collect();
        Self {
            accounts: Arc::new(accounts),
        }
    }

    fn find(&self, service: &str, user: &str, domain: Option<&str>) -> Option<&Entry> {
        self.accounts.iter().find(|a| {
            same(&a.username, user)
                && a.services.iter().any(|s| s == "*" || same(s, service))
                && match (&a.domain, domain) {
                    (Some(x), Some(y)) => same(x, y),
                    _ => true,
                }
        })
    }

    /// Whether `user` is a honey account (for any service).
    pub fn is_honey(&self, user: &str) -> bool {
        self.accounts
            .iter()
            .any(|a| a.honey && same(&a.username, user))
    }

    /// Whether `cred` names a honey account.
    pub fn is_honey_credential(&self, cred: &CapturedCredential) -> bool {
        cred.username.as_deref().is_some_and(|u| self.is_honey(u))
    }

    /// The synchronous verdict.
    pub fn decide(&self, service: &str, cred: &CapturedCredential) -> AuthDecision {
        let Some(user) = cred.username.as_deref() else {
            return AuthDecision::Reject;
        };
        let Some(entry) = self.find(service, user, cred.domain.as_deref()) else {
            return AuthDecision::Reject;
        };
        match (&cred.secret, &entry.password) {
            (CapturedSecret::Plaintext { password }, Some(expected)) if password == expected => {
                AuthDecision::Accept {
                    principal: match &entry.domain {
                        Some(d) => format!("{d}\\{}", entry.username),
                        None => entry.username.clone(),
                    },
                }
            }
            _ => AuthDecision::Reject,
        }
    }
}

impl AuthPolicy for HoneyAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(service, credential);
        Box::pin(async move { d })
    }

    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        self.find(service, user, domain)
            .and_then(|e| e.password.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn persona() -> Persona {
        Persona::from_yaml_str(
            r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: admin, password: "correct-horse", role: administrator, honey: true, services: [http] }
  - { username: svc, password: "x", role: service, services: ["*"], disabled: true }
"#,
        )
        .expect("persona")
    }

    fn cred(user: &str, pw: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "basic".into(),
            username: Some(user.into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: pw.into(),
            },
        }
    }

    #[test]
    fn accepts_only_the_honey_password_for_the_listed_service() {
        let a = HoneyAuth::from_persona(&persona());
        assert!(matches!(
            a.decide("http", &cred("ADMIN", "correct-horse")),
            AuthDecision::Accept { .. }
        ));
        assert_eq!(
            a.decide("http", &cred("admin", "nope")),
            AuthDecision::Reject
        );
        assert_eq!(
            a.decide("ssh", &cred("admin", "correct-horse")),
            AuthDecision::Reject
        );
        assert_eq!(a.decide("http", &cred("svc", "x")), AuthDecision::Reject);
        assert!(a.is_honey("admin"));
        assert_eq!(
            a.known_password("http", "admin", None).as_deref(),
            Some("correct-horse")
        );
    }
}
