//! Pre-authentication decisions: the decoy persona's accounts ([`HoneyAuth`]) with a
//! [`ProofVerifier`] for every PA-ENC-TIMESTAMP encryption type, and the realm → account
//! domain mapping of the descriptor.
//!
//! The verifier derives the key from the account password and the salt the KDC announced
//! (the credential's challenge) and accepts when the timestamp decrypts (its integrity check
//! passes). It runs inside [`HoneyAuth`]: the password never leaves it. Derived keys are kept
//! in a small bounded cache so that a flood of attempts does not cost a key derivation each.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo};
use rsh_proto_kerberos::crypto::{self, Etype, Key};
use sha2::{Digest, Sha256};

use crate::shared::auth::HoneyAuth;

/// Engine service name (credential events, account `services`).
pub const SERVICE: &str = "kerberos";
/// Scheme prefix of PA-ENC-TIMESTAMP credentials (the engine appends the etype name).
pub const SCHEME_PREFIX: &str = "kerberos-pa-enc-timestamp-";
/// Derived keys kept.
const KEY_CACHE: usize = 64;

type CacheKey = (i32, Vec<u8>, [u8; 32], Option<u32>);

/// Keys derived from honey passwords, bounded.
#[derive(Default)]
struct KeyCache(Mutex<HashMap<CacheKey, Key>>);

impl KeyCache {
    fn key(
        &self,
        etype: Etype,
        password: &str,
        salt: &[u8],
        iterations: Option<u32>,
    ) -> Option<Key> {
        let fp: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        let k = (etype.id(), salt.to_vec(), fp, iterations);
        if let Some(key) = self.0.lock().get(&k) {
            return Some(key.clone());
        }
        let params = match (etype.default_iterations(), iterations) {
            (Some(_), Some(i)) => Some(i.to_be_bytes()),
            _ => None,
        };
        let key = crypto::string_to_key(
            etype,
            password.as_bytes(),
            salt,
            params.as_ref().map(|p| &p[..]),
        )
        .ok()?;
        let mut cache = self.0.lock();
        if cache.len() >= KEY_CACHE {
            cache.clear();
        }
        cache.insert(k, key.clone());
        Some(key)
    }
}

/// The decoy's policy for KDC pre-authentication and planted keys.
pub struct KerberosAuth {
    inner: HoneyAuth,
    /// Lower-cased realm or domain → account domain (`None`: accounts without a domain).
    domains: BTreeMap<String, Option<String>>,
}

impl std::fmt::Debug for KerberosAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KerberosAuth")
            .field("domains", &self.domains)
            .finish_non_exhaustive()
    }
}

impl KerberosAuth {
    /// The policy of one decoy. `iterations` gives the AES string-to-key iteration count of
    /// principals that do not use the default (lower-cased name → count).
    pub fn new(
        honey: &HoneyAuth,
        domains: &BTreeMap<String, String>,
        iterations: BTreeMap<String, u32>,
    ) -> Self {
        let cache = Arc::new(KeyCache::default());
        let iterations = Arc::new(iterations);
        let mut inner = honey.clone();
        for etype in Etype::ALL {
            let cache = cache.clone();
            let iterations = iterations.clone();
            let verifier = move |password: &str,
                                 cred: &CapturedCredential,
                                 salt: &[u8],
                                 cipher: &[u8]|
                  -> bool {
                let iters = cred
                    .username
                    .as_deref()
                    .and_then(|u| iterations.get(&u.to_lowercase()).copied());
                cache
                    .key(etype, password, salt, iters)
                    .is_some_and(|key| crypto::decrypt(&key, 1, cipher).is_ok())
            };
            inner = inner.with_verifier(
                &format!("{SCHEME_PREFIX}{}", etype.name()),
                Arc::new(verifier),
            );
        }
        Self {
            inner,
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

    fn map_domain(&self, domain: Option<&str>) -> Option<String> {
        let d = domain?;
        match self.domains.get(&d.to_lowercase()) {
            Some(mapped) => mapped.clone(),
            None => Some(d.to_owned()),
        }
    }

    /// The credential as the account table sees it.
    pub fn map(&self, cred: &CapturedCredential) -> CapturedCredential {
        let mut out = cred.clone();
        out.domain = self.map_domain(cred.domain.as_deref());
        out
    }

    /// The verdict on `cred` (a PA-ENC-TIMESTAMP is verified with the account's password).
    pub fn decide(&self, cred: &CapturedCredential) -> AuthDecision {
        self.inner.decide(SERVICE, &self.map(cred))
    }

    /// Whether `cred` names a honey account.
    pub fn is_honey(&self, cred: &CapturedCredential) -> bool {
        self.inner.is_honey_credential(cred)
    }

    /// Whether an account with a password exists for principal `user` of `realm`
    /// (configuration checks).
    pub fn has_account_password(&self, user: &str, realm: &str) -> bool {
        let domain = self.map_domain(Some(realm));
        self.inner.has_password(SERVICE, user, domain.as_deref())
    }
}

impl AuthPolicy for KerberosAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.inner.decide(service, &self.map(credential));
        Box::pin(async move { d })
    }

    // The engine derives planted keys from it; the farm's own code never calls it.
    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        let domain = self.map_domain(domain);
        self.inner.known_password(service, user, domain.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::CapturedSecret;

    fn policy() -> KerberosAuth {
        let persona: rsh_core::persona::Persona = serde_yaml_ng::from_str(
            r"
persona: dc-test
host: { hostname: dc01, dns_domain: corp.example, netbios_domain: CORP }
os: { family: illustrative, name: Illustrative, version: '1' }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: alice, domain: CORP, password: pw-alice, role: user, honey: true, services: [kerberos] }
",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let mut domains = BTreeMap::new();
        domains.insert("CORP.EXAMPLE".to_owned(), "CORP".to_owned());
        KerberosAuth::new(
            &HoneyAuth::from_persona(&persona),
            &domains,
            BTreeMap::new(),
        )
    }

    fn attempt(etype: Etype, password: &str) -> CapturedCredential {
        let env = rsh_base::TestEnv::default();
        let salt = b"CORP.EXAMPLEalice";
        let key = crypto::string_to_key(etype, password.as_bytes(), salt, None)
            .unwrap_or_else(|e| panic!("{e}"));
        let cipher =
            crypto::encrypt_with_env(&key, 1, b"timestamp", &env).unwrap_or_else(|e| panic!("{e}"));
        CapturedCredential {
            mechanism: "kerberos-pa-enc-timestamp".into(),
            username: Some("alice".into()),
            domain: Some("CORP.EXAMPLE".into()),
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: format!("{SCHEME_PREFIX}{}", etype.name()),
                challenge: salt.to_vec(),
                response: cipher,
                crackable: None,
            },
        }
    }

    #[test]
    fn pa_enc_timestamp_is_verified_with_the_account_password() {
        let p = policy();
        for e in [Etype::Aes256Sha1, Etype::Aes128Sha1, Etype::Rc4Hmac] {
            assert!(
                matches!(
                    p.decide(&attempt(e, "pw-alice")),
                    AuthDecision::Accept { .. }
                ),
                "{e:?}"
            );
            assert_eq!(
                p.decide(&attempt(e, "wrong")),
                AuthDecision::Reject,
                "{e:?}"
            );
        }
        // The realm maps to the account domain; an unknown realm does not.
        let mut c = attempt(Etype::Aes256Sha1, "pw-alice");
        c.domain = Some("OTHER.EXAMPLE".into());
        assert_eq!(p.decide(&c), AuthDecision::Reject);
        assert_eq!(
            p.known_password(SERVICE, "alice", Some("corp.example")),
            Some("pw-alice".into())
        );
    }
}
