//! The engine with the captured Samba 4.22.11 AD DC persona: persona, directory and NTLM
//! persona from `tests/fixtures/captured-samba-ad-4.22.11/`, the lab's fictional accounts as
//! the password policy, the real NTLM exchange of `rsh-proto-ntlm`, and a rustls
//! StartTLS/LDAPS upgrader whose certificate is the one channel bindings are judged against.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
};
use rsh_proto_ldap::{
    BasicHandler, DirectoryStore, LdapHandler, LdapPersona, MemDirectory, WriteOverlay,
};
use rsh_proto_ntlm::{NtlmFactory, NtlmPersona};
use sha2::{Digest, Sha256};

use crate::engine::{Fixture, RustlsUpgrader};

/// Directory of the captured fixtures.
pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-samba-ad-4.22.11")
}

/// The captured persona and directory.
pub fn load() -> Fixture {
    let read = |n: &str| {
        let p = fixture_dir().join(n);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let persona = LdapPersona::from_yaml(&read("persona.yaml")).expect("persona");
    let directory = MemDirectory::from_yaml(&read("directory.yaml")).expect("directory");
    Fixture {
        persona: Arc::new(persona),
        directory: Arc::new(directory),
    }
}

/// The NTLM persona in `dir`.
pub fn ntlm_persona(dir: &Path) -> NtlmPersona {
    let p = dir.join("ntlm.yaml");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_yaml_ng::from_str(&text).expect("ntlm persona")
}

/// The accounts the lab's `seed.sh` creates (fictional), by lower-cased sAMAccountName.
pub struct Accounts {
    directory: Arc<MemDirectory>,
    passwords: HashMap<&'static str, &'static str>,
}

impl Accounts {
    pub fn new(directory: Arc<MemDirectory>) -> Self {
        let passwords = HashMap::from([
            ("administrator", "LabAdmin-2026!"),
            ("jsmith", "Northwind2026!"),
            ("mlopez", "Welcome123"),
            ("dpatel", "P@ssw0rd-IT"),
            ("tbaker", "Spring2025!"),
            ("ewilson", "Autumn2024!"),
            ("newstarter", "Changeme123!"),
            ("night-ops", "NightShift-2026"),
            ("kiosk", "Kiosk-2026!"),
            ("svc-backup", "Backup-2019!"),
            ("svc-sql", "SqlSvc-2020!"),
            ("svc-legacy", "Legacy-2015!"),
        ]);
        Self {
            directory,
            passwords,
        }
    }

    /// The password of the account a user name designates: a DN, `name@domain` or a bare
    /// sAMAccountName (the persona decides which of them bind).
    fn password(&self, user: &str) -> Option<&'static str> {
        let sam = if user.contains('=') {
            let store: &dyn DirectoryStore = self.directory.as_ref();
            let ndn = store.schema().normalize_dn(user.as_bytes()).ok()?;
            let entry = store.entry(store.lookup(&ndn)?)?;
            let name = entry
                .attributes
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case("sAMAccountName"))?;
            String::from_utf8(name.values.first()?.bytes.to_vec()).ok()?
        } else {
            user.split('@').next()?.to_owned()
        };
        self.passwords.get(sam.to_lowercase().as_str()).copied()
    }
}

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async move {
            let Some(user) = &credential.username else {
                // An anonymous exchange (no user, no response) is let in as nobody.
                return match credential.secret {
                    CapturedSecret::None => AuthDecision::Accept {
                        principal: String::new(),
                    },
                    _ => AuthDecision::Reject,
                };
            };
            match (&credential.secret, self.password(user)) {
                (CapturedSecret::Plaintext { password }, Some(p)) if password == p => {
                    AuthDecision::Accept {
                        principal: user.clone(),
                    }
                }
                // The NTLM factory verifies the response against `known_password` itself
                // and asks the policy only if it does not fail.
                (CapturedSecret::ChallengeResponse { .. }, Some(_)) => AuthDecision::Accept {
                    principal: user.clone(),
                },
                _ => AuthDecision::Reject,
            }
        })
    }

    fn known_password(&self, _service: &str, user: &str, _domain: Option<&str>) -> Option<String> {
        self.password(user).map(str::to_owned)
    }
}

/// The handler and the TLS upgrader of one run.
pub fn handler(fx: &Fixture, env: Arc<dyn Env>) -> (Arc<dyn LdapHandler>, Arc<RustlsUpgrader>) {
    let (tls, certificate) = RustlsUpgrader::self_signed_with_certificate();
    let tls = Arc::new(tls);
    let handler = handler_with(fx, env, tls.clone(), &certificate, &fixture_dir());
    (handler, tls)
}

/// [`handler`] over `directory` instead of the fixture's own store.
pub fn handler_over(
    fx: &Fixture,
    env: Arc<dyn Env>,
    directory: Arc<dyn DirectoryStore>,
) -> (Arc<dyn LdapHandler>, Arc<RustlsUpgrader>) {
    let (tls, certificate) = RustlsUpgrader::self_signed_with_certificate();
    let tls = Arc::new(tls);
    let handler = build(
        fx,
        env,
        tls.clone(),
        &certificate,
        &fixture_dir(),
        directory,
    );
    (handler, tls)
}

/// The handler behind `tls`, whose certificate (DER) is `certificate`; `dir` holds the NTLM
/// persona.
pub fn handler_with(
    fx: &Fixture,
    env: Arc<dyn Env>,
    tls: Arc<RustlsUpgrader>,
    certificate: &[u8],
    dir: &Path,
) -> Arc<dyn LdapHandler> {
    build(fx, env, tls, certificate, dir, fx.directory.clone())
}

fn build(
    fx: &Fixture,
    env: Arc<dyn Env>,
    tls: Arc<RustlsUpgrader>,
    certificate: &[u8],
    dir: &Path,
    directory: Arc<dyn DirectoryStore>,
) -> Arc<dyn LdapHandler> {
    let accounts = Arc::new(Accounts::new(fx.directory.clone()));
    let factory =
        NtlmFactory::new(Arc::new(ntlm_persona(dir)), accounts.clone(), env).expect("factory");
    let handler = BasicHandler::new(directory, accounts)
        .with_tls(tls)
        .with_token_exchange(Arc::new(factory))
        .with_tls_server_end_point(Sha256::digest(certificate).to_vec())
        .with_overlay(Arc::new(WriteOverlay::new()));
    Arc::new(handler)
}
