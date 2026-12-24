//! The engine with the captured OpenLDAP 2.6.10 persona, as the parity test and the lab
//! candidate serve it: persona and directory from `tests/fixtures/captured-openldap-2.6.10/`,
//! the lab's fictional credentials as the password policy, and a rustls StartTLS/LDAPS
//! upgrader (the lab certificate when given, else a throw-away one).
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, TlsSummary, TlsUpgrader, UpgradeError,
};
use rsh_proto_ldap::{
    BasicHandler, DirectoryStore, LdapHandler, LdapPersona, MemDirectory, WriteOverlay,
    serve_connection,
};

use super::scenario::{self, BoxStream, Scenario, Transcript};
use super::tlsclient;

/// Directory of the captured fixtures.
pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-openldap-2.6.10")
}

/// The captured persona and directory.
#[derive(Clone)]
pub struct Fixture {
    pub persona: Arc<LdapPersona>,
    pub directory: Arc<MemDirectory>,
}

/// Loads the fixtures from `dir`.
pub fn load(dir: &Path) -> Fixture {
    let read = |n: &str| {
        let p = dir.join(n);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let persona = LdapPersona::from_yaml(&read("persona.yaml")).expect("persona");
    let directory = MemDirectory::from_yaml(&read("directory.yaml")).expect("directory");
    Fixture {
        persona: Arc::new(persona),
        directory: Arc::new(directory),
    }
}

/// The lab's fictional credentials (lab/refs/openldap-2.6.10/README.md), by normalised DN.
pub struct LabPasswords {
    directory: Arc<MemDirectory>,
    map: HashMap<String, String>,
}

impl LabPasswords {
    pub fn new(directory: Arc<MemDirectory>) -> Self {
        let mut map = HashMap::new();
        for (dn, pw) in [
            ("cn=admin,dc=northwind-trading,dc=example", "LabAdmin-2026"),
            (
                "uid=jsmith,ou=people,dc=northwind-trading,dc=example",
                "Northwind2026!",
            ),
            (
                "uid=mlopez,ou=people,dc=northwind-trading,dc=example",
                "Welcome123",
            ),
            (
                "uid=dpatel,ou=people,dc=northwind-trading,dc=example",
                "P@ssw0rd-IT",
            ),
            (
                "uid=svc-backup,ou=services,dc=northwind-trading,dc=example",
                "backup-2019",
            ),
        ] {
            let n = directory
                .schema()
                .normalize_dn(dn.as_bytes())
                .unwrap_or_else(|_| dn.to_owned());
            map.insert(n, pw.to_owned());
        }
        Self { directory, map }
    }

    fn key(&self, name: &str) -> Option<String> {
        self.directory.schema().normalize_dn(name.as_bytes()).ok()
    }
}

impl AuthPolicy for LabPasswords {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async move {
            let Some(user) = &credential.username else {
                return AuthDecision::Reject;
            };
            let ok = match (
                &credential.secret,
                self.key(user).and_then(|k| self.map.get(&k)),
            ) {
                (CapturedSecret::Plaintext { password }, Some(p)) => password == p,
                _ => false,
            };
            if ok {
                AuthDecision::Accept {
                    principal: user.clone(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, username: &str, _d: Option<&str>) -> Option<String> {
        self.key(username).and_then(|k| self.map.get(&k).cloned())
    }
}

/// A rustls server: the given certificate chain and key (PEM files), or a throw-away
/// self-signed certificate.
pub struct RustlsUpgrader {
    acceptor: tokio_rustls::TlsAcceptor,
}

impl RustlsUpgrader {
    pub fn self_signed() -> Self {
        Self::self_signed_with_certificate().0
    }

    /// A throw-away self-signed certificate, and its DER bytes.
    pub fn self_signed_with_certificate() -> (Self, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec!["ldap.northwind-trading.example".into()])
            .expect("cert");
        let cert = ck.cert.der().clone();
        let der = cert.to_vec();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .expect("key");
        (Self::with(vec![cert], key), der)
    }

    pub fn from_pem(cert: &Path, key: &Path) -> Self {
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(cert)
            .expect("certificate file")
            .collect::<Result<_, _>>()
            .expect("certificates");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key).expect("key file");
        Self::with(certs, key)
    }

    fn with(
        certs: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Self {
        let config = rustls::ServerConfig::builder_with_provider(tlsclient::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// Accepts a TLS session on `io`.
    pub async fn accept(&self, io: BoxedIo) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
        let s = self
            .acceptor
            .accept(io)
            .await
            .map_err(|e| UpgradeError(e.to_string()))?;
        let c = s.get_ref().1;
        let summary = TlsSummary {
            version: c
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default(),
            cipher_suite: c
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite()))
                .unwrap_or_default(),
            sni: c.server_name().map(str::to_owned),
            alpn: None,
        };
        Ok((Box::new(s) as BoxedIo, summary))
    }
}

impl TlsUpgrader for RustlsUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(self.accept(io))
    }
}

/// The handler the parity runs use.
pub fn handler(fx: &Fixture, tls: Arc<RustlsUpgrader>) -> Arc<dyn LdapHandler> {
    let dir: Arc<dyn DirectoryStore> = fx.directory.clone();
    Arc::new(
        BasicHandler::new(dir, Arc::new(LabPasswords::new(fx.directory.clone())))
            .with_tls(tls)
            .with_overlay(Arc::new(WriteOverlay::new())),
    )
}

/// The address every lab client has as seen by the reference (its gateway).
pub fn lab_conn() -> ConnInfo {
    ConnInfo {
        peer: "10.231.13.2:40000".parse().expect("addr"),
        local: "10.231.13.10:389".parse().expect("addr"),
        ..ConnInfo::for_test()
    }
}

/// Serves one connection on `io` (TLS first when `ldaps`).
pub async fn serve(
    io: BoxedIo,
    ldaps: bool,
    fx: &Fixture,
    h: Arc<dyn LdapHandler>,
    tls: Arc<RustlsUpgrader>,
    env: Arc<dyn Env>,
) {
    let mut conn = lab_conn();
    let io = if ldaps {
        conn.local.set_port(636);
        match tls.accept(io).await {
            Ok((io, s)) => {
                conn.tls = Some(s);
                io
            }
            Err(_) => return,
        }
    } else {
        io
    };
    let _ = serve_connection(io, conn, fx.persona.clone(), h, env).await;
}

/// Runs `sc` against the engine over an in-memory pipe.
pub async fn run_in_memory(
    sc: &Scenario,
    fx: &Fixture,
    h: Arc<dyn LdapHandler>,
    tls: Arc<RustlsUpgrader>,
    env: Arc<dyn Env>,
) -> Transcript {
    let (client, server) = tokio::io::duplex(1 << 20);
    let ldaps = sc.service == "ldaps";
    let fx2 = fx.clone();
    let task = tokio::spawn(async move {
        serve(Box::new(server), ldaps, &fx2, h, tls, env).await;
    });
    let upgrade: Arc<scenario::TlsClient> = Arc::new(|io: BoxStream| {
        Box::pin(async move { tlsclient::handshake(io, "ldap.northwind-trading.example").await })
    });
    let io: BoxStream = if ldaps {
        match tlsclient::handshake(Box::new(client), "ldap.northwind-trading.example").await {
            Ok(s) => s,
            Err(e) => {
                task.abort();
                return Transcript {
                    observed: Vec::new(),
                    notes: vec![format!("tls: {e}")],
                };
            }
        }
    } else {
        Box::new(client)
    };
    let t = scenario::run(sc, io, upgrade.as_ref()).await;
    task.abort();
    t
}
