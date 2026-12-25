//! The engine set up like the FTP lab references (vsftpd-3.0.5, proftpd-1.3.8c): its accounts, their Unix
//! identities, and a rustls upgrader that reports session resumption on data connections.
//! Shared by `tests/vsftpd_parity.rs` (in memory) and `examples/lab_candidate.rs` (TCP).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    TlsSummary, TlsUpgrader, UpgradeError,
};
use rsh_proto_ftp::{DataTlsUpgrader, FsSeed, FtpPersona, UnixIdentity, UpgradedData};

/// The vsftpd lab gateway's address: the reference saw every client as this.
pub const OWN_IP: &str = "10.231.9.2";
/// Name in the lab certificate.
pub const SNI: &str = "ftp.northwind-trading.example";

/// `tests/fixtures/captured-vsftpd-3.0.5`.
pub fn fixture_dir() -> std::path::PathBuf {
    fixtures("captured-vsftpd-3.0.5")
}

/// A directory of `tests/fixtures`.
pub fn fixtures(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The captured persona, validated.
pub fn persona() -> FtpPersona {
    persona_file("persona.yaml")
}

/// A persona of the fixture directory, validated.
pub fn persona_file(name: &str) -> FtpPersona {
    persona_at(&fixture_dir().join(name))
}

/// A persona file, validated.
pub fn persona_at(path: &Path) -> FtpPersona {
    let text = std::fs::read_to_string(path).expect("persona");
    let p: FtpPersona = serde_yaml_ng::from_str(&text).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

/// The captured filesystem.
pub fn seed() -> FsSeed {
    seed_at(&fixture_dir().join("fs.yaml"))
}

/// A filesystem seed file.
pub fn seed_at(path: &Path) -> FsSeed {
    let text = std::fs::read_to_string(path).expect("fs seed");
    serde_yaml_ng::from_str(&text).expect("fs seed parses")
}

/// The captured filesystem plus the root-owned file in `/tmp` that was made on the reference
/// before the write captures (`w-other-owner`).
pub fn writable_seed() -> FsSeed {
    let mut s = seed();
    let extra: rsh_proto_ftp::SeedEntry = serde_yaml_ng::from_str(
        r#"{ path: "/tmp/w-root", content: "root file\n", mode: "0644", owner: root, group: root, uid: 0, gid: 0 }"#,
    )
    .expect("seed entry");
    s.entries.push(extra);
    s
}

/// The lab accounts: `jsmith` and `upload` (Dockerfiles of the references).
pub struct LabAccounts;

impl AuthPolicy for LabAccounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = credential.username.as_deref().unwrap_or_default();
        let ok = match &credential.secret {
            CapturedSecret::Plaintext { password } => matches!(
                (user, password.as_str()),
                ("jsmith", "Northwind2026!") | ("upload", "upload2024")
            ),
            _ => false,
        };
        let d = if ok {
            AuthDecision::Accept {
                principal: user.to_owned(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { d })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

/// `useradd -m` on Debian: user private groups, ids from 1000.
pub fn identities() -> BTreeMap<String, UnixIdentity> {
    BTreeMap::from([
        (
            "jsmith".to_owned(),
            UnixIdentity {
                uid: 1000,
                gid: 1000,
                groups: vec![],
            },
        ),
        (
            "upload".to_owned(),
            UnixIdentity {
                uid: 1001,
                gid: 1001,
                groups: vec![],
            },
        ),
    ])
}

/// rustls server with its default session cache (TLS 1.3 tickets, TLS 1.2 session ids).
pub struct LabTls {
    acceptor: tokio_rustls::TlsAcceptor,
}

impl LabTls {
    fn from_parts(
        cert: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Self {
        let config = rustls::ServerConfig::builder_with_provider(super::net::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// A fresh self-signed certificate for [`SNI`].
    pub fn self_signed() -> Self {
        let ck = rcgen::generate_simple_self_signed(vec![SNI.to_owned()]).expect("certificate");
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .expect("key");
        Self::from_parts(cert, key)
    }

    /// The certificate and key of PEM files (the lab's `lab/out/certs/northwind/ftp`).
    pub fn from_pem(cert: &Path, key: &Path) -> std::io::Result<Self> {
        use rustls::pki_types::pem::PemObject;
        let bad = |e: rustls::pki_types::pem::Error| std::io::Error::other(e.to_string());
        let cert = rustls::pki_types::CertificateDer::from_pem_file(cert).map_err(bad)?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key).map_err(bad)?;
        Ok(Self::from_parts(cert, key))
    }

    async fn accept(&self, io: BoxedIo) -> Result<UpgradedData, UpgradeError> {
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
        let resumed = Some(c.handshake_kind() == Some(rustls::HandshakeKind::Resumed));
        Ok(UpgradedData {
            io: Box::new(s),
            summary,
            resumed,
        })
    }
}

impl TlsUpgrader for LabTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move { self.accept(io).await.map(|u| (u.io, u.summary)) })
    }
}

impl DataTlsUpgrader for LabTls {
    fn upgrade_data<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<UpgradedData, UpgradeError>> {
        Box::pin(self.accept(io))
    }
}
