//! rustls on both sides of STARTTLS for the parity harness: a permissive client (it observes,
//! it does not authenticate) and a server-side [`rsh_base::TlsUpgrader`] for the engine.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use super::scenario::ClientTls;

/// The ring provider (no post-quantum key exchange: neither side of the parity harness needs
/// it, and the TLS answer is compared with real clients, not through this harness).
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A rustls client that accepts any certificate and records what was negotiated.
pub struct ObservingClient {
    connector: tokio_rustls::TlsConnector,
    sni: ServerName<'static>,
}

impl ObservingClient {
    /// Offers TLS 1.3 and 1.2 with rustls' defaults, sending `sni`.
    pub fn new(sni: &str) -> Self {
        let p = provider();
        let config = rustls::ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("protocol versions: {e}"))
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
            .with_no_client_auth();
        let sni = ServerName::try_from(sni.to_owned())
            .unwrap_or_else(|_| ServerName::try_from("localhost").expect("static name"));
        Self {
            connector: tokio_rustls::TlsConnector::from(Arc::new(config)),
            sni,
        }
    }
}

impl ClientTls for ObservingClient {
    fn connect(
        &self,
        io: BoxedIo,
    ) -> BoxFuture<'_, std::io::Result<(BoxedIo, String, String, usize)>> {
        Box::pin(async move {
            let s = self.connector.connect(self.sni.clone(), io).await?;
            let (_, c) = s.get_ref();
            let version = c
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default();
            let cipher = c
                .negotiated_cipher_suite()
                .map(|cs| format!("{:?}", cs.suite()))
                .unwrap_or_default();
            let certs = c.peer_certificates().map_or(0, <[_]>::len);
            Ok((Box::new(s) as BoxedIo, version, cipher, certs))
        })
    }
}

/// Server side of STARTTLS for the engine, on rustls with its defaults.
pub struct ServerTls {
    acceptor: tokio_rustls::TlsAcceptor,
}

impl ServerTls {
    /// A server presenting `chain` with `key`.
    pub fn new(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("protocol versions: {e}"))
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap_or_else(|e| panic!("certificate: {e}"));
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// A throw-away self-signed certificate for `name`.
    pub fn self_signed(name: &str) -> Self {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .unwrap_or_else(|e| panic!("rcgen: {e}"));
        let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .unwrap_or_else(|e| panic!("key: {e}"));
        Self::new(vec![ck.cert.der().clone()], key)
    }

    /// Certificate chain and key from PEM files.
    pub fn from_pem(cert: &Path, key: &Path) -> std::io::Result<Self> {
        use rustls::pki_types::pem::PemObject;
        let bad = |e: rustls::pki_types::pem::Error| std::io::Error::other(e.to_string());
        let chain = CertificateDer::pem_file_iter(cert)
            .map_err(bad)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let key = PrivateKeyDer::from_pem_file(key).map_err(bad)?;
        Ok(Self::new(chain, key))
    }
}

impl TlsUpgrader for ServerTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let s = self
                .acceptor
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let (_, c) = s.get_ref();
            let summary = TlsSummary {
                version: c
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default(),
                cipher_suite: c
                    .negotiated_cipher_suite()
                    .map(|cs| format!("{:?}", cs.suite()))
                    .unwrap_or_default(),
                sni: c.server_name().map(str::to_owned),
                alpn: c
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}
