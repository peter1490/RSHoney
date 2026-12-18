//! TCP transport and a permissive TLS client for the scenario runner.
#![allow(dead_code)]

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo};
use tokio::net::TcpStream;

use super::scenario::Transport;

/// The *ring* provider (no C toolchain).
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Accepts any server certificate: the runner observes servers, it does not authenticate them.
#[derive(Debug)]
pub struct NoVerify(pub Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// TLS client state: one connector that resumes sessions, one that never does.
pub struct TlsClient {
    resuming: tokio_rustls::TlsConnector,
    fresh: tokio_rustls::TlsConnector,
    server_name: rustls::pki_types::ServerName<'static>,
}

impl TlsClient {
    /// A client presenting `sni`.
    pub fn new(sni: &str) -> Self {
        let make = |resume: bool| {
            let p = provider();
            let mut c = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
                .with_no_client_auth();
            if !resume {
                c.resumption = rustls::client::Resumption::disabled();
            }
            tokio_rustls::TlsConnector::from(Arc::new(c))
        };
        Self {
            resuming: make(true),
            fresh: make(false),
            server_name: rustls::pki_types::ServerName::try_from(sni.to_owned())
                .expect("server name"),
        }
    }

    /// Client handshake over `io`.
    pub fn handshake(&self, io: BoxedIo, resume: bool) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        let connector = if resume { &self.resuming } else { &self.fresh };
        let name = self.server_name.clone();
        Box::pin(async move {
            let s = connector.connect(name, io).await?;
            Ok(Box::new(s) as BoxedIo)
        })
    }
}

/// Reaches a server over TCP: control on `addr`, data on `host:<passive port>`.
pub struct TcpTransport {
    /// Control address.
    pub addr: std::net::SocketAddr,
    /// TLS client.
    pub tls: TlsClient,
}

impl Transport for TcpTransport {
    fn control(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let s = TcpStream::connect(self.addr).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxedIo)
        })
    }

    fn data(&self, port: u16) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let s = TcpStream::connect((self.addr.ip(), port)).await?;
            Ok(Box::new(s) as BoxedIo)
        })
    }

    fn tls(&self, io: BoxedIo, resume: bool) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        self.tls.handshake(io, resume)
    }
}
