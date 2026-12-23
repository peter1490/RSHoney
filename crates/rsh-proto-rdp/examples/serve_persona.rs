//! Serves one persona file, for comparing the engine with a reference by hand (lab use only).
//!
//! ```sh
//! cargo run --example serve_persona -- tests/fixtures/captured-xrdp-0.10.1/persona.yaml 127.0.0.1:0
//! ```
//!
//! Prints the address it listens on. TLS is rustls with a certificate made at start, and every
//! password is refused. There is no CredSSP: a persona that selects it ends the connection.

use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, ConnInfo, SystemEnv,
    TlsSummary, TlsUpgrader, TokenExchangeFactory, UpgradeError,
};
use rsh_proto_rdp::{RdpEvent, RdpHandler, RdpPersona, serve_connection};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct Tls(TlsAcceptor);

impl TlsUpgrader for Tls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let tls = self
                .0
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let (_, c) = tls.get_ref();
            let summary = TlsSummary {
                version: c
                    .protocol_version()
                    .and_then(|v| v.as_str())
                    .unwrap_or("?")
                    .to_owned(),
                cipher_suite: c
                    .negotiated_cipher_suite()
                    .and_then(|s| s.suite().as_str())
                    .unwrap_or("?")
                    .to_owned(),
                sni: c.server_name().map(str::to_owned),
                alpn: None,
            };
            Ok((Box::new(tls) as BoxedIo, summary))
        })
    }
}

struct Refuse;

impl AuthPolicy for Refuse {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async { AuthDecision::Reject })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

struct Handler(Arc<Tls>);

struct Shared(Arc<Tls>);

impl TlsUpgrader for Shared {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        self.0.upgrade(io, conn)
    }
}

impl RdpHandler for Handler {
    fn on_event(&self, _conn: &ConnInfo, event: RdpEvent) {
        if let RdpEvent::Credential {
            source, credential, ..
        } = event
        {
            eprintln!("credential from {source:?}: {:?}", credential.username);
        }
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(Arc::new(Shared(self.0.clone())))
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(Refuse)
    }
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        None
    }
}

// The ring provider is deprecated in rustls 0.23.48 only for lacking post-quantum key exchange,
// which this lab stand-in does not need.
#[allow(deprecated)]
fn acceptor() -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![ck.cert.der().clone()], key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(path), listen) = (args.next(), args.next()) else {
        return Err("usage: serve_persona PERSONA.yaml [LISTEN_ADDRESS]".into());
    };
    let persona: Arc<RdpPersona> =
        Arc::new(serde_yaml_ng::from_str(&std::fs::read_to_string(path)?)?);
    let listener = TcpListener::bind(listen.as_deref().unwrap_or("127.0.0.1:0")).await?;
    println!("{}", listener.local_addr()?);
    let tls = Arc::new(Tls(acceptor()?));
    let env = Arc::new(SystemEnv::new());
    loop {
        let (stream, peer) = listener.accept().await?;
        let conn = ConnInfo {
            peer,
            ..ConnInfo::for_test()
        };
        tokio::spawn(serve_connection(
            stream,
            conn,
            persona.clone(),
            Arc::new(Handler(tls.clone())),
            env.clone(),
        ));
    }
}
