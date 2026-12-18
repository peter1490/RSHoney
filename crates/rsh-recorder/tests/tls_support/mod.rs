//! A real TLS 1.3 session (rustls) over a recorded connection, with the server's key log fed
//! into the session recorder.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsh_base::ConnInfo;
use rsh_recorder::{FinishedSession, Recorder, SessionHandle, StreamSpec};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Feeds rustls key-log callbacks to the recorder, as the farm's TLS persona would.
#[derive(Debug)]
pub struct KeyLogToSession {
    pub session: SessionHandle,
    pub accepted: Arc<AtomicUsize>,
}

impl rustls::KeyLog for KeyLogToSession {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let line = format!(
            "{label} {} {}",
            hex::encode(client_random),
            hex::encode(secret)
        );
        if self.session.add_tls_key_log_line(&line) {
            self.accepted.fetch_add(1, Ordering::SeqCst);
        }
    }
}

pub struct TlsRun {
    pub done: FinishedSession,
    pub key_lines_accepted: usize,
}

/// Runs one HTTPS-like exchange: the client sends `request`, the decoy answers `response`.
/// The wire stream and the clear-text stream are both recorded.
pub async fn run_tls_session(rec: &Recorder, request: &[u8], response: &[u8]) -> TlsRun {
    // Test-only provider; post-quantum key exchange (the deprecation reason) is irrelevant.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["decoy.example.test".to_owned()]).unwrap();
    let cert: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));

    let conn = ConnInfo::for_test();
    let session = rec.start_session(conn.clone());
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server_cfg.key_log = Arc::new(KeyLogToSession {
        session: session.handle(),
        accepted: accepted.clone(),
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let wire = session.wrap_connection(server_io);
    let parent = wire.stream_id().unwrap();

    let req = request.to_vec();
    let resp_len = response.len();
    let client = tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let name = ServerName::try_from("decoy.example.test").unwrap();
        let mut tls = connector.connect(name, client_io).await.unwrap();
        tls.write_all(&req).await.unwrap();
        tls.flush().await.unwrap();
        let mut got = vec![0u8; resp_len];
        tls.read_exact(&mut got).await.unwrap();
        let mut rest = Vec::new();
        let _ = tls.read_to_end(&mut rest).await;
        let _ = tls.shutdown().await;
        got
    });

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let tls = acceptor.accept(wire).await.unwrap();
    let mut plain = session.wrap(tls, StreamSpec::plaintext(conn, parent).with_label("https"));
    let mut got = vec![0u8; request.len()];
    plain.read_exact(&mut got).await.unwrap();
    assert_eq!(got, request);
    plain.write_all(response).await.unwrap();
    plain.flush().await.unwrap();
    plain.shutdown().await.unwrap();
    let echoed = client.await.unwrap();
    assert_eq!(echoed, response);
    drop(plain);
    let done = session.finish().await.unwrap();
    TlsRun {
        done,
        key_lines_accepted: accepted.load(Ordering::SeqCst),
    }
}
