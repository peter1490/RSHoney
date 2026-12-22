//! Node identity: the desired-state pull presents `Authorization: Bearer <node token>` read
//! from the configured file; a missing or refused token is a clear `--check` error (not a
//! silent fall-back to the last good copy), and the token appears in no output.

use crate::common;

use std::sync::Arc;

use common::*;
use parking_lot::Mutex;
use rsh_base::{Env, SystemEnv};
use rsh_farm::node::{Node, NodeOptions};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TOKEN: &str = "rsh-node-token-5b1f0c7e9a";

/// A control plane on 127.0.0.1:0 over TLS that serves `document` to `Bearer TOKEN` only and
/// records the `Authorization` values it saw.
struct ControlPlane {
    port: u16,
    ca_pem: String,
    seen: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A TLS server for 127.0.0.1 and the PEM of the CA that signed it.
pub(crate) fn server_tls() -> (tokio_rustls::TlsAcceptor, String) {
    let fail = |e: &dyn std::fmt::Display| -> ! { panic!("{e}") };
    let mut ca_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| fail(&e));
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap_or_else(|e| fail(&e));
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap_or_else(|e| fail(&e));
    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap_or_else(|e| fail(&e));
    let leaf_key = rcgen::KeyPair::generate().unwrap_or_else(|e| fail(&e));
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca)
        .unwrap_or_else(|e| fail(&e));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| fail(&e))
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap_or_else(|e| fail(&e));
    (tokio_rustls::TlsAcceptor::from(Arc::new(server)), ca.pem())
}

async fn control_plane(document: Vec<u8>) -> ControlPlane {
    let fail = |e: &dyn std::fmt::Display| -> ! { panic!("{e}") };
    let (acceptor, ca_pem) = server_tls();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| fail(&e));
    let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let seen = seen2.clone();
            let document = document.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16 * 1024 {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(buf.get(..n).unwrap_or_default()),
                    }
                }
                let text = String::from_utf8_lossy(&req).into_owned();
                let auth = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let ok = auth == format!("Bearer {TOKEN}");
                seen.lock().push(auth);
                let (status, body): (&str, &[u8]) = if ok {
                    ("200 OK", &document)
                } else {
                    ("401 Unauthorized", b"")
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            });
        }
    });
    ControlPlane {
        port,
        ca_pem,
        seen,
        task,
    }
}

fn env() -> Arc<dyn Env> {
    Arc::new(SystemEnv::new())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pull_presents_the_node_token_and_a_refusal_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let fleet = Fleet::new();
    let doc_path = dir.path().join("desired.json");
    fleet.write(&doc_path, &fleet.state(1, vec![fleet.decoy()]));
    let document = std::fs::read(&doc_path).unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(document).await;
    let ca_file = dir.path().join("control-plane-ca.pem");
    std::fs::write(&ca_file, &cp.ca_pem).unwrap_or_else(|e| panic!("{e}"));
    let token_file = dir.path().join("node-token");
    std::fs::write(&token_file, format!("{TOKEN}\n")).unwrap_or_else(|e| panic!("{e}"));

    let mut config = base_config(dir.path(), &fleet);
    config.desired_state.file = None;
    config.desired_state.url = Some(format!("https://127.0.0.1:{}/desired", cp.port));
    config.desired_state.ca_file = Some(ca_file);
    config.desired_state.token_file = Some(token_file.clone());

    // The right token: the check passes and the control plane saw `Bearer <token>`.
    let report = rsh_farm::check::check(&config, env()).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.generation, Some(1));
    assert_eq!(
        cp.seen.lock().last().cloned(),
        Some(format!("Bearer {TOKEN}"))
    );
    let shown = serde_json::to_string(&report).unwrap_or_default();
    assert!(!shown.contains(TOKEN));

    // The node starts from the control plane (and keeps a last good copy).
    let mut options = NodeOptions::new(env());
    let publisher = Arc::new(TestPublisher::default());
    options.publisher = Some(publisher.clone());
    let node = Node::start(config.clone(), options)
        .await
        .unwrap_or_else(|e| panic!("node start: {e}"));
    assert_eq!(node.generation(), Some(1));
    let metrics = node.metrics_text();
    node.shutdown().await;
    assert!(!metrics.contains(TOKEN));
    for m in publisher.messages() {
        assert!(!String::from_utf8_lossy(&m.payload).contains(TOKEN));
    }
    assert!(!format!("{config:?}").contains(TOKEN));

    // A token the control plane refuses: an error naming the refusal, even though a last
    // good copy exists, and never the token itself.
    std::fs::write(&token_file, "revoked-token").unwrap_or_else(|e| panic!("{e}"));
    let report = rsh_farm::check::check(&config, env()).await;
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("refused this node's token") && e.contains("401")),
        "{:?}",
        report.errors
    );
    assert_eq!(report.generation, None);
    assert_eq!(
        cp.seen.lock().last().map(String::as_str),
        Some("Bearer revoked-token")
    );
    let shown = serde_json::to_string(&report).unwrap_or_default();
    assert!(!shown.contains("revoked-token"), "{shown}");

    // A missing or unusable token file: an error naming the file.
    std::fs::remove_file(&token_file).unwrap_or_else(|e| panic!("{e}"));
    let report = rsh_farm::check::check(&config, env()).await;
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("token_file") && e.contains("node-token")),
        "{:?}",
        report.errors
    );
    std::fs::write(&token_file, "two words\n").unwrap_or_else(|e| panic!("{e}"));
    let report = rsh_farm::check::check(&config, env()).await;
    assert!(
        report.errors.iter().any(|e| e.contains("token_file")),
        "{:?}",
        report.errors
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap_or_default()
            .contains("two words")
    );

    // No token file configured with a URL: refused by validation.
    config.desired_state.token_file = None;
    let report = rsh_farm::check::check(&config, env()).await;
    assert!(
        report.errors.iter().any(|e| e.contains("token_file")),
        "{:?}",
        report.errors
    );
}
