//! The proxy path: a request to a remote `https` API goes to the configured proxy as a
//! `CONNECT`, with the proxy's own credentials and never the API key; `RSH_NO_PROXY` and
//! loopback go direct. The proxy is a local stand-in that either refuses the tunnel or plays
//! the API at the end of it, over TLS with a certificate of a test CA, so nothing leaves the
//! machine: the API names are `.invalid` and are never resolved.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;

use crate::harness::{KEY, file_with, rsh};
use crate::server::{Server, json};

/// A local proxy and what it was asked.
struct Proxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

/// An HTTP head, up to the blank line (empty when the stream fails first).
fn read_head(from: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

impl Proxy {
    /// Records the head of every connection and answers `403`.
    fn start() -> Proxy {
        Proxy::with(|mut sock| {
            let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n");
        })
    }

    /// Records the head of every connection, then hands the connection to `answer`.
    fn with(answer: impl Fn(TcpStream) + Send + 'static) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        // The thread ends with the test process.
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { break };
                let head = read_head(&mut sock);
                log.lock().expect("log").push(head);
                answer(sock);
            }
        });
        Proxy { addr, seen }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().expect("log").clone()
    }
}

const REMOTE: &str = "https://api.invalid:8443";

#[test]
fn a_remote_api_is_reached_through_the_proxy_without_the_key() {
    let proxy = Proxy::start();
    let o = rsh(REMOTE)
        .var("RSH_PROXY", &proxy.url())
        .args(["whoami"])
        .run();
    o.expect(6);
    o.assert_no_key();
    let seen = proxy.requests();
    assert!(!seen.is_empty(), "the proxy was not used");
    for head in &seen {
        assert!(
            head.starts_with("CONNECT api.invalid:8443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            !head.contains(KEY),
            "the API key went to the proxy:\n{head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("proxy-authorization"),
            "{head}"
        );
    }
}

#[test]
fn proxy_credentials_go_to_the_proxy_only() {
    let proxy = Proxy::start();
    let dir = tempfile::tempdir().expect("dir");
    let creds = file_with(&dir, "proxy", b"soc:PROXY-CANARY\n", 0o600);
    let o = rsh(REMOTE)
        .var("RSH_PROXY_CREDENTIALS_FILE", &creds.display().to_string())
        .args(["--proxy", &proxy.url(), "whoami"])
        .run();
    o.expect(6);
    assert!(!o.all().contains("PROXY-CANARY"), "{}", o.all());
    let expected = base64::engine::general_purpose::STANDARD.encode("soc:PROXY-CANARY");
    let seen = proxy.requests();
    assert!(!seen.is_empty());
    assert!(
        seen.iter()
            .all(|h| h.contains(&expected) && !h.contains(KEY)),
        "{seen:?}"
    );
}

#[test]
fn excluded_hosts_and_loopback_go_direct() {
    let proxy = Proxy::start();
    let o = rsh(REMOTE)
        .var("RSH_PROXY", &proxy.url())
        .var("RSH_NO_PROXY", "api.invalid")
        .args(["whoami"])
        .run();
    o.expect(6);
    assert!(proxy.requests().is_empty(), "{:?}", proxy.requests());

    let s = Server::start(|_| json(200, serde_json::json!({"id": "usr_1", "roles": []})));
    rsh(&s.url())
        .var("RSH_PROXY", &proxy.url())
        .args(["whoami"])
        .run()
        .expect(0);
    assert!(
        proxy.requests().is_empty(),
        "loopback went through the proxy"
    );
    s.assert_valid();

    // The usual proxy variables are not read.
    rsh(&s.url())
        .var("HTTPS_PROXY", &proxy.url())
        .var("HTTP_PROXY", &proxy.url())
        .args(["whoami"])
        .run()
        .expect(0);
    assert!(proxy.requests().is_empty());
}

#[test]
fn a_proxy_url_with_credentials_or_another_scheme_is_refused_before_anything() {
    let proxy = Proxy::start();
    for bad in ["socks5://127.0.0.1:1", "http://user:pw@127.0.0.1:1"] {
        let o = rsh(REMOTE).var("RSH_PROXY", bad).args(["whoami"]).run();
        o.expect(2);
        assert!(!o.all().contains("pw@"), "{}", o.all());
    }
    assert!(proxy.requests().is_empty());
}

/// A proxy stand-in that accepts the tunnel and ends it in a TLS server for `api.invalid`
/// that answers every request as `whoAmI`. Returns the proxy, the CA's PEM and the requests
/// read inside the tunnel.
fn tunnelling_proxy() -> (Proxy, String, Arc<Mutex<Vec<String>>>) {
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).expect("ca");
    let leaf_key = rcgen::KeyPair::generate().expect("key");
    let leaf = rcgen::CertificateParams::new(vec!["api.invalid".to_owned()])
        .expect("params")
        .signed_by(&leaf_key, &ca)
        .expect("leaf");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .expect("certificate");
    let tls = Arc::new(tls);

    let inside: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = inside.clone();
    let proxy = Proxy::with(move |mut sock| {
        let _ = sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
        let Ok(session) = rustls::ServerConnection::new(tls.clone()) else {
            return;
        };
        let mut stream = rustls::StreamOwned::new(session, sock);
        // A refused certificate ends the handshake: nothing is read.
        let head = read_head(&mut stream);
        if head.is_empty() {
            return;
        }
        log.lock().expect("log").push(head);
        let body = r#"{"id":"usr_tunnel","kind":"user","display_name":"Tunnel","roles":[],"permissions":[],"grants":[]}"#;
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        );
        stream.conn.send_close_notify();
        let _ = stream.flush();
    });
    (proxy, ca.pem(), inside)
}

#[test]
fn a_remote_api_answers_through_the_tunnel_and_only_the_tunnel_sees_the_key() {
    let (proxy, ca, inside) = tunnelling_proxy();
    let dir = tempfile::tempdir().expect("dir");
    let ca = file_with(&dir, "ca.pem", ca.as_bytes(), 0o600);

    // The certificate is checked through the proxy: without the CA nothing is sent inside.
    let o = rsh(REMOTE)
        .var("RSH_PROXY", &proxy.url())
        .args(["whoami"])
        .run();
    o.expect(6);
    o.assert_no_key();
    assert!(inside.lock().expect("log").is_empty());

    let o = rsh(REMOTE)
        .var("RSH_PROXY", &proxy.url())
        .var("RSH_CA_FILE", &ca.display().to_string())
        .args(["-o", "json", "whoami"])
        .run();
    o.expect(0).assert_no_key();
    assert_eq!(o.json()["id"], "usr_tunnel");
    let inside = inside.lock().expect("log").clone();
    assert_eq!(inside.len(), 1, "{inside:?}");
    let request = &inside[0];
    assert!(request.starts_with("GET /api/v1/"), "{request}");
    assert!(
        request.contains(&format!("Bearer {KEY}")),
        "the key did not reach the API"
    );
    for head in proxy.requests() {
        assert!(
            head.starts_with("CONNECT api.invalid:8443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(!head.contains(KEY), "the proxy saw the key:\n{head}");
    }
}
