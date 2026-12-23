//! The proxy path: a request to a remote `https` API goes to the configured proxy as a
//! `CONNECT`, with the proxy's own credentials and never the API key; `RSH_NO_PROXY` and
//! loopback go direct. The proxy is a local stand-in that refuses the tunnel, so nothing
//! leaves the machine: the API names are `.invalid` and are never resolved.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use base64::Engine;

use crate::harness::{KEY, file_with, rsh};
use crate::server::{Server, json};

/// Records the head of every connection and answers `403`.
struct Proxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    fn start() -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        // The thread ends with the test process.
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { break };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
                    }
                }
                log.lock()
                    .expect("log")
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n");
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
