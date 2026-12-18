//! Shared helpers for the integration tests: fixtures, test PKI and a one-shot TLS server.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::TestEnv;
use rsh_tls::cert::{self, ChainTemplate, GeneratedChain};
use rsh_tls::{HandshakeInfo, ServerIdentity, TlsError, TlsPersona};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

pub fn fixture(name: &str) -> String {
    match std::fs::read_to_string(fixture_path(name)) {
        Ok(s) => s,
        Err(e) => panic!("fixture {name}: {e}"),
    }
}

pub fn persona(name: &str) -> TlsPersona {
    match serde_yaml_ng::from_str(&fixture(name)) {
        Ok(p) => p,
        Err(e) => panic!("persona {name}: {e}"),
    }
}

pub fn chain_template(name: &str) -> ChainTemplate {
    match serde_yaml_ng::from_str(&fixture(name)) {
        Ok(p) => p,
        Err(e) => panic!("chain template {name}: {e}"),
    }
}

/// A deterministic environment whose clock starts at the real current time, so generated
/// certificates are valid for clients that check against the system clock.
pub fn now_env(seed: u64) -> TestEnv {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    TestEnv::new(secs, seed)
}

/// Test PKI: an RSA chain and an ECDSA chain for `localhost`, served together.
pub struct Pki {
    pub rsa: GeneratedChain,
    pub ecdsa: GeneratedChain,
    pub identity: Arc<ServerIdentity>,
}

impl Pki {
    pub fn rsa_root(&self) -> Vec<u8> {
        self.rsa.root_der().map(<[u8]>::to_vec).unwrap_or_default()
    }
    pub fn ecdsa_root(&self) -> Vec<u8> {
        self.ecdsa
            .root_der()
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }
    pub fn rsa_only(&self) -> Arc<ServerIdentity> {
        let ck = self
            .rsa
            .certified_key()
            .map(|k| vec![k])
            .unwrap_or_default();
        Arc::new(ServerIdentity::multi(ck))
    }
    pub fn ecdsa_only(&self) -> Arc<ServerIdentity> {
        let ck = self
            .ecdsa
            .certified_key()
            .map(|k| vec![k])
            .unwrap_or_default();
        Arc::new(ServerIdentity::multi(ck))
    }
    /// Writes both roots as one PEM bundle and returns its path.
    pub fn write_roots_pem(&self, dir: &std::path::Path) -> PathBuf {
        let mut pem = cert::to_pem("CERTIFICATE", &self.rsa_root());
        pem.push_str(&cert::to_pem("CERTIFICATE", &self.ecdsa_root()));
        let path = dir.join("roots.pem");
        if let Err(e) = std::fs::write(&path, pem) {
            panic!("write roots: {e}");
        }
        path
    }
}

/// Generates the test PKI once per test binary.
pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let env = now_env(0x5eed);
        let rsa = match cert::generate(&chain_template("illustrative-chain-rsa.yaml"), &env) {
            Ok(c) => c,
            Err(e) => panic!("rsa chain: {e}"),
        };
        let ecdsa = match cert::generate(&chain_template("illustrative-chain-ecdsa.yaml"), &env) {
            Ok(c) => c,
            Err(e) => panic!("ecdsa chain: {e}"),
        };
        let mut keys = Vec::new();
        keys.extend(rsa.certified_key());
        keys.extend(ecdsa.certified_key());
        let identity = Arc::new(ServerIdentity::multi(keys));
        Pki {
            rsa,
            ecdsa,
            identity,
        }
    })
}

/// What the one-shot server observed.
#[derive(Debug)]
pub struct Outcome {
    pub result: Result<HandshakeInfo, TlsError>,
    /// Application data received (and echoed back, or answered, depending on the mode).
    pub received: Vec<u8>,
}

/// What the server does after the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Echo every byte until the client closes.
    Echo,
    /// Read an HTTP/1.x request head, answer with a fixed response and close.
    Http,
    /// Send a greeting line first, then read until a newline arrives, then close.
    Greet,
    /// Close immediately.
    Close,
}

/// Greeting sent in [`After::Greet`] mode.
pub const GREETING: &str = "hello from rsh-tls";

/// Binds an ephemeral port and serves one connection.
pub async fn serve_once(
    persona: TlsPersona,
    identity: Arc<ServerIdentity>,
    seed: u64,
    after: After,
) -> (SocketAddr, JoinHandle<Outcome>) {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr: {e}"),
    };
    let handle = tokio::spawn(async move {
        let (tcp, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => panic!("accept: {e}"),
        };
        serve_stream(tcp, persona, identity, seed, after).await
    });
    (addr, handle)
}

pub async fn serve_stream(
    tcp: TcpStream,
    persona: TlsPersona,
    identity: Arc<ServerIdentity>,
    seed: u64,
    after: After,
) -> Outcome {
    let env = now_env(seed);
    match rsh_tls::accept(tcp, &persona, &identity, &env).await {
        Err(e) => Outcome {
            result: Err(e),
            received: Vec::new(),
        },
        Ok((mut tls, info)) => {
            let mut received = Vec::new();
            let mut buf = vec![0u8; 16_384];
            let work = async {
                if after == After::Greet {
                    let line = format!("{GREETING}\n");
                    if tls.write_all(line.as_bytes()).await.is_err() || tls.flush().await.is_err() {
                        return;
                    }
                }
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = buf.get(..n).unwrap_or(&[]);
                            received.extend_from_slice(chunk);
                            match after {
                                After::Echo => {
                                    if tls.write_all(chunk).await.is_err()
                                        || tls.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                                After::Http => {
                                    if received.windows(4).any(|w| w == b"\r\n\r\n") {
                                        let body = b"hello from rsh-tls\n";
                                        let head = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
                                            body.len()
                                        );
                                        let _ = tls.write_all(head.as_bytes()).await;
                                        let _ = tls.write_all(body).await;
                                        let _ = tls.flush().await;
                                        break;
                                    }
                                }
                                After::Greet => {
                                    if received.contains(&b'\n') {
                                        break;
                                    }
                                }
                                After::Close => break,
                            }
                        }
                    }
                }
                let _ = tls.shutdown().await;
            };
            let _ = tokio::time::timeout(Duration::from_secs(20), work).await;
            Outcome {
                result: Ok(info),
                received,
            }
        }
    }
}

/// Waits for the server task with a timeout.
pub async fn outcome(handle: JoinHandle<Outcome>) -> Outcome {
    match tokio::time::timeout(Duration::from_secs(30), handle).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => panic!("server task failed: {e}"),
        Err(_) => panic!("server task timed out"),
    }
}

/// Finds an executable, or `None` (the test then skips).
pub fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    for c in candidates {
        let p = PathBuf::from(c);
        if p.is_absolute() {
            if p.exists() {
                return Some(p);
            }
        } else if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let full = dir.join(c);
                if full.exists() {
                    return Some(full);
                }
            }
        }
    }
    None
}

/// A fresh scratch directory under the target directory.
pub fn scratch_dir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("rsh-tls-test-{}-{tag}", std::process::id()));
    let _ = std::fs::create_dir_all(&base);
    base
}
