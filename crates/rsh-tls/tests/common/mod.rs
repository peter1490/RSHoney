//! Shared helpers for the integration tests: fixtures, test PKI and a one-shot TLS server.
#![allow(dead_code)]

pub mod peers;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{Env, TestEnv};
use rsh_tls::cert::{self, ChainTemplate, GeneratedChain};
use rsh_tls::{
    AcceptOptions, HandshakeInfo, RenegotiationEvent, ServerIdentity, SessionCache, TlsError,
    TlsPersona,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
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

/// `p` with TLS 1.3 PSK resumption switched on.
pub fn with_psk_resumption(mut p: TlsPersona) -> TlsPersona {
    p.sessions.tls13_psk_resumption = true;
    match serde_yaml_ng::from_str("{ type: pre_shared_key }") {
        Ok(rule) => p.server_hello.tls13_extensions.push(rule),
        Err(e) => panic!("extension rule: {e}"),
    }
    p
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
}

/// Path of one PEM bundle holding both roots, for the external clients.
///
/// Written once per test process. Tests run in parallel and each client reads this file when
/// it starts, so it must never be rewritten while a test runs: a reader that meets the
/// truncated file exits before it connects, and its server waits for it in vain.
pub fn roots_pem() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let mut pem = cert::to_pem("CERTIFICATE", &pki().rsa_root());
        pem.push_str(&cert::to_pem("CERTIFICATE", &pki().ecdsa_root()));
        let path = scratch_dir("roots").join("roots.pem");
        if let Err(e) = std::fs::write(&path, pem) {
            panic!("write roots: {e}");
        }
        path
    })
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

/// What the server observed on one connection.
#[derive(Debug)]
pub struct Outcome {
    pub result: Result<HandshakeInfo, TlsError>,
    /// Application data received (and echoed back, or answered, depending on the mode).
    pub received: Vec<u8>,
    /// Renegotiation attempts the stream recorded.
    pub renegotiations: Vec<RenegotiationEvent>,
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
    let listener = bind().await;
    let addr = local_addr(&listener);
    let handle = tokio::spawn(async move {
        let (tcp, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => panic!("accept: {e}"),
        };
        serve_stream(tcp, persona, identity, seed, after).await
    });
    (addr, handle)
}

async fn bind() -> TcpListener {
    match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind: {e}"),
    }
}

fn local_addr(listener: &TcpListener) -> SocketAddr {
    match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr: {e}"),
    }
}

pub async fn serve_stream(
    tcp: TcpStream,
    persona: TlsPersona,
    identity: Arc<ServerIdentity>,
    seed: u64,
    after: After,
) -> Outcome {
    let env = now_env(seed);
    serve_io(tcp, &persona, &identity, &env, &AcceptOptions::new(), after).await
}

/// Handshake on `io`, then behave as `after` says.
pub async fn serve_io<S: rsh_base::Io>(
    io: S,
    persona: &TlsPersona,
    identity: &ServerIdentity,
    env: &dyn Env,
    options: &AcceptOptions,
    after: After,
) -> Outcome {
    match rsh_tls::accept_with(io, persona, identity, env, options).await {
        Err(e) => Outcome {
            result: Err(e),
            received: Vec::new(),
            renegotiations: Vec::new(),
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
                renegotiations: tls.renegotiations().to_vec(),
            }
        }
    }
}

/// A server accepting connections until dropped. All of them share one session cache and one
/// environment, whose clock a test can move forward.
pub struct Server {
    pub addr: SocketAddr,
    pub env: Arc<TestEnv>,
    pub cache: Arc<SessionCache>,
    outcomes: mpsc::UnboundedReceiver<Outcome>,
    task: JoinHandle<()>,
}

impl Server {
    pub async fn start(persona: TlsPersona, identity: Arc<ServerIdentity>, after: After) -> Self {
        let listener = bind().await;
        let addr = local_addr(&listener);
        let env = Arc::new(now_env(21));
        let cache = Arc::new(SessionCache::new(64));
        let options = AcceptOptions::new().with_session_cache(cache.clone());
        let (tx, outcomes) = mpsc::unbounded_channel();
        let persona = Arc::new(persona);
        let shared_env = env.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let (persona, identity) = (persona.clone(), identity.clone());
                let (env, options, tx) = (shared_env.clone(), options.clone(), tx.clone());
                tokio::spawn(async move {
                    let o = serve_io(tcp, &persona, &identity, env.as_ref(), &options, after).await;
                    let _ = tx.send(o);
                });
            }
        });
        Self {
            addr,
            env,
            cache,
            outcomes,
            task,
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The next connection to finish. `context` (what the client saw) explains a failure.
    pub async fn next(&mut self, context: &str) -> Outcome {
        match tokio::time::timeout(Duration::from_secs(30), self.outcomes.recv()).await {
            Ok(Some(o)) => o,
            Ok(None) => panic!("server stopped\n{context}"),
            Err(_) => panic!("no connection finished within 30 s\n{context}"),
        }
    }

    /// The handshake of the next connection, which must have succeeded.
    pub async fn info(&mut self, context: &str) -> HandshakeInfo {
        match self.next(context).await.result {
            Ok(i) => i,
            Err(e) => panic!("server: {:?}\n{context}", e.kind),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Waits for the server task with a timeout.
pub async fn outcome(handle: JoinHandle<Outcome>) -> Outcome {
    outcome_with(handle, "").await
}

/// [`outcome`], adding `context` (what the client saw) to the failure message. A client that
/// gave up before connecting leaves the server waiting, and only the client knows why.
pub async fn outcome_with(handle: JoinHandle<Outcome>, context: &str) -> Outcome {
    match tokio::time::timeout(Duration::from_secs(30), handle).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => panic!("server task failed: {e}\n{context}"),
        Err(_) => panic!("server task timed out\n{context}"),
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

/// A scratch directory under the target directory, private to this test process and `tag`.
/// Tests of one binary run in parallel: give every file that is written more than once a
/// name of its own (see [`unique`]).
pub fn scratch_dir(tag: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rsh-tls-test-{}-{tag}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&base) {
        panic!("create {}: {e}", base.display());
    }
    base
}

/// A number no other caller in this test process gets.
pub fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
