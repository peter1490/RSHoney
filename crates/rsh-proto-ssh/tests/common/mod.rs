//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_proto_ssh::{
    BackendRefusal, ExitStatus, HostKey, HostKeySet, SessionBackend, SessionIo, SessionKind,
    SessionRequest, SshError, SshEvent, SshHandler, SshPersona, SshSummary,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub const HONEY_USER: &str = "root";
pub const HONEY_PASSWORD: &str = "honey123";

pub fn fixture(name: &str) -> SshPersona {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    serde_yaml_ng::from_str(&text).expect("fixture parses")
}

/// Accepts the honey password and any public key whose fingerprint is listed.
#[derive(Default)]
pub struct HoneyPolicy {
    pub keys: Mutex<Vec<String>>,
}

impl AuthPolicy for HoneyPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user_ok = c.username.as_deref() == Some(HONEY_USER);
        let accept = user_ok
            && match &c.secret {
                CapturedSecret::Plaintext { password } => password == HONEY_PASSWORD,
                CapturedSecret::PublicKey {
                    fingerprint_sha256, ..
                } => self
                    .keys
                    .lock()
                    .map(|k| k.contains(fingerprint_sha256))
                    .unwrap_or(false),
                _ => false,
            };
        Box::pin(async move {
            if accept {
                AuthDecision::Accept {
                    principal: format!("honey:{HONEY_USER}"),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, user: &str, _d: Option<&str>) -> Option<String> {
        (user == HONEY_USER).then(|| HONEY_PASSWORD.to_owned())
    }
}

/// `exec "echo X"` prints `X`; other commands print `ran: <cmd>` and `err` on stderr and
/// exit 3; a shell echoes each line as `echo: <line>` until `exit`.
pub struct EchoBackend;

impl SessionBackend for EchoBackend {
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let SessionIo {
            mut stdin,
            mut stdout,
            mut stderr,
            ..
        } = io;
        match request.kind {
            SessionKind::Exec { command } => Ok(Box::pin(async move {
                let cmd = String::from_utf8_lossy(&command).into_owned();
                if let Some(rest) = cmd.strip_prefix("echo ") {
                    let _ = stdout.write_all(format!("{rest}\n").as_bytes()).await;
                    ExitStatus::Code { code: 0 }
                } else if cmd == "cat" {
                    let mut buf = Vec::new();
                    let _ = stdin.read_to_end(&mut buf).await;
                    let _ = stdout.write_all(&buf).await;
                    ExitStatus::Code { code: 0 }
                } else {
                    let _ = stdout.write_all(format!("ran: {cmd}\n").as_bytes()).await;
                    let _ = stderr.write_all(b"err\n").await;
                    ExitStatus::Code { code: 3 }
                }
            })),
            SessionKind::Shell => Ok(Box::pin(async move {
                let _ = stdout.write_all(b"welcome\r\n").await;
                let mut line = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = match stdin.read(&mut buf).await {
                        Ok(0) | Err(_) => return ExitStatus::Code { code: 0 },
                        Ok(n) => n,
                    };
                    for &b in &buf[..n] {
                        if b == b'\n' || b == b'\r' {
                            if line.is_empty() {
                                continue;
                            }
                            let text = String::from_utf8_lossy(&line).into_owned();
                            line.clear();
                            if text.trim() == "exit" {
                                let _ = stdout.write_all(b"bye\r\n").await;
                                return ExitStatus::Code { code: 0 };
                            }
                            let _ = stdout
                                .write_all(format!("echo: {text}\r\n").as_bytes())
                                .await;
                        } else {
                            line.push(b);
                        }
                    }
                }
            })),
            SessionKind::Subsystem { name } => Err(BackendRefusal(format!("no subsystem {name}"))),
        }
    }
}

/// Handler that records every event.
pub struct TestHandler {
    pub keys: HostKeySet,
    pub policy: Arc<HoneyPolicy>,
    pub events: Mutex<Vec<SshEvent>>,
}

impl TestHandler {
    pub fn new(keys: HostKeySet) -> Arc<Self> {
        Arc::new(Self {
            keys,
            policy: Arc::new(HoneyPolicy::default()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn events(&self) -> Vec<SshEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut e) = self.events.lock() {
            e.clear();
        }
    }
}

impl SshHandler for TestHandler {
    fn host_keys(&self) -> &HostKeySet {
        &self.keys
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.policy.as_ref()
    }
    fn backend(&self) -> &dyn SessionBackend {
        &EchoBackend
    }
    fn event(&self, _conn: &ConnInfo, event: SshEvent) {
        if let Ok(mut e) = self.events.lock() {
            e.push(event);
        }
    }
}

/// Generates an OpenSSH private key with `ssh-keygen`, if available.
pub fn ssh_keygen(dir: &Path, kind: &str, bits: Option<&str>) -> Option<PathBuf> {
    let path = dir.join(format!("key_{kind}"));
    let mut cmd = std::process::Command::new("ssh-keygen");
    cmd.args(["-q", "-t", kind, "-N", "", "-C", "test", "-f"])
        .arg(&path);
    if let Some(b) = bits {
        cmd.args(["-b", b]);
    }
    let ok = cmd
        .stdin(std::process::Stdio::null())
        .status()
        .ok()?
        .success();
    ok.then_some(path)
}

/// Host keys for every type the fixtures offer. RSA comes from `ssh-keygen` when present
/// (fast), else is generated in Rust (slow in debug builds). Cached per test binary.
pub fn host_keys() -> HostKeySet {
    static KEYS: OnceLock<HostKeySet> = OnceLock::new();
    KEYS.get_or_init(|| {
        let env = rsh_base::TestEnv::new(1_767_225_600, 99);
        let mut set = HostKeySet::new()
            .with(HostKey::generate("ssh-ed25519", &env).expect("ed25519"))
            .with(HostKey::generate("ecdsa-sha2-nistp256", &env).expect("p256"));
        let dir = tempfile::tempdir().expect("tempdir");
        let rsa = ssh_keygen(dir.path(), "rsa", Some("2048"))
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| HostKey::from_openssh(&t).ok())
            .unwrap_or_else(|| HostKey::generate("ssh-rsa", &env).expect("rsa"));
        set.insert(rsa);
        set
    })
    .clone()
}

/// A TCP server on an ephemeral port that serves every connection with the engine.
pub struct TestServer {
    pub port: u16,
    pub summaries: mpsc::UnboundedReceiver<Result<SshSummary, SshError>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    pub async fn start(persona: SshPersona, handler: Arc<dyn SshHandler>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let persona = Arc::new(persona);
        let (tx, summaries) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    return;
                };
                let mut conn = ConnInfo::for_test();
                conn.peer = peer;
                conn.local.set_port(port);
                let (persona, handler, tx) = (persona.clone(), handler.clone(), tx.clone());
                tokio::spawn(async move {
                    let env = Arc::new(rsh_base::SystemEnv::new());
                    let r =
                        rsh_proto_ssh::serve_connection(stream, conn, persona, handler, env).await;
                    let _ = tx.send(r);
                });
            }
        });
        Self {
            port,
            summaries,
            task,
        }
    }

    pub async fn next_summary(&mut self) -> SshSummary {
        tokio::time::timeout(Duration::from_secs(30), self.summaries.recv())
            .await
            .expect("server finished in time")
            .expect("summary")
            .expect("no configuration error")
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
