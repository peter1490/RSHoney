//! Shared test harness: persona fixtures, an in-memory client, an `Env` that follows tokio's
//! (paused) clock, and a test credential policy.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use rsh_proto_telnet::{
    AnomalyKind, EventLog, ScriptedBackend, SessionBackend, TelnetError, TelnetEvent,
    TelnetEventKind, TelnetPersona, TelnetServices, TelnetSummary, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

/// 2026-01-01T00:00:00Z.
pub const START: u64 = 1_767_225_600;

pub const IAC: u8 = 255;
pub const WILL: u8 = 251;
pub const WONT: u8 = 252;
pub const DO: u8 = 253;
pub const DONT: u8 = 254;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

/// Reads `tests/fixtures/<name>` and checks the UNVERIFIED header.
pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    assert!(
        text.starts_with(HEADER),
        "fixture {path} must carry the UNVERIFIED header"
    );
    text
}

/// Loads and validates `tests/fixtures/illustrative-<name>.yaml`.
pub fn persona(name: &str) -> TelnetPersona {
    let text = fixture(&format!("illustrative-{name}.yaml"));
    let p: TelnetPersona = serde_yaml_ng::from_str(&text).expect("fixture parses");
    p.validate().expect("fixture validates");
    p
}

pub fn heron() -> TelnetPersona {
    persona("heron")
}

pub fn wren() -> TelnetPersona {
    persona("wren")
}

/// An `Env` whose clocks follow tokio's clock (paused in tests), so keystroke gaps and event
/// times are deterministic.
pub struct TokioEnv {
    base: tokio::time::Instant,
    rng: TestEnv,
}

impl TokioEnv {
    pub fn new() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            rng: TestEnv::new(START, 7),
        }
    }
}

impl Env for TokioEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(START) + self.base.elapsed()
    }
    fn monotonic(&self) -> Duration {
        self.base.elapsed()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.rng.fill_random(buf);
    }
}

/// Accepts `admin`/`hunter2` (mechanism `password`) and `admin`/`en-secret` (mechanism
/// `enable`), plus any password-only `letmein`. Checks the service name.
#[derive(Default)]
pub struct TestAuth {
    pub seen: Mutex<Vec<CapturedCredential>>,
}

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        assert_eq!(service, "telnet");
        self.seen.lock().unwrap().push(c.clone());
        let pw = match &c.secret {
            CapturedSecret::Plaintext { password } => password.as_str(),
            _ => "",
        };
        let ok = matches!(
            (c.mechanism.as_str(), c.username.as_deref(), pw),
            ("password", Some("admin"), "hunter2")
                | ("enable", Some("admin"), "en-secret")
                | ("password", None, "letmein")
        );
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "admin".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, _u: &str, _d: Option<&str>) -> Option<String> {
        None
    }
}

pub fn shell() -> ScriptedBackend {
    ScriptedBackend {
        prompt: Bytes::from_static(b"$ "),
        replies: vec![
            (
                b"id".to_vec(),
                Bytes::from_static(b"uid=0(root) gid=0(root)\n"),
            ),
            (b"bin".to_vec(), Bytes::from_static(b"\xff\x01\rX\n")),
        ],
        default_reply: Bytes::from_static(b"sh: not found\n"),
        exit_line: Some(b"exit".to_vec()),
        ..ScriptedBackend::default()
    }
}

pub struct Harness {
    pub client: Client,
    pub log: EventLog,
    pub auth: Arc<TestAuth>,
    pub backend: ScriptedBackend,
    pub shutdown: CancellationToken,
    pub task: JoinHandle<Result<TelnetSummary, TelnetError>>,
}

/// Starts a connection over an in-memory pipe with the [`shell`] backend.
pub fn start(persona: TelnetPersona) -> Harness {
    start_with(persona, shell(), None)
}

/// Starts a connection with `backend` (or the given dynamic backend).
pub fn start_with(
    persona: TelnetPersona,
    backend: ScriptedBackend,
    other: Option<Arc<dyn SessionBackend>>,
) -> Harness {
    let (client, server) = tokio::io::duplex(1 << 16);
    let log = EventLog::new(100_000);
    let auth = Arc::new(TestAuth::default());
    let shutdown = CancellationToken::new();
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(auth.clone())
        .with_backend(other.unwrap_or_else(|| Arc::new(backend.clone())))
        .with_shutdown(shutdown.clone());
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(services),
        Arc::new(TokioEnv::new()),
    ));
    Harness {
        client: Client {
            io: client,
            buf: Vec::new(),
        },
        log,
        auth,
        backend,
        shutdown,
        task,
    }
}

impl Harness {
    /// Closes the client side and returns the summary and the events.
    pub async fn finish(self) -> (TelnetSummary, Vec<TelnetEvent>) {
        drop(self.client);
        let summary = tokio::time::timeout(Duration::from_secs(7200), self.task)
            .await
            .expect("engine ends")
            .expect("task joins")
            .expect("engine ok");
        (summary, self.log.events())
    }

    /// Waits for the engine to end on its own (client still open), then returns everything.
    pub async fn wait_end(mut self) -> (TelnetSummary, Vec<TelnetEvent>, Vec<u8>) {
        let rest = self.client.read_to_end().await;
        let summary = tokio::time::timeout(Duration::from_secs(7200), self.task)
            .await
            .expect("engine ends")
            .expect("task joins")
            .expect("engine ok");
        (summary, self.log.events(), rest)
    }
}

pub struct Client {
    pub io: DuplexStream,
    pub buf: Vec<u8>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl Client {
    pub async fn send(&mut self, b: &[u8]) {
        self.io.write_all(b).await.expect("client write");
    }

    /// Reads until `pat` appears; returns everything up to and including it.
    pub async fn read_until(&mut self, pat: &[u8]) -> Vec<u8> {
        let fut = async {
            loop {
                if let Some(i) = find(&self.buf, pat) {
                    let end = i + pat.len();
                    let rest = self.buf.split_off(end);
                    return std::mem::replace(&mut self.buf, rest);
                }
                let mut tmp = [0u8; 4096];
                let n = self.io.read(&mut tmp).await.expect("client read");
                if n == 0 {
                    panic!(
                        "EOF before {:?}; got {:?}",
                        String::from_utf8_lossy(pat),
                        String::from_utf8_lossy(&self.buf)
                    );
                }
                self.buf.extend_from_slice(&tmp[..n]);
            }
        };
        tokio::time::timeout(Duration::from_secs(3600), fut)
            .await
            .expect("pattern arrives")
    }

    /// Reads to end of stream.
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buf);
        tokio::time::timeout(Duration::from_secs(7200), self.io.read_to_end(&mut out))
            .await
            .expect("EOF arrives")
            .expect("read");
        out
    }

    /// Reads whatever arrives within `ms` of (paused) time.
    pub async fn read_for(&mut self, ms: u64) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buf);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let mut tmp = [0u8; 4096];
            match tokio::time::timeout_at(deadline, self.io.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => return out,
                Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => panic!("read: {e}"),
            }
        }
    }
}

pub fn anomalies(events: &[TelnetEvent]) -> Vec<AnomalyKind> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Anomaly { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect()
}

pub fn credentials(events: &[TelnetEvent]) -> Vec<(CapturedCredential, AuthDecision)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::Credential {
                credential,
                decision,
                ..
            } => Some((credential.clone(), decision.clone())),
            _ => None,
        })
        .collect()
}

pub fn password(c: &CapturedCredential) -> String {
    match &c.secret {
        CapturedSecret::Plaintext { password } => password.clone(),
        other => format!("{other:?}"),
    }
}

/// Heron answers for a client that agrees to everything Heron offers, sent in one write.
pub fn heron_agree() -> Vec<u8> {
    vec![
        IAC, WILL, 24, IAC, WILL, 32, IAC, WILL, 35, IAC, WILL, 39, // first group
        IAC, DO, 3, IAC, DO, 1, IAC, WILL, 31, // second group
    ]
}

/// Escapes text for readable assertion messages.
pub fn show(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            b'\r' => "\\r".to_string(),
            b'\n' => "\\n".to_string(),
            0x20..=0x7e => (c as char).to_string(),
            _ => format!("\\x{c:02x}"),
        })
        .collect()
}

/// A persona for engine-level option tests: Heron without opening waits.
pub fn quick_heron() -> TelnetPersona {
    let mut p = heron();
    p.negotiation.opening.retain(|s| {
        !matches!(
            s,
            rsh_proto_telnet::OpeningStep::PauseMs(_)
                | rsh_proto_telnet::OpeningStep::AwaitReplies { .. }
        )
    });
    p
}

/// The persona compiled from a lab capture.
pub fn captured(dir: &str) -> TelnetPersona {
    let path = format!(
        "{}/tests/fixtures/{dir}/persona.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let yaml = std::fs::read_to_string(path).expect("captured persona");
    serde_yaml_ng::from_str(&yaml).expect("captured persona parses")
}

/// Refuses whatever the server asks or offers, until it has written `prompt`.
pub async fn refuse_until(client: &mut Client, prompt: &[u8]) {
    let mut seen = Vec::new();
    for _ in 0..10_000 {
        let new = client.read_for(1).await;
        let mut reply = Vec::new();
        for w in new.windows(3) {
            match w {
                // `WILL` is answered `DONT`, `DO` is answered `WONT`.
                [255, 251, option] => reply.extend_from_slice(&[255, 254, *option]),
                [255, 253, option] => reply.extend_from_slice(&[255, 252, *option]),
                _ => {}
            }
        }
        seen.extend_from_slice(&new);
        if !reply.is_empty() {
            client.send(&reply).await;
        }
        if find(&seen, prompt).is_some() {
            return;
        }
    }
    panic!("never written: {}; got {}", show(prompt), show(&seen));
}
