//! Shared test harness: persona fixtures, an in-memory client, and test doubles for TLS,
//! credentials and token exchanges.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Mechanism, TestEnv, TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory,
    TokenStep, UpgradeError,
};
use rsh_proto_smtp::{
    EventLog, MemorySink, SmtpError, SmtpEvent, SmtpEventKind, SmtpPersona, SmtpServices,
    SmtpSummary, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Loads `tests/fixtures/illustrative-<name>.yaml`.
pub fn persona(name: &str) -> SmtpPersona {
    let path = format!(
        "{}/tests/fixtures/illustrative-{name}.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    assert!(
        text.starts_with("# UNVERIFIED — not captured from a reference system"),
        "fixture {path} must carry the UNVERIFIED header"
    );
    let p: SmtpPersona = serde_yaml_ng::from_str(&text).expect("fixture parses");
    p.validate().expect("fixture validates");
    p
}

pub fn exchange() -> SmtpPersona {
    persona("exchange-like")
}

pub fn postfix() -> SmtpPersona {
    persona("postfix-like")
}

/// Exchange-like EHLO reply before TLS.
pub const EXCHANGE_EHLO_PLAIN: &str = "250-mail.corp.example Hello [203.0.113.57]\r\n\
250-SIZE 37748736\r\n\
250-PIPELINING\r\n\
250-DSN\r\n\
250-ENHANCEDSTATUSCODES\r\n\
250-STARTTLS\r\n\
250-X-ANONYMOUSTLS\r\n\
250-AUTH NTLM\r\n\
250-X-EXPS GSSAPI NTLM\r\n\
250-8BITMIME\r\n\
250-BINARYMIME\r\n\
250-CHUNKING\r\n\
250 SMTPUTF8\r\n";

/// Exchange-like EHLO reply after STARTTLS.
pub const EXCHANGE_EHLO_TLS: &str = "250-mail.corp.example Hello [203.0.113.57]\r\n\
250-SIZE 37748736\r\n\
250-PIPELINING\r\n\
250-DSN\r\n\
250-ENHANCEDSTATUSCODES\r\n\
250-AUTH GSSAPI NTLM LOGIN\r\n\
250-X-EXPS GSSAPI NTLM\r\n\
250-8BITMIME\r\n\
250-BINARYMIME\r\n\
250-CHUNKING\r\n\
250 SMTPUTF8\r\n";

/// Postfix-like EHLO reply before TLS.
pub const POSTFIX_EHLO_PLAIN: &str = "250-mx.example.test\r\n\
250-PIPELINING\r\n\
250-SIZE 10240000\r\n\
250-VRFY\r\n\
250-ETRN\r\n\
250-STARTTLS\r\n\
250-ENHANCEDSTATUSCODES\r\n\
250-8BITMIME\r\n\
250-DSN\r\n\
250-SMTPUTF8\r\n\
250 CHUNKING\r\n";

/// Postfix-like EHLO reply after STARTTLS.
pub const POSTFIX_EHLO_TLS: &str = "250-mx.example.test\r\n\
250-PIPELINING\r\n\
250-SIZE 10240000\r\n\
250-VRFY\r\n\
250-ETRN\r\n\
250-AUTH PLAIN LOGIN CRAM-MD5\r\n\
250-ENHANCEDSTATUSCODES\r\n\
250-8BITMIME\r\n\
250-DSN\r\n\
250-SMTPUTF8\r\n\
250 CHUNKING\r\n";

pub const EXCHANGE_BANNER: &str = "220 mail.corp.example Microsoft ESMTP MAIL Service ready at Thu, 1 Jan 2026 00:00:00 +0000\r\n";
pub const POSTFIX_BANNER: &str = "220 mx.example.test ESMTP Postfix\r\n";

/// A "TLS" upgrader that hands the stream back unchanged.
pub struct PassThroughTls;

pub fn tls_summary() -> TlsSummary {
    TlsSummary {
        version: "TLSv1.3".into(),
        cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
        sni: None,
        alpn: None,
    }
}

impl TlsUpgrader for PassThroughTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move { Ok((io, tls_summary())) })
    }
}

/// An upgrader whose handshake always fails.
pub struct FailingTls;

impl TlsUpgrader for FailingTls {
    fn upgrade<'a>(
        &'a self,
        _io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async { Err(UpgradeError("bad record mac".into())) })
    }
}

/// Accepts `alice` / `s3cret`; knows alice's password for challenge–response.
pub struct TestAuth;

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        assert_eq!(service, "smtp");
        let ok = credential.username.as_deref() == Some("alice")
            && match &credential.secret {
                CapturedSecret::Plaintext { password } => password == "s3cret",
                CapturedSecret::ChallengeResponse { .. } => true,
                _ => false,
            };
        let d = if ok {
            AuthDecision::Accept {
                principal: "alice".into(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        (username == "alice").then(|| "s3cret".to_owned())
    }
}

/// A fake NTLM-like exchange: `NEGOTIATE` → `CHALLENGE`, then `AUTHENTICATE:<user>:<pw>`
/// completes (accepted when pw is `good`). Records the mechanisms it was started with.
#[derive(Default, Clone)]
pub struct FakeTokens {
    pub started: Arc<Mutex<Vec<Mechanism>>>,
    pub final_token: Option<Vec<u8>>,
}

struct FakeExchange {
    leg: u32,
    final_token: Option<Vec<u8>>,
}

impl TokenExchangeFactory for FakeTokens {
    fn start(
        &self,
        mechanism: Mechanism,
        service: &str,
        _conn: &ConnInfo,
    ) -> Box<dyn TokenExchange> {
        assert_eq!(service, "smtp");
        self.started.lock().unwrap().push(mechanism);
        Box::new(FakeExchange {
            leg: 0,
            final_token: self.final_token.clone(),
        })
    }
}

impl TokenExchange for FakeExchange {
    fn step(&mut self, client_token: &[u8]) -> TokenStep {
        self.leg += 1;
        match (self.leg, client_token) {
            (1, b"NEGOTIATE") => TokenStep::Continue(b"CHALLENGE".to_vec()),
            (2, t) if t.starts_with(b"AUTHENTICATE:") => {
                let s = String::from_utf8_lossy(t).into_owned();
                let mut parts = s.splitn(3, ':').skip(1);
                let user = parts.next().unwrap_or("").to_owned();
                let pw = parts.next().unwrap_or("").to_owned();
                let decision = if pw == "good" {
                    AuthDecision::Accept {
                        principal: format!("CORP\\{user}"),
                    }
                } else {
                    AuthDecision::Reject
                };
                TokenStep::Complete {
                    output: self.final_token.clone(),
                    credential: CapturedCredential {
                        mechanism: "ntlm".into(),
                        username: Some(user),
                        domain: Some("CORP".into()),
                        workstation: Some("WS1".into()),
                        secret: CapturedSecret::ChallengeResponse {
                            scheme: "ntlmv2".into(),
                            challenge: b"CHALLENGE".to_vec(),
                            response: pw.into_bytes(),
                            crackable: None,
                        },
                    },
                    decision,
                    session_key: None,
                }
            }
            _ => TokenStep::Failed {
                output: None,
                reason: "unexpected token".into(),
            },
        }
    }
}

/// Options for [`start_with`].
pub struct Options {
    pub persona: SmtpPersona,
    pub env: Arc<dyn Env>,
    pub tls: Option<Arc<dyn rsh_base::TlsUpgrader>>,
    pub tokens: Option<FakeTokens>,
    pub conn: ConnInfo,
}

impl Options {
    pub fn new(persona: SmtpPersona) -> Self {
        Self {
            persona,
            env: Arc::new(TestEnv::default()),
            tls: Some(Arc::new(PassThroughTls)),
            tokens: Some(FakeTokens::default()),
            conn: ConnInfo::for_test(),
        }
    }
}

pub struct Harness {
    pub client: Client,
    pub task: JoinHandle<Result<SmtpSummary, SmtpError>>,
    pub log: EventLog,
    pub sink: MemorySink,
    pub shutdown: CancellationToken,
    pub tokens: Option<FakeTokens>,
}

impl Harness {
    /// Waits for the server to finish.
    pub async fn finish(self) -> (SmtpSummary, Vec<SmtpEvent>, MemorySink) {
        let Harness {
            client,
            task,
            log,
            sink,
            ..
        } = self;
        drop(client);
        let summary = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("server finished")
            .expect("server task did not panic")
            .expect("persona valid");
        (summary, log.events(), sink)
    }
}

pub fn start(persona: SmtpPersona) -> Harness {
    start_with(Options::new(persona))
}

pub fn start_with(o: Options) -> Harness {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let sink = MemorySink::new(16 << 20);
    let log = EventLog::new(100_000);
    let shutdown = CancellationToken::new();
    let mut services = SmtpServices::new(Arc::new(sink.clone()))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth))
        .with_shutdown(shutdown.clone());
    if let Some(t) = o.tls {
        services = services.with_tls(t);
    }
    if let Some(t) = &o.tokens {
        services = services.with_token_exchange(Arc::new(t.clone()));
    }
    let persona = Arc::new(o.persona);
    let task = tokio::spawn(serve_connection(
        server_io,
        o.conn,
        persona,
        Arc::new(services),
        o.env,
    ));
    Harness {
        client: Client {
            io: client_io,
            buf: Vec::new(),
            wait: Duration::from_secs(20),
        },
        task,
        log,
        sink,
        shutdown,
        tokens: o.tokens,
    }
}

/// The client end of the conversation.
pub struct Client {
    pub io: DuplexStream,
    buf: Vec<u8>,
    /// How long a read waits for the server (raise it in paused-time tests that wait for a
    /// server timeout).
    pub wait: Duration,
}

impl Client {
    pub async fn send(&mut self, s: &str) {
        self.send_bytes(s.as_bytes()).await;
    }

    pub async fn send_bytes(&mut self, b: &[u8]) {
        self.io.write_all(b).await.expect("write");
        self.io.flush().await.expect("flush");
    }

    async fn fill(&mut self) -> usize {
        let mut tmp = [0u8; 4096];
        let n = tokio::time::timeout(self.wait, self.io.read(&mut tmp))
            .await
            .expect("server answered in time")
            .expect("read");
        self.buf.extend_from_slice(&tmp[..n]);
        n
    }

    /// Asserts that the next bytes from the server are exactly `expected`.
    pub async fn expect(&mut self, expected: &str) {
        while self.buf.len() < expected.len() {
            if self.fill().await == 0 {
                break;
            }
        }
        let got: Vec<u8> = self
            .buf
            .drain(..expected.len().min(self.buf.len()))
            .collect();
        assert_eq!(
            String::from_utf8_lossy(&got),
            expected,
            "server bytes differ from the expected reply"
        );
    }

    /// Reads one complete (possibly multi-line) reply.
    pub async fn read_reply(&mut self) -> String {
        let mut out = Vec::new();
        loop {
            let pos = loop {
                if let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") {
                    break p;
                }
                assert!(self.fill().await > 0, "connection closed inside a reply");
            };
            let line: Vec<u8> = self.buf.drain(..pos + 2).collect();
            let last = line.get(3) == Some(&b' ') || line.len() <= 5;
            out.extend_from_slice(&line);
            if last {
                return String::from_utf8_lossy(&out).into_owned();
            }
        }
    }

    /// Asserts the server closed the connection with nothing more to say.
    pub async fn expect_closed(&mut self) {
        while self.fill().await > 0 {}
        assert!(
            self.buf.is_empty(),
            "unexpected bytes before close: {:?}",
            String::from_utf8_lossy(&self.buf)
        );
    }

    /// Reads and discards everything until the server closes; returns what was read.
    pub async fn drain_until_closed(&mut self) -> Vec<u8> {
        while self.fill().await > 0 {}
        std::mem::take(&mut self.buf)
    }

    /// Asserts nothing arrives within `d` (use with paused time or small durations).
    pub async fn expect_silence(&mut self, d: Duration) {
        let mut tmp = [0u8; 256];
        if let Ok(r) = tokio::time::timeout(d, self.io.read(&mut tmp)).await {
            let n = r.expect("read");
            panic!("unexpected bytes: {:?}", String::from_utf8_lossy(&tmp[..n]));
        }
    }
}

/// Events of a given kind.
pub fn kinds<F: Fn(&SmtpEventKind) -> bool>(events: &[SmtpEvent], f: F) -> Vec<SmtpEventKind> {
    events
        .iter()
        .map(|e| e.kind.clone())
        .filter(|k| f(k))
        .collect()
}

pub fn b64(s: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s)
}

pub fn unb64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .expect("valid base64")
}
