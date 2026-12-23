//! Shared test harness: fixtures, an in-memory client, and doubles for TLS, credentials and
//! token exchanges.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Mechanism, TestEnv, TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory,
    TokenStep, UpgradeError,
};
use rsh_proto_mailbox::{
    EventLog, ImapPersona, MailboxEvent, MailboxEventKind, MailboxServices, MailboxSummary,
    MemoryAppendSink, MemoryStore, Pop3Persona, StoreLimits, StoreSeed,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/illustrative-{name}.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    assert!(
        text.starts_with(HEADER),
        "fixture {path} must carry the UNVERIFIED header"
    );
    text
}

pub fn imap_persona(name: &str) -> ImapPersona {
    let p: ImapPersona = serde_yaml_ng::from_str(&fixture(name)).expect("fixture parses");
    p.validate().expect("fixture validates");
    p
}

pub fn pop3_persona(name: &str) -> Pop3Persona {
    let p: Pop3Persona = serde_yaml_ng::from_str(&fixture(name)).expect("fixture parses");
    p.validate().expect("fixture validates");
    p
}

pub fn imap_a() -> ImapPersona {
    imap_persona("imap-a")
}
pub fn imap_b() -> ImapPersona {
    imap_persona("imap-b")
}
pub fn pop3_a() -> Pop3Persona {
    pop3_persona("pop3-a")
}
pub fn pop3_b() -> Pop3Persona {
    pop3_persona("pop3-b")
}

/// Everything the extensions need, laid over illustrative persona "A".
pub const EXTENSIONS: &str = r#"
capabilities:
  authenticated: [IMAP4rev1, IMAP4rev2, SASL-IR, ID, ENABLE, IDLE, LITERAL+, NAMESPACE, UNSELECT, UIDPLUS, MOVE, CHILDREN, SPECIAL-USE, ESEARCH, SEARCHRES, SORT, THREAD=ORDEREDSUBJECT, THREAD=REFERENCES, CONDSTORE, QRESYNC, BINARY, MULTIAPPEND, QUOTA, QUOTA=RES-STORAGE, COMPRESS=DEFLATE, UTF8=ACCEPT, ACL, RIGHTS=texk, METADATA, NOTIFY]
commands:
  authenticated: [CAPABILITY, NOOP, LOGOUT, ID, ENABLE, NAMESPACE, LIST, LSUB, STATUS, SELECT, EXAMINE, CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE, APPEND, IDLE, GETQUOTA, GETQUOTAROOT, SETQUOTA, COMPRESS, GETACL, SETACL, DELETEACL, LISTRIGHTS, MYRIGHTS, GETMETADATA, SETMETADATA, NOTIFY]
  selected: [CAPABILITY, NOOP, LOGOUT, ID, ENABLE, NAMESPACE, LIST, LSUB, STATUS, SELECT, EXAMINE, CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE, APPEND, IDLE, CHECK, CLOSE, UNSELECT, EXPUNGE, SEARCH, SORT, THREAD, FETCH, STORE, COPY, MOVE, UID, GETQUOTA, GETQUOTAROOT, SETQUOTA, COMPRESS, GETACL, SETACL, DELETEACL, LISTRIGHTS, MYRIGHTS, GETMETADATA, SETMETADATA, NOTIFY]
enable:
  enableable: [CONDSTORE, QRESYNC, UTF8=ACCEPT, IMAP4rev2]
condstore:
  highest_modseq: "OK [HIGHESTMODSEQ {modseq}] Highest."
  closed: "OK [CLOSED] Previous mailbox closed."
  modified: "OK [MODIFIED {set}] Conditional store failed."
  expunge_ok: "OK [HIGHESTMODSEQ {modseq}] Expunged."
quota:
  root: ""
  ok: "OK Quota completed."
  no_such_root: "NO [NONEXISTENT] No such quota root: {arg}"
  set_refused: "NO [NOPERM] Quota is fixed."
acl:
  rights: lrswipkxtecda
  virtual_rights: { c: kx, d: et }
  owner_rights: lrswipkxtea
  owner_always: la
  listrights_optional: [l, r, s, w, i, p, k, x, t, e, c, d, a]
  getacl_ok: "OK Getacl complete"
  setacl_ok: "OK Setacl complete"
  deleteacl_ok: "OK Deleteacl complete"
  listrights_ok: "OK Listrights completed"
  myrights_ok: "OK Myrights complete"
  bad_rights: "BAD Unknown right in {arg}"
  bad_identifier: "BAD Bad identifier"
  denied: "NO [NOPERM] Permission denied: {mailbox}"
  refused: "NO [LIMIT] Cannot store the list"
metadata:
  server_entries: { /shared/comment: "Shared comment", /shared/admin: "mailto:postmaster@example.test" }
  server_writable: false
  read_only: [/shared/admin]
  private: true
  absent_as_nil: true
  max_value: 4096
  max_entries: 10
  get_ok: "OK GETMETADATA complete"
  get_longentries: "OK [METADATA LONGENTRIES {limit}] GETMETADATA complete"
  set_ok: "OK SETMETADATA complete"
  bad_entry: "BAD Invalid entry name"
  denied: "NO [NOPERM] Cannot change this"
  too_big: "NO [METADATA MAXSIZE {limit}] SETMETADATA failed"
  too_many: "NO [METADATA TOOMANY] SETMETADATA failed"
  no_private: "NO [METADATA NOPRIVATE] SETMETADATA failed"
  refused: "NO [LIMIT] SETMETADATA failed"
notify:
  events: [MessageNew, MessageExpunge, FlagChange, MailboxName, SubscriptionChange, MailboxMetadataChange, ServerMetadataChange]
  poll_secs: 5
  ok: "OK NOTIFY completed"
  bad_event: "NO [BADEVENT ({arg})] Unsupported event"
  bad_arguments: "BAD Events may not be asked for like this"
  too_complex: "NO [NOTIFICATIONOVERFLOW] Too many mailboxes"
sort:
  sort_ok: "OK Sort completed."
  thread_ok: "OK Thread completed."
compress:
  ok: "OK DEFLATE active"
  already_active: "NO [COMPRESSIONACTIVE] Compression is active."
  unknown_algorithm: "BAD Unknown algorithm {arg}"
append:
  multi_ok_uidplus: "OK [APPENDUID {uid_validity} {set}] Append completed."
  empty_message: "NO Empty message, append cancelled."
fetch:
  unknown_cte: "NO [UNKNOWN-CTE] Cannot decode."
"#;

fn merge(base: &mut serde_yaml_ng::Value, over: serde_yaml_ng::Value) {
    use serde_yaml_ng::Value;
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) => merge(slot, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (slot, v) => *slot = v,
    }
}

/// Persona "A" with `extra` laid over it (maps are merged, everything else replaced).
pub fn overlaid(extra: &str) -> ImapPersona {
    let mut v: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&fixture("imap-a")).expect("fixture yaml");
    merge(
        &mut v,
        serde_yaml_ng::from_str(extra).expect("overlay yaml"),
    );
    let p: ImapPersona = serde_yaml_ng::from_value(v).expect("overlaid persona parses");
    p.validate().expect("overlaid persona validates");
    p
}

/// Persona "A" with every extension.
pub fn imap_ext() -> ImapPersona {
    overlaid(EXTENSIONS)
}

pub fn seed() -> StoreSeed {
    serde_yaml_ng::from_str(&fixture("mailbox")).expect("mailbox fixture parses")
}

pub fn store() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new(&seed(), StoreLimits::default()).expect("store builds"))
}

// ---------------------------------------------------------------------------------------------
// Credentials and token exchanges
// ---------------------------------------------------------------------------------------------

/// Honey accounts: `alice`/`s3cret`, `bob`/`hunter2`; bearer token `good-token` for alice.
pub struct TestAuth;

fn account(user: &str) -> Option<&'static str> {
    match user {
        "alice" | "alice@example.test" => Some("s3cret"),
        "bob" => Some("hunter2"),
        _ => None,
    }
}

fn principal(user: &str) -> String {
    user.split('@').next().unwrap_or(user).to_owned()
}

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        assert!(service == "imap" || service == "pop3", "service {service}");
        let user = credential.username.clone().unwrap_or_default();
        let ok = match &credential.secret {
            CapturedSecret::Plaintext { password } => {
                account(&user) == Some(password.as_str())
                    || (credential.mechanism.contains("oauth") && password == "good-token")
            }
            CapturedSecret::ChallengeResponse { .. } => account(&user).is_some(),
            _ => false,
        };
        let d = if ok {
            AuthDecision::Accept {
                principal: principal(&user),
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
        account(username).map(str::to_owned)
    }
}

/// A fake NTLM-like exchange: any first token → `CHALLENGE`, then `<user>:<pw>` completes.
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
        _service: &str,
        _conn: &ConnInfo,
    ) -> Box<dyn TokenExchange> {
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
        if self.leg == 1 {
            return TokenStep::Continue(b"CHALLENGE".to_vec());
        }
        let s = String::from_utf8_lossy(client_token).into_owned();
        let Some((user, pw)) = s.split_once(':') else {
            return TokenStep::Failed {
                output: None,
                reason: "malformed token".into(),
            };
        };
        let ok = account(user) == Some(pw);
        TokenStep::Complete {
            output: self.final_token.clone(),
            credential: CapturedCredential {
                mechanism: "ntlm".into(),
                username: Some(user.to_owned()),
                domain: Some("CORP".into()),
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "netntlmv2".into(),
                    challenge: b"1122334455667788".to_vec(),
                    response: pw.as_bytes().to_vec(),
                    crackable: Some(format!("{user}::CORP:1122334455667788:00:00")),
                },
            },
            decision: if ok {
                AuthDecision::Accept {
                    principal: principal(user),
                }
            } else {
                AuthDecision::Reject
            },
            session_key: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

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

/// A rustls server with a throw-away self-signed certificate for `localhost`.
pub struct RustlsTls {
    acceptor: tokio_rustls::TlsAcceptor,
}

#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl RustlsTls {
    pub fn new() -> Self {
        let ck =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .expect("key");
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }
}

impl TlsUpgrader for RustlsTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let s = self
                .acceptor
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let c = s.get_ref().1;
            let summary = TlsSummary {
                version: c
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default(),
                cipher_suite: c
                    .negotiated_cipher_suite()
                    .map(|s| format!("{:?}", s.suite()))
                    .unwrap_or_default(),
                sni: c.server_name().map(str::to_owned),
                alpn: None,
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Client-side TLS over `io`, trusting any certificate (tests only).
pub async fn tls_connect<S>(io: S) -> tokio_rustls::client::TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let p = provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await
        .expect("client handshake")
}

// ---------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------

/// Everything a test inspects after a session.
#[derive(Clone)]
pub struct Rig {
    pub log: EventLog,
    pub store: Arc<MemoryStore>,
    pub sink: MemoryAppendSink,
    pub tokens: FakeTokens,
    pub shutdown: CancellationToken,
}

impl Rig {
    pub fn new() -> Self {
        Self::with_store(store())
    }

    pub fn with_store(store: Arc<MemoryStore>) -> Self {
        Self {
            log: EventLog::new(100_000),
            store,
            sink: MemoryAppendSink::new(16 << 20),
            tokens: FakeTokens::default(),
            shutdown: CancellationToken::new(),
        }
    }

    pub fn services(&self, tls: Option<Arc<dyn TlsUpgrader>>) -> MailboxServices {
        let mut s = MailboxServices::new(self.store.clone())
            .with_observer(Arc::new(self.log.clone()))
            .with_auth_policy(Arc::new(TestAuth))
            .with_token_exchange(Arc::new(self.tokens.clone()))
            .with_append_sink(Arc::new(self.sink.clone()))
            .with_shutdown(self.shutdown.clone());
        if let Some(t) = tls {
            s = s.with_tls(t);
        }
        s
    }

    pub fn events(&self) -> Vec<MailboxEvent> {
        self.log.events()
    }

    pub fn kinds(&self) -> Vec<MailboxEventKind> {
        self.events().into_iter().map(|e| e.kind).collect()
    }
}

pub fn env() -> Arc<dyn Env> {
    Arc::new(TestEnv::new(1_772_442_000, 7))
}

pub type Done = JoinHandle<MailboxSummary>;

/// Starts an IMAP session over an in-memory pipe.
pub fn start_imap(
    persona: ImapPersona,
    rig: &Rig,
    tls: Option<Arc<dyn TlsUpgrader>>,
    conn: ConnInfo,
) -> (Client<DuplexStream>, Done) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let h = Arc::new(rig.services(tls));
    let task = tokio::spawn(async move {
        rsh_proto_mailbox::imap::serve_connection(b, conn, Arc::new(persona), h, env())
            .await
            .expect("valid persona")
    });
    (Client::new(a), task)
}

/// Starts a POP3 session over an in-memory pipe.
pub fn start_pop3(
    persona: Pop3Persona,
    rig: &Rig,
    tls: Option<Arc<dyn TlsUpgrader>>,
    conn: ConnInfo,
) -> (Client<DuplexStream>, Done) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let h = Arc::new(rig.services(tls));
    let task = tokio::spawn(async move {
        rsh_proto_mailbox::pop3::serve_connection(b, conn, Arc::new(persona), h, env())
            .await
            .expect("valid persona")
    });
    (Client::new(a), task)
}

/// A line-oriented test client.
pub struct Client<S> {
    pub io: S,
    buf: Vec<u8>,
    /// Longest wait for server bytes before the test fails.
    pub wait: Duration,
}

const WAIT: Duration = Duration::from_secs(20);

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::new(),
            wait: WAIT,
        }
    }

    pub fn into_inner(self) -> S {
        assert!(
            self.buf.is_empty(),
            "unread server bytes: {:?}",
            String::from_utf8_lossy(&self.buf)
        );
        self.io
    }

    pub async fn send(&mut self, b: impl AsRef<[u8]>) {
        self.io.write_all(b.as_ref()).await.expect("client write");
        self.io.flush().await.expect("client flush");
    }

    async fn more(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        match tokio::time::timeout(self.wait, self.io.read(&mut chunk)).await {
            Err(_) => panic!(
                "timed out waiting for the server; have {:?}",
                String::from_utf8_lossy(&self.buf)
            ),
            Ok(Err(_)) | Ok(Ok(0)) => false,
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&chunk[..n]);
                true
            }
        }
    }

    /// Reads exactly `n` bytes.
    pub async fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            if !self.more().await {
                panic!("EOF after {:?}", String::from_utf8_lossy(&self.buf));
            }
        }
        self.buf.drain(..n).collect()
    }

    /// Reads exactly the bytes of `expected` and compares them.
    pub async fn expect(&mut self, expected: &str) {
        let got = self.bytes(expected.len()).await;
        assert_eq!(String::from_utf8_lossy(&got), expected);
    }

    /// Reads one line, CRLF included.
    pub async fn line(&mut self) -> String {
        loop {
            if let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let l: Vec<u8> = self.buf.drain(..p + 2).collect();
                return String::from_utf8_lossy(&l).into_owned();
            }
            if !self.more().await {
                panic!(
                    "EOF while reading a line; have {:?}",
                    String::from_utf8_lossy(&self.buf)
                );
            }
        }
    }

    /// Reads IMAP responses up to and including the tagged line of `tag`, following literals.
    pub async fn until_tag(&mut self, tag: &str) -> String {
        let mut out = String::new();
        loop {
            let l = self.line().await;
            out.push_str(&l);
            let mut cur = l;
            while let Some(n) = literal_len(&cur) {
                let data = self.bytes(n).await;
                out.push_str(&String::from_utf8_lossy(&data));
                cur = self.line().await;
                out.push_str(&cur);
            }
            if out
                .lines()
                .last()
                .is_some_and(|x| x.starts_with(&format!("{tag} ")))
            {
                return out;
            }
        }
    }

    /// Reads a POP3 multi-line body up to the terminating `.` line (included).
    pub async fn multiline(&mut self) -> String {
        let mut out = String::new();
        loop {
            let l = self.line().await;
            out.push_str(&l);
            if l == ".\r\n" {
                return out;
            }
        }
    }

    /// Reads until EOF.
    pub async fn rest(&mut self) -> String {
        while self.more().await {}
        let v = std::mem::take(&mut self.buf);
        String::from_utf8_lossy(&v).into_owned()
    }

    /// Whether the server closed (EOF) without more bytes.
    pub async fn closed(&mut self) -> bool {
        self.buf.is_empty() && !self.more().await
    }
}

fn literal_len(line: &str) -> Option<usize> {
    let l = line.strip_suffix("\r\n")?;
    let open = l.rfind('{')?;
    let inner = l.get(open + 1..)?.strip_suffix('}')?;
    inner.parse().ok()
}

pub fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .expect("base64")
}

/// Credentials recorded in the log.
pub fn credentials(rig: &Rig) -> Vec<(CapturedCredential, AuthDecision)> {
    rig.kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Credential {
                credential,
                decision,
                ..
            } => Some((credential, decision)),
            _ => None,
        })
        .collect()
}
