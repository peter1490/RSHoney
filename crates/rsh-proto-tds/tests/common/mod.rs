//! Shared test harness: persona fixtures, an in-memory TDS client, and test doubles for TLS,
//! credentials and token exchanges.
#![allow(dead_code)]

use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Mechanism, TestEnv, TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory,
    TokenStep, UpgradeError,
};
use rsh_proto_tds::codec::login7::Login7Builder;
use rsh_proto_tds::codec::packet::{HEADER_LEN, PacketHeader, frame, ptype};
use rsh_proto_tds::codec::prelogin;
use rsh_proto_tds::codec::request::encode_sql_batch;
use rsh_proto_tds::codec::token::{Token, decode_stream};
use rsh_proto_tds::{
    BulkLoad, ClassifierRules, EventLog, RecordedResponder, TdsError, TdsEvent, TdsEventKind,
    TdsObserver, TdsPersona, TdsServices, TdsSummary, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

fn fixture_text(name: &str) -> String {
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

/// The persona fixture with one piece of its text replaced.
pub fn persona_replacing(name: &str, from: &str, to: &str) -> TdsPersona {
    let text = fixture_text(name);
    assert!(text.contains(from), "the fixture holds {from:?}");
    TdsPersona::from_yaml(&text.replace(from, to)).expect("fixture persona loads")
}

/// The persona fixture with MARS offered and granted and an answer to bulk-load data.
pub fn mars_bulk_persona(name: &str) -> TdsPersona {
    let off = "{ token: 4, value: { hex: \"00\" }";
    let text = fixture_text(name);
    assert!(text.contains(off), "the fixture answers MARS off");
    let mut text = text.replace(off, "{ token: 4, value: { hex: \"01\" }");
    text.push_str(MARS_BULK);
    TdsPersona::from_yaml(&text).expect("fixture persona loads")
}

const MARS_BULK: &str = r#"
mars:
  window: 4
  answer_fin: true
bulk_load:
  response:
    - raw:
        hex: "fd 1000 f000 0000000000000000"
        substitutions:
          - { offset: 5, encoding: u64_le, value: "{rows}" }
"#;

/// The illustrative exchanges plus the statements a bulk load starts with.
pub fn exchanges_with_bulk() -> Arc<RecordedResponder> {
    let mut text = fixture_text("exchanges") + BULK_EXCHANGES;
    // An answer of many packets, for the SMP window.
    text.push_str(
        "  - name: big\n    match: { batch: { exact: \"SELECT BIG\" } }\n    response:\n      \
         - col_metadata:\n          columns:\n            \
         - { name: \"v\", flags: 1, sql_type: { nvarchar: { len: 512, collation: \"0904d00034\" } } }\n",
    );
    for i in 0..300 {
        text.push_str(&format!("      - row: [ \"{i:0>200}\" ]\n"));
    }
    text.push_str("      - done: { status: 16, curcmd: 193, rowcount: 300 }\n");
    text.push_str(LONG_EXCHANGE);
    Arc::new(RecordedResponder::from_yaml(&text).expect("descriptor loads"))
}

/// `text`, `ntext` and `image` columns, with and without a base table.
const LONG_EXCHANGE: &str = r#"
  - name: long
    match: { batch: { exact: "SELECT LONG" } }
    response:
      - col_metadata:
          columns:
            - { name: "id", flags: 8, sql_type: int4 }
            - { name: "note", flags: 9, sql_type: { text: { len: 2147483647, collation: "0904d00034" } }, table_name: ["{database}", "dbo", "notes"] }
            - { name: "wide", flags: 9, sql_type: { ntext: { len: 2147483646, collation: "0904d00034" } }, table_name: [notes] }
            - { name: "blob", flags: 9, sql_type: { image: { len: 2147483647 } } }
      - row: [ 1, "first note", "second note", "bytes" ]
      - row: [ 2, ~, ~, ~ ]
      - done: { status: 16, curcmd: 193, rowcount: 2 }
"#;

const BULK_EXCHANGES: &str = r#"
  - name: bulk-metadata
    match: { batch: { pattern: "^SELECT TOP 0 " } }
    response:
      - col_metadata:
          columns:
            - { name: "c", flags: 9, sql_type: { nvarchar: { len: 40, collation: "0904d00034" } } }
            - { name: "n", flags: 9, sql_type: { intn: { len: 4 } } }
      - done: { status: 16, curcmd: 193, rowcount: 0 }
  - name: insert-bulk
    match: { batch: { pattern: "^INSERT BULK " } }
    response:
      - done: { status: 0, curcmd: 240, rowcount: 0 }
"#;

/// Keeps the decoded bulk loads beside the event log.
pub struct BulkObserver {
    pub log: Arc<EventLog>,
    pub loads: Mutex<Vec<BulkLoad>>,
}

impl TdsObserver for BulkObserver {
    fn on_event(&self, conn: &ConnInfo, event: &TdsEvent) {
        self.log.on_event(conn, event);
    }

    fn on_bulk_load(&self, _conn: &ConnInfo, load: &BulkLoad) {
        self.loads.lock().expect("lock").push(load.clone());
    }
}

/// Services whose observer also keeps bulk loads.
pub fn bulk_services() -> (TdsServices, Arc<BulkObserver>) {
    let observer = Arc::new(BulkObserver {
        log: Arc::new(EventLog::new(10_000)),
        loads: Mutex::new(Vec::new()),
    });
    let s = TdsServices::new(rules())
        .with_observer(observer.clone())
        .with_auth_policy(Arc::new(TestAuth))
        .with_responder(exchanges_with_bulk());
    (s, observer)
}

/// Loads `tests/fixtures/illustrative-<name>.yaml` as a persona.
pub fn persona(name: &str) -> TdsPersona {
    TdsPersona::from_yaml(&fixture_text(name)).expect("fixture persona loads")
}

pub fn alpha() -> Arc<TdsPersona> {
    Arc::new(persona("alpha"))
}

pub fn beta() -> Arc<TdsPersona> {
    Arc::new(persona("beta"))
}

/// The illustrative recorded exchanges.
pub fn exchanges() -> Arc<RecordedResponder> {
    Arc::new(RecordedResponder::from_yaml(&fixture_text("exchanges")).expect("descriptor loads"))
}

pub fn rules() -> Arc<ClassifierRules> {
    Arc::new(ClassifierRules::shipped().expect("shipped rules load"))
}

/// Accepts `sa` / `alpha-pass` and `beta_user` / `beta-pass`.
pub struct TestAuth;

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        assert_eq!(service, "tds");
        let pw = match &credential.secret {
            CapturedSecret::Plaintext { password } => Some(password.as_str()),
            _ => None,
        };
        let ok = matches!(
            (credential.username.as_deref(), pw),
            (Some("sa"), Some("alpha-pass")) | (Some("beta_user"), Some("beta-pass"))
        ) || matches!(&credential.secret, CapturedSecret::Hash { value, .. } if value == "good-token");
        let d = if ok {
            AuthDecision::Accept {
                principal: credential
                    .username
                    .clone()
                    .unwrap_or_else(|| "token-user".into()),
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
        match username {
            "sa" => Some("alpha-pass".into()),
            "beta_user" => Some("beta-pass".into()),
            _ => None,
        }
    }
}

/// A scripted NTLM-like exchange: first token → `CHALLENGE`, then `AUTH:<user>:<pw>`
/// completes (accepted when pw is `good`).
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
        assert_eq!(service, "tds");
        self.started.lock().expect("lock").push(mechanism);
        Box::new(FakeExchange {
            leg: 0,
            final_token: self.final_token.clone(),
        })
    }
}

impl TokenExchange for FakeExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.leg += 1;
        if self.leg == 1 {
            return TokenStep::Continue(b"CHALLENGE".to_vec());
        }
        let text = String::from_utf8_lossy(token).into_owned();
        let mut parts = text.splitn(3, ':');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("AUTH"), Some(user), Some(pw)) => TokenStep::Complete {
                output: self.final_token.clone(),
                credential: CapturedCredential {
                    mechanism: "ntlm".into(),
                    username: Some(user.into()),
                    domain: Some("CORP".into()),
                    workstation: Some("WS01".into()),
                    secret: CapturedSecret::Hash {
                        scheme: "fake".into(),
                        value: pw.into(),
                    },
                },
                decision: if pw == "good" {
                    AuthDecision::Accept {
                        principal: format!("CORP\\{user}"),
                    }
                } else {
                    AuthDecision::Reject
                },
                session_key: None,
            },
            _ => TokenStep::Failed {
                output: None,
                reason: "unexpected token".into(),
            },
        }
    }
}

pub fn install_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS12_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];

/// A real TLS server (rustls) with a throw-away self-signed certificate.
pub struct RustlsUpgrader {
    acceptor: tokio_rustls::TlsAcceptor,
    pub cert_der: Vec<u8>,
}

impl RustlsUpgrader {
    /// TLS 1.2 and 1.3.
    pub fn new(alpn: &[&str]) -> Self {
        Self::with_versions(alpn, false)
    }

    /// TLS 1.2 only, or 1.2 and 1.3.
    pub fn with_versions(alpn: &[&str], tls12_only: bool) -> Self {
        install_crypto();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_der = ck.cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()),
        );
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(if tls12_only { TLS12_ONLY } else { TLS12_13 })
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key,
        )
        .expect("server config");
        cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
            cert_der,
        }
    }
}

impl TlsUpgrader for RustlsUpgrader {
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
            let (_, c) = s.get_ref();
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
                alpn: c
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

/// A TLS client config trusting `cert_der`.
pub fn client_tls(cert_der: &[u8], alpn: &[&str]) -> tokio_rustls::TlsConnector {
    install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der.to_vec()))
        .expect("root");
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Base services: the illustrative exchanges, `TestAuth`, an event log.
pub fn services() -> (TdsServices, Arc<EventLog>) {
    let log = Arc::new(EventLog::new(10_000));
    let s = TdsServices::new(rules())
        .with_observer(log.clone())
        .with_auth_policy(Arc::new(TestAuth))
        .with_responder(exchanges());
    (s, log)
}

pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(1_767_225_600, 7))
}

/// Starts the engine on one end of an in-memory pipe.
pub fn spawn(
    persona: Arc<TdsPersona>,
    services: TdsServices,
) -> (
    Client<DuplexStream>,
    JoinHandle<Result<TdsSummary, TdsError>>,
) {
    spawn_with_env(persona, services, env())
}

pub fn spawn_with_env(
    persona: Arc<TdsPersona>,
    services: TdsServices,
    env: Arc<dyn Env>,
) -> (
    Client<DuplexStream>,
    JoinHandle<Result<TdsSummary, TdsError>>,
) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let handle = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        persona,
        Arc::new(services),
        env,
    ));
    (Client::new(client), handle)
}

/// One message read from the server: raw packets and the reassembled payload.
#[derive(Debug, Clone)]
pub struct Reply {
    pub headers: Vec<PacketHeader>,
    pub raw: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Reply {
    pub fn tokens(&self, tds_version: u32) -> Vec<Token> {
        let d = decode_stream(&self.payload, tds_version, 1000);
        assert_eq!(d.error, None, "token stream decodes: {:?}", d.tokens);
        d.tokens
    }
}

/// A minimal TDS client.
pub struct Client<S> {
    pub io: S,
    pub packet_size: usize,
    pub next_id: u8,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            packet_size: 4096,
            next_id: 1,
        }
    }

    pub async fn send(&mut self, ty: u8, payload: &[u8]) {
        self.send_status(ty, 0, payload).await;
    }

    pub async fn send_status(&mut self, ty: u8, status: u8, payload: &[u8]) {
        let (bytes, next) = frame(ty, status, payload, self.packet_size, 0, self.next_id);
        self.next_id = next;
        self.io.write_all(&bytes).await.expect("write");
        self.io.flush().await.expect("flush");
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("write");
        self.io.flush().await.expect("flush");
    }

    /// Reads one message; `None` at end of stream.
    pub async fn read(&mut self) -> Option<Reply> {
        let mut headers = Vec::new();
        let mut raw = Vec::new();
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; HEADER_LEN];
            if self.io.read_exact(&mut h).await.is_err() {
                return None;
            }
            let header = PacketHeader::parse(&h).expect("header");
            let mut body = vec![0u8; usize::from(header.length).saturating_sub(HEADER_LEN)];
            self.io.read_exact(&mut body).await.expect("body");
            raw.extend_from_slice(&h);
            raw.extend_from_slice(&body);
            payload.extend_from_slice(&body);
            let eom = header.is_eom();
            headers.push(header);
            if eom {
                return Some(Reply {
                    headers,
                    raw,
                    payload,
                });
            }
        }
    }

    pub async fn expect(&mut self) -> Reply {
        self.read().await.expect("a reply")
    }

    /// Reads until the server closes; returns true when it did.
    pub async fn expect_closed(&mut self) -> bool {
        let mut b = [0u8; 1024];
        loop {
            match self.io.read(&mut b).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    }

    pub async fn prelogin(&mut self, encryption: u8) -> Reply {
        self.send(ptype::PRELOGIN, &prelogin_payload(encryption, false))
            .await;
        self.expect().await
    }

    pub async fn login(&mut self, b: &Login7Builder) -> Reply {
        self.send(ptype::LOGIN7, &b.encode()).await;
        self.expect().await
    }

    pub async fn batch(&mut self, sql: &str) -> Reply {
        self.send(ptype::SQL_BATCH, &encode_sql_batch(Some(&[]), sql))
            .await;
        self.expect().await
    }

    pub async fn close(&mut self) {
        let _ = self.io.shutdown().await;
    }
}

/// A client pre-login message: version, encryption, instance, thread id, MARS (and the
/// federated-authentication option when asked).
pub fn prelogin_payload(encryption: u8, fedauth: bool) -> Vec<u8> {
    let mut opts = vec![
        (prelogin::option::VERSION, vec![1, 2, 0, 3, 0, 0]),
        (prelogin::option::ENCRYPTION, vec![encryption]),
        (prelogin::option::INSTOPT, b"\0".to_vec()),
        (prelogin::option::THREADID, 1234u32.to_be_bytes().to_vec()),
        (prelogin::option::MARS, vec![0]),
    ];
    if fedauth {
        opts.push((prelogin::option::FEDAUTHREQUIRED, vec![1]));
    }
    prelogin::encode(&opts).expect("encode")
}

pub fn login_as(user: &str, password: &str, database: &str) -> Login7Builder {
    Login7Builder {
        username: user.into(),
        password: password.into(),
        database: database.into(),
        ..Login7Builder::default()
    }
}

/// Pre-login without TLS (client says "not supported"), then a login.
pub async fn logged_in<S: AsyncRead + AsyncWrite + Unpin>(
    c: &mut Client<S>,
    user: &str,
    pw: &str,
) -> Reply {
    let _ = c.prelogin(prelogin::encrypt::NOT_SUP).await;
    c.login(&login_as(user, pw, "")).await
}

pub fn kinds(log: &EventLog) -> Vec<TdsEventKind> {
    log.events().into_iter().map(|e: TdsEvent| e.kind).collect()
}

pub fn wait() -> Duration {
    Duration::from_secs(10)
}
