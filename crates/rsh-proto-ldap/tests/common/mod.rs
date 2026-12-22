//! Shared test harness: fixtures, a password policy double, a scripted token exchange, a
//! throw-away TLS upgrader, and a small framed LDAP client.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Mechanism, TestEnv, TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory,
    TokenStep, UpgradeError,
};
use rsh_proto_ldap::ber::{self, DecodeCtx, DecodeLimits, Tolerance};
use rsh_proto_ldap::msg::{
    BindAuth, BindRequest, Control, LdapResult, SearchRequest, decode_message, encode_minimal,
};
use rsh_proto_ldap::{
    BasicHandler, DirectoryStore, EnumerationShapes, Filter, LdapEvent, LdapHandler, LdapMessage,
    LdapPersona, LdapSummary, MemDirectory, Octets, ProtocolOp, WriteOverlay, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

/// 2026-03-01T00:00:00Z.
pub const START: u64 = 1_772_323_200;

pub const PAGED_OID: &str = "1.2.840.113556.1.4.319";
pub const SORT_OID: &str = "1.2.840.113556.1.4.473";
pub const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";
pub const WHOAMI_OID: &str = "1.3.6.1.4.1.4203.1.11.3";
pub const PASSWD_OID: &str = "1.3.6.1.4.1.4203.1.11.1";

pub const BASE: &str = "dc=corp,dc=example";
pub const ALICE: &str = "uid=alice,ou=people,dc=corp,dc=example";

/// The name a test container uses for this machine. Linux shares the host network. Docker Desktop
/// on macOS does not, so the container names the host instead.
pub const DOCKER_HOST: &str = if cfg!(target_os = "macos") {
    "host.docker.internal"
} else {
    "127.0.0.1"
};

/// The `docker run` arguments that make [`DOCKER_HOST`] reach this machine.
pub const DOCKER_NET: [&str; 2] = if cfg!(target_os = "macos") {
    ["--add-host", "host.docker.internal:host-gateway"]
} else {
    ["--network", "host"]
};

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn persona(which: &str) -> Arc<LdapPersona> {
    let text = fixture(&format!("illustrative-dc-{which}.yaml"));
    Arc::new(LdapPersona::from_yaml(&text).expect("persona"))
}

pub fn directory() -> Arc<MemDirectory> {
    Arc::new(MemDirectory::from_yaml(&fixture("illustrative-directory.yaml")).expect("directory"))
}

pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(START, 7))
}

// ---------------------------------------------------------------------------------------------
// Authentication doubles
// ---------------------------------------------------------------------------------------------

/// Accepts `<Name>-Pass-1` for every account of the illustrative directory, whatever form
/// the bind name takes; the principal is the name as sent.
pub struct Passwords {
    pub map: HashMap<String, String>,
}

impl Passwords {
    pub fn new() -> Self {
        let mut map = HashMap::new();
        for u in [
            "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
        ] {
            let mut c = u.chars();
            let cap: String = c
                .next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default();
            map.insert(u.to_owned(), format!("{cap}-Pass-1"));
        }
        map.insert("svc-backup".into(), "Backup-Pass-1".into());
        // The root identity of the reference comparison (tests/docker_ref.rs).
        map.insert("admin".into(), "Admin-Pass-1".into());
        Self { map }
    }

    fn key(username: &str) -> String {
        let u = username.to_ascii_lowercase();
        match u.split_once('=') {
            Some((_, rest)) => rest.split(',').next().unwrap_or_default().to_owned(),
            None => u,
        }
    }
}

impl AuthPolicy for Passwords {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async move {
            let Some(user) = &credential.username else {
                return AuthDecision::Reject;
            };
            let ok = match (&credential.secret, self.map.get(&Self::key(user))) {
                (CapturedSecret::Plaintext { password }, Some(p)) => password == p,
                _ => false,
            };
            if ok {
                AuthDecision::Accept {
                    principal: user.clone(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, username: &str, _d: Option<&str>) -> Option<String> {
        self.map.get(&Self::key(username)).cloned()
    }
}

/// Two-leg exchange: any first token → `SRV-CHALLENGE`; then `GOOD` completes as
/// CORP\alice (accepted), `WRONG` completes rejected, `BAD` fails as malformed.
pub struct Scripted {
    pub started: Mutex<Vec<Mechanism>>,
}

impl Scripted {
    pub fn new() -> Self {
        Self {
            started: Mutex::new(Vec::new()),
        }
    }
}

struct ScriptedExchange {
    leg: u32,
    user: &'static str,
}

impl TokenExchange for ScriptedExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.leg += 1;
        if self.leg == 1 {
            return TokenStep::Continue(b"SRV-CHALLENGE".to_vec());
        }
        let cred = CapturedCredential {
            mechanism: "ntlm".into(),
            username: Some(self.user.into()),
            domain: Some("CORP".into()),
            workstation: Some("WS01".into()),
            secret: CapturedSecret::ChallengeResponse {
                scheme: "scripted".into(),
                challenge: b"SRV-CHALLENGE".to_vec(),
                response: token.to_vec(),
                crackable: None,
            },
        };
        match token {
            b"GOOD" => TokenStep::Complete {
                output: Some(b"SRV-FINAL".to_vec()),
                credential: cred,
                decision: AuthDecision::Accept {
                    principal: format!("CORP\\{}", self.user),
                },
                session_key: None,
            },
            b"WRONG" => TokenStep::Complete {
                output: None,
                credential: cred,
                decision: AuthDecision::Reject,
                session_key: None,
            },
            b"MORE" => TokenStep::Continue(b"SRV-AGAIN".to_vec()),
            _ => TokenStep::Failed {
                output: None,
                reason: "scripted: malformed token".into(),
            },
        }
    }
}

impl TokenExchangeFactory for Scripted {
    fn start(&self, m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        if let Ok(mut s) = self.started.lock() {
            s.push(m);
        }
        Box::new(ScriptedExchange {
            leg: 0,
            user: "alice",
        })
    }
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A throw-away self-signed TLS server.
pub struct RustlsTls {
    acceptor: tokio_rustls::TlsAcceptor,
    /// The certificate presented, in DER.
    pub certificate: Vec<u8>,
}

impl RustlsTls {
    pub fn new() -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert = ck.cert.der().clone();
        let certificate = cert.to_vec();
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
            certificate,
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
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls::pki_types::UnixTime,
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

/// A client configuration that trusts any certificate (tests only).
pub fn client_config() -> Arc<rustls::ClientConfig> {
    let p = provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
            .with_no_client_auth(),
    )
}

pub async fn tls_connect<S>(io: S) -> tokio_rustls::client::TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    tokio_rustls::TlsConnector::from(client_config())
        .connect(name, io)
        .await
        .expect("client handshake")
}

// ---------------------------------------------------------------------------------------------
// Server harness
// ---------------------------------------------------------------------------------------------

/// Events recorded by a handler.
#[derive(Clone, Default)]
pub struct Recorder(pub Arc<Mutex<Vec<LdapEvent>>>);

impl Recorder {
    pub fn events(&self) -> Vec<LdapEvent> {
        self.0.lock().map(|v| v.clone()).unwrap_or_default()
    }

    pub fn sink(&self) -> rsh_proto_ldap::EventSink {
        let inner = Arc::clone(&self.0);
        Arc::new(move |_c: &ConnInfo, e: LdapEvent| {
            if let Ok(mut v) = inner.lock() {
                v.push(e);
            }
        })
    }

    pub fn searches(&self) -> Vec<rsh_proto_ldap::SearchEvent> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                LdapEvent::Search(s) => Some(*s),
                _ => None,
            })
            .collect()
    }

    pub fn binds(&self) -> Vec<rsh_proto_ldap::BindEvent> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                LdapEvent::Bind(b) => Some(b),
                _ => None,
            })
            .collect()
    }
}

/// Everything a test may want to plug into a handler.
pub struct Setup {
    pub persona: Arc<LdapPersona>,
    pub directory: Arc<dyn DirectoryStore>,
    pub overlay: Option<Arc<WriteOverlay>>,
    pub tls: bool,
    pub tokens: bool,
    pub env: Arc<TestEnv>,
    pub recorder: Recorder,
    pub conn: ConnInfo,
}

impl Setup {
    pub fn new(which: &str) -> Self {
        Self {
            persona: persona(which),
            directory: directory(),
            overlay: Some(Arc::new(WriteOverlay::new())),
            tls: true,
            tokens: true,
            env: env(),
            recorder: Recorder::default(),
            conn: ConnInfo::for_test(),
        }
    }

    pub fn handler(&self) -> Arc<dyn LdapHandler> {
        let mut h = BasicHandler::new(Arc::clone(&self.directory), Arc::new(Passwords::new()))
            .with_sink(self.recorder.sink())
            .with_shapes(Arc::new(
                EnumerationShapes::heuristic_defaults().expect("shapes"),
            ));
        if self.tls {
            h = h.with_tls(Arc::new(RustlsTls::new()));
        }
        if self.tokens {
            h = h.with_token_exchange(Arc::new(Scripted::new()));
        }
        if let Some(o) = &self.overlay {
            h = h.with_overlay(Arc::clone(o));
        }
        Arc::new(h)
    }

    /// Starts a connection over an in-memory pipe.
    pub fn start(&self) -> (Client<DuplexStream>, JoinHandle<LdapSummary>) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let p = Arc::clone(&self.persona);
        let h = self.handler();
        let env: Arc<dyn Env> = self.env.clone();
        let conn = self.conn.clone();
        let task = tokio::spawn(async move {
            serve_connection(b, conn, p, h, env)
                .await
                .expect("persona valid")
        });
        (Client::new(a), task)
    }
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// A framed LDAP client over any stream.
pub struct Client<S> {
    pub io: S,
    pub buf: Vec<u8>,
    pub next_id: i64,
}

pub fn lenient() -> DecodeCtx {
    DecodeCtx::new(DecodeLimits::default(), Tolerance::lenient())
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::new(),
            next_id: 1,
        }
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("write");
        self.io.flush().await.expect("flush");
    }

    /// Sends `op` with a fresh message ID and returns that ID.
    pub async fn send(&mut self, op: ProtocolOp, controls: Option<Vec<Control>>) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut m = LdapMessage::new(id, op);
        m.controls = controls;
        let bytes = encode_minimal(&m);
        self.send_raw(&bytes).await;
        id
    }

    /// Next frame as raw bytes, `None` at end of stream. Times out after 10 s.
    pub async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        let ctx = lenient();
        loop {
            if let Ok(Some(n)) = ber::frame_len(&self.buf, &ctx) {
                return Some(self.buf.drain(..n).collect());
            }
            let mut tmp = [0u8; 8192];
            let n = tokio::time::timeout(Duration::from_secs(10), self.io.read(&mut tmp))
                .await
                .expect("timely response")
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    pub async fn recv(&mut self) -> Option<LdapMessage> {
        let raw = self.recv_raw().await?;
        Some(
            decode_message(&raw, DecodeLimits::default(), Tolerance::lenient())
                .expect("server sends valid messages")
                .message,
        )
    }

    /// Sends a request and collects responses up to the final one for its ID.
    pub async fn request(
        &mut self,
        op: ProtocolOp,
        controls: Option<Vec<Control>>,
    ) -> Vec<LdapMessage> {
        let id = self.send(op, controls).await;
        let mut out = Vec::new();
        while let Some(m) = self.recv().await {
            let last = m.message_id == id
                && !matches!(
                    m.op,
                    ProtocolOp::SearchResultEntry(_)
                        | ProtocolOp::SearchResultReference(_)
                        | ProtocolOp::IntermediateResponse { .. }
                );
            out.push(m);
            if last {
                break;
            }
        }
        out
    }

    pub async fn bind(&mut self, name: &str, pw: &str) -> LdapResult {
        let r = self.request(simple_bind(name, pw), None).await;
        match r.last().map(|m| &m.op) {
            Some(ProtocolOp::BindResponse { result, .. }) => result.clone(),
            other => panic!("bind response expected, got {other:?}"),
        }
    }

    /// Runs a search; returns (entries, references, done, done controls).
    pub async fn search(&mut self, op: ProtocolOp, controls: Option<Vec<Control>>) -> SearchOut {
        let msgs = self.request(op, controls).await;
        let mut s = SearchOut::default();
        for m in msgs {
            match m.op {
                ProtocolOp::SearchResultEntry(e) => s.entries.push(e),
                ProtocolOp::SearchResultReference(r) => s.references.push(r),
                ProtocolOp::SearchResultDone(r) => {
                    s.done = Some(r);
                    s.controls = m.controls.unwrap_or_default();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        s
    }

    /// Reads until the stream closes; returns what arrived.
    pub async fn drain(&mut self) -> Vec<LdapMessage> {
        let mut out = Vec::new();
        while let Some(m) = self.recv().await {
            out.push(m);
        }
        out
    }
}

#[derive(Debug, Default)]
pub struct SearchOut {
    pub entries: Vec<rsh_proto_ldap::msg::SearchResultEntry>,
    pub references: Vec<Vec<Octets>>,
    pub done: Option<LdapResult>,
    pub controls: Vec<Control>,
}

impl SearchOut {
    pub fn code(&self) -> i64 {
        self.done.as_ref().map(|d| d.code).unwrap_or(-1)
    }

    pub fn message(&self) -> String {
        self.done
            .as_ref()
            .map(|d| String::from_utf8_lossy(&d.message).into_owned())
            .unwrap_or_default()
    }

    pub fn dns(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| String::from_utf8_lossy(&e.dn).into_owned())
            .collect()
    }

    /// Values of `attr` (exact name) in entry `i`.
    pub fn values(&self, i: usize, attr: &str) -> Vec<String> {
        self.entries
            .get(i)
            .and_then(|e| {
                e.attributes
                    .iter()
                    .find(|a| String::from_utf8_lossy(&a.name).eq_ignore_ascii_case(attr))
            })
            .map(|a| {
                a.values
                    .iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn attr_names(&self, i: usize) -> Vec<String> {
        self.entries
            .get(i)
            .map(|e| {
                e.attributes
                    .iter()
                    .map(|a| String::from_utf8_lossy(&a.name).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------------------------

pub fn simple_bind(name: &str, pw: &str) -> ProtocolOp {
    ProtocolOp::BindRequest(BindRequest {
        version: 3,
        name: Octets::from(name),
        auth: BindAuth::Simple(Octets::from(pw)),
    })
}

pub fn sasl_bind(mech: &str, creds: Option<&[u8]>) -> ProtocolOp {
    ProtocolOp::BindRequest(BindRequest {
        version: 3,
        name: Octets::default(),
        auth: BindAuth::Sasl {
            mechanism: Octets::from(mech),
            credentials: creds.map(|c| Octets(c.to_vec())),
        },
    })
}

pub fn search(base: &str, scope: i64, filter: &str, attrs: &[&str]) -> ProtocolOp {
    ProtocolOp::SearchRequest(SearchRequest {
        base: Octets::from(base),
        scope,
        deref: 0,
        size_limit: 0,
        time_limit: 0,
        types_only: false,
        filter: Filter::parse_str(filter).expect("filter"),
        attributes: attrs.iter().map(|a| Octets::from(*a)).collect(),
    })
}

pub fn search_req(base: &str, scope: i64, filter: &str, attrs: &[&str]) -> SearchRequest {
    match search(base, scope, filter, attrs) {
        ProtocolOp::SearchRequest(s) => s,
        _ => unreachable!(),
    }
}

/// Independent BER helpers (not the crate's encoder): definite minimal lengths.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// TLV with a four-octet long-form length.
pub fn tlv4(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x84];
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out
}

pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

pub fn paged(size: i64, cookie: &[u8]) -> Control {
    let mut c = Vec::new();
    c.extend(tlv(0x02, &int(size)));
    c.extend(tlv(0x04, cookie));
    Control {
        oid: Octets::from(PAGED_OID),
        criticality: Some(true),
        value: Some(Octets(tlv(0x30, &c))),
    }
}

/// Parses a paged-results response control: (size, cookie).
pub fn paged_response(controls: &[Control]) -> Option<(i64, Vec<u8>)> {
    let c = controls
        .iter()
        .find(|c| String::from_utf8_lossy(&c.oid) == PAGED_OID)?;
    let v = c.value.as_ref()?;
    let ctx = lenient();
    let mut r = ber::Reader::new(v, &ctx);
    let seq = r.expect(ber::Tag::SEQUENCE, "paged").ok()?;
    let mut c = r.child(&seq).ok()?;
    let t = c.expect(ber::Tag::INTEGER, "size").ok()?;
    let size = c.integer(&t).ok()?;
    let t = c.read().ok()?;
    let cookie = c.octets(&t).ok()?;
    Some((size, cookie))
}

/// Minimal two's-complement integer content.
pub fn int(v: i64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut i = 0;
    while i < 7 && ((b[i] == 0 && b[i + 1] & 0x80 == 0) || (b[i] == 0xff && b[i + 1] & 0x80 != 0)) {
        i += 1;
    }
    b[i..].to_vec()
}

// ---------------------------------------------------------------------------------------------
// Generated directories
// ---------------------------------------------------------------------------------------------

fn def(
    name: &str,
    syntax: Option<rsh_proto_ldap::schema::Syntax>,
) -> rsh_proto_ldap::schema::AttributeTypeDef {
    rsh_proto_ldap::schema::AttributeTypeDef {
        syntax,
        ..rsh_proto_ldap::schema::AttributeTypeDef::named(name)
    }
}

/// A directory of `n` generated people under `ou=people,dc=corp,dc=example`, plus one group
/// holding the first `members` of them.
pub fn generated(n: usize, members: usize) -> MemDirectory {
    use rsh_proto_ldap::MemDirectoryBuilder;
    use rsh_proto_ldap::schema::{Schema, SchemaDescriptor, Syntax};
    let sd = SchemaDescriptor {
        attributes: vec![
            def("objectClass", None),
            def("uid", None),
            def("cn", None),
            def("employeeNumber", Some(Syntax::Integer)),
            def("member", Some(Syntax::Dn)),
        ],
        ..SchemaDescriptor::new(Syntax::CaseIgnore)
    };
    let schema = Schema::from_descriptor(&sd).expect("schema");
    let mut b = MemDirectoryBuilder::new(schema, &[BASE.to_owned()]).expect("builder");
    b.add(BASE, vec![("objectClass", vec![b"top", b"domain"])])
        .expect("base");
    b.add(
        "ou=people,dc=corp,dc=example",
        vec![("objectClass", vec![b"top", b"organizationalUnit"])],
    )
    .expect("ou");
    for i in 0..n {
        let uid = format!("user{i:06}");
        let cn = format!("User {i}");
        let num = i.to_string();
        b.add(
            &format!("uid={uid},ou=people,dc=corp,dc=example"),
            vec![
                ("objectClass", vec![b"top", b"person"]),
                ("uid", vec![uid.as_bytes()]),
                ("cn", vec![cn.as_bytes()]),
                ("employeeNumber", vec![num.as_bytes()]),
            ],
        )
        .expect("entry");
    }
    let dns: Vec<String> = (0..members.min(n))
        .map(|i| format!("uid=user{i:06},ou=people,dc=corp,dc=example"))
        .collect();
    b.add(
        "cn=big,dc=corp,dc=example",
        vec![
            ("objectClass", vec![b"top", b"groupOfNames"]),
            ("cn", vec![b"big"]),
            ("member", dns.iter().map(|d| d.as_bytes()).collect()),
        ],
    )
    .expect("group");
    b.index("uid");
    b.index("cn");
    b.index("objectClass");
    b.build().expect("build")
}

/// An environment whose monotonic clock jumps one second on every reading.
pub struct FastClock(pub TestEnv);

impl Env for FastClock {
    fn now(&self) -> std::time::SystemTime {
        self.0.now()
    }

    fn monotonic(&self) -> Duration {
        self.0.advance(Duration::from_secs(1));
        self.0.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        self.0.fill_random(buf)
    }
}

// ---------------------------------------------------------------------------------------------
// TCP server for interoperability tests
// ---------------------------------------------------------------------------------------------

/// Serves `setup` on 127.0.0.1 (ephemeral port) until the returned handle is aborted.
pub async fn serve_tcp(setup: &Setup) -> (std::net::SocketAddr, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind port 0");
    let addr = listener.local_addr().expect("addr");
    let persona = Arc::clone(&setup.persona);
    let handler = setup.handler();
    let env: Arc<dyn Env> = setup.env.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let conn = ConnInfo {
                peer,
                local: addr,
                ..ConnInfo::for_test()
            };
            let (p, h, e) = (Arc::clone(&persona), Arc::clone(&handler), Arc::clone(&env));
            tokio::spawn(async move {
                let _ = serve_connection(stream, conn, p, h, e).await;
            });
        }
    });
    (addr, task)
}
