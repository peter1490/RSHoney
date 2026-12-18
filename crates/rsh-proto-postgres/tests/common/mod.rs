//! Shared test harness: fixtures, an in-memory raw client, test doubles for credentials and
//! TLS.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, TestEnv, TlsSummary, TlsUpgrader, UpgradeError,
};
use rsh_proto_postgres::{
    EventLog, MemoryUploadSink, PgError, PgEvent, PgEventKind, PgPersona, PgServices, PgSummary,
    RecordedResponder, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

pub fn fixture(name: &str) -> String {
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

pub fn persona(name: &str) -> PgPersona {
    let p: PgPersona = serde_yaml_ng::from_str(&fixture(name)).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

pub fn alpha() -> PgPersona {
    persona("pg-alpha")
}

pub fn beta() -> PgPersona {
    persona("pg-beta")
}

pub fn responder() -> RecordedResponder {
    RecordedResponder::from_yaml(&fixture("pg-exchanges")).expect("descriptor loads")
}

/// Honey accounts: user → password. Accepts a clear password that matches, and any
/// challenge-response for a known user (the engine verifies those itself).
#[derive(Clone, Debug, Default)]
pub struct Honey(pub BTreeMap<String, String>);

impl Honey {
    pub fn with(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(u, p)| ((*u).to_owned(), (*p).to_owned()))
                .collect(),
        )
    }
}

impl AuthPolicy for Honey {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = c.username.clone().unwrap_or_default();
        let d = match (&c.secret, self.0.get(&user)) {
            (CapturedSecret::Plaintext { password }, Some(p)) if p == password => {
                AuthDecision::Accept { principal: user }
            }
            (CapturedSecret::ChallengeResponse { .. }, Some(_)) => {
                AuthDecision::Accept { principal: user }
            }
            _ => AuthDecision::Reject,
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.0.get(username).cloned()
    }
}

pub fn default_honey() -> Honey {
    Honey::with(&[
        ("admin", "s3cret"),
        ("legacy", "oldpass"),
        ("clearuser", "clearpw"),
        ("tlsonly", "x"),
    ])
}

pub struct Harness {
    pub client: DuplexStream,
    pub task: JoinHandle<Result<PgSummary, PgError>>,
    pub log: EventLog,
    pub sink: MemoryUploadSink,
    pub env: Arc<TestEnv>,
}

pub struct Opts {
    pub persona: PgPersona,
    pub services: Option<PgServices>,
    pub honey: Honey,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
    pub conn: ConnInfo,
}

impl Opts {
    pub fn new(persona: PgPersona) -> Self {
        Self {
            persona,
            services: None,
            honey: default_honey(),
            tls: None,
            conn: ConnInfo::for_test(),
        }
    }
}

pub fn start(opts: Opts) -> Harness {
    let (client, server) = tokio::io::duplex(1 << 20);
    let log = EventLog::new(10_000);
    let sink = MemoryUploadSink::new(1 << 20);
    let env = Arc::new(TestEnv::new(1_767_225_600, 7));
    let mut services = opts
        .services
        .unwrap_or_else(|| PgServices::new(Arc::new(responder())).with_backend_pid(4242))
        .with_observer(Arc::new(log.clone()))
        .with_upload_sink(Arc::new(sink.clone()))
        .with_auth_policy(Arc::new(opts.honey));
    if let Some(t) = opts.tls {
        services = services.with_tls(t);
    }
    let persona = Arc::new(opts.persona);
    let env2: Arc<dyn Env> = env.clone();
    let task = tokio::spawn(serve_connection(
        server,
        opts.conn,
        persona,
        Arc::new(services),
        env2,
    ));
    Harness {
        client,
        task,
        log,
        sink,
        env,
    }
}

// ------------------------------------------------------------------------------------------
// Raw protocol helpers (independent of the crate's encoder)
// ------------------------------------------------------------------------------------------

pub fn msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&u32::try_from(body.len() + 4).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

pub fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

pub fn startup(params: &[(&str, &str)]) -> Vec<u8> {
    startup_version(3, 0, params)
}

pub fn startup_version(major: u16, minor: u16, params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&major.to_be_bytes());
    body.extend_from_slice(&minor.to_be_bytes());
    for (k, v) in params {
        body.extend(cstr(k));
        body.extend(cstr(v));
    }
    body.push(0);
    let mut out = u32::try_from(body.len() + 4)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend(body);
    out
}

pub fn ssl_request() -> Vec<u8> {
    vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]
}

pub fn query(q: &str) -> Vec<u8> {
    msg(b'Q', &cstr(q))
}

pub fn password(p: &str) -> Vec<u8> {
    msg(b'p', &cstr(p))
}

pub fn parse(name: &str, q: &str, types: &[u32]) -> Vec<u8> {
    let mut b = cstr(name);
    b.extend(cstr(q));
    b.extend_from_slice(&u16::try_from(types.len()).unwrap().to_be_bytes());
    for t in types {
        b.extend_from_slice(&t.to_be_bytes());
    }
    msg(b'P', &b)
}

pub fn bind(portal: &str, stmt: &str, params: &[Option<&[u8]>], result_formats: &[i16]) -> Vec<u8> {
    let mut b = cstr(portal);
    b.extend(cstr(stmt));
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&u16::try_from(params.len()).unwrap().to_be_bytes());
    for p in params {
        match p {
            None => b.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(v) => {
                b.extend_from_slice(&u32::try_from(v.len()).unwrap().to_be_bytes());
                b.extend_from_slice(v);
            }
        }
    }
    b.extend_from_slice(&u16::try_from(result_formats.len()).unwrap().to_be_bytes());
    for f in result_formats {
        b.extend_from_slice(&f.to_be_bytes());
    }
    msg(b'B', &b)
}

pub fn describe(kind: u8, name: &str) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend(cstr(name));
    msg(b'D', &b)
}

pub fn execute(portal: &str, max_rows: i32) -> Vec<u8> {
    let mut b = cstr(portal);
    b.extend_from_slice(&max_rows.to_be_bytes());
    msg(b'E', &b)
}

pub fn sync() -> Vec<u8> {
    msg(b'S', &[])
}

pub fn terminate() -> Vec<u8> {
    msg(b'X', &[])
}

/// A backend message as read by the test client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub tag: u8,
    pub body: Vec<u8>,
}

impl Msg {
    pub fn auth_code(&self) -> Option<u32> {
        (self.tag == b'R').then(|| u32::from_be_bytes(self.body[..4].try_into().unwrap()))
    }

    /// Error or notice fields.
    pub fn fields(&self) -> Vec<(u8, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.body.len() && self.body[i] != 0 {
            let code = self.body[i];
            let end = i + 1 + self.body[i + 1..].iter().position(|&b| b == 0).unwrap();
            out.push((
                code,
                String::from_utf8_lossy(&self.body[i + 1..end]).into_owned(),
            ));
            i = end + 1;
        }
        out
    }

    pub fn field(&self, code: u8) -> Option<String> {
        self.fields()
            .into_iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v)
    }

    /// Data row values.
    pub fn row(&self) -> Vec<Option<Vec<u8>>> {
        let n = u16::from_be_bytes([self.body[0], self.body[1]]) as usize;
        let mut i = 2;
        let mut out = Vec::new();
        for _ in 0..n {
            let len = i32::from_be_bytes(self.body[i..i + 4].try_into().unwrap());
            i += 4;
            if len < 0 {
                out.push(None);
            } else {
                out.push(Some(self.body[i..i + len as usize].to_vec()));
                i += len as usize;
            }
        }
        out
    }

    pub fn text_row(&self) -> Vec<Option<String>> {
        self.row()
            .into_iter()
            .map(|v| v.map(|b| String::from_utf8_lossy(&b).into_owned()))
            .collect()
    }

    pub fn tag_text(&self) -> String {
        String::from_utf8_lossy(self.body.strip_suffix(&[0]).unwrap_or(&self.body)).into_owned()
    }
}

pub async fn send<S: AsyncWrite + Unpin>(c: &mut S, bytes: &[u8]) {
    c.write_all(bytes).await.expect("write");
    c.flush().await.expect("flush");
}

pub async fn read_msg<S: AsyncRead + Unpin>(c: &mut S) -> Option<Msg> {
    let mut tag = [0u8; 1];
    if c.read_exact(&mut tag).await.is_err() {
        return None;
    }
    let mut len = [0u8; 4];
    c.read_exact(&mut len).await.ok()?;
    let len = u32::from_be_bytes(len) as usize;
    let mut body = vec![0u8; len - 4];
    c.read_exact(&mut body).await.ok()?;
    Some(Msg { tag: tag[0], body })
}

/// Reads until `ReadyForQuery` (included) or end of stream.
pub async fn until_ready<S: AsyncRead + Unpin>(c: &mut S) -> Vec<Msg> {
    let mut out = Vec::new();
    while let Some(m) = tokio::time::timeout(Duration::from_secs(10), read_msg(c))
        .await
        .expect("server answered in time")
    {
        let done = m.tag == b'Z';
        out.push(m);
        if done {
            break;
        }
    }
    out
}

/// Reads everything until the server closes (10 s guard).
pub async fn until_close<S: AsyncRead + Unpin>(c: &mut S) -> Vec<u8> {
    until_close_within(c, Duration::from_secs(10)).await
}

/// Reads everything until the server closes, with an explicit guard (paused-time tests).
pub async fn until_close_within<S: AsyncRead + Unpin>(c: &mut S, guard: Duration) -> Vec<u8> {
    let mut v = Vec::new();
    let r = tokio::time::timeout(guard, c.read_to_end(&mut v)).await;
    assert!(r.is_ok(), "server did not close within {guard:?}");
    v
}

pub fn tags(ms: &[Msg]) -> String {
    ms.iter().map(|m| m.tag as char).collect()
}

/// Logs in with a clear-text password (`clearuser`).
pub async fn login_clear(h: &mut Harness, db: &str) -> Vec<Msg> {
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", db)]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.auth_code(), Some(3));
    send(&mut h.client, &password("clearpw")).await;
    let msgs = until_ready(&mut h.client).await;
    assert_eq!(msgs.last().map(|m| m.tag), Some(b'Z'), "{msgs:?}");
    msgs
}

pub async fn finish(h: Harness) -> (PgSummary, Vec<PgEvent>) {
    let Harness {
        client, task, log, ..
    } = h;
    finish_parts(client, task, log).await
}

/// Sends Terminate on `client` (any stream), closes it and waits for the engine.
pub async fn finish_parts<S: AsyncWrite + Unpin>(
    mut client: S,
    task: JoinHandle<Result<PgSummary, PgError>>,
    log: EventLog,
) -> (PgSummary, Vec<PgEvent>) {
    let _ = client.write_all(&terminate()).await;
    let _ = client.shutdown().await;
    drop(client);
    let s = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("engine ends")
        .expect("no panic")
        .expect("persona valid");
    (s, log.events())
}

pub fn kinds(ev: &[PgEvent]) -> Vec<&PgEventKind> {
    ev.iter().map(|e| &e.kind).collect()
}

// ------------------------------------------------------------------------------------------
// TLS double
// ------------------------------------------------------------------------------------------

/// A real TLS server upgrader (rustls, throw-away rcgen certificate).
pub struct RustlsUpgrader {
    pub acceptor: tokio_rustls::TlsAcceptor,
    pub cert_der: Vec<u8>,
}

#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn rustls_upgrader() -> Arc<RustlsUpgrader> {
    // Explicit ECDSA P-256 / SHA-256 so the tls-server-end-point hash is SHA-256 (RFC 5929
    // follows the certificate's signature hash; rcgen's default key type changes over time).
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()])
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    let ck = rcgen::CertifiedKey { cert, signing_key };
    let cert_der = ck.cert.der().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"postgresql".to_vec()];
    Arc::new(RustlsUpgrader {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
        cert_der,
    })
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
                version: format!("{:?}", c.protocol_version()),
                cipher_suite: format!("{:?}", c.negotiated_cipher_suite().map(|s| s.suite())),
                sni: c.server_name().map(str::to_owned),
                alpn: c
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

/// A certificate verifier that accepts anything (tests only).
#[derive(Debug)]
pub struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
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
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn client_tls_config() -> Arc<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"postgresql".to_vec()];
    Arc::new(cfg)
}

/// `tls-server-end-point` binding data for a certificate signed with ECDSA-SHA256 (rcgen's
/// default): SHA-256 of the DER.
pub fn end_point_hash(cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(cert_der))
}

// ------------------------------------------------------------------------------------------
// Independent SCRAM-SHA-256 client (RFC 5802 / RFC 7677 steps, RustCrypto primitives)
// ------------------------------------------------------------------------------------------

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

pub fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn pbkdf2(pw: &[u8], salt: &[u8], iters: u32) -> Vec<u8> {
    let mut s = salt.to_vec();
    s.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac256(pw, &s);
    let mut out = u.clone();
    for _ in 1..iters {
        u = hmac256(pw, &u);
        for (o, x) in out.iter_mut().zip(&u) {
            *o ^= x;
        }
    }
    out
}

pub struct ScramClient {
    pub user: String,
    pub password: String,
    pub nonce: String,
    pub gs2: String,
    pub binding: Vec<u8>,
    pub mech: String,
}

impl ScramClient {
    pub fn new(user: &str, password: &str) -> Self {
        Self {
            user: user.into(),
            password: password.into(),
            nonce: "fyko+d2lbbFgONRv9qkxdawL".into(),
            gs2: "n,,".into(),
            binding: Vec::new(),
            mech: "SCRAM-SHA-256".into(),
        }
    }

    pub fn plus(user: &str, password: &str, binding: Vec<u8>) -> Self {
        let mut c = Self::new(user, password);
        c.gs2 = "p=tls-server-end-point,,".into();
        c.binding = binding;
        c.mech = "SCRAM-SHA-256-PLUS".into();
        c
    }

    pub fn bare(&self) -> String {
        format!("n={},r={}", self.user, self.nonce)
    }

    pub fn initial(&self) -> Vec<u8> {
        let data = format!("{}{}", self.gs2, self.bare());
        let mut b = cstr(&self.mech);
        b.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        b.extend_from_slice(data.as_bytes());
        msg(b'p', &b)
    }

    /// Builds the final message from the server-first text; returns (message, expected v=).
    pub fn final_message(&self, server_first: &str) -> (Vec<u8>, String) {
        let mut r = "";
        let mut s = "";
        let mut i = 0u32;
        for a in server_first.split(',') {
            if let Some(v) = a.strip_prefix("r=") {
                r = v;
            } else if let Some(v) = a.strip_prefix("s=") {
                s = v;
            } else if let Some(v) = a.strip_prefix("i=") {
                i = v.parse().unwrap();
            }
        }
        assert!(r.starts_with(&self.nonce));
        let salt = B64.decode(s).unwrap();
        let mut cb = self.gs2.as_bytes().to_vec();
        cb.extend_from_slice(&self.binding);
        let without = format!("c={},r={r}", B64.encode(&cb));
        let am = format!("{},{server_first},{without}", self.bare());
        let salted = pbkdf2(self.password.as_bytes(), &salt, i);
        let ck = hmac256(&salted, b"Client Key");
        let sk = Sha256::digest(&ck);
        let sig = hmac256(&sk, am.as_bytes());
        let proof: Vec<u8> = ck.iter().zip(&sig).map(|(a, b)| a ^ b).collect();
        let server_key = hmac256(&salted, b"Server Key");
        let v = B64.encode(hmac256(&server_key, am.as_bytes()));
        let text = format!("{without},p={}", B64.encode(proof));
        (msg(b'p', text.as_bytes()), v)
    }
}

pub fn sasl_mechanisms(m: &Msg) -> Vec<String> {
    assert_eq!(m.auth_code(), Some(10), "{m:?}");
    m.body[4..]
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Startup + SCRAM exchange on any stream. Returns (server-first, messages after the final
/// client message up to ReadyForQuery or close, expected server signature).
pub async fn scram_login_on<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    c: &ScramClient,
    db: &str,
    mechanisms: &[&str],
) -> (String, Vec<Msg>, String) {
    send(s, &startup(&[("user", &c.user), ("database", db)])).await;
    let m = read_msg(s).await.unwrap();
    assert_eq!(sasl_mechanisms(&m), mechanisms);
    send(s, &c.initial()).await;
    let m = read_msg(s).await.unwrap();
    assert_eq!(m.auth_code(), Some(11), "{m:?}");
    let server_first = String::from_utf8(m.body[4..].to_vec()).unwrap();
    let (fin, v) = c.final_message(&server_first);
    send(s, &fin).await;
    (server_first, until_ready(s).await, v)
}

/// `md5` + hex(md5(hex(md5(password + user)) + salt)), computed independently.
pub fn md5_answer(user: &str, pw: &str, salt: &[u8]) -> String {
    use md5::{Digest as _, Md5};
    let inner = hex::encode(Md5::digest(format!("{pw}{user}")));
    let mut outer = inner.into_bytes();
    outer.extend_from_slice(salt);
    format!("md5{}", hex::encode(Md5::digest(&outer)))
}

/// Logs in with MD5 (beta persona: `legacy`/`oldpass` on `main`).
pub async fn login_md5(h: &mut Harness) -> Vec<Msg> {
    send(
        &mut h.client,
        &startup(&[("user", "legacy"), ("database", "main")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.auth_code(), Some(5));
    send(
        &mut h.client,
        &password(&md5_answer("legacy", "oldpass", &m.body[4..8])),
    )
    .await;
    let msgs = until_ready(&mut h.client).await;
    assert_eq!(msgs.last().map(|m| m.tag), Some(b'Z'), "{msgs:?}");
    msgs
}
