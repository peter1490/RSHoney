//! Helpers for the PostgreSQL service tests: a farm with a PostgreSQL decoy, a small frontend
//! protocol client (SSLRequest and TLS, GSSENCRequest, startup, clear-text, MD5 and
//! SCRAM-SHA-256 authentication, simple query), `psql` from a local container image, and event
//! lookups.
#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use rsh_base::Transport;
use rsh_core::fleet::{Surface, SurfaceTls};
use rsh_farm::NodeConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface port of the PostgreSQL decoy.
pub const PG: u16 = 5432;

/// Accounts of `illustrative-persona-db-01.yaml` (the engine persona assigns SCRAM to `dbadmin`,
/// MD5 to `legacy` and clear text to `report`).
pub const DBADMIN: (&str, &str) = ("dbadmin", "Tr0ub4dor&3-db");
pub const LEGACY: (&str, &str) = ("legacy", "legacy-md5-pass");
pub const REPORT: (&str, &str) = ("report", "report-clear-pass");

/// The `GSSENCRequest` packet.
pub const GSSENC_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];
/// The `SSLRequest` packet.
pub const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// The svc-postgres fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-postgres")
}

/// The PostgreSQL surface, without a surface TLS block (the descriptor names the TLS persona).
pub fn pg_surfaces() -> Vec<Surface> {
    vec![Surface {
        port: PG,
        transport: Transport::Tcp,
        protocol: "postgres".into(),
        tls: None,
    }]
}

/// The PostgreSQL surface with a surface TLS block (which wins over the descriptor's).
pub fn pg_surfaces_with_tls() -> Vec<Surface> {
    vec![Surface {
        port: PG,
        transport: Transport::Tcp,
        protocol: "postgresql".into(),
        tls: Some(SurfaceTls {
            tls_persona: "illustrative-modern".into(),
            certificate: "db".into(),
        }),
    }]
}

/// Which service descriptor the decoy uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `illustrative-postgres-service.yaml` (engine persona decoy-a, TLS, actor tables).
    A,
    /// `illustrative-postgres-service-b.yaml` (engine persona decoy-b, no TLS, tiny budget).
    B,
}

/// Registers the database persona, the service descriptor and the engine documents.
pub fn configure_pg(c: &mut NodeConfig, variant: Variant) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-db-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    let service = match variant {
        Variant::A => "illustrative-postgres-service.yaml",
        Variant::B => "illustrative-postgres-service-b.yaml",
    };
    put("postgres", "illustrative-gateway", fx.join(service));
    put(
        "postgres-persona",
        "illustrative-pg-decoy-a",
        fx.join("illustrative-pg-decoy-a.yaml"),
    );
    put(
        "postgres-persona",
        "illustrative-pg-decoy-b",
        fx.join("illustrative-pg-decoy-b.yaml"),
    );
    put(
        "postgres-dialect",
        "illustrative-pg-dialect",
        fx.join("illustrative-pg-dialect.yaml"),
    );
}

/// A farm serving one PostgreSQL decoy.
pub async fn pg_farm(variant: Variant) -> Farm {
    pg_farm_with(variant, |_| {}).await
}

/// A farm serving one PostgreSQL decoy, with a further configuration edit.
pub async fn pg_farm_with(variant: Variant, edit: impl FnOnce(&mut NodeConfig) + 'static) -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_pg(c, variant);
            edit(c);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, pg_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Frontend protocol client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or TLS).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// One backend message.
#[derive(Clone, Debug)]
pub struct Msg {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// Fields of an `ErrorResponse` or `NoticeResponse`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields(pub Vec<(char, String)>);

impl Fields {
    pub fn parse(body: &[u8]) -> Fields {
        let mut out = Vec::new();
        let mut rest = body;
        while let Some((&t, tail)) = rest.split_first() {
            if t == 0 {
                break;
            }
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            out.push((
                char::from(t),
                String::from_utf8_lossy(&tail[..end]).into_owned(),
            ));
            rest = tail.get(end + 1..).unwrap_or(&[]);
        }
        Fields(out)
    }

    pub fn get(&self, t: char) -> &str {
        self.0
            .iter()
            .find(|(k, _)| *k == t)
            .map_or("", |(_, v)| v.as_str())
    }

    /// The SQLSTATE.
    pub fn code(&self) -> &str {
        self.get('C')
    }

    /// The message text.
    pub fn message(&self) -> &str {
        self.get('M')
    }
}

/// What a login produced.
#[derive(Clone, Debug, Default)]
pub struct Login {
    /// `AuthenticationOk` then `ReadyForQuery` arrived.
    pub ok: bool,
    /// The authentication request codes in order (3 clear text, 5 MD5, 10 SASL, ...).
    pub methods: Vec<u32>,
    /// Mechanisms offered by `AuthenticationSASL`.
    pub mechanisms: Vec<String>,
    /// `ParameterStatus` pairs in order.
    pub params: Vec<(String, String)>,
    /// The error, if refused.
    pub error: Option<Fields>,
    /// `BackendKeyData` (pid, secret).
    pub backend_key: Option<(u32, Vec<u8>)>,
}

impl Login {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What a simple query produced (up to `ReadyForQuery` or the end of the stream).
#[derive(Clone, Debug, Default)]
pub struct QueryOut {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub tags: Vec<String>,
    pub errors: Vec<Fields>,
    pub notices: Vec<Fields>,
    /// `CopyInResponse` arrived.
    pub copy_in: bool,
    /// The transaction status of `ReadyForQuery`, if one arrived.
    pub ready: Option<u8>,
}

impl QueryOut {
    pub fn first(&self) -> Option<&str> {
        self.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref())
    }
}

/// A frontend protocol client with its own read buffer.
pub struct PgConn {
    io: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
}

fn cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn framed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let len = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(body);
    v
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).unwrap_or_else(|e| panic!("{e}"));
    m.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

impl PgConn {
    pub async fn tcp(addr: SocketAddr) -> PgConn {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        PgConn::over(Box::new(s))
    }

    pub fn over(io: Box<dyn Stream>) -> PgConn {
        PgConn {
            io: Some(io),
            buf: Vec::new(),
        }
    }

    fn io(&mut self) -> &mut Box<dyn Stream> {
        self.io.as_mut().unwrap_or_else(|| panic!("stream taken"))
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        let io = self.io();
        tokio::time::timeout(IO_TIMEOUT, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        .unwrap_or_else(|_| panic!("write timed out"))
        .unwrap_or_else(|e| panic!("write: {e}"));
    }

    /// Writes and ignores errors (the server may have closed).
    pub async fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let io = self.io();
        io.write_all(bytes).await?;
        io.flush().await
    }

    async fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IO_TIMEOUT, self.io().read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("read timed out"))
            .unwrap_or(0);
        self.buf.extend_from_slice(&chunk[..n]);
        n > 0
    }

    /// One byte (the answer to `SSLRequest` or `GSSENCRequest`), `None` on close.
    pub async fn byte(&mut self) -> Option<u8> {
        if self.buf.is_empty() && !self.fill().await {
            return None;
        }
        Some(self.buf.remove(0))
    }

    /// One backend message, `None` on close.
    pub async fn msg(&mut self) -> Option<Msg> {
        loop {
            if self.buf.len() >= 5 {
                let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]])
                    as usize;
                assert!(len >= 4, "bad backend length {len}");
                if self.buf.len() > len {
                    let tag = self.buf[0];
                    let body = self.buf[5..len + 1].to_vec();
                    self.buf.drain(..len + 1);
                    return Some(Msg { tag, body });
                }
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Sends `SSLRequest`; on `S` upgrades the stream. Returns the answer byte.
    pub async fn ssl(&mut self) -> Option<u8> {
        self.send(&SSL_REQUEST).await;
        let b = self.byte().await?;
        if b == b'S' {
            assert!(self.buf.is_empty(), "bytes after the TLS go-ahead");
            let io = self.io.take().unwrap_or_else(|| panic!("stream taken"));
            self.io = Some(Box::new(client_tls(io).await));
        }
        Some(b)
    }

    /// Sends a protocol 3.0 `StartupMessage`.
    pub async fn startup(&mut self, params: &[(&str, &str)]) {
        let mut body = Vec::new();
        body.extend_from_slice(&196_608u32.to_be_bytes());
        for (k, v) in params {
            cstr(&mut body, k);
            cstr(&mut body, v);
        }
        body.push(0);
        let len = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
        let mut pkt = len.to_be_bytes().to_vec();
        pkt.extend_from_slice(&body);
        self.send(&pkt).await;
    }

    /// Starts up as `user` on `database` and answers whatever authentication the server asks
    /// for with `password`, up to `ReadyForQuery` or an error.
    pub async fn login(&mut self, user: &str, password: &str, database: &str) -> Login {
        self.login_with(
            &[
                ("user", user),
                ("database", database),
                ("application_name", "rsh-farm-it"),
                ("client_encoding", "UTF8"),
            ],
            user,
            password,
        )
        .await
    }

    /// Like `login` with explicit startup parameters.
    pub async fn login_with(
        &mut self,
        params: &[(&str, &str)],
        user: &str,
        password: &str,
    ) -> Login {
        self.startup(params).await;
        let mut out = Login::default();
        let mut scram: Option<(String, String)> = None; // (client-first-bare, nonce)
        let mut auth_message = String::new();
        let mut salted = [0u8; 32];
        loop {
            let Some(m) = self.msg().await else {
                return out;
            };
            match m.tag {
                b'R' => {
                    let code = u32::from_be_bytes(m.body[..4].try_into().unwrap_or([0; 4]));
                    let rest = &m.body[4..];
                    match code {
                        0 => {}
                        3 => {
                            out.methods.push(3);
                            let mut b = Vec::new();
                            cstr(&mut b, password);
                            self.send(&framed(b'p', &b)).await;
                        }
                        5 => {
                            out.methods.push(5);
                            let salt: [u8; 4] = rest[..4].try_into().unwrap_or([0; 4]);
                            let r = rsh_proto_postgres::scram::md5_response(
                                password.as_bytes(),
                                user.as_bytes(),
                                &salt,
                            );
                            let mut b = Vec::new();
                            cstr(&mut b, &r);
                            self.send(&framed(b'p', &b)).await;
                        }
                        10 => {
                            out.methods.push(10);
                            out.mechanisms = rest
                                .split(|&b| b == 0)
                                .filter(|s| !s.is_empty())
                                .map(|s| String::from_utf8_lossy(s).into_owned())
                                .collect();
                            let nonce = "rshfarmitclientnonce0123".to_string();
                            let bare = format!("n=,r={nonce}");
                            let first = format!("n,,{bare}");
                            let mut b = Vec::new();
                            cstr(&mut b, "SCRAM-SHA-256");
                            b.extend_from_slice(
                                &u32::try_from(first.len()).unwrap_or(0).to_be_bytes(),
                            );
                            b.extend_from_slice(first.as_bytes());
                            self.send(&framed(b'p', &b)).await;
                            scram = Some((bare, nonce));
                        }
                        11 => {
                            let server_first = String::from_utf8_lossy(rest).into_owned();
                            let (bare, _) = scram.clone().unwrap_or_default();
                            let mut r = "";
                            let mut s = "";
                            let mut i = 0u32;
                            for part in server_first.split(',') {
                                if let Some(v) = part.strip_prefix("r=") {
                                    r = v;
                                } else if let Some(v) = part.strip_prefix("s=") {
                                    s = v;
                                } else if let Some(v) = part.strip_prefix("i=") {
                                    i = v.parse().unwrap_or(0);
                                }
                            }
                            let salt = base64::engine::general_purpose::STANDARD
                                .decode(s)
                                .unwrap_or_default();
                            salted = rsh_proto_postgres::scram::salted_password(
                                password.as_bytes(),
                                &salt,
                                i,
                            );
                            let without_proof = format!("c=biws,r={r}");
                            auth_message = format!("{bare},{server_first},{without_proof}");
                            let client_key = hmac(&salted, b"Client Key");
                            let stored: [u8; 32] = Sha256::digest(client_key).into();
                            let sig = hmac(&stored, auth_message.as_bytes());
                            let proof: Vec<u8> = client_key
                                .iter()
                                .zip(sig.iter())
                                .map(|(a, b)| a ^ b)
                                .collect();
                            let fin = format!("{without_proof},p={}", b64(&proof));
                            self.send(&framed(b'p', fin.as_bytes())).await;
                        }
                        12 => {
                            let server_final = String::from_utf8_lossy(rest).into_owned();
                            let server_key = hmac(&salted, b"Server Key");
                            let expect = b64(&hmac(&server_key, auth_message.as_bytes()));
                            assert_eq!(
                                server_final,
                                format!("v={expect}"),
                                "server signature does not verify"
                            );
                        }
                        other => panic!("unexpected authentication request {other}"),
                    }
                }
                b'S' => {
                    let mut it = m.body.split(|&b| b == 0);
                    let k = String::from_utf8_lossy(it.next().unwrap_or(&[])).into_owned();
                    let v = String::from_utf8_lossy(it.next().unwrap_or(&[])).into_owned();
                    out.params.push((k, v));
                }
                b'K' => {
                    let pid = u32::from_be_bytes(m.body[..4].try_into().unwrap_or([0; 4]));
                    out.backend_key = Some((pid, m.body[4..].to_vec()));
                }
                b'Z' => {
                    out.ok = true;
                    return out;
                }
                b'E' => {
                    out.error = Some(Fields::parse(&m.body));
                    return out;
                }
                b'N' | b'v' => {}
                other => panic!("unexpected backend message {:?}", char::from(other)),
            }
        }
    }

    /// Sends a simple query and reads to `ReadyForQuery` (or the end of the stream).
    pub async fn query(&mut self, sql: &str) -> QueryOut {
        let mut b = Vec::new();
        cstr(&mut b, sql);
        self.send(&framed(b'Q', &b)).await;
        self.read_results().await
    }

    /// Reads results to `ReadyForQuery`, `CopyInResponse` or the end of the stream.
    pub async fn read_results(&mut self) -> QueryOut {
        let mut out = QueryOut::default();
        while let Some(m) = self.msg().await {
            match m.tag {
                b'T' => {
                    let n = u16::from_be_bytes([m.body[0], m.body[1]]) as usize;
                    let mut rest = &m.body[2..];
                    out.columns.clear();
                    for _ in 0..n {
                        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        out.columns
                            .push(String::from_utf8_lossy(&rest[..end]).into_owned());
                        rest = rest.get(end + 1 + 18..).unwrap_or(&[]);
                    }
                }
                b'D' => {
                    let n = u16::from_be_bytes([m.body[0], m.body[1]]) as usize;
                    let mut rest = &m.body[2..];
                    let mut row = Vec::new();
                    for _ in 0..n {
                        let len = i32::from_be_bytes(rest[..4].try_into().unwrap_or([0; 4]));
                        rest = &rest[4..];
                        if len < 0 {
                            row.push(None);
                        } else {
                            let l = len as usize;
                            row.push(Some(String::from_utf8_lossy(&rest[..l]).into_owned()));
                            rest = &rest[l..];
                        }
                    }
                    out.rows.push(row);
                }
                b'C' => {
                    let end = m.body.iter().position(|&b| b == 0).unwrap_or(m.body.len());
                    out.tags
                        .push(String::from_utf8_lossy(&m.body[..end]).into_owned());
                }
                b'E' => out.errors.push(Fields::parse(&m.body)),
                b'N' => out.notices.push(Fields::parse(&m.body)),
                b'G' => {
                    out.copy_in = true;
                    return out;
                }
                b'Z' => {
                    out.ready = m.body.first().copied();
                    return out;
                }
                _ => {}
            }
        }
        out
    }

    /// Sends `CopyData` chunks then `CopyDone`, and reads the results.
    pub async fn copy_in(&mut self, chunks: &[&[u8]]) -> QueryOut {
        for c in chunks {
            self.send(&framed(b'd', c)).await;
        }
        self.send(&framed(b'c', &[])).await;
        self.read_results().await
    }

    /// Sends `Terminate`.
    pub async fn terminate(&mut self) {
        let _ = self.send_raw(&framed(b'X', &[])).await;
    }

    /// True when the server closes within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut chunk = [0u8; 4096];
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.io().read(&mut chunk)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }
}

/// Logs in over TLS (SSLRequest first) and returns the connection.
pub async fn tls_login(addr: SocketAddr, user: &str, password: &str, db: &str) -> (PgConn, Login) {
    let mut c = PgConn::tcp(addr).await;
    assert_eq!(c.ssl().await, Some(b'S'), "SSLRequest refused");
    let l = c.login(user, password, db).await;
    (c, l)
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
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

/// A TLS client over `io` (any certificate accepted).
pub async fn client_tls(io: Box<dyn Stream>) -> tokio_rustls::client::TlsStream<Box<dyn Stream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    tokio::time::timeout(IO_TIMEOUT, connector.connect(name, io))
        .await
        .unwrap_or_else(|_| panic!("TLS handshake timed out"))
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"))
}

// ---------------------------------------------------------------------------------------------
// psql in a local container image
// ---------------------------------------------------------------------------------------------

/// Candidate images carrying `psql`, never pulled by a test: `RSH_FARM_PG_IMAGE`, the pinned
/// tag, and the same content by digest.
pub fn pg_images() -> Vec<String> {
    if let Ok(i) = std::env::var("RSH_FARM_PG_IMAGE") {
        return vec![i];
    }
    vec![
        "postgres:18.7-alpine".into(),
        "postgres@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58".into(),
    ]
}

/// The first local image with `psql`, or `None` (no Docker or no image).
pub async fn find_psql_image() -> Option<String> {
    find_tool("docker")?;
    for image in pg_images() {
        let ok = tokio::process::Command::new("docker")
            .args(["image", "inspect", &image])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ok {
            return Some(image);
        }
    }
    None
}

/// Removes a container even if the test fails.
pub struct Container(pub String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Runs `psql <conninfo> <args>` in `image` against `port` on the host, with `password` in
/// `PGPASSWORD`; returns (success, stdout and stderr).
pub async fn run_psql(
    image: &str,
    tag: &str,
    conninfo: &str,
    password: &str,
    args: &[&str],
) -> (bool, String) {
    let name = format!("rsh-farm-dba-psql-{tag}-{}", std::process::id());
    let _guard = Container(name.clone());
    let pass_env = format!("PGPASSWORD={password}");
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &name,
        "--memory",
        "128m",
        "--add-host",
        "host.docker.internal:host-gateway",
        "-e",
        &pass_env,
        "-e",
        "PGCONNECT_TIMEOUT=20",
        image,
        "psql",
        conninfo,
    ]);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap_or_else(|e| panic!("docker: {e}"));
    let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("psql timed out"))
        .unwrap_or_else(|e| panic!("psql: {e}"));
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// Event lookups
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> &'a str {
    e.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("")
}

/// Credential events of the PostgreSQL service with `result` (`success`, `failure`).
pub fn pg_credentials<'a>(v: &'a [serde_json::Value], result: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/credential/service") == "postgresql"
                && str_at(e, "/rshoney/credential/result") == result
        })
        .collect()
}

/// Database events with `command` (`StartupMessage`, `SSLRequest`, ...).
pub fn db_events<'a>(v: &'a [serde_json::Value], command: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.db")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/db/command") == command)
        .collect()
}

/// Command events whose command line contains `needle` (case-insensitive).
pub fn commands<'a>(v: &'a [serde_json::Value], needle: &str) -> Vec<&'a serde_json::Value> {
    let n = needle.to_ascii_lowercase();
    of_dataset(v, "rshoney.command")
        .into_iter()
        .filter(|e| {
            str_at(e, "/process/command_line")
                .to_ascii_lowercase()
                .contains(&n)
        })
        .collect()
}
