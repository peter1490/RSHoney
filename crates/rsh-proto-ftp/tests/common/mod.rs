//! Shared test harness: persona and filesystem fixtures, an in-memory client, a TCP passive
//! data-channel provider, a rustls upgrader with a throw-away certificate, and a test
//! credential policy.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    TestEnv, TlsSummary, TlsUpgrader, UpgradeError,
};
use rsh_proto_ftp::{
    AddressFamily, DataChannelProvider, DataError, EventLog, FsSeed, FtpError, FtpEvent,
    FtpEventKind, FtpPersona, FtpServices, FtpSummary, MemoryFs, MemoryUploadSink, OverlayLimits,
    OverlayRegistry, PassiveListener, PassiveRequest, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

/// 2026-01-01T00:00:00Z, the default start of [`TestEnv`].
pub const START: u64 = 1_767_225_600;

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
pub fn persona(name: &str) -> FtpPersona {
    let text = fixture(&format!("illustrative-{name}.yaml"));
    let p: FtpPersona = serde_yaml_ng::from_str(&text).expect("fixture parses");
    p.validate().expect("fixture validates");
    p
}

pub fn kestrel() -> Arc<FtpPersona> {
    Arc::new(persona("kestrel"))
}

pub fn lumen() -> Arc<FtpPersona> {
    Arc::new(persona("lumen"))
}

pub fn seed(name: &str) -> FsSeed {
    let text = fixture(&format!("illustrative-fs-{name}.yaml"));
    serde_yaml_ng::from_str(&text).expect("seed parses")
}

pub fn memory_fs(name: &str) -> Arc<MemoryFs> {
    Arc::new(MemoryFs::from_seed(&seed(name)).expect("seed builds"))
}

pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(START, 7))
}

/// A connection from and to loopback, so that real data connections pass the peer check.
pub fn loopback_conn() -> ConnInfo {
    ConnInfo {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000),
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
        ..ConnInfo::for_test()
    }
}

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------

/// Accepts `alice` / `wonderland` (principal `alice`).
pub struct TestAuth;

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        assert_eq!(service, "ftp");
        let ok = credential.username.as_deref() == Some("alice")
            && matches!(&credential.secret, CapturedSecret::Plaintext { password } if password == "wonderland");
        let d = if ok {
            AuthDecision::Accept {
                principal: "alice".into(),
            }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { d })
    }

    fn known_password(&self, _: &str, username: &str, _: Option<&str>) -> Option<String> {
        (username == "alice").then(|| "wonderland".to_owned())
    }
}

// ---------------------------------------------------------------------------------------------
// Data channels
// ---------------------------------------------------------------------------------------------

/// Binds passive listeners on loopback, port 0.
#[derive(Default)]
pub struct TcpPassive;

pub struct TcpPassiveListener(TcpListener);

impl PassiveListener for TcpPassiveListener {
    fn local_addr(&self) -> SocketAddr {
        self.0
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            let (s, a) = self
                .0
                .accept()
                .await
                .map_err(|e| DataError::Io(e.to_string()))?;
            Ok((Box::new(s) as BoxedIo, a))
        })
    }
}

impl DataChannelProvider for TcpPassive {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let ip = match request.family {
                AddressFamily::V4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
                AddressFamily::V6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
            };
            let l = TcpListener::bind(SocketAddr::new(ip, 0))
                .await
                .map_err(|e| DataError::Unavailable(e.to_string()))?;
            Ok(Box::new(TcpPassiveListener(l)) as Box<dyn PassiveListener>)
        })
    }
}

/// Like [`TcpPassive`], and allows active connections to loopback targets only (a stand-in for
/// the fetch-proxy policy path in tests).
#[derive(Default)]
pub struct LoopbackActive;

impl DataChannelProvider for LoopbackActive {
    fn open_passive<'a>(
        &'a self,
        conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        TcpPassive.open_passive(conn, request)
    }

    fn connect_active<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        target: SocketAddr,
    ) -> BoxFuture<'a, Result<BoxedIo, DataError>> {
        Box::pin(async move {
            if !target.ip().is_loopback() {
                return Err(DataError::Refused);
            }
            let s = TcpStream::connect(target)
                .await
                .map_err(|e| DataError::Io(e.to_string()))?;
            Ok(Box::new(s) as BoxedIo)
        })
    }
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A rustls server with a fresh self-signed certificate for `localhost`.
pub struct RustlsTls {
    acceptor: tokio_rustls::TlsAcceptor,
}

/// The *ring* provider (no aws-lc, no C toolchain). Deprecated upstream only for lacking
/// post-quantum groups, which these tests do not need.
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

impl Default for RustlsTls {
    fn default() -> Self {
        Self::new()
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
                alpn: c
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

/// Accepts any server certificate.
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

/// A TLS client connector that trusts anything (tests only).
pub fn tls_connector() -> tokio_rustls::TlsConnector {
    let p = provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

pub async fn tls_connect<S>(io: S) -> tokio_rustls::client::TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    tls_connector()
        .connect(name, io)
        .await
        .expect("client handshake")
}

// ---------------------------------------------------------------------------------------------
// Services and sessions
// ---------------------------------------------------------------------------------------------

/// Handles on what a session observed.
#[derive(Clone)]
pub struct Probes {
    pub log: EventLog,
    pub sink: Arc<MemoryUploadSink>,
    pub overlays: Arc<OverlayRegistry>,
    pub shutdown: CancellationToken,
}

impl Probes {
    pub fn events(&self) -> Vec<FtpEvent> {
        self.log.events()
    }

    pub fn kinds(&self) -> Vec<FtpEventKind> {
        self.log.events().into_iter().map(|e| e.kind).collect()
    }
}

/// Services over the named seed with per-principal overlays, [`TestAuth`], [`TcpPassive`],
/// an in-memory upload sink and an event log.
pub fn services(seed_name: &str) -> (FtpServices, Probes) {
    let base = memory_fs(seed_name);
    let overlays = Arc::new(OverlayRegistry::new(
        base.clone(),
        OverlayLimits::default(),
        16,
    ));
    let log = EventLog::new(10_000);
    let sink = Arc::new(MemoryUploadSink::new(1 << 20));
    let shutdown = CancellationToken::new();
    let s = FtpServices::new(base)
        .with_overlays(Arc::clone(&overlays))
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth))
        .with_data_channels(Arc::new(TcpPassive))
        .with_upload_sink(sink.clone())
        .with_shutdown(shutdown.clone());
    (
        s,
        Probes {
            log,
            sink,
            overlays,
            shutdown,
        },
    )
}

pub type Task = JoinHandle<Result<FtpSummary, FtpError>>;

/// Starts a session over an in-memory pipe.
pub fn start(
    persona: Arc<FtpPersona>,
    services: FtpServices,
    conn: ConnInfo,
    env: Arc<TestEnv>,
) -> (Client<DuplexStream>, Task) {
    let (client, server) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(serve_connection(
        server,
        conn,
        persona,
        Arc::new(services),
        env,
    ));
    (Client::new(client), task)
}

/// Serves every TCP connection accepted on a loopback port-0 listener.
pub async fn serve_tcp(
    persona: Arc<FtpPersona>,
    services: FtpServices,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let services = Arc::new(services);
    let task = tokio::spawn(async move {
        while let Ok((s, peer)) = listener.accept().await {
            let conn = ConnInfo {
                peer,
                local: addr,
                ..ConnInfo::for_test()
            };
            let p = Arc::clone(&persona);
            let h = Arc::clone(&services);
            tokio::spawn(async move {
                let env = Arc::new(rsh_base::SystemEnv::new());
                let _ = serve_connection(s, conn, p, h, env).await;
            });
        }
    });
    (addr, task)
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// A raw FTP control client that reads whole replies.
pub struct Client<S> {
    pub io: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::new(),
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("client write");
        self.io.flush().await.expect("client flush");
    }

    /// Reads one complete reply (multi-line aware) and returns it verbatim.
    pub async fn reply(&mut self) -> String {
        tokio::time::timeout(Duration::from_secs(3600), self.reply_inner())
            .await
            .expect("reply in time")
    }

    async fn reply_inner(&mut self) -> String {
        loop {
            if let Some(n) = complete_reply(&self.buf) {
                let r: Vec<u8> = self.buf.drain(..n).collect();
                return String::from_utf8_lossy(&r).into_owned();
            }
            let mut chunk = [0u8; 4096];
            let n = self.io.read(&mut chunk).await.expect("client read");
            assert!(
                n > 0,
                "server closed while a reply was expected; buffered: {:?}",
                String::from_utf8_lossy(&self.buf)
            );
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Sends a command line (CRLF added) and returns the reply.
    pub async fn cmd(&mut self, line: &str) -> String {
        self.send(format!("{line}\r\n").as_bytes()).await;
        self.reply().await
    }

    /// Reads until EOF; returns what arrived.
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buf);
        let _ =
            tokio::time::timeout(Duration::from_secs(3600), self.io.read_to_end(&mut out)).await;
        out
    }

    /// Takes bytes received but not yet returned.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    /// Returns the stream, for a TLS upgrade. Nothing may be buffered.
    pub fn into_inner(self) -> S {
        assert!(self.buf.is_empty(), "unread bytes before the upgrade");
        self.io
    }
}

/// Length of the first complete reply in `buf`. A reply is complete at a line `DDD text`
/// whose code equals the first line's code (RFC 959 §4.2); lines end with LF.
pub fn complete_reply(buf: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut code: Option<&[u8]> = None;
    while let Some(off) = buf[start..].iter().position(|&b| b == b'\n') {
        let line = &buf[start..start + off + 1];
        let end = start + off + 1;
        match code {
            None => {
                if line.len() >= 4 && line[..3].iter().all(u8::is_ascii_digit) && line[3] == b'-' {
                    code = Some(&buf[start..start + 3]);
                } else {
                    return Some(end);
                }
            }
            Some(c) => {
                if line.len() >= 4 && &line[..3] == c && line[3] == b' ' {
                    return Some(end);
                }
            }
        }
        start = end;
    }
    None
}

/// Port of a `PASV` reply's `(h1,h2,h3,h4,p1,p2)`.
pub fn pasv_port(reply: &str) -> u16 {
    let inner = reply
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .expect("pasv tuple");
    let n: Vec<u16> = inner
        .split(',')
        .map(|x| x.trim().parse().unwrap())
        .collect();
    n[4] * 256 + n[5]
}

/// Port of an `EPSV` reply's `(|||port|)`.
pub fn epsv_port(reply: &str) -> u16 {
    let inner = reply
        .split("(|||")
        .nth(1)
        .and_then(|s| s.split('|').next())
        .expect("epsv port");
    inner.parse().unwrap()
}

/// Connects to a passive port on loopback.
pub async fn data_connect(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("data connect")
}

/// Reads a data connection to its end.
pub async fn read_all<S: AsyncRead + Unpin>(mut s: S) -> Vec<u8> {
    let mut v = Vec::new();
    s.read_to_end(&mut v).await.expect("data read");
    v
}

/// Logs in `alice` on a Kestrel session (after the greeting was read).
pub async fn login_alice<S: AsyncRead + AsyncWrite + Unpin>(c: &mut Client<S>) {
    assert!(c.cmd("USER alice").await.starts_with("331 "));
    assert!(c.cmd("PASS wonderland").await.starts_with("230 "));
}
