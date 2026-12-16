//! Helpers of the `svc-ftp` end-to-end tests: a farm with the FTP surfaces (one of two service
//! descriptors), a frontend that presents every control connection as coming from another
//! address (to prove data listeners refuse foreign peers), an FTP client (clear, AUTH TLS and
//! implicit TLS, passive data connections), and event lookups.

#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Transport};
use rsh_core::fleet::{Surface, SurfaceTls};
use rsh_farm::NodeConfig;
use rsh_farm::config::FrontendConfig;
use rsh_farm::frontend::socket::SocketFrontend;
use rsh_farm::frontend::{Endpoint, EndpointStatus, Frontend, FrontendCounters, Inbound, data};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface ports of the FTP decoy.
pub const FTP: u16 = 21;
pub const FTPS: u16 = 990;

/// The honey account of `illustrative-persona-ftp-01.yaml` allowed on ftp.
pub const ALICE: (&str, &str) = ("alice", "Spring2026!");
/// A honey account of the same persona that is not allowed on ftp.
pub const BOB: (&str, &str) = ("bob", "hunter2-bob");

/// Contents of the manifest's `/home/alice/notes.txt`.
pub const NOTES: &str = "quarterly backup moved to the nas\n";

/// Which service descriptor the farm registers as `ftp/illustrative-gateway`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `illustrative-ftp-service.yaml`: the Kestrel engine persona, TLS, control peer only.
    Kestrel,
    /// `illustrative-ftp-service-lumen.yaml`: the Lumen engine persona, no TLS, any peer.
    Lumen,
}

/// The svc-ftp fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-ftp")
}

fn surface(port: u16, protocol: &str) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: protocol.into(),
        tls: None,
    }
}

/// The FTP surfaces of a variant (`ftps` only where the descriptor names TLS).
pub fn ftp_surfaces(variant: Variant) -> Vec<Surface> {
    match variant {
        Variant::Kestrel => vec![surface(FTP, "ftp"), surface(FTPS, "ftps")],
        Variant::Lumen => vec![surface(FTP, "ftp")],
    }
}

/// An implicit-TLS surface with its own `tls` block (the surface block wins over the
/// descriptor's).
pub fn ftps_surface_with_block(port: u16) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: "ftps".into(),
        tls: Some(SurfaceTls {
            tls_persona: "illustrative-modern".into(),
            certificate: "ftp".into(),
        }),
    }
}

/// Registers the FTP decoy persona, the service descriptor of `variant` (or none), the engine
/// personas (in place in `rsh-proto-ftp`) and the file-system manifest.
pub fn configure_ftp(c: &mut NodeConfig, variant: Option<Variant>) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-ftp-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    match variant {
        Some(Variant::Kestrel) => put(
            "ftp",
            "illustrative-gateway",
            fx.join("illustrative-ftp-service.yaml"),
        ),
        Some(Variant::Lumen) => put(
            "ftp",
            "illustrative-gateway",
            fx.join("illustrative-ftp-service-lumen.yaml"),
        ),
        None => {}
    }
    let engine = crate_dir().join("../rsh-proto-ftp/tests/fixtures");
    put(
        "ftp-persona",
        "illustrative-kestrel",
        engine.join("illustrative-kestrel.yaml"),
    );
    put(
        "ftp-persona",
        "illustrative-lumen",
        engine.join("illustrative-lumen.yaml"),
    );
    put(
        "vfs-manifest",
        "illustrative-ftp-tree",
        fx.join("illustrative-ftp-tree.yaml"),
    );
}

/// An extra edit of the node configuration.
pub type Tweak = Box<dyn FnOnce(&mut NodeConfig) + Send>;

/// Farm options for one variant; `extra` edits the node configuration afterwards.
pub fn ftp_opts(variant: Variant, extra: Option<Tweak>) -> FarmOpts {
    FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_ftp(c, Some(variant));
            if let Some(f) = extra {
                f(c);
            }
        })),
        decoys_from: Some(Box::new(move |f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, ftp_surfaces(variant))]
        })),
        ..FarmOpts::default()
    }
}

/// A farm serving one FTP decoy.
pub async fn ftp_farm(variant: Variant) -> Farm {
    Farm::start(ftp_opts(variant, None)).await
}

// ---------------------------------------------------------------------------------------------
// A frontend that disguises the control peer
// ---------------------------------------------------------------------------------------------

/// Address every control connection appears to come from (TEST-NET-2), so that a data
/// connection from this machine is a foreign peer.
pub const MASKED_PEER: [u8; 4] = [198, 51, 100, 7];

/// The socket frontend, except that accepted streams report [`MASKED_PEER`] as their peer.
/// Data listeners come from the real socket frontend.
pub struct Masquerade {
    inner: Arc<SocketFrontend>,
    peer: IpAddr,
}

impl Masquerade {
    /// A masquerading frontend configured like the test farm's socket frontend.
    pub fn new() -> Arc<Self> {
        let mut cfg = FrontendConfig::default();
        cfg.bind_map
            .insert(IpAddr::from(DECOY_IP), IpAddr::from([127, 0, 0, 1]));
        cfg.ephemeral_ports = true;
        Arc::new(Self {
            inner: Arc::new(SocketFrontend::new(cfg)),
            peer: IpAddr::from(MASKED_PEER),
        })
    }
}

impl Frontend for Masquerade {
    fn name(&self) -> &'static str {
        "masquerade"
    }

    fn set_endpoints(&self, endpoints: Vec<Endpoint>) -> BoxFuture<'_, Vec<EndpointStatus>> {
        self.inner.set_endpoints(endpoints)
    }

    fn bound(&self) -> Vec<(Endpoint, SocketAddr)> {
        self.inner.bound()
    }

    fn take_inbound(&self) -> Option<mpsc::Receiver<Inbound>> {
        let mut from = self.inner.take_inbound()?;
        let (tx, rx) = mpsc::channel(64);
        let peer = self.peer;
        tokio::spawn(async move {
            while let Some(mut m) = from.recv().await {
                if let Inbound::Stream(a) = &mut m {
                    a.peer = SocketAddr::new(peer, a.peer.port());
                }
                if tx.send(m).await.is_err() {
                    break;
                }
            }
        });
        Some(rx)
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.inner.take_datagrams()
    }

    fn data_binder(&self) -> Option<Arc<dyn data::DataBinder>> {
        self.inner.data_binder()
    }

    fn counters(&self) -> FrontendCounters {
        self.inner.counters()
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        self.inner.shutdown()
    }
}

// ---------------------------------------------------------------------------------------------
// FTP client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or TLS).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// One FTP reply: the code and every line (without CRLF).
#[derive(Clone, Debug)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    /// Every line joined by `\n`.
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }
}

/// An FTP control connection.
pub struct Ftp {
    io: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
    /// Every line read, for failure messages.
    pub transcript: Vec<String>,
}

impl Ftp {
    /// Connects in clear text.
    pub async fn tcp(addr: SocketAddr) -> Ftp {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Ftp::over(Box::new(s))
    }

    /// Connects with implicit TLS.
    pub async fn tls(addr: SocketAddr) -> Ftp {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Ftp::over(Box::new(client_tls(Box::new(s)).await))
    }

    pub fn over(io: Box<dyn Stream>) -> Ftp {
        Ftp {
            io: Some(io),
            buf: Vec::new(),
            transcript: Vec::new(),
        }
    }

    fn io(&mut self) -> &mut Box<dyn Stream> {
        self.io.as_mut().unwrap_or_else(|| panic!("stream taken"))
    }

    /// Upgrades the control connection in place (after `234`).
    pub async fn starttls(&mut self) {
        assert!(self.buf.is_empty(), "bytes after the TLS go-ahead");
        let io = self.io.take().unwrap_or_else(|| panic!("stream taken"));
        self.io = Some(Box::new(client_tls(io).await));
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

    /// Writes without a timeout or panic (for input the server may cut short).
    pub async fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let io = self.io();
        io.write_all(bytes).await?;
        io.flush().await
    }

    pub async fn send_line(&mut self, line: &str) {
        self.send(format!("{line}\r\n").as_bytes()).await;
    }

    async fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IO_TIMEOUT, self.io().read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("read timed out; transcript {:?}", self.transcript))
            .unwrap_or(0);
        self.buf.extend_from_slice(&chunk[..n]);
        n > 0
    }

    /// The next line without its CRLF; `None` at end of stream.
    pub async fn line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = self.buf.drain(..=i).collect();
                let s = String::from_utf8_lossy(&raw)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                self.transcript.push(s.clone());
                return Some(s);
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    async fn must_line(&mut self) -> String {
        match self.line().await {
            Some(l) => l,
            None => panic!("connection closed; transcript {:?}", self.transcript),
        }
    }

    /// One reply (multi-line replies end with `<code> `).
    pub async fn reply(&mut self) -> Reply {
        self.try_reply()
            .await
            .unwrap_or_else(|| panic!("connection closed; transcript {:?}", self.transcript))
    }

    /// One reply, or `None` when the server closed first.
    pub async fn try_reply(&mut self) -> Option<Reply> {
        let first = self.line().await?;
        let code = first
            .get(..3)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("not a reply: {first:?}"));
        let mut lines = vec![first.clone()];
        if first.as_bytes().get(3) == Some(&b'-') {
            let end = format!("{code} ");
            loop {
                let l = self.line().await?;
                let done = l.starts_with(&end);
                lines.push(l);
                if done {
                    break;
                }
            }
        }
        Some(Reply { code, lines })
    }

    /// Sends a command and reads its reply.
    pub async fn cmd(&mut self, line: &str) -> Reply {
        self.send_line(line).await;
        self.reply().await
    }

    /// Greeting, `USER`, `PASS`; returns the `PASS` reply.
    pub async fn login(&mut self, user: &str, pass: &str) -> Reply {
        let r = self.cmd(&format!("USER {user}")).await;
        assert_eq!(r.code, 331, "USER: {:?}", self.transcript);
        self.cmd(&format!("PASS {pass}")).await
    }

    /// `PASV`: the announced address and the port to connect to.
    pub async fn pasv(&mut self) -> (SocketAddr, Reply) {
        let r = self.cmd("PASV").await;
        assert_eq!(r.code, 227, "PASV: {:?}", self.transcript);
        (parse_pasv(&r.lines[0]), r)
    }

    /// `EPSV`: the announced port.
    pub async fn epsv(&mut self) -> u16 {
        let r = self.cmd("EPSV").await;
        assert_eq!(r.code, 229, "EPSV: {:?}", self.transcript);
        parse_epsv(&r.lines[0])
    }

    /// True when the peer closes (or resets) within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut chunk = [0u8; 4096];
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.io().read(&mut chunk)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(n)) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// Lines received so far but not consumed (after [`Ftp::closed_within`]).
    pub fn pending_text(&self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

/// The address of a `227 ... (h1,h2,h3,h4,p1,p2)` reply.
pub fn parse_pasv(line: &str) -> SocketAddr {
    let inner = line
        .rsplit_once('(')
        .and_then(|(_, r)| r.split_once(')'))
        .map(|(i, _)| i)
        .unwrap_or_else(|| panic!("no address in {line:?}"));
    let n: Vec<u8> = inner
        .split(',')
        .map(|p| p.trim().parse().unwrap_or_else(|e| panic!("{line:?}: {e}")))
        .collect();
    assert_eq!(n.len(), 6, "{line:?}");
    SocketAddr::from((
        [n[0], n[1], n[2], n[3]],
        u16::from(n[4]) * 256 + u16::from(n[5]),
    ))
}

/// The port of a `229 ... (|||port|)` reply.
pub fn parse_epsv(line: &str) -> u16 {
    line.split("|||")
        .nth(1)
        .and_then(|r| r.split('|').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {line:?}"))
}

/// Where to connect for an announced passive address: the farm binds decoy addresses on
/// loopback, so only the port is used.
pub fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Connects a data connection.
pub async fn data_connect(port: u16) -> TcpStream {
    tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
        .await
        .unwrap_or_else(|_| panic!("data connect timed out"))
        .unwrap_or_else(|e| panic!("data connect: {e}"))
}

/// Reads to end of stream (a TLS close without close_notify ends it too).
pub async fn read_all<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tokio::time::timeout(IO_TIMEOUT, s.read(&mut chunk)).await {
            Err(_) => panic!("data read timed out after {} bytes", out.len()),
            Ok(Ok(0)) | Ok(Err(_)) => return out,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Logs in, opens a passive connection, sends `command` and reads the data and the two
/// replies (preliminary and completion).
pub async fn passive_read(c: &mut Ftp, command: &str) -> (Vec<u8>, Reply, Reply) {
    let (addr, _) = c.pasv().await;
    let mut data = data_connect(addr.port()).await;
    c.send_line(command).await;
    let first = c.reply().await;
    if first.code >= 400 {
        return (Vec::new(), first.clone(), first);
    }
    let bytes = read_all(&mut data).await;
    let done = c.reply().await;
    (bytes, first, done)
}

/// Like [`passive_read`] with a protected (TLS) data connection.
pub async fn passive_read_tls(c: &mut Ftp, command: &str) -> (Vec<u8>, Reply, Reply) {
    let (addr, _) = c.pasv().await;
    let tcp = data_connect(addr.port()).await;
    c.send_line(command).await;
    // The server accepts, then shakes hands on the data connection; the preliminary reply
    // waits in the control socket meanwhile.
    let mut data = client_tls(tcp).await;
    let bytes = read_all(&mut data).await;
    let first = c.reply().await;
    let done = c.reply().await;
    (bytes, first, done)
}

/// Opens a passive connection, sends `command` (STOR, APPE, STOU) and writes `body`.
pub async fn passive_write(c: &mut Ftp, command: &str, body: &[u8]) -> (Reply, Reply) {
    let (addr, _) = c.pasv().await;
    let mut data = data_connect(addr.port()).await;
    c.send_line(command).await;
    let first = c.reply().await;
    if first.code >= 400 {
        return (first.clone(), first);
    }
    // The server may abort an over-cap upload: write errors are expected then.
    let _ = data.write_all(body).await;
    let _ = data.shutdown().await;
    drop(data);
    let done = c.reply().await;
    (first, done)
}

// ---------------------------------------------------------------------------------------------
// TLS client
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

/// A TLS client handshake over `io` (any certificate accepted, no ALPN).
pub async fn client_tls<S: Stream + 'static>(io: S) -> tokio_rustls::client::TlsStream<S> {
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
// curl
// ---------------------------------------------------------------------------------------------

/// True when the system curl speaks `scheme`.
pub fn curl_speaks(scheme: &str) -> bool {
    let Some(curl) = find_tool("curl") else {
        return false;
    };
    let Ok(out) = std::process::Command::new(curl).arg("--version").output() else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.starts_with("Protocols:"))
        .is_some_and(|l| l.split_whitespace().any(|p| p == scheme))
}

/// The result of one curl run.
pub struct CurlRun {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

/// Runs curl with `args` (and `stdin`), at most 60 s.
pub async fn curl(args: &[String], stdin: Option<&[u8]>) -> CurlRun {
    use std::process::Stdio;
    let curl = find_tool("curl").unwrap_or_else(|| panic!("curl vanished"));
    let mut cmd = tokio::process::Command::new(curl);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("curl: {e}"));
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data)
            .await
            .unwrap_or_else(|e| panic!("curl stdin: {e}"));
        drop(pipe);
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("curl timed out"))
        .unwrap_or_else(|e| panic!("curl: {e}"));
    CurlRun {
        code: out.status.code(),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// curl exit codes for a TLS library that cannot talk to the decoy: skipped, not failed.
pub fn curl_tls_unsupported(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(35) | Some(58) | Some(60) | Some(77) | Some(80) | Some(83)
    )
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a Value, ptr: &str) -> &'a str {
    e.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("")
}

/// FTP command events whose verb is `verb` (case-insensitive).
pub fn commands<'a>(v: &'a [Value], verb: &str) -> Vec<&'a Value> {
    of_dataset(v, "rshoney.line")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/line/protocol") == "ftp"
                && str_at(e, "/rshoney/line/verb").eq_ignore_ascii_case(verb)
        })
        .collect()
}

/// FTP credential events with `result`.
pub fn credentials<'a>(v: &'a [Value], result: &str) -> Vec<&'a Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/credential/service") == "ftp"
                && str_at(e, "/rshoney/credential/result") == result
        })
        .collect()
}

/// FTP anomaly events with `code`.
pub fn anomalies<'a>(v: &'a [Value], code: &str) -> Vec<&'a Value> {
    of_dataset(v, "rshoney.anomaly")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/anomaly/protocol") == "ftp"
                && str_at(e, "/rshoney/anomaly/code") == code
        })
        .collect()
}

/// FTP file events.
pub fn files(v: &[Value]) -> Vec<&Value> {
    of_dataset(v, "rshoney.file")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/artifact/via") == "ftp")
        .collect()
}

/// The verified recording manifest of the first summary that has one.
pub fn manifest_of(farm: &Farm, summary: &Value) -> rsh_recorder::SessionManifest {
    let digest = str_at(summary, "/rshoney/capture/manifest_sha256").to_owned();
    let bytes = farm
        .object(&digest)
        .unwrap_or_else(|| panic!("manifest {digest:?} not stored"));
    let key = farm.node().manifest_key();
    rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
        .unwrap_or_else(|e| panic!("manifest: {e}"))
}
