//! Helpers for the mail service tests: a farm with every mail surface, line clients for SMTP,
//! IMAP and POP3 (clear, STARTTLS/STLS and implicit TLS), the system `curl`, and event lookups.
#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::{Surface, SurfaceTls};
use rsh_farm::NodeConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface ports of the mail decoy.
pub const SMTP: u16 = 25;
pub const SUBMISSION: u16 = 587;
pub const SMTPS: u16 = 465;
pub const IMAP: u16 = 143;
pub const IMAPS: u16 = 993;
pub const POP3: u16 = 110;
pub const POP3S: u16 = 995;

/// Honey accounts of `illustrative-persona-mail-01.yaml`.
pub const ALICE: (&str, &str) = ("alice", "Spring2026!");
pub const BOB: (&str, &str) = ("bob", "hunter2-bob");

/// The svc-mail fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-mail")
}

fn surface(port: u16, protocol: &str, tls: bool) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: protocol.into(),
        tls: tls.then(|| SurfaceTls {
            tls_persona: "illustrative-modern".into(),
            certificate: "mail".into(),
        }),
    }
}

/// Every mail surface. `smtps` and `pop3s` carry a surface `tls` block; `imaps` takes its TLS
/// from the IMAP descriptor, so both paths are exercised.
pub fn mail_surfaces() -> Vec<Surface> {
    vec![
        surface(SMTP, "smtp", false),
        surface(SUBMISSION, "submission", false),
        surface(SMTPS, "smtps", true),
        surface(IMAP, "imap", false),
        surface(IMAPS, "imaps", false),
        surface(POP3, "pop3", false),
        surface(POP3S, "pop3s", true),
    ]
}

/// Registers the mail persona, the service descriptors, the engine documents (in place in
/// their crates) and the NTLM persona.
pub fn configure_mail(c: &mut NodeConfig) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-mail-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "smtp",
        "illustrative-gateway",
        fx.join("illustrative-smtp-service.yaml"),
    );
    put(
        "imap",
        "illustrative-gateway",
        fx.join("illustrative-imap-service.yaml"),
    );
    put(
        "pop3",
        "illustrative-gateway",
        fx.join("illustrative-pop3-service.yaml"),
    );
    let engines = crate_dir().join("..");
    put(
        "smtp-persona",
        "illustrative-postfix-like",
        engines.join("rsh-proto-smtp/tests/fixtures/illustrative-postfix-like.yaml"),
    );
    put(
        "imap-persona",
        "illustrative-imap-a",
        engines.join("rsh-proto-mailbox/tests/fixtures/illustrative-imap-a.yaml"),
    );
    put(
        "pop3-persona",
        "illustrative-pop3-a",
        engines.join("rsh-proto-mailbox/tests/fixtures/illustrative-pop3-a.yaml"),
    );
    put(
        "mailbox-seed",
        "illustrative-mailbox",
        engines.join("rsh-proto-mailbox/tests/fixtures/illustrative-mailbox.yaml"),
    );
    cat.ntlm_personas.insert(
        "illustrative-standalone-server".into(),
        engines.join("rsh-proto-ntlm/tests/fixtures/illustrative-standalone-server.yaml"),
    );
}

/// A farm serving one mail decoy with every mail surface.
pub async fn mail_farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure_mail(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, mail_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Line client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or TLS).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// A line-oriented client with its own read buffer (so STARTTLS can take the raw stream).
pub struct Conn {
    io: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
    /// Every line read, for failure messages.
    pub transcript: Vec<String>,
}

impl Conn {
    /// Connects in clear text.
    pub async fn tcp(addr: SocketAddr) -> Conn {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Conn::over(Box::new(s))
    }

    /// Connects with implicit TLS.
    pub async fn tls(addr: SocketAddr) -> Conn {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        Conn::over(Box::new(client_tls(Box::new(s)).await))
    }

    pub fn over(io: Box<dyn Stream>) -> Conn {
        Conn {
            io: Some(io),
            buf: Vec::new(),
            transcript: Vec::new(),
        }
    }

    fn io(&mut self) -> &mut Box<dyn Stream> {
        self.io.as_mut().unwrap_or_else(|| panic!("stream taken"))
    }

    /// Upgrades the stream in place (after the server's go-ahead).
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

    /// Writes without a timeout or panic (for floods the peer may cut short).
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

    pub async fn must_line(&mut self) -> String {
        match self.line().await {
            Some(l) => l,
            None => panic!("connection closed; transcript {:?}", self.transcript),
        }
    }

    /// Exactly `n` raw bytes.
    pub async fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            if !self.fill().await {
                panic!("closed inside a literal; transcript {:?}", self.transcript);
            }
        }
        self.buf.drain(..n).collect()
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
                Ok(Ok(_)) => {}
            }
        }
    }

    // ----- SMTP -----

    /// One SMTP reply: the code and its text lines.
    pub async fn smtp_reply(&mut self) -> (u16, Vec<String>) {
        let mut lines = Vec::new();
        loop {
            let l = self.must_line().await;
            let code = l.get(..3).and_then(|c| c.parse::<u16>().ok()).unwrap_or(0);
            let last = l.as_bytes().get(3) != Some(&b'-');
            lines.push(l.get(4..).unwrap_or("").to_string());
            if last {
                return (code, lines);
            }
        }
    }

    pub async fn smtp(&mut self, line: &str) -> (u16, Vec<String>) {
        self.send_line(line).await;
        self.smtp_reply().await
    }

    /// Greeting and EHLO; returns the EHLO keywords.
    pub async fn smtp_hello(&mut self, name: &str) -> Vec<String> {
        let (code, _) = self.smtp_reply().await;
        assert_eq!(code, 220, "greeting: {:?}", self.transcript);
        let (code, lines) = self.smtp(&format!("EHLO {name}")).await;
        assert_eq!(code, 250, "EHLO: {:?}", self.transcript);
        lines
    }

    /// STARTTLS and EHLO again; returns the new keywords.
    pub async fn smtp_starttls(&mut self, name: &str) -> Vec<String> {
        let (code, _) = self.smtp("STARTTLS").await;
        assert_eq!(code, 220, "STARTTLS: {:?}", self.transcript);
        self.starttls().await;
        let (code, lines) = self.smtp(&format!("EHLO {name}")).await;
        assert_eq!(code, 250, "EHLO after TLS: {:?}", self.transcript);
        lines
    }

    /// AUTH PLAIN with an initial response; returns the reply code.
    pub async fn smtp_auth_plain(&mut self, user: &str, pass: &str) -> u16 {
        let token = b64(format!("\0{user}\0{pass}").as_bytes());
        self.smtp(&format!("AUTH PLAIN {token}")).await.0
    }

    /// MAIL, RCPT for each recipient, DATA; returns the final reply.
    pub async fn smtp_send(&mut self, from: &str, to: &[&str], body: &str) -> (u16, Vec<String>) {
        let (code, _) = self.smtp(&format!("MAIL FROM:<{from}>")).await;
        assert_eq!(code, 250, "MAIL: {:?}", self.transcript);
        for r in to {
            let (code, _) = self.smtp(&format!("RCPT TO:<{r}>")).await;
            assert_eq!(code, 250, "RCPT {r}: {:?}", self.transcript);
        }
        let (code, _) = self.smtp("DATA").await;
        assert_eq!(code, 354, "DATA: {:?}", self.transcript);
        let mut data = String::new();
        for l in body.lines() {
            if l.starts_with('.') {
                data.push('.');
            }
            data.push_str(l);
            data.push_str("\r\n");
        }
        data.push_str(".\r\n");
        self.send(data.as_bytes()).await;
        self.smtp_reply().await
    }

    // ----- IMAP -----

    /// Sends `tag cmd` and reads to the tagged completion; returns the untagged lines (with
    /// literals inlined) and the tagged line.
    pub async fn imap(&mut self, tag: &str, cmd: &str) -> (Vec<String>, String) {
        self.send_line(&format!("{tag} {cmd}")).await;
        self.imap_until(tag).await
    }

    pub async fn imap_until(&mut self, tag: &str) -> (Vec<String>, String) {
        let prefix = format!("{tag} ");
        let mut untagged = Vec::new();
        loop {
            let mut l = self.must_line().await;
            // A literal at the end of a line: read it raw, then the rest of the response.
            while let Some(n) = literal_len(&l) {
                let lit = self.bytes(n).await;
                l.push_str(&String::from_utf8_lossy(&lit));
                let rest = self.must_line().await;
                l.push_str(&rest);
            }
            if l.starts_with(&prefix) {
                return (untagged, l);
            }
            untagged.push(l);
        }
    }

    /// Greeting, then LOGIN; returns the tagged reply.
    pub async fn imap_login(&mut self, user: &str, pass: &str) -> String {
        self.imap("l1", &format!("LOGIN {user} {}", imap_quote(pass)))
            .await
            .1
    }

    pub async fn imap_greeting(&mut self) -> String {
        let g = self.must_line().await;
        assert!(g.starts_with("* OK"), "greeting {g:?}");
        g
    }

    /// APPEND with a synchronising literal.
    pub async fn imap_append(&mut self, tag: &str, folder: &str, message: &[u8]) -> String {
        self.send_line(&format!("{tag} APPEND {folder} {{{}}}", message.len()))
            .await;
        let cont = self.must_line().await;
        assert!(cont.starts_with('+'), "no continuation: {cont:?}");
        self.send(message).await;
        self.send(b"\r\n").await;
        self.imap_until(tag).await.1
    }

    // ----- POP3 -----

    pub async fn pop(&mut self, line: &str) -> String {
        self.send_line(line).await;
        self.must_line().await
    }

    /// A multi-line POP3 reply: the status line and the dot-unstuffed body lines.
    pub async fn pop_multi(&mut self, line: &str) -> (String, Vec<String>) {
        self.send_line(line).await;
        let status = self.must_line().await;
        let mut body = Vec::new();
        if status.starts_with("+OK") {
            loop {
                let l = self.must_line().await;
                if l == "." {
                    break;
                }
                body.push(l.strip_prefix('.').map(str::to_string).unwrap_or(l));
            }
        }
        (status, body)
    }

    pub async fn pop_login(&mut self, user: &str, pass: &str) -> String {
        let r = self.pop(&format!("USER {user}")).await;
        assert!(r.starts_with("+OK"), "USER: {r:?}");
        self.pop(&format!("PASS {pass}")).await
    }
}

fn literal_len(line: &str) -> Option<usize> {
    let open = line.strip_suffix('}')?.rfind('{')?;
    let inner = line.get(open + 1..line.len() - 1)?;
    inner.trim_end_matches('+').parse().ok()
}

/// An IMAP quoted string.
pub fn imap_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Standard base64.
pub fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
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
// curl
// ---------------------------------------------------------------------------------------------

/// The protocols the system curl supports, or `None` without curl.
pub fn curl_protocols() -> Option<Vec<String>> {
    let curl = find_tool("curl")?;
    let out = std::process::Command::new(curl)
        .arg("--version")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let line = text.lines().find(|l| l.starts_with("Protocols:"))?;
    Some(
        line.trim_start_matches("Protocols:")
            .split_whitespace()
            .map(str::to_string)
            .collect(),
    )
}

/// The result of one curl run.
pub struct CurlRun {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

/// Runs curl with `args` (and `stdin`), at most 60 s.
pub async fn curl(args: &[String], stdin: Option<&[u8]>) -> CurlRun {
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

/// curl exit codes for a TLS library that cannot talk to the decoy (SecureTransport and old
/// LibreSSL builds refuse some groups or chains): the test is skipped, not failed.
pub fn curl_tls_unsupported(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(35) | Some(58) | Some(60) | Some(77) | Some(80) | Some(83)
    )
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> &'a str {
    e.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("")
}

/// Events of a dataset whose `network.protocol` is `proto`.
pub fn of_protocol<'a>(
    v: &'a [serde_json::Value],
    ds: &str,
    proto: &str,
) -> Vec<&'a serde_json::Value> {
    of_dataset(v, ds)
        .into_iter()
        .filter(|e| str_at(e, "/network/protocol") == proto)
        .collect()
}

/// Line events of `proto` whose verb is `verb` (case-insensitive).
pub fn lines_with_verb<'a>(
    v: &'a [serde_json::Value],
    proto: &str,
    verb: &str,
) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.line")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/line/protocol") == proto
                && str_at(e, "/rshoney/line/verb").eq_ignore_ascii_case(verb)
        })
        .collect()
}

/// Line events of `proto` in state `state`.
pub fn lines_in_state<'a>(
    v: &'a [serde_json::Value],
    proto: &str,
    state: &str,
) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.line")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/line/protocol") == proto
                && str_at(e, "/rshoney/line/state") == state
        })
        .collect()
}
