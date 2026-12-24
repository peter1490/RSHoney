//! CHARSET (RFC 2066), LINEMODE (RFC 1184), START_TLS (draft-altman-telnet-starttls-02) and
//! BINARY (RFC 856). The persona values are invented; only the mechanisms are checked.

mod common;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use common::*;
use rsh_base::{
    AuthDecision, BoxFuture, BoxedIo, CapturedSecret, ConnInfo, TlsSummary, TlsUpgrader,
    UpgradeError,
};
use rsh_proto_telnet::{
    AuthenticationRules, CharsetRules, EncryptCommand, EventLog, HexBytes, LinemodeRules,
    OptionPolicy, OutItem, ScriptedBackend, SlcAnswer, StartTlsRules, SubnegInfo, TelnetEventKind,
    TelnetOption, TelnetPersona, TelnetServices, Terminator, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const BINARY: u8 = 0;
const LINEMODE: u8 = 34;
const AUTHENTICATION: u8 = 37;
const ENCRYPT: u8 = 38;
const CHARSET: u8 = 42;
const START_TLS: u8 = 46;

fn sb(option: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![IAC, SB, option];
    v.extend_from_slice(payload);
    v.extend_from_slice(&[IAC, SE]);
    v
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn policy(yaml: &str) -> OptionPolicy {
    serde_yaml_ng::from_str(yaml).expect("option policy")
}

/// Heron without waits, with `option` accepted from the client.
fn accepting(option: TelnetOption) -> TelnetPersona {
    let mut p = quick_heron();
    p.negotiation
        .options
        .insert(option, policy("{ local: accept, remote: accept }"));
    p
}

// ---------------------------------------------------------------------------------------------
// CHARSET
// ---------------------------------------------------------------------------------------------

fn charset_persona(max_answers: u32) -> TelnetPersona {
    let mut p = accepting(TelnetOption::CHARSET);
    p.negotiation.charset = Some(CharsetRules {
        accept: vec!["UTF-8".into(), "US-ASCII".into()],
        max_answers,
    });
    p
}

#[tokio::test(start_paused = true)]
async fn charset_requests_are_accepted_or_rejected() {
    let mut h = start(charset_persona(8));
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, CHARSET]).await;
    h.client.read_until(&[IAC, DO, CHARSET]).await;
    // The server's preference wins; the name comes back as the client wrote it.
    h.client
        .send(&sb(CHARSET, b"\x01;ISO-8859-1;us-ascii;utf-8"))
        .await;
    let r = h.client.read_until(&[IAC, SE]).await;
    assert_eq!(r, sb(CHARSET, b"\x02utf-8"));
    // Another separator, and the translate-table marker with its version octet.
    h.client
        .send(&sb(CHARSET, b"\x01[TTABLE]\x01 US-ASCII EBCDIC"))
        .await;
    let r = h.client.read_until(&[IAC, SE]).await;
    assert_eq!(r, sb(CHARSET, b"\x02US-ASCII"));
    // Nothing acceptable, and an empty list.
    for request in [&b"\x01 KOI8-R BIG5"[..], b"\x01 ", b"\x01"] {
        h.client.send(&sb(CHARSET, request)).await;
        let r = h.client.read_until(&[IAC, SE]).await;
        assert_eq!(r, sb(CHARSET, b"\x03"), "{request:?}");
    }
    let (_, events) = h.finish().await;
    let answered = events
        .iter()
        .filter(|e| matches!(e.kind, TelnetEventKind::SubnegAnswered { .. }))
        .count();
    assert_eq!(answered, 5);
}

#[tokio::test(start_paused = true)]
async fn charset_answers_are_limited_and_off_by_default() {
    let mut h = start(charset_persona(1));
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, CHARSET]).await;
    h.client.read_until(&[IAC, DO, CHARSET]).await;
    h.client.send(&sb(CHARSET, b"\x01 UTF-8")).await;
    h.client.read_until(&[IAC, SE]).await;
    h.client.send(&sb(CHARSET, b"\x01 UTF-8")).await;
    assert!(h.client.read_for(1000).await.is_empty());

    let mut h = start(accepting(TelnetOption::CHARSET));
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, CHARSET]).await;
    h.client.read_until(&[IAC, DO, CHARSET]).await;
    h.client.send(&sb(CHARSET, b"\x01 UTF-8")).await;
    assert!(h.client.read_for(1000).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn charset_crossed_requests_are_rejected_by_the_server() {
    // RFC 2066: when both sides have sent REQUEST, the server rejects the client's.
    let mut p = charset_persona(8);
    p.negotiation.options.insert(
        TelnetOption::CHARSET,
        policy(
            "{ local: accept, remote: accept, on_local_enabled: [ { sb: { option: charset, hex: \"01205554462d38\" } } ] }",
        ),
    );
    p.validate().expect("persona");
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, DO, CHARSET, IAC, WILL, CHARSET]).await;
    h.client.read_until(&sb(CHARSET, b"\x01 UTF-8")).await;
    h.client.send(&sb(CHARSET, b"\x01 UTF-8")).await;
    h.client.read_until(&sb(CHARSET, b"\x03")).await;
    // Once the client has answered ours, its own requests are served again.
    h.client.send(&sb(CHARSET, b"\x02UTF-8")).await;
    h.client.send(&sb(CHARSET, b"\x01 UTF-8")).await;
    h.client.read_until(&sb(CHARSET, b"\x02UTF-8")).await;
}

// ---------------------------------------------------------------------------------------------
// LINEMODE
// ---------------------------------------------------------------------------------------------

fn linemode_persona(slc: SlcAnswer) -> TelnetPersona {
    let mut p = quick_heron();
    p.negotiation.options.insert(
        TelnetOption::LINEMODE,
        // The server asks for EDIT|TRAPSIG once the client agrees.
        policy(
            "{ remote: accept, on_remote_enabled: [ { sb: { option: linemode, hex: \"0103\" } } ] }",
        ),
    );
    p.negotiation
        .opening
        .push(serde_yaml_ng::from_str("send: [ { do: linemode } ]").expect("step"));
    p.negotiation.linemode = Some(LinemodeRules {
        mode_mask: Some(0x03),
        slc,
        max_answers: 8,
        ..LinemodeRules::default()
    });
    p.validate().expect("persona");
    p
}

#[tokio::test(start_paused = true)]
async fn linemode_modes_are_agreed_with_mode_ack() {
    let mut h = start(linemode_persona(SlcAnswer::Ignore));
    let opening = h.client.read_until(b"heron login: ").await;
    assert!(contains(&opening, &[IAC, DO, LINEMODE]));
    h.client.send(&[IAC, WILL, LINEMODE]).await;
    h.client.read_until(&sb(LINEMODE, &[1, 3])).await;
    // §2.2: an acknowledgement is never answered; the mode in use is ignored.
    h.client.send(&sb(LINEMODE, &[1, 3 | 4])).await;
    h.client.send(&sb(LINEMODE, &[1, 3])).await;
    assert!(h.client.read_for(1000).await.is_empty());
    // A different mode the server can take whole: agreed with MODE_ACK.
    h.client.send(&sb(LINEMODE, &[1, 2])).await;
    assert_eq!(
        h.client.read_until(&[IAC, SE]).await,
        sb(LINEMODE, &[1, 2 | 4])
    );
    // More than it can take: a subset, without MODE_ACK.
    h.client.send(&sb(LINEMODE, &[1, 0x1b])).await;
    assert_eq!(h.client.read_until(&[IAC, SE]).await, sb(LINEMODE, &[1, 3]));
}

#[tokio::test(start_paused = true)]
async fn linemode_slc_is_acknowledged_or_replaced() {
    // SLC_IP and SLC_EC as a client offers them: function, level, value.
    let offer = [3u8, 3, 2, 3, 10, 2, 127];
    let mut h = start(linemode_persona(SlcAnswer::Ack));
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, LINEMODE]).await;
    h.client.read_until(&sb(LINEMODE, &[1, 3])).await;
    h.client.send(&sb(LINEMODE, &offer)).await;
    assert_eq!(
        h.client.read_until(&[IAC, SE]).await,
        sb(LINEMODE, &[3, 3, 0x82, 3, 10, 0x82, 127])
    );
    // Already acknowledged, or cut short: nothing to say.
    h.client.send(&sb(LINEMODE, &[3, 3, 0x82, 3])).await;
    h.client.send(&sb(LINEMODE, &[3, 3, 2])).await;
    assert!(h.client.read_for(1000).await.is_empty());

    let mut h = start(linemode_persona(SlcAnswer::Fixed {
        hex: HexBytes(vec![3, 2, 3]),
    }));
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, LINEMODE]).await;
    h.client.read_until(&sb(LINEMODE, &[1, 3])).await;
    h.client.send(&sb(LINEMODE, &offer)).await;
    assert_eq!(
        h.client.read_until(&[IAC, SE]).await,
        sb(LINEMODE, &[3, 3, 2, 3])
    );
}

// ---------------------------------------------------------------------------------------------
// BINARY
// ---------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn binary_changes_line_endings_and_output_conversion() {
    let mut p = accepting(TelnetOption::BINARY);
    p.input.line_endings = vec![Terminator::Crlf, Terminator::CrNul];
    p.input.binary_line_endings = Some(vec![Terminator::Lf]);
    p.output.binary_unconverted = true;
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\r\n").await;
    h.client.read_until(b"Password: ").await;
    h.client.send(b"hunter2\r\n").await;
    h.client.read_until(b"$ ").await;
    // Not binary yet: a bare LF is no terminator, the backend's LF becomes CR LF.
    h.client.send(b"id\n").await;
    assert!(!contains(&h.client.read_for(1000).await, b"uid="));
    h.client.send(b"\x7f\x7f\x7fid\r\n").await;
    let r = h.client.read_until(b"$ ").await;
    assert!(contains(&r, b"gid=0(root)\r\n"), "{}", show(&r));
    // The client goes binary: LF ends its lines now.
    h.client.send(&[IAC, WILL, BINARY]).await;
    h.client.read_until(&[IAC, DO, BINARY]).await;
    h.client.send(b"id\n").await;
    let r = h.client.read_until(b"$ ").await;
    assert!(contains(&r, b"gid=0(root)\r\n"), "{}", show(&r));
    // The server goes binary too: its output is sent as it is, IAC still doubled.
    h.client.send(&[IAC, DO, BINARY]).await;
    h.client.read_until(&[IAC, WILL, BINARY]).await;
    h.client.send(b"id\n").await;
    let r = h.client.read_until(b"$ ").await;
    assert!(contains(&r, b"gid=0(root)\n$ "), "{}", show(&r));
    h.client.send(b"bin\n").await;
    let r = h.client.read_until(b"$ ").await;
    assert!(contains(&r, b"\xff\xff\x01\rX\n$ "), "{}", show(&r));
}

// ---------------------------------------------------------------------------------------------
// START_TLS
// ---------------------------------------------------------------------------------------------

/// A TLS server with a throw-away certificate.
struct RealTls(tokio_rustls::TlsAcceptor);

#[allow(deprecated)]
impl RealTls {
    fn new() -> Self {
        let ck =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der())
            .expect("key");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .expect("config");
        Self(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
    }
}

impl TlsUpgrader for RealTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let s = self
                .0
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let summary = TlsSummary {
                version: "TLS".into(),
                cipher_suite: "any".into(),
                sni: s.get_ref().1.server_name().map(str::to_owned),
                alpn: None,
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Puts `prefix` in front of the first write, so that the ClientHello travels in the same
/// packet as the Telnet bytes before it.
struct Prefixing<S> {
    inner: S,
    prefix: Vec<u8>,
    pending: Vec<u8>,
    sent: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixing<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixing<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if !this.prefix.is_empty() {
            this.pending = std::mem::take(&mut this.prefix);
            this.pending.extend_from_slice(data);
            this.sent = 0;
        }
        if this.pending.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        while this.sent < this.pending.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.pending[this.sent..]) {
                Poll::Ready(Ok(n)) => this.sent += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.pending.clear();
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The server asks for TLS in its opening and sends FOLLOWS when the client agrees.
fn tls_persona(require_server_follows: bool) -> TelnetPersona {
    let mut p = quick_heron();
    let option = if require_server_follows {
        "{ remote: accept, on_remote_enabled: [ { sb: { option: start_tls, hex: \"01\" } } ] }"
    } else {
        "{ remote: accept }"
    };
    p.negotiation
        .options
        .insert(TelnetOption::START_TLS, policy(option));
    p.negotiation.opening.insert(
        0,
        serde_yaml_ng::from_str("send: [ { do: start_tls } ]").expect("step"),
    );
    p.negotiation.start_tls = Some(StartTlsRules {
        require_server_follows,
        reset_options: false,
        after_handshake: vec![OutItem::Raw {
            hex: HexBytes(b"[tls]".to_vec()),
        }],
        only_before_login: true,
        handshake_timeout_secs: 5,
    });
    p.validate().expect("persona");
    p
}

/// Serves `persona` with TLS available; returns the client end and the log.
fn serve_tls(persona: TelnetPersona) -> (tokio::io::DuplexStream, EventLog) {
    let (client, server) = tokio::io::duplex(1 << 16);
    let log = EventLog::new(10_000);
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(Arc::new(TestAuth::default()))
        .with_backend(Arc::new(shell()) as Arc<ScriptedBackend>)
        .with_tls_upgrader(Arc::new(RealTls::new()));
    tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(services),
        Arc::new(TokioEnv::new()),
    ));
    (client, log)
}

async fn read_until<S: AsyncRead + Unpin>(s: &mut S, needle: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(needle) {
        let n = tokio::time::timeout(std::time::Duration::from_secs(20), s.read(&mut byte))
            .await
            .expect("in time")
            .expect("read");
        assert!(n == 1, "closed after {}", show(&got));
        got.push(byte[0]);
    }
    got
}

#[allow(deprecated)]
async fn handshake_and_login(client: tokio::io::DuplexStream, prefix: Vec<u8>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let io = Prefixing {
        inner: client,
        prefix,
        pending: Vec::new(),
        sent: 0,
    };
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await
        .expect("handshake");
    read_until(&mut tls, b"[tls]").await;
    tls.write_all(b"admin\r").await.expect("write");
    tls.flush().await.expect("flush");
    read_until(&mut tls, b"Password: ").await;
    tls.write_all(b"hunter2\r").await.expect("write");
    tls.flush().await.expect("flush");
    read_until(&mut tls, b"$ ").await;
}

fn tls_outcome(log: &EventLog) -> Vec<bool> {
    log.events()
        .iter()
        .filter_map(|e| match &e.kind {
            TelnetEventKind::StartTls { ok, .. } => Some(*ok),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn start_tls_after_the_server_follows() {
    let (mut c, log) = serve_tls(tls_persona(true));
    read_until(&mut c, &[IAC, DO, START_TLS]).await;
    read_until(&mut c, b"heron login: ").await;
    c.write_all(&[IAC, WILL, START_TLS]).await.expect("write");
    read_until(&mut c, &sb(START_TLS, &[1])).await;
    // The client's FOLLOWS and its ClientHello in one write.
    handshake_and_login(c, sb(START_TLS, &[1])).await;
    assert_eq!(tls_outcome(&log), [true]);
}

#[tokio::test]
async fn start_tls_accepts_will_and_follows_in_one_packet() {
    let (mut c, log) = serve_tls(tls_persona(false));
    read_until(&mut c, b"heron login: ").await;
    let mut prefix = vec![IAC, WILL, START_TLS];
    prefix.extend(sb(START_TLS, &[1]));
    handshake_and_login(c, prefix).await;
    assert_eq!(tls_outcome(&log), [true]);
}

#[tokio::test(start_paused = true)]
async fn start_tls_is_not_started_out_of_order() {
    // FOLLOWS without WILL START_TLS: recorded, not acted on, and the session goes on.
    let (mut c, log) = serve_tls(tls_persona(false));
    read_until(&mut c, b"heron login: ").await;
    let mut early = sb(START_TLS, &[1]);
    early.extend_from_slice(b"admin\r");
    c.write_all(&early).await.expect("write");
    read_until(&mut c, b"Password: ").await;
    assert!(tls_outcome(&log).is_empty());

    // A handshake that is not TLS ends the connection and says why.
    let (mut c, log) = serve_tls(tls_persona(false));
    read_until(&mut c, b"heron login: ").await;
    let mut bad = vec![IAC, WILL, START_TLS];
    bad.extend(sb(START_TLS, &[1]));
    bad.extend_from_slice(b"GET / HTTP/1.0\r\n\r\n");
    c.write_all(&bad).await.expect("write");
    let mut rest = Vec::new();
    c.read_to_end(&mut rest).await.expect("eof");
    assert_eq!(tls_outcome(&log), [false]);
}

// ---------------------------------------------------------------------------------------------
// AUTHENTICATION (RFC 2941), ENCRYPT (RFC 2946), FORWARDMASK (RFC 1184 §2.3)
// ---------------------------------------------------------------------------------------------

/// The server asks for Kerberos 5 (mutual) or NTLM and refuses what it gets.
fn authentication_persona() -> TelnetPersona {
    let mut p = quick_heron();
    p.negotiation.options.insert(
        TelnetOption::AUTHENTICATION,
        policy(
            "{ remote: accept, on_remote_enabled: [ { sb: { option: authentication, hex: \"0102020f00\" } } ] }",
        ),
    );
    p.negotiation.authentication = Some(AuthenticationRules {
        reply: HexBytes(vec![1]),
        max_answers: 1,
    });
    p.negotiation
        .opening
        .push(serde_yaml_ng::from_str("send: [ { do: authentication } ]").expect("step"));
    p.validate().expect("persona");
    p
}

#[tokio::test(start_paused = true)]
async fn authentication_tokens_are_captured_and_refused() {
    let mut h = start(authentication_persona());
    let opening = h.client.read_until(b"heron login: ").await;
    assert!(contains(&opening, &[IAC, DO, AUTHENTICATION]));
    h.client.send(&[IAC, WILL, AUTHENTICATION]).await;
    h.client
        .read_until(&sb(AUTHENTICATION, &[1, 2, 2, 15, 0]))
        .await;
    // NAME, then IS with a token (KRB_AUTH and some ticket bytes, 0xff doubled on the wire).
    h.client.send(&sb(AUTHENTICATION, b"\x03root")).await;
    h.client
        .send(&sb(AUTHENTICATION, &[0, 2, 2, 0, 0xde, 0xad, 0xff, 0xff]))
        .await;
    // REPLY: the client's type pair and the persona's bytes.
    assert_eq!(
        h.client.read_until(&[IAC, SE]).await,
        sb(AUTHENTICATION, &[2, 2, 2, 1])
    );
    // A second token is kept but no longer answered.
    h.client.send(&sb(AUTHENTICATION, &[0, 15, 0, 7])).await;
    assert!(h.client.read_for(500).await.is_empty());
    let captured: Vec<_> = h
        .log
        .events()
        .into_iter()
        .filter_map(|e| match e.kind {
            TelnetEventKind::Credential {
                credential,
                decision,
                ..
            } => Some((credential, decision)),
            _ => None,
        })
        .collect();
    assert_eq!(captured.len(), 2, "{captured:?}");
    let (c, decision) = &captured[0];
    assert_eq!(c.mechanism, "kerberos5");
    assert_eq!(c.username.as_deref(), Some("root"));
    assert_eq!(*decision, AuthDecision::Reject);
    assert_eq!(
        c.secret,
        CapturedSecret::ChallengeResponse {
            scheme: "kerberos5".into(),
            challenge: Vec::new(),
            response: vec![0, 0xde, 0xad, 0xff],
            crackable: None,
        }
    );
    assert_eq!(captured[1].0.mechanism, "ntlm");
    // The login dialogue is untouched.
    h.client.send(b"admin\r\n").await;
    h.client.read_until(b"Password: ").await;
}

#[tokio::test(start_paused = true)]
async fn authentication_without_a_mechanism_captures_nothing() {
    let mut h = start(authentication_persona());
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, AUTHENTICATION]).await;
    h.client.read_until(&[IAC, SE]).await;
    // IS NULL: the client has no mechanism (RFC 2941).
    h.client.send(&sb(AUTHENTICATION, &[0, 0, 0])).await;
    assert!(h.client.read_for(500).await.is_empty());
    let credentials = h
        .log
        .events()
        .iter()
        .filter(|e| matches!(e.kind, TelnetEventKind::Credential { .. }))
        .count();
    assert_eq!(credentials, 0);
}

#[tokio::test(start_paused = true)]
async fn encryption_offers_and_forwardmask_answers_are_parsed() {
    let mut p = linemode_persona(SlcAnswer::Ignore);
    // IAC SB LINEMODE DO FORWARDMASK with control characters below 8; the server's own items.
    p.negotiation.options.insert(
        TelnetOption::LINEMODE,
        policy(
            "{ remote: accept, on_remote_enabled: [ { sb: { option: linemode, hex: \"fd02ff\" } } ] }",
        ),
    );
    p.validate().expect("persona");
    let mut h = start(p);
    h.client.read_until(b"heron login: ").await;
    h.client.send(&[IAC, WILL, LINEMODE]).await;
    // The IAC octet of the mask is doubled (§2.3).
    h.client
        .read_until(&[IAC, SB, LINEMODE, DO, 2, IAC, IAC, IAC, SE])
        .await;
    h.client.send(&sb(LINEMODE, &[WILL, 2])).await;
    h.client.send(&sb(ENCRYPT, &[1, 1, 2])).await;
    assert!(h.client.read_for(500).await.is_empty());
    let infos: Vec<SubnegInfo> = h
        .log
        .events()
        .into_iter()
        .filter_map(|e| match e.kind {
            TelnetEventKind::Subnegotiation { info, .. } => Some(info),
            _ => None,
        })
        .collect();
    assert_eq!(
        infos,
        [
            SubnegInfo::Linemode {
                command: WILL,
                forwardmask: Some(Vec::new()),
            },
            SubnegInfo::Encryption {
                command: EncryptCommand::Support,
                types: vec!["des_cfb64".into(), "des_ofb64".into()],
                data_len: 0,
            },
        ]
    );
}
