//! Shared test doubles and client helpers.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Mechanism, TestEnv, TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory, TokenStep,
    UpgradeError,
};
use rsh_proto_rdp::codec::ber::LengthForm;
use rsh_proto_rdp::codec::credssp::{self, TsRequest, TsRequestEncoding};
use rsh_proto_rdp::persona::{
    RdstlsPersona, RequestMatch, SecurityProtocol, SelectionOutcome, SelectionRule,
};
use rsh_proto_rdp::{
    RdpError, RdpEvent, RdpExtensionEvent, RdpHandler, RdpPersona, RdpSummary, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

/// The full MCS Connect Initial PDU of [MS-RDPBCGR] 4.1.3 (TPKT included).
pub const SPEC_CONNECT_INITIAL: &str = "\
    030001a002f0807f658201940401010401010101ff30190201220201020201000201010201000201010202ffff020102\
    301902010102010102010102010102010002010102020420020102301c0202ffff0202fc170202ffff02010102010002\
    01010202ffff02010204820133000500147c0001812a000800100001c00044756361811c01c0d8000400080000050004\
    01ca03aa09040000ce0e000045004c0054004f004e0053002d0044004500560032000000000000000000000004000000\
    000000000c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000001ca01000000000018000700010036003900370031003200\
    2d003700380033002d0030003300350037003900370034002d0034003200370031003400000000000000000000000000\
    00000000000000000000000004c00c000d0000000000000002c00c001b0000000000000003c02c000300000072647064\
    7200000000008080636c6970726472000000a0c0726470736e640000000000c0";

/// A stand-in for a certificate's `SubjectPublicKey` (an RSA key's DER is 270 bytes).
pub fn test_public_key() -> Vec<u8> {
    let mut k = vec![0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00];
    k.extend((0..257u32).map(|i| (i * 7 + 3) as u8));
    k.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    k
}

pub const HONEY_USER: &str = "alice";
pub const HONEY_PASSWORD: &str = "Winter2026!";
pub const SESSION_KEY: [u8; 16] = [0x55; 16];

/// Loads a persona fixture.
pub fn persona(name: &str) -> RdpPersona {
    let path = format!("{}/tests/fixtures/{name}.yaml", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    serde_yaml_ng::from_str(&text).unwrap()
}

/// Returns the TCP stream unchanged and claims TLS 1.2.
pub struct PlainUpgrader;

impl TlsUpgrader for PlainUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            Ok((
                io,
                TlsSummary {
                    version: "TLSv1.2".to_owned(),
                    cipher_suite: "TEST_PLAIN".to_owned(),
                    sni: None,
                    alpn: None,
                },
            ))
        })
    }
}

/// For replaying captures, which hold the plaintext inside TLS: reads the one byte that stands
/// in for the handshake and keeps the stream.
pub struct StandInTls;

impl TlsUpgrader for StandInTls {
    fn upgrade<'a>(
        &'a self,
        mut io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let mut byte = [0u8; 1];
            io.read_exact(&mut byte)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            Ok((
                io,
                TlsSummary {
                    version: "TLSv1.3".to_owned(),
                    cipher_suite: "STAND_IN".to_owned(),
                    sni: None,
                    alpn: None,
                },
            ))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Real TLS through rustls.

pub struct RustlsUpgrader {
    acceptor: tokio_rustls::TlsAcceptor,
}

impl TlsUpgrader for RustlsUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let tls = self
                .acceptor
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let (_, c) = tls.get_ref();
            let summary = TlsSummary {
                version: c
                    .protocol_version()
                    .and_then(|v| v.as_str())
                    .unwrap_or("?")
                    .to_owned(),
                cipher_suite: c
                    .negotiated_cipher_suite()
                    .and_then(|s| s.suite().as_str())
                    .unwrap_or("?")
                    .to_owned(),
                sni: c.server_name().map(str::to_owned),
                alpn: None,
            };
            Ok((Box::new(tls) as BoxedIo, summary))
        })
    }
}

/// A self-signed certificate; returns the upgrader and the certificate's `SubjectPublicKey`.
// The ring provider is deprecated in rustls 0.23.48 only for lacking post-quantum key exchange,
// which this test-only stand-in does not need (and which pure-Rust builds cannot have yet).
#[allow(deprecated)]
pub fn rustls_upgrader() -> (RustlsUpgrader, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["rdsh01.corp.example".to_owned()]).unwrap();
    let public_key = ck.signing_key.public_key_raw().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![ck.cert.der().clone()], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    (RustlsUpgrader { acceptor }, public_key)
}

/// The TLS persona, also offering RDSTLS (which it selects when the client asks for it).
pub fn rdstls_persona() -> RdpPersona {
    let mut p = persona("illustrative-windows-server-tls");
    p.negotiation.rules.insert(
        0,
        SelectionRule {
            when: RequestMatch {
                all_of: vec![SecurityProtocol::Rdstls],
                ..RequestMatch::default()
            },
            then: SelectionOutcome::Select {
                protocol: SecurityProtocol::Rdstls,
                flags: None,
            },
        },
    );
    p.rdstls = Some(RdstlsPersona {
        version: 1,
        supported_versions: 1,
        accepted_result: 0,
        // RDSTLS_RESULT_LOGON_FAILURE
        rejected_result: 0x0000_052e,
        close_after_rejection: true,
    });
    p
}

/// A token exchange double. Leg 1 expects `NTLMSSP\0\x01…` and answers a fixed challenge;
/// leg 2 reads `NTLMSSP\0\x03user|password` and accepts [`HONEY_USER`] / [`HONEY_PASSWORD`].
pub struct ScriptedTokens;

struct ScriptedExchange {
    leg: u8,
}

pub const CHALLENGE_TOKEN: &[u8] = b"NTLMSSP\0\x02\0\0\0CHALLENGE";

impl TokenExchange for ScriptedExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.leg += 1;
        match self.leg {
            1 if token.starts_with(b"NTLMSSP\0\x01") => {
                TokenStep::Continue(CHALLENGE_TOKEN.to_vec())
            }
            2 if token.starts_with(b"NTLMSSP\0\x03") => {
                let text = String::from_utf8_lossy(&token[9..]).into_owned();
                let (user, password) = text.split_once('|').unwrap_or((&text, ""));
                let ok = user == HONEY_USER && password == HONEY_PASSWORD;
                TokenStep::Complete {
                    output: None,
                    credential: CapturedCredential {
                        mechanism: "ntlm".to_owned(),
                        username: Some(user.to_owned()),
                        domain: Some("CORP".to_owned()),
                        workstation: None,
                        secret: CapturedSecret::ChallengeResponse {
                            scheme: "ntlmv2".to_owned(),
                            challenge: b"CHALLENGE".to_vec(),
                            response: token.to_vec(),
                            crackable: None,
                        },
                    },
                    decision: if ok {
                        AuthDecision::Accept {
                            principal: HONEY_USER.to_owned(),
                        }
                    } else {
                        AuthDecision::Reject
                    },
                    session_key: ok.then(|| SESSION_KEY.to_vec()),
                }
            }
            _ => TokenStep::Failed {
                output: None,
                reason: "unexpected token".to_owned(),
            },
        }
    }
}

impl TokenExchangeFactory for ScriptedTokens {
    fn start(
        &self,
        _mechanism: Mechanism,
        _service: &str,
        _conn: &ConnInfo,
    ) -> Box<dyn TokenExchange> {
        Box::new(ScriptedExchange { leg: 0 })
    }
}

/// Accepts one user name and clear-text password.
pub struct AcceptOne;

impl AuthPolicy for AcceptOne {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = credential.username.as_deref() == Some(HONEY_USER)
            && credential.secret
                == CapturedSecret::Plaintext {
                    password: HONEY_PASSWORD.to_owned(),
                };
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: HONEY_USER.to_owned(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

/// Records events and provides the doubles.
pub struct Recorder {
    pub events: Mutex<Vec<RdpEvent>>,
    pub extensions: Mutex<Vec<RdpExtensionEvent>>,
    pub public_key: Option<Vec<u8>>,
    pub tls: Arc<dyn TlsUpgrader>,
}

impl Recorder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            extensions: Mutex::new(Vec::new()),
            public_key: Some(test_public_key()),
            tls: Arc::new(PlainUpgrader),
        })
    }

    /// A recorder whose TLS is [`StandInTls`].
    pub fn replaying() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            extensions: Mutex::new(Vec::new()),
            public_key: None,
            tls: Arc::new(StandInTls),
        })
    }

    pub fn extensions(&self) -> Vec<RdpExtensionEvent> {
        self.extensions.lock().unwrap().clone()
    }

    pub fn events(&self) -> Vec<RdpEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn credentials(
        &self,
    ) -> Vec<(
        rsh_proto_rdp::CredentialSource,
        CapturedCredential,
        Option<AuthDecision>,
    )> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                RdpEvent::Credential {
                    source,
                    credential,
                    decision,
                } => Some((source, credential, decision)),
                _ => None,
            })
            .collect()
    }
}

impl RdpHandler for Recorder {
    fn on_event(&self, _conn: &ConnInfo, event: RdpEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn on_extension_event(&self, _conn: &ConnInfo, event: RdpExtensionEvent) {
        self.extensions.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(self.tls.clone())
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        Some(Arc::new(ScriptedTokens))
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(AcceptOne)
    }
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        self.public_key.clone()
    }
}

pub type Server = JoinHandle<Result<RdpSummary, RdpError>>;

/// Starts the engine on an in-memory duplex and returns the client end.
pub fn start(persona: RdpPersona, handler: Arc<dyn RdpHandler>) -> (Client, Server) {
    let (client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        handler,
        Arc::new(TestEnv::default()),
    ));
    (Client { io: client }, task)
}

/// The client side of an in-memory connection.
pub struct Client {
    pub io: DuplexStream,
}

impl Client {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
    }

    pub async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        self.io.read_exact(&mut buf).await.unwrap();
        buf
    }

    /// One TPKT packet, header included.
    pub async fn read_tpkt(&mut self) -> Vec<u8> {
        let mut pkt = self.read_exact(4).await;
        let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        pkt.extend(self.read_exact(len - 4).await);
        pkt
    }

    /// One DER TLV (a TSRequest).
    pub async fn read_der(&mut self) -> Vec<u8> {
        let mut raw = self.read_exact(2).await;
        let len = if raw[1] & 0x80 == 0 {
            raw[1] as usize
        } else {
            let n = (raw[1] & 0x7f) as usize;
            let lb = self.read_exact(n).await;
            raw.extend_from_slice(&lb);
            lb.iter().fold(0usize, |a, &b| a * 256 + b as usize)
        };
        raw.extend(self.read_exact(len).await);
        raw
    }

    pub async fn read_ts_request(&mut self) -> TsRequest {
        credssp::decode_ts_request(&self.read_der().await).unwrap()
    }

    pub async fn send_ts_request(&mut self, req: &TsRequest) {
        self.send(&ts_request_bytes(req)).await;
    }

    /// Everything until the server closes (bounded by a timeout).
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(600), self.io.read_to_end(&mut out)).await;
        out
    }
}

pub fn tpkt(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![3, 0];
    v.extend_from_slice(&((payload.len() + 4) as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// X.224 Connection Request with an optional cookie and negotiation request.
pub fn connection_request(cookie: Option<&str>, requested: Option<u32>) -> Vec<u8> {
    let mut tpdu = vec![0, 0xe0, 0, 0, 0, 0, 0];
    if let Some(c) = cookie {
        tpdu.extend_from_slice(format!("Cookie: mstshash={c}\r\n").as_bytes());
    }
    if let Some(p) = requested {
        tpdu.extend_from_slice(&[1, 0, 8, 0]);
        tpdu.extend_from_slice(&p.to_le_bytes());
    }
    tpdu[0] = (tpdu.len() - 1) as u8;
    tpkt(&tpdu)
}

/// TPKT + X.224 Data around an MCS PDU.
pub fn data(mcs: &[u8]) -> Vec<u8> {
    let mut p = vec![2, 0xf0, 0x80];
    p.extend_from_slice(mcs);
    tpkt(&p)
}

/// The spec Connect Initial with `serverSelectedProtocol` replaced.
pub fn connect_initial(selected_protocol: u32) -> Vec<u8> {
    let mut pdu = hex::decode(SPEC_CONNECT_INITIAL).unwrap();
    let core = pdu
        .windows(4)
        .position(|w| w == [0x01, 0xc0, 0xd8, 0x00])
        .unwrap();
    let at = core + 216 - 4;
    pdu[at..at + 4].copy_from_slice(&selected_protocol.to_le_bytes());
    pdu
}

pub fn erect_domain() -> Vec<u8> {
    data(&[0x04, 0x01, 0x00, 0x01, 0x00])
}

pub fn attach_user() -> Vec<u8> {
    data(&[0x28])
}

pub fn channel_join(initiator: u16, channel: u16) -> Vec<u8> {
    let mut p = vec![0x38];
    p.extend_from_slice(&(initiator - 1001).to_be_bytes());
    p.extend_from_slice(&channel.to_be_bytes());
    data(&p)
}

pub fn send_data_request(initiator: u16, channel: u16, user_data: &[u8]) -> Vec<u8> {
    let mut p = vec![0x64];
    p.extend_from_slice(&(initiator - 1001).to_be_bytes());
    p.extend_from_slice(&channel.to_be_bytes());
    p.push(0x70);
    let len = user_data.len();
    if len < 0x80 {
        p.push(len as u8);
    } else {
        p.push(0x80 | (len >> 8) as u8);
        p.push(len as u8);
    }
    p.extend_from_slice(user_data);
    data(&p)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A Client Info PDU (unencrypted, as under TLS) with Unicode strings.
pub fn client_info_pdu(domain: &str, user: &str, password: &str) -> Vec<u8> {
    let mut d = vec![0x40, 0x00, 0x00, 0x00]; // SEC_INFO_PKT
    d.extend_from_slice(&0x0409_0409u32.to_le_bytes());
    d.extend_from_slice(&(0x10u32 | 0x08 | 0x01).to_le_bytes()); // UNICODE | AUTOLOGON | MOUSE
    let fields = [
        utf16(domain),
        utf16(user),
        utf16(password),
        Vec::new(),
        Vec::new(),
    ];
    for f in &fields {
        d.extend_from_slice(&(f.len() as u16).to_le_bytes());
    }
    for f in &fields {
        d.extend_from_slice(f);
        d.extend_from_slice(&[0, 0]);
    }
    // Extended info: AF_INET, address, client dir.
    let addr = [utf16("192.0.2.10"), vec![0, 0]].concat();
    let dir = [utf16(r"C:\Windows\System32\mstscax.dll"), vec![0, 0]].concat();
    d.extend_from_slice(&2u16.to_le_bytes());
    d.extend_from_slice(&(addr.len() as u16).to_le_bytes());
    d.extend_from_slice(&addr);
    d.extend_from_slice(&(dir.len() as u16).to_le_bytes());
    d.extend_from_slice(&dir);
    d
}

/// Client side of CredSSP using the crate's own primitives (role reversed).
pub fn password_ts_credentials(domain: &str, user: &str, password: &str) -> Vec<u8> {
    let pw = credssp::encode_password_creds(&credssp::TsPasswordCreds {
        domain_name: utf16(domain),
        user_name: utf16(user),
        password: utf16(password),
    })
    .unwrap();
    credssp::encode_ts_credentials(&credssp::TsCredentials {
        cred_type: credssp::CRED_TYPE_PASSWORD,
        credentials: pw,
    })
    .unwrap()
}

/// Reads one MCS Send Data Indication; returns (initiator, channel, user data).
pub async fn read_sdi(c: &mut Client) -> (u16, u16, Vec<u8>) {
    let pkt = c.read_tpkt().await;
    assert_eq!(&pkt[4..8], [0x02, 0xf0, 0x80, 0x68], "{pkt:02x?}");
    let initiator = u16::from_be_bytes([pkt[8], pkt[9]]) + 1001;
    let channel = u16::from_be_bytes([pkt[10], pkt[11]]);
    assert_eq!(pkt[12], 0x70);
    let (len, at) = if pkt[13] & 0x80 != 0 {
        (
            (usize::from(pkt[13] & 0x7f) << 8) | usize::from(pkt[14]),
            15,
        )
    } else {
        (usize::from(pkt[13]), 14)
    };
    assert_eq!(pkt.len(), at + len);
    (initiator, channel, pkt[at..].to_vec())
}

/// MCS connect and domain sequence after authentication, through the Client Info PDU, the
/// licence PDU and the persona ending. `user` and `password` go in the Client Info PDU.
pub async fn mcs_through_ending(
    c: &mut Client,
    requested: u8,
    selected: u32,
    user: &str,
    password: &str,
    error_info: u32,
) {
    c.send(&connect_initial(selected)).await;
    let resp = c.read_tpkt().await;
    assert_eq!(&resp[4..9], [0x02, 0xf0, 0x80, 0x7f, 0x66]);
    // Server core data echoes the client's requested protocols.
    let core = resp
        .windows(4)
        .position(|w| w == [0x01, 0x0c, 0x0c, 0x00])
        .expect("server core data");
    assert_eq!(
        &resp[core + 4..core + 12],
        [0x04, 0, 0x08, 0, requested, 0, 0, 0]
    );
    // Network data: I/O channel 1003 and three statics (padded to an even count).
    let net = resp
        .windows(4)
        .position(|w| w == [0x03, 0x0c, 0x10, 0x00])
        .expect("server network data");
    assert_eq!(
        &resp[net + 4..net + 16],
        [
            0xeb, 0x03, 0x03, 0x00, 0xec, 0x03, 0xed, 0x03, 0xee, 0x03, 0x00, 0x00
        ]
    );

    c.send(&erect_domain()).await;
    c.send(&attach_user()).await;
    // [MS-RDPBCGR] 4.1.6: user id 1007.
    assert_eq!(
        c.read_tpkt().await,
        [
            0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06
        ]
    );
    for ch in [1007u16, 1003, 1004, 1005, 1006] {
        c.send(&channel_join(1007, ch)).await;
        let mut expected = vec![
            0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06,
        ];
        expected.extend_from_slice(&ch.to_be_bytes());
        expected.extend_from_slice(&ch.to_be_bytes());
        assert_eq!(c.read_tpkt().await, expected);
    }
    c.send(&send_data_request(
        1007,
        1003,
        &client_info_pdu("CORP", user, password),
    ))
    .await;

    // Licence Error PDU (STATUS_VALID_CLIENT) on the I/O channel.
    let (initiator, channel, lic) = read_sdi(c).await;
    assert_eq!((initiator, channel), (1002, 1003));
    assert_eq!(
        lic,
        [
            0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x04, 0x00, 0x00, 0x00
        ]
    );
    // Set Error Info PDU.
    let (_, channel, sei) = read_sdi(c).await;
    assert_eq!(channel, 1003);
    assert_eq!(&sei[0..2], [22, 0], "share control totalLength");
    assert_eq!(&sei[2..4], [0x17, 0x00], "PDUTYPE_DATAPDU | version 1");
    assert_eq!(sei[14], 0x2f, "PDUTYPE2_SET_ERROR_INFO");
    assert_eq!(&sei[18..22], error_info.to_le_bytes());
    // Disconnect Provider Ultimatum, rn-user-requested.
    assert_eq!(
        c.read_tpkt().await,
        [0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0x21, 0x80]
    );
    assert!(c.read_to_end().await.is_empty());
}

/// DER of a client `TSRequest`.
pub fn ts_request_bytes(req: &TsRequest) -> Vec<u8> {
    credssp::encode_ts_request(
        req,
        &TsRequestEncoding {
            length_form: LengthForm::Minimal,
            error_code: credssp::ErrorCodeEncoding::Signed,
        },
    )
    .unwrap()
}

/// Applies byte edits (index modulo length) and an optional truncation to a valid input.
pub fn mutate(base: &[u8], edits: &[(usize, u8)], cut: Option<usize>) -> Vec<u8> {
    let mut v = base.to_vec();
    if !v.is_empty() {
        let len = v.len();
        for &(i, b) in edits {
            v[i % len] = b;
        }
    }
    if let Some(c) = cut {
        v.truncate(c % (v.len() + 1));
    }
    v
}
