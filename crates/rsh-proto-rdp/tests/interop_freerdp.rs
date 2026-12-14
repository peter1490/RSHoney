//! Interoperability with a real RDP client: FreeRDP 3 (`xfreerdp3 /auth-only`) in Docker,
//! against the engine on an ephemeral port, over real TLS (rustls) with a test-only NTLMv2
//! server for the token exchange.
//!
//! Skips cleanly when Docker or the image is missing. Build the image once (with network):
//! `docker build -t rsh-proto-rdp-freerdp:1 crates/rsh-proto-rdp/tests/docker`.

mod common;

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, persona};
use hmac::{Hmac, KeyInit, Mac};
use md4::Md4;
use md5::{Digest, Md5};
use rsh_base::{
    AuthDecision, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Mechanism,
    TlsSummary, TlsUpgrader, TokenExchange, TokenExchangeFactory, TokenStep, UpgradeError,
};
use rsh_proto_rdp::sealing::Rc4;
use rsh_proto_rdp::{
    BindingScheme, CredentialSource, DisconnectReason, RdpEvent, RdpHandler, RdpSummary,
    serve_connection,
};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-rdp-freerdp:1";

fn docker_image_present() -> bool {
    std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

// ---------------------------------------------------------------------------------------------
// Real TLS through rustls.

struct RustlsUpgrader {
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
fn tls() -> (RustlsUpgrader, Vec<u8>) {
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

// ---------------------------------------------------------------------------------------------
// Test-only NTLMv2 server ([MS-NLMP] 3.3.2), optionally inside SPNEGO ([MS-SPNG], RFC 4178).
// The production token exchange lives in another crate; this double exists only to drive a
// real client through CredSSP.

type HmacMd5 = Hmac<Md5>;

const NTLM_OID: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];
const SERVER_CHALLENGE: [u8; 8] = *b"\x11\x22\x33\x44\x55\x66\x77\x88";
const KEY_EXCH: u32 = 0x4000_0000;

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <HmacMd5 as KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn from_utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// (tag, content, rest)
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let (lb, rest) = rest.split_at_checked(usize::from(l0 & 0x7f))?;
        (
            lb.iter().fold(0usize, |a, &b| a * 256 + usize::from(b)),
            rest,
        )
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Context-tagged fields of a SEQUENCE.
fn fields(seq: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut rest = seq;
    while let Some((tag, content, r)) = tlv(rest) {
        out.push((tag, content));
        rest = r;
    }
    out
}

fn octets(field: &[u8]) -> Option<&[u8]> {
    tlv(field).filter(|t| t.0 == 0x04).map(|t| t.1)
}

fn neg_token_resp(state: u8, mech: bool, token: Option<&[u8]>, mic: Option<&[u8]>) -> Vec<u8> {
    let mut seq = der(0xa0, &der(0x0a, &[state]));
    if mech {
        seq.extend(der(0xa1, NTLM_OID));
    }
    if let Some(t) = token {
        seq.extend(der(0xa2, &der(0x04, t)));
    }
    if let Some(m) = mic {
        seq.extend(der(0xa3, &der(0x04, m)));
    }
    der(0xa1, &der(0x30, &seq))
}

fn challenge_message(client_flags: u32) -> Vec<u8> {
    let target = utf16("CORP");
    let mut info = Vec::new();
    let mut av = |id: u16, v: &[u8]| {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(v.len() as u16).to_le_bytes());
        info.extend_from_slice(v);
    };
    av(2, &utf16("CORP"));
    av(1, &utf16("RDSH01"));
    av(4, &utf16("corp.example"));
    av(3, &utf16("rdsh01.corp.example"));
    av(7, &0x01db_0000_0000_0000u64.to_le_bytes());
    av(0, &[]);
    let mask = 0x1
        | 0x4
        | 0x10
        | 0x20
        | 0x200
        | 0x8000
        | 0x8_0000
        | 0x200_0000
        | 0x2000_0000
        | KEY_EXCH
        | 0x8000_0000;
    let flags = (client_flags & mask) | 0x1_0000 | 0x80_0000;
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&(target.len() as u16).to_le_bytes());
    m.extend_from_slice(&56u32.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&SERVER_CHALLENGE);
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&(info.len() as u16).to_le_bytes());
    m.extend_from_slice(&(56 + target.len() as u32).to_le_bytes());
    m.extend_from_slice(&[10, 0, 0x7c, 0x4f, 0, 0, 0, 15]);
    m.extend_from_slice(&target);
    m.extend_from_slice(&info);
    m
}

fn msg_field(msg: &[u8], at: usize) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(msg.get(at..at + 2)?.try_into().ok()?));
    let off = u32::from_le_bytes(msg.get(at + 4..at + 8)?.try_into().ok()?) as usize;
    msg.get(off..off.checked_add(len)?)
}

struct Verified {
    credential: CapturedCredential,
    accepted: bool,
    exported_session_key: Vec<u8>,
}

fn verify_authenticate(msg: &[u8]) -> Option<Verified> {
    let nt = msg_field(msg, 20)?;
    let domain = from_utf16(msg_field(msg, 28)?);
    let user = from_utf16(msg_field(msg, 36)?);
    let workstation = from_utf16(msg_field(msg, 44)?);
    let enc_key = msg_field(msg, 52)?;
    let flags = u32::from_le_bytes(msg.get(60..64)?.try_into().ok()?);
    let (proof, temp) = nt.split_at_checked(16)?;
    let nt_hash = Md4::digest(utf16(HONEY_PASSWORD));
    let identity = utf16(&format!("{}{}", user.to_uppercase(), domain));
    let response_key = hmac_md5(&nt_hash, &[&identity]);
    let expected = hmac_md5(&response_key, &[&SERVER_CHALLENGE, temp]);
    let accepted = user.eq_ignore_ascii_case(HONEY_USER) && expected == proof;
    let session_base = hmac_md5(&response_key, &[proof]);
    let exported_session_key = if flags & KEY_EXCH != 0 {
        let mut k = enc_key.to_vec();
        Rc4::new(&session_base).apply(&mut k);
        k
    } else {
        session_base.to_vec()
    };
    let crackable = format!(
        "{user}::{domain}:{}:{}:{}",
        hex::encode(SERVER_CHALLENGE),
        hex::encode(proof),
        hex::encode(temp)
    );
    Some(Verified {
        credential: CapturedCredential {
            mechanism: "ntlm".to_owned(),
            username: Some(user),
            domain: Some(domain),
            workstation: Some(workstation),
            secret: CapturedSecret::ChallengeResponse {
                scheme: "ntlmv2".to_owned(),
                challenge: SERVER_CHALLENGE.to_vec(),
                response: nt.to_vec(),
                crackable: Some(crackable),
            },
        },
        accepted,
        exported_session_key,
    })
}

/// The server's SPNEGO `mechListMIC`: an NTLM signature (sequence 0) over the client's
/// mechTypes, with the server-to-client keys.
fn server_mech_list_mic(exported: &[u8], mech_types: &[u8]) -> Vec<u8> {
    let sign = Md5::new()
        .chain_update(exported)
        .chain_update(b"session key to server-to-client signing key magic constant\0")
        .finalize();
    let seal = Md5::new()
        .chain_update(exported)
        .chain_update(b"session key to server-to-client sealing key magic constant\0")
        .finalize();
    let mac = hmac_md5(&sign, &[&0u32.to_le_bytes(), mech_types]);
    let mut checksum = mac[..8].to_vec();
    Rc4::new(&seal).apply(&mut checksum);
    [&[1, 0, 0, 0][..], &checksum, &[0, 0, 0, 0]].concat()
}

#[derive(Default)]
struct NtlmV2Exchange {
    spnego: bool,
    mech_types: Vec<u8>,
    negotiate_seen: bool,
}

impl NtlmV2Exchange {
    fn failed(reason: &str) -> TokenStep {
        TokenStep::Failed {
            output: None,
            reason: reason.to_owned(),
        }
    }

    /// Extracts the NTLM message from a raw or SPNEGO token.
    fn unwrap_token<'t>(&mut self, token: &'t [u8]) -> Option<&'t [u8]> {
        match token.first() {
            Some(0x60) => {
                self.spnego = true;
                let (_, app, _) = tlv(token)?;
                let (_, _oid, rest) = tlv(app)?;
                let (_, init, _) = tlv(rest)?; // [0] NegTokenInit
                let (_, seq, _) = tlv(init)?;
                let mut mech_token = None;
                for (tag, content) in fields(seq) {
                    match tag {
                        0xa0 => self.mech_types = content.to_vec(),
                        0xa2 => mech_token = octets(content),
                        _ => {}
                    }
                }
                mech_token
            }
            Some(0xa1) => {
                let (_, resp, _) = tlv(token)?;
                let (_, seq, _) = tlv(resp)?;
                fields(seq)
                    .into_iter()
                    .find(|(t, _)| *t == 0xa2)
                    .and_then(|(_, c)| octets(c))
            }
            _ => Some(token),
        }
    }
}

impl TokenExchange for NtlmV2Exchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        let Some(ntlm) = self.unwrap_token(token) else {
            return Self::failed("undecodable SPNEGO token");
        };
        if !ntlm.starts_with(b"NTLMSSP\0") {
            return Self::failed("not NTLM");
        }
        match (ntlm.get(8), self.negotiate_seen) {
            (Some(1), false) => {
                self.negotiate_seen = true;
                let flags = ntlm
                    .get(12..16)
                    .and_then(|b| b.try_into().ok())
                    .map_or(0, u32::from_le_bytes);
                let challenge = challenge_message(flags);
                TokenStep::Continue(if self.spnego {
                    neg_token_resp(1, true, Some(&challenge), None)
                } else {
                    challenge
                })
            }
            (Some(3), true) => {
                let Some(v) = verify_authenticate(ntlm) else {
                    return Self::failed("malformed AUTHENTICATE");
                };
                let output = self.spnego.then(|| {
                    if v.accepted {
                        let mic = server_mech_list_mic(&v.exported_session_key, &self.mech_types);
                        neg_token_resp(0, false, None, Some(&mic))
                    } else {
                        neg_token_resp(2, false, None, None)
                    }
                });
                TokenStep::Complete {
                    output: if v.accepted { output } else { None },
                    credential: v.credential,
                    decision: if v.accepted {
                        AuthDecision::Accept {
                            principal: HONEY_USER.to_owned(),
                        }
                    } else {
                        AuthDecision::Reject
                    },
                    session_key: v.accepted.then_some(v.exported_session_key),
                }
            }
            _ => Self::failed("out of sequence"),
        }
    }
}

struct NtlmV2Factory;

impl TokenExchangeFactory for NtlmV2Factory {
    fn start(&self, _: Mechanism, _: &str, _: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(NtlmV2Exchange::default())
    }
}

// ---------------------------------------------------------------------------------------------

struct InteropHandler {
    events: Mutex<Vec<RdpEvent>>,
    upgrader: Arc<RustlsUpgrader>,
    public_key: Vec<u8>,
}

impl RdpHandler for InteropHandler {
    fn on_event(&self, _conn: &ConnInfo, event: RdpEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(self.upgrader.clone())
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        Some(Arc::new(NtlmV2Factory))
    }
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        Some(self.public_key.clone())
    }
}

/// Runs one FreeRDP connection; returns the engine summary, its events and the client output.
async fn run_freerdp(password: &str) -> (RdpSummary, Vec<RdpEvent>, String) {
    let (upgrader, public_key) = tls();
    let handler = Arc::new(InteropHandler {
        events: Mutex::new(Vec::new()),
        upgrader: Arc::new(upgrader),
        public_key,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = handler.clone();
    let server = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        serve_connection(
            tcp,
            conn,
            Arc::new(persona("illustrative-windows-server-nla")),
            h,
            Arc::new(rsh_base::TestEnv::default()),
        )
        .await
    });

    // Docker Desktop forwards host.docker.internal to the host's loopback; on Linux the
    // container shares the host network instead.
    let (network, host) = if cfg!(target_os = "linux") {
        (vec!["--network", "host"], "127.0.0.1")
    } else {
        (Vec::new(), "host.docker.internal")
    };
    let name = format!("rsh-proto-rdp-freerdp-{}-{port}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["run", "--rm", "--name", &name])
        .args(&network)
        .arg(IMAGE)
        .arg(format!("/v:{host}:{port}"))
        .arg(format!("/u:{HONEY_USER}"))
        .arg("/d:CORP")
        .arg(format!("/p:{password}"))
        .args(["/auth-only", "/cert:ignore", "/sec:nla", "/log-level:DEBUG"])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let out = out.expect("freerdp timed out").expect("docker run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .expect("engine did not finish")
        .unwrap()
        .unwrap();
    let events = handler.events.lock().unwrap().clone();
    (summary, events, text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freerdp_auth_only_nla() {
    if !docker_image_present() {
        eprintln!("skipping: Docker or image {IMAGE} not available");
        return;
    }

    // Honey account: CredSSP completes and the clear-text password is captured.
    let (summary, events, text) = run_freerdp(HONEY_PASSWORD).await;
    let diag = format!("{summary:#?}\n{events:#?}\n{text}");
    assert_eq!(
        summary.authenticated_principal.as_deref(),
        Some(HONEY_USER),
        "{diag}"
    );
    assert!(summary.tls.is_some(), "{diag}");
    let ts = events.iter().find_map(|e| match e {
        RdpEvent::Credential {
            source: CredentialSource::CredsspTsCredentials,
            credential,
            ..
        } => Some(credential.clone()),
        _ => None,
    });
    let ts = ts.unwrap_or_else(|| panic!("no TSCredentials: {diag}"));
    assert_eq!(ts.username.as_deref(), Some(HONEY_USER), "{diag}");
    assert_eq!(ts.domain.as_deref(), Some("CORP"), "{diag}");
    assert_eq!(
        ts.secret,
        CapturedSecret::Plaintext {
            password: HONEY_PASSWORD.to_owned()
        },
        "{diag}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            RdpEvent::PublicKeyBinding {
                verified: Some(true),
                ..
            }
        )),
        "{diag}"
    );
    let scheme = events.iter().find_map(|e| match e {
        RdpEvent::PublicKeyBinding { scheme, .. } => Some(*scheme),
        _ => None,
    });
    eprintln!(
        "freerdp: credssp v{:?}, binding {scheme:?}, mechanism {:?}, tls {:?}",
        summary.credssp_client_version,
        events.iter().find_map(|e| match e {
            RdpEvent::CredsspStart { mechanism, .. } => Some(mechanism.clone()),
            _ => None,
        }),
        summary.tls
    );
    assert_eq!(scheme, Some(BindingScheme::NonceHash), "{diag}");

    // Wrong password: the persona's errorCode reaches the client, which reports a logon failure.
    let (summary, events, text) = run_freerdp("not-the-password").await;
    let diag = format!("{summary:#?}\n{events:#?}\n{text}");
    assert_eq!(
        summary.disconnect,
        DisconnectReason::AuthenticationFailed,
        "{diag}"
    );
    assert_eq!(summary.authenticated_principal, None, "{diag}");
    assert!(
        events.iter().any(|e| matches!(
            e,
            RdpEvent::Credential {
                source: CredentialSource::NlaTokenExchange,
                decision: Some(AuthDecision::Reject),
                ..
            }
        )),
        "{diag}"
    );
    assert!(text.contains("LOGON_FAILURE"), "{diag}");
}
