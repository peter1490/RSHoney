//! Replays `behaviour/logon.json`, logons against the lab reference with raw NTLMSSP and
//! SPNEGO tokens (the NTLM probe of `rsh-proto-ntlm`, `acceptor_probe.py`), against the
//! engine with the captured SMB and NTLM personas: every SESSION_SETUP status and security
//! buffer (server challenge and timestamp aside) and what a signed TREE_CONNECT then got.
//!
//! An AUTHENTICATE depends on the server challenge, so it is computed again from the recorded
//! parameters against this engine's CHALLENGE.
//!
//! The second test replays `behaviour/signing.json` (`signing_probe.py`): for every dialect and
//! for anonymous, guest and password sessions, which unsigned or wrongly signed requests are
//! refused and which answers are signed, with which key.

mod common;

#[path = "../examples/support/captured.rs"]
mod captured;

use std::sync::Arc;

use common::{Algo, Client, Resp, cmd, kdf, mac, sha512_chain};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_ntlm::crypto::{hmac_md5, nt_hash, ntowf_v2, rc4k};
use rsh_proto_smb::{SmbPersona, serve_connection};
use serde::Deserialize;

const KEY_EXCH: u32 = 0x4000_0000;
const CHOSEN_KEY: [u8; 16] = [0x55; 16];

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    case: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    note: String,
    #[serde(default)]
    sent: Option<String>,
    status: String,
    #[serde(default)]
    answer: String,
    #[serde(default)]
    params: Option<Params>,
}

#[derive(Deserialize)]
struct Params {
    sent_domain: String,
    key_domain: String,
    password: String,
    user: String,
    key_exch: bool,
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The AUTHENTICATE the probe would send for `challenge`, and the session key.
fn authenticate(challenge: &[u8], p: &Params) -> (Vec<u8>, [u8; 16]) {
    let le16 = |at: usize| usize::from(u16::from_le_bytes([challenge[at], challenge[at + 1]]));
    let le32 = |at: usize| u32::from_le_bytes(challenge[at..at + 4].try_into().unwrap());
    let mut flags = le32(20);
    let server = &challenge[24..32];
    let info = &challenge[le32(44) as usize..][..le16(40)];
    let (mut time, mut at) = ([0u8; 8], 0);
    while at + 4 <= info.len() {
        let id = u16::from_le_bytes([info[at], info[at + 1]]);
        let len = usize::from(u16::from_le_bytes([info[at + 2], info[at + 3]]));
        if id == 7 {
            time.copy_from_slice(&info[at + 4..at + 12]);
        }
        at += 4 + len;
    }
    let mut temp = vec![1, 1, 0, 0, 0, 0, 0, 0];
    temp.extend_from_slice(&time);
    temp.extend_from_slice(&[0xAA; 8]);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(info);
    temp.extend_from_slice(&[0; 4]);
    let key = ntowf_v2(&nt_hash(&p.password), &p.user, &p.key_domain);
    let proof = hmac_md5(&key, &[server, &temp]);
    let base = hmac_md5(&key, &[&proof]);
    let (mut exported, mut sealed) = (base, Vec::new());
    if p.key_exch && flags & KEY_EXCH != 0 {
        exported = CHOSEN_KEY;
        sealed = rc4k(&base, &CHOSEN_KEY);
    }
    if !p.key_exch {
        flags &= !KEY_EXCH;
    }
    let mut nt = proof.to_vec();
    nt.extend_from_slice(&temp);
    let fields = [
        vec![0; 24],
        nt,
        utf16(&p.sent_domain),
        utf16(&p.user),
        utf16("PROBE"),
        sealed,
    ];
    let mut head = b"NTLMSSP\0".to_vec();
    head.extend_from_slice(&3u32.to_le_bytes());
    let (mut payload, mut pos) = (Vec::new(), 64u32);
    for f in &fields {
        let n = u16::try_from(f.len()).unwrap();
        head.extend_from_slice(&n.to_le_bytes());
        head.extend_from_slice(&n.to_le_bytes());
        head.extend_from_slice(&pos.to_le_bytes());
        payload.extend_from_slice(f);
        pos += u32::from(n);
    }
    head.extend_from_slice(&flags.to_le_bytes());
    head.extend_from_slice(&payload);
    (head, exported)
}

/// `NegTokenResp` with the response token alone.
fn neg_token_resp(token: &[u8]) -> Vec<u8> {
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
            n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    der(0xA1, &der(0x30, &der(0xA2, &der(0x04, token))))
}

/// A token with the CHALLENGE's server challenge and timestamp zeroed.
fn masked(token: &[u8]) -> Vec<u8> {
    let mut t = token.to_vec();
    if let Some(at) = t.windows(12).position(|w| w == b"NTLMSSP\0\x02\0\0\0") {
        t[at + 24..at + 32].fill(0);
        if let Some(stamp) = t[at..].windows(4).position(|w| w == [7, 0, 8, 0]) {
            t[at + stamp + 4..at + stamp + 12].fill(0);
        }
    }
    t
}

async fn run(case: &Case, persona: Arc<SmbPersona>) -> Vec<String> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    let handler = captured::handler(env.clone(), None).unwrap_or_else(|e| panic!("{e}"));
    let (near, far) = tokio::io::duplex(1 << 20);
    let conn = ConnInfo {
        peer: ([192, 0, 2, 10], 50_000).into(),
        local: ([192, 0, 2, 1], 445).into(),
        transport: rsh_base::Transport::Tcp,
        decoy_id: "replay".into(),
        session_id: case.case.clone(),
        tls: None,
    };
    let server = tokio::spawn(serve_connection(far, conn, persona, handler, env));
    let mut client = Client::new(near);
    client.negotiate(&[0x0202, 0x0210]).await;
    let raw = case.steps[0]
        .sent
        .as_deref()
        .is_some_and(|s| s.starts_with("4e544c4d535350"));
    let (mut challenge, mut key) = (Vec::new(), None);
    let mut failures = Vec::new();
    for step in &case.steps {
        let at = format!("{} ({})", case.case, step.note);
        let (status, answer) = if let Some(sent) = &step.sent {
            let mut token = hex::decode(sent).unwrap();
            if let Some(p) = &step.params {
                let (message, k) = authenticate(&challenge, p);
                key = Some(k);
                token = if raw {
                    message
                } else {
                    neg_token_resp(&message)
                };
            }
            let body = Client::session_setup_body(&token, 1);
            let r = client.call(cmd::SESSION_SETUP, &body).await;
            client.session_id = r.session_id();
            let answer = if r.status() == 0 || r.status() == 0xC000_0016 {
                let b = r.body();
                let len = usize::from(u16::from_le_bytes([b[6], b[7]]));
                // The offset counts from the header; an empty buffer may give none.
                let off = usize::from(u16::from_le_bytes([b[4], b[5]])).saturating_sub(64);
                b.get(off..off + len).unwrap_or_default().to_vec()
            } else {
                Vec::new()
            };
            if let Some(i) = answer.windows(8).position(|w| w == b"NTLMSSP\0") {
                challenge = answer[i..].to_vec();
            }
            (r.status(), answer)
        } else {
            // The probe signed its TREE_CONNECT with the key it computed.
            // For a session that fell back to guest that key is not the session's, and smbd
            // answers with its own, so the answer's signature is not checked here.
            client.sign = key.map(|k| (Algo::Hmac, k));
            let body = Client::tree_connect_body("\\\\fs01\\public");
            let mut m = client.message(cmd::TREE_CONNECT, &body, false);
            client.sign_message(&mut m);
            client.send_frame(&m).await;
            let r = client.recv().await.remove(0);
            (r.status(), Vec::new())
        };
        let got = format!("0x{status:08X}");
        let expected = hex::decode(&step.answer).unwrap();
        if got != step.status || (step.sent.is_some() && masked(&answer) != masked(&expected)) {
            failures.push(format!(
                "{at}: smbd {} {}, engine {got} {}",
                step.status,
                hex::encode(masked(&expected)),
                hex::encode(masked(&answer))
            ));
        }
    }
    server.abort();
    failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engine_logs_clients_on_as_smbd_did() {
    let path = captured::fixture_dir().join("behaviour/logon.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let fixture: Fixture =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("logon.json: {e}"));
    let persona = Arc::new(captured::smb_persona().unwrap_or_else(|e| panic!("{e}")));
    let mut failures = Vec::new();
    for case in &fixture.cases {
        failures.extend(run(case, persona.clone()).await);
    }
    eprintln!("replay: {} logons", fixture.cases.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[derive(Deserialize)]
struct SigningFixture {
    cases: Vec<SigningCase>,
}

#[derive(Deserialize)]
struct SigningCase {
    case: String,
    dialect: u16,
    who: String,
    security_mode: u8,
    setup: String,
    setup_answer: String,
    steps: Vec<SigningStep>,
}

#[derive(Deserialize)]
struct SigningStep {
    command: String,
    signing: String,
    status: String,
    answer: String,
}

/// An SMB2 client that keeps the pre-authentication hash and signs by hand.
struct SigningClient {
    client: Client,
    preauth: [u8; 64],
    key: (Algo, [u8; 16]),
}

impl SigningClient {
    async fn send(&mut self, command: u16, body: &[u8], key: Option<[u8; 16]>) -> (Vec<u8>, Resp) {
        let mut m = self.client.message(command, body, false);
        self.client.sign = key.map(|k| (self.key.0, k));
        self.client.sign_message(&mut m);
        self.client.send_frame(&m).await;
        let r = self.client.recv().await.remove(0);
        (m, r)
    }

    async fn setup(&mut self, token: &[u8], security_mode: u8) -> Resp {
        let body = Client::session_setup_body(token, security_mode);
        let (request, response) = self.send(cmd::SESSION_SETUP, &body, None).await;
        sha512_chain(&mut self.preauth, &request);
        if response.status() == 0xC000_0016 {
            sha512_chain(&mut self.preauth, &response.raw);
        }
        self.client.session_id = response.session_id();
        response
    }

    /// How an answer is signed: `no`, `key`, `request's`, `zero` or `other`.
    fn described(&self, response: &Resp, request: &[u8]) -> &'static str {
        if !response.signed() {
            "no"
        } else if mac(self.key.0, &self.key.1, &response.raw) == response.signature() {
            "key"
        } else if request.get(48..64) == Some(&response.signature()[..]) {
            "request's"
        } else if response.signature() == [0; 16] {
            "zero"
        } else {
            "other"
        }
    }
}

/// The token of a SESSION_SETUP response.
fn token_of(r: &Resp) -> Vec<u8> {
    let b = r.body();
    let len = usize::from(u16::from_le_bytes([b[6], b[7]]));
    let off = usize::from(u16::from_le_bytes([b[4], b[5]])).saturating_sub(64);
    b.get(off..off + len).unwrap_or_default().to_vec()
}

/// The AUTHENTICATE of an anonymous logon; with `key_exchange` it sends `CHOSEN_KEY` encrypted
/// with the all-zero key exchange key.
fn anonymous_authenticate(challenge: &[u8], key_exchange: bool) -> Vec<u8> {
    let mut flags = u32::from_le_bytes(challenge[20..24].try_into().unwrap()) & !KEY_EXCH | 0x800;
    let sealed = if key_exchange {
        flags |= KEY_EXCH;
        rc4k(&[0; 16], &CHOSEN_KEY)
    } else {
        Vec::new()
    };
    let fields = [
        vec![0],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        utf16("PROBE"),
        sealed,
    ];
    let mut head = b"NTLMSSP\0".to_vec();
    head.extend_from_slice(&3u32.to_le_bytes());
    let (mut payload, mut pos) = (Vec::new(), 64u32);
    for f in &fields {
        let n = u16::try_from(f.len()).unwrap();
        head.extend_from_slice(&n.to_le_bytes());
        head.extend_from_slice(&n.to_le_bytes());
        head.extend_from_slice(&pos.to_le_bytes());
        payload.extend_from_slice(f);
        pos += u32::from(n);
    }
    head.extend_from_slice(&flags.to_le_bytes());
    head.extend_from_slice(&payload);
    head
}

async fn run_signing(case: &SigningCase, persona: Arc<SmbPersona>) -> Vec<String> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::default());
    let handler = captured::handler(env.clone(), None).unwrap_or_else(|e| panic!("{e}"));
    let (near, far) = tokio::io::duplex(1 << 20);
    let conn = ConnInfo {
        peer: ([192, 0, 2, 10], 50_000).into(),
        local: ([192, 0, 2, 1], 445).into(),
        transport: rsh_base::Transport::Tcp,
        decoy_id: "replay".into(),
        session_id: case.case.clone(),
        tls: None,
    };
    let server = tokio::spawn(serve_connection(far, conn, persona, handler, env));
    let mut c = SigningClient {
        client: Client::new(near),
        preauth: [0; 64],
        key: (Algo::Hmac, [0; 16]),
    };
    // NEGOTIATE with the pre-authentication context alone, so 3.x signs with AES-CMAC.
    let contexts: Vec<_> = Client::std_contexts()
        .into_iter()
        .filter(|c| c.0 == 1)
        .collect();
    let body = Client::negotiate_body(&[case.dialect], [b'g'; 16], &contexts);
    let (request, response) = c.send(cmd::NEGOTIATE, &body, None).await;
    assert_eq!(response.status(), 0, "{}: negotiate", case.case);
    sha512_chain(&mut c.preauth, &request);
    sha512_chain(&mut c.preauth, &response.raw);
    let mut failures = Vec::new();

    if case.who == "unknown" {
        c.client.session_id = 0x1122_3344_5566_7788;
    } else {
        let mut negotiate = b"NTLMSSP\0".to_vec();
        for word in [1u32, 0xE088_8215, 0, 0, 0, 0] {
            negotiate.extend_from_slice(&word.to_le_bytes());
        }
        let r = c.setup(&negotiate, case.security_mode).await;
        let challenge = token_of(&r);
        let (who, key_exch) = match case.who.strip_suffix("-kx") {
            Some(who) => (who, true),
            None => (case.who.as_str(), false),
        };
        let (token, session_key) = match who {
            "anonymous" => (
                anonymous_authenticate(&challenge, key_exch),
                if key_exch { CHOSEN_KEY } else { [0; 16] },
            ),
            who => {
                let (user, password) = if who == "user" {
                    ("jsmith", "Northwind2026!")
                } else {
                    ("nosuch", "whatever")
                };
                let (token, key) = authenticate(
                    &challenge,
                    &Params {
                        sent_domain: "NORTHWIND".into(),
                        key_domain: "NORTHWIND".into(),
                        password: password.into(),
                        user: user.into(),
                        key_exch,
                    },
                );
                (token, if who == "user" { key } else { [0; 16] })
            }
        };
        let r = c.setup(&token, case.security_mode).await;
        c.key = match case.dialect {
            0x0311 => (
                Algo::Cmac,
                kdf(&session_key, b"SMBSigningKey\0", &c.preauth),
            ),
            d if d >= 0x0300 => (
                Algo::Cmac,
                kdf(&session_key, b"SMB2AESCMAC\0", b"SmbSign\0"),
            ),
            _ => (Algo::Hmac, session_key),
        };
        let got = (format!("0x{:08X}", r.status()), c.described(&r, &[]));
        if (got.0.as_str(), got.1) != (case.setup.as_str(), case.setup_answer.as_str()) {
            failures.push(format!(
                "{} setup: smbd {} {}, engine {} {}",
                case.case, case.setup, case.setup_answer, got.0, got.1
            ));
        }
    }
    if case.who == "unknown" {
        c.key = (
            if case.dialect >= 0x0300 {
                Algo::Cmac
            } else {
                Algo::Hmac
            },
            [0; 16],
        );
    }

    for (i, step) in case.steps.iter().enumerate() {
        let (command, body) = match step.command.as_str() {
            "tree_connect" => (
                cmd::TREE_CONNECT,
                Client::tree_connect_body("\\\\fs01\\public"),
            ),
            "echo" => (cmd::ECHO, vec![4, 0, 0, 0]),
            "logoff" => (cmd::LOGOFF, vec![4, 0, 0, 0]),
            other => panic!("unknown command {other}"),
        };
        let key = match step.signing.as_str() {
            "unsigned" => None,
            "signed" => Some(c.key.1),
            _ => Some([b'w'; 16]),
        };
        let (request, r) = c.send(command, &body, key).await;
        let got = (format!("0x{:08X}", r.status()), c.described(&r, &request));
        if (got.0.as_str(), got.1) != (step.status.as_str(), step.answer.as_str()) {
            failures.push(format!(
                "{} step {i} ({} {}): smbd {} {}, engine {} {}",
                case.case, step.command, step.signing, step.status, step.answer, got.0, got.1
            ));
        }
    }
    server.abort();
    failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_engine_signs_and_refuses_as_smbd_did() {
    let path = captured::fixture_dir().join("behaviour/signing.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let fixture: SigningFixture =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("signing.json: {e}"));
    let persona = Arc::new(captured::smb_persona().unwrap_or_else(|e| panic!("{e}")));
    let mut failures = Vec::new();
    for case in &fixture.cases {
        failures.extend(run_signing(case, persona.clone()).await);
    }
    let steps: usize = fixture.cases.iter().map(|c| c.steps.len()).sum();
    eprintln!(
        "replay: {} sessions, {steps} signed or unsigned requests",
        fixture.cases.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
