//! The acceptor against what Samba 4.22.11 `smbd` did with the same tokens
//! (`fixtures/captured-samba-4.22.11/acceptor.json`, recorded with `acceptor_probe.py`).
//!
//! An AUTHENTICATE depends on the server challenge, so it is computed again from the recorded
//! parameters against this engine's CHALLENGE; every other token is sent as recorded. Answers
//! are compared byte for byte except the server challenge and the timestamp.

mod common;

use std::sync::Arc;

use common::FixedEnv;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo, Mechanism,
    TokenExchangeFactory, TokenStep,
};
use rsh_proto_ntlm::crypto::{hmac_md5, nt_hash, ntowf_v2, rc4k};
use rsh_proto_ntlm::wire::unhex;
use rsh_proto_ntlm::{NtlmFactory, NtlmPersona};
use serde::Deserialize;

const PASSWORD: &str = "Northwind2026!";
const KEY_EXCH: u32 = 0x4000_0000;
/// The exported session key the probe chose when keys were exchanged.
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

/// The lab account; the reference knows no other.
struct Lab;

impl AuthPolicy for Lab {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let known = credential.username.as_deref() == Some("jsmith");
        Box::pin(async move {
            if known {
                AuthDecision::Accept {
                    principal: "jsmith".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, user: &str, _d: Option<&str>) -> Option<String> {
        (user == "jsmith").then(|| PASSWORD.to_owned())
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The AUTHENTICATE the probe would send for `challenge` (64-byte header), and the session
/// key it establishes.
fn authenticate(challenge: &[u8], p: &Params) -> (Vec<u8>, [u8; 16]) {
    let le16 = |at: usize| usize::from(u16::from_le_bytes([challenge[at], challenge[at + 1]]));
    let le32 = |at: usize| u32::from_le_bytes(challenge[at..at + 4].try_into().unwrap());
    let mut flags = le32(20);
    let server = &challenge[24..32];
    let info = &challenge[le32(44) as usize..][..le16(40)];
    let (mut time, mut at) = ([0u8; 8], 0);
    while at + 4 <= info.len() {
        let (id, len) = (
            u16::from_le_bytes([info[at], info[at + 1]]),
            usize::from(u16::from_le_bytes([info[at + 2], info[at + 3]])),
        );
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

/// The NTLMSSP message inside a token.
fn inner(token: &[u8]) -> Option<&[u8]> {
    let at = token.windows(8).position(|w| w == b"NTLMSSP\0")?;
    Some(&token[at..])
}

/// A CHALLENGE (bare or wrapped) with its server challenge and timestamp zeroed.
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

#[test]
fn the_acceptor_does_what_smbd_did() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-samba-4.22.11"
    );
    let fixture: Fixture =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/acceptor.json")).unwrap())
            .unwrap();
    let persona: NtlmPersona =
        serde_yaml_ng::from_str(&std::fs::read_to_string(format!("{dir}/ntlm.yaml")).unwrap())
            .unwrap();
    let env = Arc::new(FixedEnv::new(&[0x3C, 0x91, 0x07, 0xD2], 1_798_074_000));
    let factory = NtlmFactory::new(Arc::new(persona), Arc::new(Lab), env).unwrap();
    let mut failures = Vec::new();
    let mut checked = 0;
    for case in &fixture.cases {
        let raw = case.steps[0]
            .sent
            .as_deref()
            .is_some_and(|s| s.starts_with("4e544c4d535350"));
        let mechanism = if raw {
            Mechanism::Ntlm
        } else {
            Mechanism::Spnego
        };
        let mut exchange = factory.start(mechanism, "smb", &ConnInfo::for_test());
        let mut challenge = Vec::new();
        let mut established = None;
        for (i, step) in case.steps.iter().enumerate() {
            let at = format!("{} step {i} ({})", case.case, step.note);
            let Some(sent) = &step.sent else {
                // A signed request the reference accepted or refused: the session key.
                if step.status == "0x00000000" && established.is_none() {
                    failures.push(format!("{at}: no session key"));
                }
                continue;
            };
            let mut token = unhex(sent).unwrap();
            let mut expected_key = None;
            if let Some(p) = &step.params {
                let (message, key) = authenticate(&challenge, p);
                expected_key = Some(key);
                token = if raw {
                    message
                } else {
                    neg_token_resp(&message)
                };
            }
            checked += 1;
            let answer = unhex(&step.answer).unwrap();
            match (exchange.step(&token), step.status.as_str()) {
                (TokenStep::Continue(out), "0xC0000016") => {
                    if let Some(c) = inner(&out) {
                        challenge = c.to_vec();
                    }
                    if masked(&out) != masked(&answer) {
                        failures.push(format!(
                            "{at}:\n    smbd   {}\n    engine {}",
                            hex(&masked(&answer)),
                            hex(&masked(&out))
                        ));
                    }
                }
                (
                    TokenStep::Complete {
                        output,
                        decision,
                        session_key,
                        ..
                    },
                    "0x00000000",
                ) => {
                    // An unknown account is let in as a guest by smbd's file server, not by
                    // its NTLM.
                    let known = step.params.as_ref().is_some_and(|p| p.user == "jsmith");
                    if matches!(decision, AuthDecision::Accept { .. }) != known {
                        failures.push(format!("{at}: decision {decision:?}"));
                    }
                    if known {
                        if output.clone().unwrap_or_default() != answer {
                            failures.push(format!("{at}: final token {output:?}"));
                        }
                        established = session_key.clone();
                        if session_key.as_deref() != expected_key.as_ref().map(|k| &k[..]) {
                            failures.push(format!("{at}: session key"));
                        }
                    }
                }
                (
                    TokenStep::Complete {
                        output,
                        decision: AuthDecision::Reject,
                        ..
                    },
                    "0xC000006D",
                ) => {
                    if output.is_some_and(|o| !o.is_empty()) || !answer.is_empty() {
                        failures.push(format!("{at}: a token with a refusal"));
                    }
                }
                (TokenStep::Failed { output, .. }, "0xC000006D" | "0xC000000D") => {
                    if output.is_some_and(|o| !o.is_empty()) || !answer.is_empty() {
                        failures.push(format!("{at}: a token with a failure"));
                    }
                }
                (got, expected) => failures.push(format!("{at}: {expected} expected, {got:?}")),
            }
        }
    }
    eprintln!("replay: {} cases, {checked} tokens", fixture.cases.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
