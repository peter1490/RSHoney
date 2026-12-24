//! The SASL NTLM and GSS-SPNEGO binds recorded against the Samba 4.22.11 AD domain
//! controller of the lab reference `samba-ad-4.22.11`, replayed against the engine: each
//! variant of the recording (channel, mechanism, protection asked for, account state,
//! channel binding) is run with the same bytes of the client's own making, and the server's
//! answers are compared after blanking the NTLM challenge and clock.

#![allow(dead_code)]

#[path = "parity/engine.rs"]
mod engine;
#[path = "samba_ad/fixture.rs"]
mod fixture;
#[path = "parity/scenario.rs"]
mod scenario;
#[path = "parity/tlsclient.rs"]
mod tlsclient;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_proto_ntlm::NegotiateFlags;
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rsh_proto_ntlm::crypto::md5;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BASE: &str = "DC=northwind-trading,DC=example";

/// One probe: the messages received in turn and how each wait ended.
type Probe = Vec<(String, String)>;

/// What one variant of the recording did, read from its name.
struct Variant {
    tls: bool,
    spnego: bool,
    sign: bool,
    seal: bool,
    user: &'static str,
    password: &'static str,
    domain: &'static str,
    binding: Binding,
    /// The follow-up search: the root DSE, or an entry of the domain.
    follow_root: bool,
}

#[derive(PartialEq)]
enum Binding {
    None,
    Certificate,
    Zeros,
}

fn variant(name: &str) -> Variant {
    let (file, rest) = name.split_once('/').expect("name");
    let first = file == "ntlm";
    let tls = rest.starts_with("tls-");
    let spnego = rest.contains("spnego");
    let last = rest.rsplit('-').next().expect("suffix");
    let has = |w: &str| rest.split('-').any(|p| p == w);
    let (sign, seal) = if first {
        match last {
            "plain" | "badpw" => (false, false),
            "sign" => (true, false),
            "seal" => (true, true),
            other => panic!("{name}: {other}"),
        }
    } else if has("sign") {
        (true, false)
    } else if has("seal") {
        (true, true)
    } else {
        (false, false)
    };
    let mut v = Variant {
        tls,
        spnego,
        sign,
        seal,
        user: "mlopez",
        password: "Welcome123",
        domain: "NORTHWIND",
        binding: Binding::None,
        follow_root: first,
    };
    if has("badpw") {
        v.password = "nope";
    }
    for (word, user, password) in [
        ("disabled", "tbaker", "Spring2025!"),
        ("expired", "ewilson", "Autumn2024!"),
        ("mustchange", "newstarter", "Changeme123!"),
        ("hours", "night-ops", "NightShift-2026"),
        ("workstation", "kiosk", "Kiosk-2026!"),
        ("nouser", "nobody", "x"),
    ] {
        if has(word) {
            v.user = user;
            v.password = password;
        }
    }
    if has("anon") {
        v.user = "";
        v.password = "";
        v.domain = "";
    }
    if has("upn") {
        v.user = "mlopez@northwind-trading.example";
        v.domain = "";
    }
    if has("dnsdomain") {
        v.domain = "northwind-trading.example";
    }
    if has("wrongdomain") {
        v.domain = "OTHER";
    }
    if !first && tls && !has("nocbt") {
        v.binding = if has("zerocbt") {
            Binding::Zeros
        } else {
            Binding::Certificate
        };
    }
    v
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 128 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(value);
    out
}

fn message(id: u8, op: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(0x02, &[id]), op.to_vec()].concat())
}

fn bind(id: u8, mechanism: &str, credentials: &[u8]) -> Vec<u8> {
    let sasl = tlv(
        0xa3,
        &[tlv(0x04, mechanism.as_bytes()), tlv(0x04, credentials)].concat(),
    );
    let op = [tlv(0x02, &[3]), tlv(0x04, b""), sasl].concat();
    message(id, &tlv(0x60, &op))
}

fn search(base: &str, attribute: &str) -> Vec<u8> {
    let op = [
        tlv(0x04, base.as_bytes()),
        tlv(0x0a, &[0]),
        tlv(0x0a, &[0]),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x01, &[0]),
        tlv(0x87, b"objectClass"),
        tlv(0x30, &tlv(0x04, attribute.as_bytes())),
    ]
    .concat();
    message(3, &tlv(0x63, &op))
}

/// The GSS-API initial token offering NTLM, carrying `mech`.
fn neg_token_init(mech: &[u8]) -> Vec<u8> {
    let ntlm = tlv(0x06, &hex::decode("2b06010401823702020a").expect("oid"));
    let init = [tlv(0xa0, &tlv(0x30, &ntlm)), tlv(0xa2, &tlv(0x04, mech))].concat();
    let spnego = tlv(0x06, &hex::decode("2b0601050502").expect("oid"));
    tlv(0x60, &[spnego, tlv(0xa0, &tlv(0x30, &init))].concat())
}

fn neg_token_resp(mech: &[u8]) -> Vec<u8> {
    tlv(0xa1, &tlv(0x30, &tlv(0xa2, &tlv(0x04, mech))))
}

/// Adds the channel binding pair before the end of the CHALLENGE's target information,
/// which the lab's server writes last.
fn with_binding(challenge: &[u8], value: &[u8; 16]) -> Vec<u8> {
    let mut out = challenge.to_vec();
    let length = u16::from_le_bytes([out[40], out[41]]);
    let offset = u32::from_le_bytes(out[44..48].try_into().expect("offset")) as usize;
    let eol = offset + usize::from(length) - 4;
    assert_eq!(
        out[eol..],
        [0; 4],
        "the target information ends the message"
    );
    let pair = [&[10, 0, 16, 0][..], value].concat();
    out.splice(eol..eol, pair);
    let grown = (length + 20).to_le_bytes();
    out[40..42].copy_from_slice(&grown);
    out[42..44].copy_from_slice(&grown);
    out
}

/// The AUTHENTICATE of an anonymous bind: no user, no responses.
fn anonymous_authenticate(flags: u32) -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&3u32.to_le_bytes());
    let header = 72u32;
    for (length, offset) in [(1u16, header), (0, header), (0, header), (0, header)] {
        m.extend_from_slice(&length.to_le_bytes());
        m.extend_from_slice(&length.to_le_bytes());
        m.extend_from_slice(&offset.to_le_bytes());
    }
    for _ in 0..2 {
        m.extend_from_slice(&[0; 4]);
        m.extend_from_slice(&(header + 1).to_le_bytes());
    }
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&[0; 8]);
    m.push(0);
    m
}

/// The bytes of a message, when `buf` starts with a whole one.
fn whole(buf: &[u8]) -> Option<usize> {
    let &n = buf.get(1)?;
    let total = if n < 128 {
        2 + usize::from(n)
    } else {
        let k = usize::from(n & 0x7f);
        let len = buf.get(2..2 + k)?;
        2 + k + len.iter().fold(0usize, |a, &b| a << 8 | usize::from(b))
    };
    (buf.len() >= total).then_some(total)
}

struct Wire {
    io: scenario::BoxStream,
    buf: Vec<u8>,
}

impl Wire {
    /// Messages up to and including the one with `tag`, and how the wait ended.
    async fn until(&mut self, tag: u8) -> (Vec<u8>, &'static str) {
        let mut out = Vec::new();
        loop {
            while let Some(n) = whole(&self.buf) {
                let frame: Vec<u8> = self.buf.drain(..n).collect();
                // messageID is one octet here: the operation follows it.
                let head = if frame[1] < 128 {
                    2
                } else {
                    2 + usize::from(frame[1] & 0x7f)
                };
                let found = frame.get(head + 3) == Some(&tag);
                out.extend(frame);
                if found {
                    return (out, "ok");
                }
            }
            let mut chunk = [0; 4096];
            match tokio::time::timeout(Duration::from_secs(5), self.io.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return (out, "closed"),
                Ok(Ok(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Err(_) => return (out, "timeout"),
            }
        }
    }
}

fn flags_of(v: &Variant) -> NegotiateFlags {
    let mut flags = NegotiateFlags::NEGOTIATE_UNICODE
        | NegotiateFlags::REQUEST_TARGET
        | NegotiateFlags::NEGOTIATE_NTLM
        | NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NegotiateFlags::NEGOTIATE_KEY_EXCH
        | NegotiateFlags::NEGOTIATE_128
        | NegotiateFlags::NEGOTIATE_56;
    if v.sign {
        flags |= NegotiateFlags::NEGOTIATE_SIGN | NegotiateFlags::NEGOTIATE_ALWAYS_SIGN;
    }
    if v.seal {
        flags |= NegotiateFlags::NEGOTIATE_SEAL;
    }
    flags
}

async fn run(fx: &engine::Fixture, v: &Variant) -> Vec<(Vec<u8>, &'static str)> {
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let (tls, certificate) = engine::RustlsUpgrader::self_signed_with_certificate();
    let tls = Arc::new(tls);
    let handler = fixture::handler_with(
        fx,
        env.clone(),
        tls.clone(),
        &certificate,
        &fixture::fixture_dir(),
    );
    let (client, server) = tokio::io::duplex(1 << 20);
    let (fx2, ldaps, env2) = (fx.clone(), v.tls, env.clone());
    let task = tokio::spawn(async move {
        engine::serve(Box::new(server), ldaps, &fx2, handler, tls, env2).await;
    });
    let io: scenario::BoxStream = if v.tls {
        tlsclient::handshake(Box::new(client), "nwt-dc01.northwind-trading.example")
            .await
            .expect("tls")
    } else {
        Box::new(client)
    };
    let mut wire = Wire {
        io,
        buf: Vec::new(),
    };
    let mechanism = if v.spnego { "GSS-SPNEGO" } else { "NTLM" };
    let mut ntlm = NtlmClient::new(
        v.user,
        v.domain,
        v.password,
        ClientMode::NtlmV2,
        flags_of(v),
    );
    let negotiate = ntlm.negotiate();
    let first = if v.spnego {
        neg_token_init(&negotiate)
    } else {
        negotiate
    };
    let mut seen = Vec::new();
    wire.io
        .write_all(&bind(1, mechanism, &first))
        .await
        .expect("write");
    let answer = wire.until(0x61).await;
    let at = answer
        .0
        .windows(12)
        .position(|w| w == b"NTLMSSP\0\x02\0\0\0");
    seen.push(answer.clone());
    let Some(at) = at else {
        task.abort();
        return seen;
    };
    // The challenge ends where its own fields say.
    let mut challenge = answer.0[at..].to_vec();
    let info = u16::from_le_bytes([challenge[40], challenge[41]]);
    let info_at = u32::from_le_bytes(challenge[44..48].try_into().expect("offset")) as usize;
    challenge.truncate(info_at + usize::from(info));
    let authenticate = if v.user.is_empty() {
        let flags = u32::from_le_bytes(challenge[20..24].try_into().expect("flags"));
        anonymous_authenticate(flags)
    } else {
        let challenge = match v.binding {
            Binding::None => challenge,
            Binding::Zeros => with_binding(&challenge, &[0; 16]),
            Binding::Certificate => {
                let application = [
                    b"tls-server-end-point:".as_slice(),
                    &Sha256::digest(&certificate),
                ]
                .concat();
                let data = [
                    &[0; 16][..],
                    &(application.len() as u32).to_le_bytes(),
                    &application,
                ]
                .concat();
                with_binding(&challenge, &md5(&[&data]))
            }
        };
        ntlm.authenticate(&challenge).expect("authenticate")
    };
    let second = if v.spnego {
        neg_token_resp(&authenticate)
    } else {
        authenticate
    };
    wire.io
        .write_all(&bind(2, mechanism, &second))
        .await
        .expect("write");
    seen.push(wire.until(0x61).await);
    let follow = if v.follow_root {
        search("", "namingContexts")
    } else {
        search(BASE, "name")
    };
    // A connection already closed by the server takes nothing.
    let _ = wire.io.write_all(&follow).await;
    seen.push(wire.until(0x65).await);
    task.abort();
    seen
}

/// Blanks the server challenge and the timestamp of a CHALLENGE message.
fn blank(b: &mut [u8]) {
    let Some(at) = b.windows(12).position(|w| w == b"NTLMSSP\0\x02\0\0\0") else {
        return;
    };
    b[at + 24..at + 32].fill(0);
    if let Some(t) = b[at..].windows(4).position(|w| w == [7, 0, 8, 0]) {
        b[at + t + 4..at + t + 12].fill(0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_answers_ntlm_binds_as_the_samba_domain_controller_did() {
    let fx = fixture::load();
    let text = std::fs::read_to_string(fixture::fixture_dir().join("ntlm.json")).expect("fixture");
    let probes: BTreeMap<String, Probe> = serde_json::from_str(&text).expect("probes");
    let mut failures = Vec::new();
    for (name, reference) in &probes {
        let got = run(&fx, &variant(name)).await;
        for (i, (want, ended)) in reference.iter().enumerate() {
            let mut want = hex::decode(want).expect("hex");
            blank(&mut want);
            let (mut have, how) = got.get(i).cloned().unwrap_or_default();
            blank(&mut have);
            // The recording kept the first 300 bytes of the follow-up's first read.
            let same = if i == 2 {
                have.starts_with(&want) && (want.is_empty() == have.is_empty())
            } else {
                want == have
            };
            // A reset and an orderly close are the same to this test: the engine cannot
            // ask its stream for a reset.
            let ended = match ended.as_str() {
                "ConnectionResetError" => "closed",
                other => other,
            };
            if !same || (i < 2 && ended != how) || (i == 2 && want.is_empty() && ended != how) {
                failures.push(format!(
                    "{name} step {i}: reference {} {ended}\n    engine {} {how}",
                    String::from_utf8_lossy(&want).escape_default(),
                    String::from_utf8_lossy(&have).escape_default()
                ));
                break;
            }
        }
    }
    assert!(probes.len() >= 58, "{}", probes.len());
    assert!(
        failures.is_empty(),
        "{} of {} differ\n{}",
        failures.len(),
        probes.len(),
        failures.join("\n")
    );
}
