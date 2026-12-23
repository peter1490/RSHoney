//! Every form in which a client can send a secret, in every state, with every end of the
//! connection, in one packet or piece by piece: the secret is in exactly one credential event
//! and in no other field of any event, in clear, in base64 or in hexadecimal.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_smtp::{SmtpEvent, SmtpEventKind, SmtpPersona, ViolationAction};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASSWORD: &str = "Zq9vK-secret-7w";
/// A needle is looked for in pieces of this length, so that a part of a secret counts.
const WINDOW: usize = 8;

struct Form {
    name: &'static str,
    lines: Vec<String>,
    /// What stands for the secret: the password and each encoding of it that is sent.
    needles: Vec<String>,
}

fn plain(password: &str) -> String {
    b64(format!("\0bob\0{password}").as_bytes())
}

fn forms() -> Vec<Form> {
    let pass = b64(PASSWORD.as_bytes());
    let user = b64(b"bob");
    let plain = plain(PASSWORD);
    let xoauth = b64(format!("user=bob\x01auth=Bearer {PASSWORD}\x01\x01").as_bytes());
    let bearer = b64(format!("n,a=bob,\x01auth=Bearer {PASSWORD}\x01\x01").as_bytes());
    let authzid = b64(format!("bob\0bob\0{PASSWORD}").as_bytes());
    let negotiate = b64(b"NEGOTIATE");
    let ntlm = b64(format!("AUTHENTICATE:bob:{PASSWORD}").as_bytes());
    let form = |name, lines: &[String], extra: &[&str]| {
        let mut needles = vec![PASSWORD.to_owned(), pass.clone(), hex::encode(PASSWORD)];
        needles.extend(extra.iter().map(|s| (*s).to_owned()));
        Form {
            name,
            lines: lines.to_vec(),
            needles,
        }
    };
    let s = |t: &str| t.to_owned();
    vec![
        form("plain", &[format!("AUTH PLAIN {plain}")], &[&plain]),
        form("plain step", &[s("AUTH PLAIN"), plain.clone()], &[&plain]),
        form(
            "plain authzid",
            &[format!("AUTH PLAIN {authzid}")],
            &[&authzid],
        ),
        form("lower case", &[format!("auth plain {plain}")], &[&plain]),
        form(
            "login step",
            &[s("AUTH LOGIN"), user.clone(), pass.clone()],
            &[],
        ),
        form(
            "login user",
            &[format!("AUTH LOGIN {user}"), pass.clone()],
            &[],
        ),
        form("login line", &[format!("AUTH LOGIN {user} {pass}")], &[]),
        form("xoauth2", &[format!("AUTH XOAUTH2 {xoauth}")], &[&xoauth]),
        form(
            "xoauth2 step",
            &[s("AUTH XOAUTH2"), xoauth.clone()],
            &[&xoauth],
        ),
        form(
            "bearer",
            &[format!("AUTH OAUTHBEARER {bearer}")],
            &[&bearer],
        ),
        form(
            "unknown mechanism",
            &[format!("AUTH X-PLAIN {plain}")],
            &[&plain],
        ),
        form("no mechanism", &[format!("AUTH {plain}")], &[&plain]),
        form("not base64", &[format!("AUTH PLAIN !{PASSWORD}")], &[]),
        form(
            "password not base64",
            &[s("AUTH LOGIN"), user.clone(), format!("!{PASSWORD}")],
            &[],
        ),
        form(
            "ntlm",
            &[format!("AUTH NTLM {negotiate}"), ntlm.clone()],
            &[&ntlm],
        ),
        form(
            "ntlm step",
            &[s("AUTH NTLM"), negotiate.clone(), ntlm.clone()],
            &[&ntlm],
        ),
    ]
}

#[derive(Clone, Copy, Debug)]
enum State {
    Accepted,
    NoEhlo,
    NoTls,
    Captured,
    CapturedNoEhlo,
    Authenticated,
    InTransaction,
    Exchange,
    ExchangeNoEhlo,
    BehindTolerated,
    BehindDiscarded,
    BehindRefused,
    BehindClosed,
    ExchangeBehindClosed,
    BehindStartTls,
    EarlyTalker,
    ErrorLimit,
    AfterQuit,
    DataRefused,
}

const STATES: [State; 19] = [
    State::Accepted,
    State::NoEhlo,
    State::NoTls,
    State::Captured,
    State::CapturedNoEhlo,
    State::Authenticated,
    State::InTransaction,
    State::Exchange,
    State::ExchangeNoEhlo,
    State::BehindTolerated,
    State::BehindDiscarded,
    State::BehindRefused,
    State::BehindClosed,
    State::ExchangeBehindClosed,
    State::BehindStartTls,
    State::EarlyTalker,
    State::ErrorLimit,
    State::AfterQuit,
    State::DataRefused,
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Close,
    Unterminated,
    Quit,
    Idle,
    SessionLimit,
    Shutdown,
    Vanish,
}

const ENDS: [End; 7] = [
    End::Close,
    End::Unterminated,
    End::Quit,
    End::Idle,
    End::SessionLimit,
    End::Shutdown,
    End::Vanish,
];

#[derive(Clone, Copy, Debug)]
enum Packets {
    One,
    Lines,
    Pieces,
}

fn captured() -> SmtpPersona {
    let p: SmtpPersona = serde_yaml_ng::from_str(include_str!(
        "fixtures/captured-postfix-3.10.13/persona.yaml"
    ))
    .expect("captured persona");
    p.validate().expect("valid");
    p
}

struct Setup {
    persona: SmtpPersona,
    tls: bool,
    /// Sent one by one, each answered before the next.
    before: Vec<String>,
    /// Sent with the secret, ahead of it.
    lead: Vec<String>,
}

fn setup(state: State) -> Setup {
    let mut persona = match state {
        State::Captured | State::CapturedNoEhlo => captured(),
        State::Exchange | State::ExchangeNoEhlo | State::ExchangeBehindClosed => exchange(),
        _ => postfix(),
    };
    persona.errors.soft_delay_ms = 0;
    let ehlo = || vec!["EHLO x.example".to_owned()];
    let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let mut tls = true;
    let (mut before, mut lead) = (ehlo(), Vec::new());
    let refusal = |p: &SmtpPersona, close: bool| {
        let mut reply = p.errors.reply.clone();
        reply.close = close;
        ViolationAction::Reject { reply }
    };
    match state {
        State::Accepted | State::Exchange => {}
        State::NoEhlo | State::ExchangeNoEhlo | State::CapturedNoEhlo => before.clear(),
        State::NoTls => tls = false,
        State::Captured => tls = false,
        State::Authenticated => {
            before.push(format!("AUTH PLAIN {}", b64(b"\0alice\0s3cret")));
        }
        State::InTransaction => before.push("MAIL FROM:<a@ext.test>".to_owned()),
        State::BehindTolerated => (before, lead) = (Vec::new(), ehlo()),
        State::BehindDiscarded => {
            persona.pipelining.violation = ViolationAction::DiscardInput;
            (before, lead) = (Vec::new(), ehlo());
        }
        State::BehindRefused => {
            persona.pipelining.violation = refusal(&persona, false);
            (before, lead) = (Vec::new(), ehlo());
        }
        State::BehindClosed | State::ExchangeBehindClosed => {
            persona.pipelining.violation = refusal(&persona, true);
            (before, lead) = (Vec::new(), ehlo());
        }
        State::BehindStartTls => {
            tls = false;
            lead = lines(&["STARTTLS"]);
        }
        State::EarlyTalker => {
            persona.greeting.early_talker_window_ms = 100;
            persona.greeting.early_talker = refusal(&persona, true);
            before.clear();
        }
        State::ErrorLimit => {
            persona.errors.limit = Some(1);
            before.push("BOGUS".to_owned());
        }
        State::AfterQuit => lead = lines(&["QUIT"]),
        State::DataRefused => {
            lead = lines(&["DATA", "Auth me please", "Auth tokens are great"]);
        }
    }
    Setup {
        persona,
        tls,
        before,
        lead,
    }
}

struct Outcome {
    events: Vec<SmtpEvent>,
    bytes_in: u64,
    /// The bytes the client had sent once the last byte of the secret was in.
    complete_at: u64,
}

async fn run(form: &Form, state: State, end: End, packets: Packets) -> Outcome {
    let Setup {
        mut persona,
        tls,
        before,
        lead,
    } = setup(state);
    if end == End::SessionLimit {
        persona.limits.max_session_secs = 100;
    }
    let early = matches!(state, State::EarlyTalker);
    let mut o = Options::new(persona);
    if tls {
        o.conn.tls = Some(tls_summary());
    }
    let mut h = start_with(o);
    let mut sent = 0u64;
    if !early {
        h.client.read_reply().await;
    }
    for line in &before {
        h.client.send(&format!("{line}\r\n")).await;
        sent += line.len() as u64 + 2;
        h.client.read_reply().await;
    }
    let mut wire: Vec<String> = lead.iter().chain(&form.lines).cloned().collect();
    if end == End::Quit {
        wire.push("QUIT".to_owned());
    }
    let secret_end: usize = lead
        .iter()
        .chain(&form.lines)
        .map(|l| l.len() + 2)
        .sum::<usize>()
        - 2;
    let complete_at = sent + secret_end as u64;
    let mut payload: String = wire.iter().map(|l| format!("{l}\r\n")).collect();
    if end == End::Unterminated {
        payload.truncate(payload.len() - 2);
    }
    let parts: Vec<&[u8]> = match packets {
        Packets::One => vec![payload.as_bytes()],
        Packets::Lines => payload
            .as_bytes()
            .split_inclusive(|&b| b == b'\n')
            .collect(),
        Packets::Pieces => payload.as_bytes().chunks(5).collect(),
    };
    for part in parts {
        // The server may have closed already.
        if h.client.io.write_all(part).await.is_err() {
            break;
        }
        if !matches!(packets, Packets::One) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    let Harness {
        mut client,
        task,
        log,
        shutdown,
        ..
    } = h;
    match end {
        End::Close | End::Unterminated | End::Quit => {
            let _ = client.io.shutdown().await;
        }
        End::Shutdown => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            shutdown.cancel();
        }
        End::Idle | End::SessionLimit | End::Vanish => {}
    }
    // A vanished client is one whose every further write fails.
    let client = (end != End::Vanish).then_some(client);
    let drain = async move {
        if let Some(mut c) = client {
            let mut sink = [0u8; 4096];
            while matches!(c.io.read(&mut sink).await, Ok(n) if n > 0) {}
        }
    };
    let (summary, ()) = tokio::join!(task, drain);
    let summary = summary.expect("no panic").expect("persona valid");
    Outcome {
        events: log.events(),
        bytes_in: summary.bytes_in,
        complete_at,
    }
}

/// Every string and byte array in `v`, lower-cased.
fn texts(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.to_lowercase()),
        Value::Array(a) => {
            let bytes: Option<Vec<u8>> = a
                .iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            match bytes {
                Some(b) if !b.is_empty() => {
                    out.push(String::from_utf8_lossy(&b).to_lowercase());
                    out.push(hex::encode(b));
                }
                _ => a.iter().for_each(|x| texts(x, out)),
            }
        }
        Value::Object(m) => m.values().for_each(|x| texts(x, out)),
        _ => {}
    }
}

fn shows(hay: &str, needles: &[String]) -> bool {
    needles.iter().any(|n| {
        let n = n.to_lowercase().into_bytes();
        n.windows(WINDOW.min(n.len()))
            .any(|w| hay.as_bytes().windows(w.len()).any(|h| h == w))
    })
}

/// The credential holds the whole secret, or a whole encoding of it.
fn has_secret(secret: &CapturedSecret, needles: &[String]) -> bool {
    let bytes: &[u8] = match secret {
        CapturedSecret::Plaintext { password } => password.as_bytes(),
        CapturedSecret::PlaintextBytes { password } => password,
        CapturedSecret::ChallengeResponse { response, .. } => response,
        _ => return false,
    };
    needles
        .iter()
        .any(|n| bytes.windows(n.len()).any(|w| w == n.as_bytes()))
}

fn check(form: &Form, got: &Outcome) -> Result<(), String> {
    let mut held = 0usize;
    for e in &got.events {
        if let SmtpEventKind::Credential { credential, .. } = &e.kind {
            held += usize::from(has_secret(&credential.secret, &form.needles));
            continue;
        }
        let mut all = Vec::new();
        texts(&serde_json::to_value(e).expect("serialises"), &mut all);
        if all.iter().any(|t| shows(t, &form.needles)) {
            return Err(format!("leaked by {:?}", e.kind));
        }
    }
    let received = got.bytes_in >= got.complete_at;
    if held == 1 || (!received && held == 0) {
        return Ok(());
    }
    let events: Vec<_> = got.events.iter().map(|e| &e.kind).collect();
    Err(format!(
        "{held} credentials with the secret (received: {received}): {events:?}"
    ))
}

fn table(packets: Packets) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let forms = forms();
    let mut failures = Vec::new();
    let mut rows = 0usize;
    for form in &forms {
        for state in STATES {
            // A pass-through handshake would read the rest of a line cut by STARTTLS, which
            // a real one cannot.
            if matches!((state, packets), (State::BehindStartTls, Packets::Pieces)) {
                continue;
            }
            for end in ENDS {
                let got = runtime.block_on(run(form, state, end, packets));
                rows += 1;
                if let Err(why) = check(form, &got) {
                    failures.push(format!(
                        "{} / {state:?} / {end:?} / {packets:?}: {why}",
                        form.name
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {rows} rows fail; the first ones:\n{}",
        failures.len(),
        failures
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn a_secret_sent_in_one_packet_is_in_one_credential_and_nowhere_else() {
    table(Packets::One);
}

#[test]
fn a_secret_sent_line_by_line_is_in_one_credential_and_nowhere_else() {
    table(Packets::Lines);
}

#[test]
fn a_secret_sent_in_small_pieces_is_in_one_credential_and_nowhere_else() {
    table(Packets::Pieces);
}
