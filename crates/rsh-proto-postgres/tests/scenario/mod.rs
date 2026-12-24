//! Scripted client conversations ("scenarios") for comparing a PostgreSQL reference with the
//! engine, message by message.
//!
//! The raw-byte corpus of the Golden Lab (`lab/corpus/postgres`) cannot reuse a value from an
//! earlier answer, so it stops at the first SCRAM challenge. A scenario can: it runs a complete
//! SCRAM-SHA-256 exchange (correct or wrong proof), simple and extended queries, and records
//! every backend message the server sends, with timings. The same scenarios run against the
//! live reference (`examples/lab_probe/`), against a candidate on a port, and in-process
//! against the engine (`tests/captured_postgres_18_7.rs`); transcripts are compared after
//! [`normalize`], which masks only what the reference itself varies between connections
//! (server nonce, salt, signature, process id and cancel key).
//!
//! Shared by the regression test and the lab probe example (`#[path]` include).
#![allow(dead_code)]

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Scenario file format identifier.
pub const FORMAT: &str = "rsh-pg-scenarios/1";

/// A file of scenarios.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFile {
    pub format: String,
    pub scenarios: Vec<Scenario>,
}

/// One connection, scripted.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Extra masks for values the reference varies between repetitions.
    #[serde(default)]
    pub masks: Vec<Mask>,
    #[serde(with = "serde_yaml_ng::with::singleton_map_recursive")]
    pub steps: Vec<Step>,
}

/// Replaces the first capture group of `regex` with `[masked]` in the escaped body of messages
/// of type `tag`. `observed` is what the reference sent there in the first capture (escaped);
/// `lab_probe derive` puts it back so that the engine replays one real value.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mask {
    pub tag: String,
    pub regex: String,
    #[serde(default)]
    pub observed: Option<String>,
}

/// A client action.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Raw bytes.
    SendHex(String),
    /// `StartupMessage` (version `[major, minor]`, default 3.0).
    Startup(StartupSpec),
    /// `SSLRequest`.
    SslRequest,
    /// `GSSENCRequest`.
    GssencRequest,
    /// `PasswordMessage` with a clear-text password.
    Password(String),
    /// SCRAM exchange after `AuthenticationSASL`: initial response, then the final message
    /// computed from the server-first message (if one arrives). Both answers are recorded.
    Scram(ScramSpec),
    /// `Query`.
    Query(String),
    /// `Parse`.
    Parse {
        #[serde(default)]
        name: String,
        query: String,
        #[serde(default)]
        types: Vec<u32>,
    },
    /// `Bind` with text parameters (`null` is NULL).
    Bind {
        #[serde(default)]
        portal: String,
        #[serde(default)]
        statement: String,
        #[serde(default)]
        formats: Vec<i16>,
        #[serde(default)]
        params: Vec<Option<String>>,
        #[serde(default)]
        result_formats: Vec<i16>,
    },
    /// `Describe` (`S` or `P`).
    Describe {
        kind: String,
        #[serde(default)]
        name: String,
    },
    /// `Execute`.
    Execute {
        #[serde(default)]
        portal: String,
        #[serde(default)]
        max_rows: i32,
    },
    /// `Close` (`S` or `P`).
    Close {
        kind: String,
        #[serde(default)]
        name: String,
    },
    /// `Sync`.
    Sync,
    /// `Flush`.
    Flush,
    /// `Terminate`.
    Terminate,
    /// Startup with `user`, `database`, `application_name` and `client_encoding`, then the
    /// SCRAM exchange, reading up to `ReadyForQuery` (three replies).
    Login(LoginSpec),
    /// Read and record the answer.
    Recv(RecvSpec),
    /// Wait.
    SleepMs(u64),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupSpec {
    #[serde(default = "v30")]
    pub version: (u16, u16),
    pub params: Vec<(String, String)>,
}

fn v30() -> (u16, u16) {
    (3, 0)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSpec {
    pub user: String,
    pub database: String,
    pub password: String,
    #[serde(default = "login_app")]
    pub application_name: String,
    #[serde(default = "login_nonce")]
    pub nonce: String,
    #[serde(default = "v30")]
    pub version: (u16, u16),
}

fn login_app() -> String {
    "psql".into()
}

fn login_nonce() -> String {
    "rshlabprobeclientnonce01".into()
}

impl LoginSpec {
    fn startup(&self) -> StartupSpec {
        StartupSpec {
            version: self.version,
            params: vec![
                ("user".into(), self.user.clone()),
                ("database".into(), self.database.clone()),
                ("application_name".into(), self.application_name.clone()),
                ("client_encoding".into(), "UTF8".into()),
            ],
        }
    }

    fn scram(&self) -> ScramSpec {
        ScramSpec {
            password: self.password.clone(),
            nonce: self.nonce.clone(),
            mechanism: scram_mech(),
            gs2: gs2_none(),
            wrong_proof: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScramSpec {
    pub password: String,
    /// Client nonce (printable, no comma).
    pub nonce: String,
    #[serde(default = "scram_mech")]
    pub mechanism: String,
    /// GS2 header.
    #[serde(default = "gs2_none")]
    pub gs2: String,
    /// Send a proof that cannot verify (one bit flipped).
    #[serde(default)]
    pub wrong_proof: bool,
}

fn scram_mech() -> String {
    "SCRAM-SHA-256".into()
}

fn gs2_none() -> String {
    "n,,".into()
}

/// When a read stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Until {
    /// After `ReadyForQuery`.
    Ready,
    /// After an `R` (authentication) or `E` message.
    Auth,
    /// When the server closes.
    Close,
    /// After `idle_ms` without bytes (once the first byte arrived).
    Idle,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecvSpec {
    pub until: Until,
    #[serde(default = "idle_default")]
    pub idle_ms: u64,
    #[serde(default = "timeout_default")]
    pub timeout_ms: u64,
    /// Do not frame: single-byte answers and pre-version-3 messages.
    #[serde(default)]
    pub raw: bool,
}

fn idle_default() -> u64 {
    500
}

fn timeout_default() -> u64 {
    10_000
}

impl RecvSpec {
    fn auth() -> Self {
        Self {
            until: Until::Auth,
            idle_ms: idle_default(),
            timeout_ms: timeout_default(),
            raw: false,
        }
    }
}

/// One backend message: type byte and body, escaped (printable ASCII as is, `\\`, `\xNN`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub tag: String,
    pub body: String,
}

/// How a read ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// The stop condition held.
    Done,
    /// The server closed the connection.
    Closed,
    /// No byte (or no more byte) before the timeout.
    Timeout,
    /// The read failed (reset).
    Error,
}

/// What one read received.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    /// Index of the step that read it.
    pub step: usize,
    pub messages: Vec<Message>,
    /// Bytes that do not form a version-3 message, escaped.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rest: String,
    pub end: End,
    /// Milliseconds from the last write to the first byte (not compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<f64>,
    /// Milliseconds from the last write to the end of the read (not compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<f64>,
}

/// Everything one scenario run received.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Transcript {
    pub scenario: String,
    pub replies: Vec<Reply>,
    /// A client-side failure (write error after the server closed…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// Escapes bytes losslessly: printable ASCII except `\` as is, `\\`, everything else `\xNN`.
pub fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(c as char),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

/// Inverse of [`escape`].
pub fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'\\') {
            out.push(b'\\');
            i += 2;
        } else if b[i] == b'\\' && b.get(i + 1) == Some(&b'x') && i + 4 <= b.len() {
            out.push(u8::from_str_radix(&s[i + 2..i + 4], 16).unwrap_or(0));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&u32::try_from(body.len() + 4).unwrap_or(0).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn startup_packet(spec: &StartupSpec) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&spec.version.0.to_be_bytes());
    body.extend_from_slice(&spec.version.1.to_be_bytes());
    for (k, v) in &spec.params {
        body.extend(cstr(k));
        body.extend(cstr(v));
    }
    body.push(0);
    let mut out = u32::try_from(body.len() + 4)
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    out.extend(body);
    out
}

fn kind_byte(k: &str) -> u8 {
    k.as_bytes().first().copied().unwrap_or(b'S')
}

fn encode(step: &Step) -> Option<Vec<u8>> {
    Some(match step {
        Step::SendHex(h) => hex::decode(h.replace([' ', '\n'], "")).unwrap_or_default(),
        Step::Startup(s) => startup_packet(s),
        Step::SslRequest => vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f],
        Step::GssencRequest => vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30],
        Step::Password(p) => frame(b'p', &cstr(p)),
        Step::Query(q) => frame(b'Q', &cstr(q)),
        Step::Parse { name, query, types } => {
            let mut b = cstr(name);
            b.extend(cstr(query));
            b.extend_from_slice(&u16::try_from(types.len()).unwrap_or(0).to_be_bytes());
            for t in types {
                b.extend_from_slice(&t.to_be_bytes());
            }
            frame(b'P', &b)
        }
        Step::Bind {
            portal,
            statement,
            formats,
            params,
            result_formats,
        } => {
            let mut b = cstr(portal);
            b.extend(cstr(statement));
            b.extend_from_slice(&u16::try_from(formats.len()).unwrap_or(0).to_be_bytes());
            for f in formats {
                b.extend_from_slice(&f.to_be_bytes());
            }
            b.extend_from_slice(&u16::try_from(params.len()).unwrap_or(0).to_be_bytes());
            for p in params {
                match p {
                    None => b.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some(v) => {
                        b.extend_from_slice(&u32::try_from(v.len()).unwrap_or(0).to_be_bytes());
                        b.extend_from_slice(v.as_bytes());
                    }
                }
            }
            b.extend_from_slice(
                &u16::try_from(result_formats.len())
                    .unwrap_or(0)
                    .to_be_bytes(),
            );
            for f in result_formats {
                b.extend_from_slice(&f.to_be_bytes());
            }
            frame(b'B', &b)
        }
        Step::Describe { kind, name } => {
            let mut b = vec![kind_byte(kind)];
            b.extend(cstr(name));
            frame(b'D', &b)
        }
        Step::Execute { portal, max_rows } => {
            let mut b = cstr(portal);
            b.extend_from_slice(&max_rows.to_be_bytes());
            frame(b'E', &b)
        }
        Step::Close { kind, name } => {
            let mut b = vec![kind_byte(kind)];
            b.extend(cstr(name));
            frame(b'C', &b)
        }
        Step::Sync => frame(b'S', &[]),
        Step::Flush => frame(b'H', &[]),
        Step::Terminate => frame(b'X', &[]),
        Step::Scram(_) | Step::Login(_) | Step::Recv(_) | Step::SleepMs(_) => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// SCRAM client (RFC 5802 / RFC 7677)
// ---------------------------------------------------------------------------------------------

fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
    match Hmac::<Sha256>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

fn pbkdf2(pw: &[u8], salt: &[u8], iters: u32) -> Vec<u8> {
    let mut s = salt.to_vec();
    s.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac256(pw, &s);
    let mut out = u.clone();
    for _ in 1..iters.min(1_000_000) {
        u = hmac256(pw, &u);
        for (o, x) in out.iter_mut().zip(&u) {
            *o ^= x;
        }
    }
    out
}

fn scram_initial(spec: &ScramSpec) -> Vec<u8> {
    // PostgreSQL ignores the SCRAM user name (the startup user counts); libpq sends "n=,".
    let data = format!("{}n=,r={}", spec.gs2, spec.nonce);
    let mut b = cstr(&spec.mechanism);
    b.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
    b.extend_from_slice(data.as_bytes());
    frame(b'p', &b)
}

fn scram_final(spec: &ScramSpec, server_first: &str) -> Vec<u8> {
    let mut r = "";
    let mut s = "";
    let mut i = 0u32;
    for a in server_first.split(',') {
        if let Some(v) = a.strip_prefix("r=") {
            r = v;
        } else if let Some(v) = a.strip_prefix("s=") {
            s = v;
        } else if let Some(v) = a.strip_prefix("i=") {
            i = v.parse().unwrap_or(0);
        }
    }
    let salt = B64.decode(s).unwrap_or_default();
    let without = format!("c={},r={r}", B64.encode(spec.gs2.as_bytes()));
    let am = format!("n=,r={},{server_first},{without}", spec.nonce);
    let salted = pbkdf2(spec.password.as_bytes(), &salt, i.max(1));
    let ck = hmac256(&salted, b"Client Key");
    let sk = Sha256::digest(&ck);
    let sig = hmac256(&sk, am.as_bytes());
    let mut proof: Vec<u8> = ck.iter().zip(&sig).map(|(a, b)| a ^ b).collect();
    if spec.wrong_proof
        && let Some(b) = proof.first_mut()
    {
        *b ^= 1;
    }
    frame(
        b'p',
        format!("{without},p={}", B64.encode(proof)).as_bytes(),
    )
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

struct Reader {
    buf: Vec<u8>,
    closed: bool,
}

fn split_messages(buf: &[u8], raw: bool) -> (Vec<Message>, usize) {
    if raw {
        return (Vec::new(), 0);
    }
    let mut out = Vec::new();
    let mut i = 0;
    while buf.len() >= i + 5 {
        let tag = buf[i];
        let len = u32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]) as usize;
        if !(4..=(1 << 26)).contains(&len) || buf.len() < i + 1 + len {
            break;
        }
        out.push(Message {
            tag: escape(&[tag]),
            body: escape(&buf[i + 5..i + 1 + len]),
        });
        i += 1 + len;
    }
    (out, i)
}

fn stop_now(msgs: &[Message], until: Until) -> bool {
    match until {
        Until::Ready => msgs.iter().any(|m| m.tag == "Z"),
        Until::Auth => msgs.iter().any(|m| m.tag == "R" || m.tag == "E"),
        Until::Close | Until::Idle => false,
    }
}

async fn recv<S: AsyncRead + Unpin>(
    io: &mut S,
    rd: &mut Reader,
    spec: &RecvSpec,
    step: usize,
    since: Instant,
) -> Reply {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(spec.timeout_ms);
    let mut first: Option<f64> = (!rd.buf.is_empty()).then_some(0.0);
    let end;
    let mut tmp = vec![0u8; 64 * 1024];
    loop {
        let (msgs, _) = split_messages(&rd.buf, spec.raw);
        if stop_now(&msgs, spec.until) {
            end = End::Done;
            break;
        }
        if rd.closed {
            end = End::Closed;
            break;
        }
        let wait_until = match (spec.until, first) {
            (Until::Idle, Some(_)) => {
                (tokio::time::Instant::now() + Duration::from_millis(spec.idle_ms)).min(deadline)
            }
            _ => deadline,
        };
        match tokio::time::timeout_at(wait_until, io.read(&mut tmp)).await {
            Err(_) => {
                end = if spec.until == Until::Idle && first.is_some() {
                    End::Done
                } else {
                    End::Timeout
                };
                break;
            }
            Ok(Ok(0)) => rd.closed = true,
            Ok(Ok(n)) => {
                if first.is_none() {
                    first = Some(since.elapsed().as_secs_f64() * 1000.0);
                }
                rd.buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(_)) => {
                rd.closed = true;
                end = End::Error;
                break;
            }
        }
    }
    let total = since.elapsed().as_secs_f64() * 1000.0;
    // Consume what was framed (up to the stop message for `ready`/`auth`).
    let (msgs, used) = split_messages(&rd.buf, spec.raw);
    let mut take = msgs.len();
    let mut used_bytes = used;
    if matches!(spec.until, Until::Ready | Until::Auth) && end == End::Done {
        let pos = msgs
            .iter()
            .position(|m| match spec.until {
                Until::Ready => m.tag == "Z",
                _ => m.tag == "R" || m.tag == "E",
            })
            .unwrap_or(msgs.len().saturating_sub(1));
        take = pos + 1;
        used_bytes = msgs[..take]
            .iter()
            .map(|m| 5 + unescape(&m.body).len())
            .sum();
    }
    let messages: Vec<Message> = msgs.into_iter().take(take).collect();
    let rest_bytes: Vec<u8> =
        if rd.closed || end != End::Done || spec.raw || spec.until == Until::Idle {
            rd.buf[used_bytes..].to_vec()
        } else {
            Vec::new()
        };
    if rest_bytes.is_empty() {
        rd.buf.drain(..used_bytes);
    } else {
        rd.buf.clear();
    }
    Reply {
        step,
        messages,
        rest: escape(&rest_bytes),
        end,
        first_byte_ms: first.map(round2),
        total_ms: Some(round2(total)),
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Runs one scenario on `io`.
pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, sc: &Scenario) -> Transcript {
    let mut rd = Reader {
        buf: Vec::new(),
        closed: false,
    };
    let mut replies = Vec::new();
    let mut note = None;
    let mut since = Instant::now();
    for (i, step) in sc.steps.iter().enumerate() {
        match step {
            Step::Recv(spec) => replies.push(recv(io, &mut rd, spec, i, since).await),
            Step::SleepMs(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
            Step::Scram(spec) => {
                scram_exchange(io, &mut rd, spec, i, &mut since, &mut replies, &mut note).await;
            }
            Step::Login(spec) => {
                if let Err(e) = write(io, &startup_packet(&spec.startup())).await {
                    note.get_or_insert(format!("step {i}: {e}"));
                }
                since = Instant::now();
                replies.push(recv(io, &mut rd, &RecvSpec::auth(), i, since).await);
                scram_exchange(
                    io,
                    &mut rd,
                    &spec.scram(),
                    i,
                    &mut since,
                    &mut replies,
                    &mut note,
                )
                .await;
                let ready = RecvSpec {
                    until: Until::Ready,
                    ..RecvSpec::auth()
                };
                replies.push(recv(io, &mut rd, &ready, i, since).await);
            }
            other => {
                if let Some(bytes) = encode(other) {
                    if let Err(e) = write(io, &bytes).await {
                        note.get_or_insert(format!("step {i}: {e}"));
                    }
                    since = Instant::now();
                }
            }
        }
    }
    Transcript {
        scenario: sc.id.clone(),
        replies,
        note,
    }
}

async fn scram_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    rd: &mut Reader,
    spec: &ScramSpec,
    i: usize,
    since: &mut Instant,
    replies: &mut Vec<Reply>,
    note: &mut Option<String>,
) {
    if let Err(e) = write(io, &scram_initial(spec)).await {
        note.get_or_insert(format!("step {i}: {e}"));
    }
    *since = Instant::now();
    let r = recv(io, rd, &RecvSpec::auth(), i, *since).await;
    let server_first = r.messages.iter().find_map(|m| {
        let b = unescape(&m.body);
        (m.tag == "R" && b.get(..4) == Some(&[0, 0, 0, 11]))
            .then(|| String::from_utf8_lossy(&b[4..]).into_owned())
    });
    replies.push(r);
    if let Some(sf) = server_first {
        if let Err(e) = write(io, &scram_final(spec, &sf)).await {
            note.get_or_insert(format!("step {i}: {e}"));
        }
        *since = Instant::now();
    }
}

async fn write<S: AsyncWrite + Unpin>(io: &mut S, b: &[u8]) -> std::io::Result<()> {
    io.write_all(b).await?;
    io.flush().await
}

// ---------------------------------------------------------------------------------------------
// Normalisation and comparison
// ---------------------------------------------------------------------------------------------

fn star(n: usize) -> String {
    "*".repeat(n)
}

fn mask_scram(body: &[u8], client_nonce: Option<&str>) -> Vec<u8> {
    let code = body
        .get(..4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
    let text = String::from_utf8_lossy(body.get(4..).unwrap_or_default()).into_owned();
    let masked = match code {
        Some(11) => text
            .split(',')
            .map(|a| {
                if let Some(v) = a.strip_prefix("r=") {
                    let keep = client_nonce
                        .filter(|n| v.starts_with(n))
                        .map(str::len)
                        .unwrap_or(0);
                    format!("r={}{}", &v[..keep], star(v.len() - keep))
                } else if let Some(v) = a.strip_prefix("s=") {
                    format!("s={}", star(v.len()))
                } else {
                    a.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(12) => match text.strip_prefix("v=") {
            Some(v) => format!("v={}", star(v.len())),
            None => text,
        },
        _ => return body.to_vec(),
    };
    let mut out = body.get(..4).unwrap_or_default().to_vec();
    out.extend_from_slice(masked.as_bytes());
    out
}

/// Masks what varies between connections of the same server: SCRAM server nonce, salt and
/// signature (kept as `*` of the same length), the process id and cancel key of
/// `BackendKeyData` (zero bytes of the same length), and the scenario's own masks (the first
/// capture group of each match becomes `[masked]`).
pub fn normalize(sc: &Scenario, t: &Transcript) -> Transcript {
    let nonce = sc.steps.iter().find_map(|s| match s {
        Step::Scram(x) => Some(x.nonce.clone()),
        Step::Login(x) => Some(x.nonce.clone()),
        _ => None,
    });
    let masks: Vec<(String, regex::Regex, String)> = sc
        .masks
        .iter()
        .enumerate()
        .filter_map(|(i, m)| {
            let r = regex::Regex::new(&m.regex).ok()?;
            Some((m.tag.clone(), r, marker(i)))
        })
        .collect();
    let mut out = t.clone();
    for r in &mut out.replies {
        r.first_byte_ms = None;
        r.total_ms = None;
        for m in &mut r.messages {
            let body = unescape(&m.body);
            let body = match m.tag.as_str() {
                "K" => vec![0u8; body.len()],
                "R" => mask_scram(&body, nonce.as_deref()),
                _ => body,
            };
            let mut text = escape(&body);
            for (tag, re, marker) in &masks {
                if *tag != m.tag {
                    continue;
                }
                // Captured groups become a fixed marker (escaped lengths vary with the bytes).
                let mut s = String::new();
                let mut last = 0;
                for c in re.captures_iter(&text) {
                    // Already masked (normalising twice changes nothing).
                    if let Some(g) = c.get(1)
                        && !text[g.start()..].starts_with("[masked")
                    {
                        s.push_str(&text[last..g.start()]);
                        s.push_str(marker);
                        last = g.end();
                    }
                }
                s.push_str(&text[last..]);
                text = s;
            }
            m.body = text;
        }
    }
    out.note = None;
    out
}

/// What the scenario's mask number `i` leaves in place of a value.
pub fn marker(i: usize) -> String {
    match i {
        0 => "[masked]".into(),
        _ => format!("[masked{i}]"),
    }
}

/// First difference between two normalised transcripts, as text.
pub fn first_difference(expected: &Transcript, actual: &Transcript) -> Option<String> {
    if expected.replies.len() != actual.replies.len() {
        return Some(format!(
            "{} replies expected, {} received",
            expected.replies.len(),
            actual.replies.len()
        ));
    }
    for (i, (e, a)) in expected.replies.iter().zip(&actual.replies).enumerate() {
        let n = e.messages.len().max(a.messages.len());
        for j in 0..n {
            match (e.messages.get(j), a.messages.get(j)) {
                (Some(x), Some(y)) if x == y => {}
                (x, y) => {
                    return Some(format!(
                        "reply {i} (step {}), message {j}:\n  expected {}\n  actual   {}",
                        e.step,
                        x.map(|m| format!("{} {}", m.tag, m.body))
                            .unwrap_or_else(|| "(none)".into()),
                        y.map(|m| format!("{} {}", m.tag, m.body))
                            .unwrap_or_else(|| "(none)".into())
                    ));
                }
            }
        }
        if e.rest != a.rest {
            return Some(format!(
                "reply {i} (step {}), unframed bytes:\n  expected {:?}\n  actual   {:?}",
                e.step, e.rest, a.rest
            ));
        }
        if e.end != a.end {
            return Some(format!(
                "reply {i} (step {}): ended {:?}, expected {:?}",
                e.step, a.end, e.end
            ));
        }
    }
    None
}

/// Loads a scenario file.
pub fn load(text: &str) -> Result<ScenarioFile, String> {
    let f: ScenarioFile = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
    if f.format != FORMAT {
        return Err(format!("unsupported scenario format `{}`", f.format));
    }
    Ok(f)
}
