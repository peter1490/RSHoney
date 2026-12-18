//! Scripted FTP client conversations ("scenarios") that drive a server through the control
//! connection and passive data connections, record what the client observes, and compare two
//! recordings after normalisation.
//!
//! The same runner captures from a live reference (`examples/lab_scenarios.rs`, over TCP) and
//! replays against the engine (`tests/vsftpd_parity.rs`, in memory with tokio's paused clock),
//! so both sides are driven by exactly the same client actions.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

/// Default wait for a reply or a data-connection end.
const DEFAULT_WAIT_MS: u64 = 15_000;
/// Longest data recorded per read step; the rest is counted only.
const MAX_RECORDED: usize = 256 * 1024;

/// A file of scenarios.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFile {
    /// Free text.
    #[serde(default)]
    pub description: String,
    /// The scenarios.
    pub scenarios: Vec<Scenario>,
}

/// One conversation on one control connection.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Identifier.
    pub id: String,
    /// What it checks.
    #[serde(default)]
    pub description: String,
    /// Takes minutes in real time (timeouts): skipped by default in live runs.
    #[serde(default)]
    pub slow: bool,
    /// Regular expressions applied to every recorded chunk of this scenario, after the
    /// standard normalisation: `[pattern, replacement]`.
    #[serde(default)]
    pub normalise: Vec<(String, String)>,
    /// The client actions.
    pub steps: Vec<Step>,
}

/// One client action.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Write bytes on the control connection (escapes `\r \n \t \0 \\ \xNN`; `{own_ip}` and
    /// `{own_ip_commas}` become the client's address as the server sees it).
    Send(String),
    /// Read one complete reply (multi-line aware).
    Reply,
    /// Same, with a custom timeout in milliseconds.
    ReplyWithin(u64),
    /// Read whatever arrives within the given milliseconds.
    Quiet(u64),
    /// Read until the server closes, within the given milliseconds.
    Eof(u64),
    /// Connect a data connection to the port of the last 227/229 reply.
    DataConnect,
    /// Read the data connection to its end.
    DataRead,
    /// Read at least this many bytes from the data connection (recorded as a count).
    DataReadBytes(usize),
    /// Write bytes on the data connection.
    DataSend(String),
    /// Close the data connection.
    DataClose,
    /// TLS on the control connection.
    StartTls,
    /// TLS on the data connection, resuming the control connection's session.
    DataTls,
    /// TLS on the data connection without session resumption.
    DataTlsFresh,
    /// Wait.
    Sleep(u64),
    /// Read like the lab corpus: until the server closes, or until no byte arrives for
    /// `idle_ms` after the first one; `timeout_ms` caps the step.
    Recv(RecvSpec),
    /// Composite: send `<line>\r\n`, then read one reply.
    Cmd(String),
    /// Composite: `USER` and `PASS` (`"<user> <password>"`), each read to its reply.
    Login(String),
    /// Composite: `PASV`, connect, send `<line>`, read the preliminary reply, read the data to
    /// its end, read the final reply.
    Xfer(String),
    /// Composite: as `xfer`, with `EPSV`.
    XferEpsv(String),
    /// Composite: `QUIT`, its reply, then the close.
    Quit,
}

/// `recv` parameters (lab corpus semantics).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecvSpec {
    /// `idle` or `close`.
    #[serde(default = "idle")]
    pub until: String,
    /// Idle gap ending an `idle` read.
    #[serde(default = "idle_ms")]
    pub idle_ms: u64,
    /// Cap of the step (and wait for the first byte).
    #[serde(default = "timeout_ms")]
    pub timeout_ms: u64,
}

fn idle() -> String {
    "idle".into()
}
fn idle_ms() -> u64 {
    1500
}
fn timeout_ms() -> u64 {
    10_000
}

impl Scenario {
    /// The steps with composites expanded; event step numbers index this list.
    pub fn expanded(&self) -> Vec<Step> {
        let mut out = Vec::new();
        for s in &self.steps {
            match s {
                Step::Cmd(line) => {
                    out.push(Step::Send(format!("{line}\\r\\n")));
                    out.push(Step::Reply);
                }
                Step::Login(up) => {
                    let (u, p) = up.split_once(' ').unwrap_or((up.as_str(), ""));
                    out.push(Step::Send(format!("USER {u}\\r\\n")));
                    out.push(Step::Reply);
                    out.push(Step::Send(format!("PASS {p}\\r\\n")));
                    out.push(Step::Reply);
                }
                Step::Xfer(line) | Step::XferEpsv(line) => {
                    let verb = if matches!(s, Step::Xfer(_)) {
                        "PASV"
                    } else {
                        "EPSV"
                    };
                    out.push(Step::Send(format!("{verb}\\r\\n")));
                    out.push(Step::Reply);
                    out.push(Step::DataConnect);
                    out.push(Step::Send(format!("{line}\\r\\n")));
                    out.push(Step::Reply);
                    out.push(Step::DataRead);
                    out.push(Step::Reply);
                }
                Step::Quit => {
                    out.push(Step::Send("QUIT\\r\\n".into()));
                    out.push(Step::Reply);
                    out.push(Step::Eof(5000));
                }
                other => out.push(other.clone()),
            }
        }
        out
    }
}

/// What the client observed at one step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Index of the step.
    pub step: usize,
    /// `c` (control) or `d` (data).
    pub ch: String,
    /// Bytes received, escaped (see [`escape`]).
    pub data: String,
    /// How the step ended: `reply`, `quiet`, `eof`, `timeout`, `connected`, `refused`,
    /// `tls`, `tls-failed`, `bytes`, `error`.
    pub end: String,
    /// Milliseconds from the previous `send` (or `data_connect`) to the end of the step.
    pub ms: u64,
}

/// The recording of one scenario.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    /// Scenario identifier.
    pub id: String,
    /// What was observed.
    pub events: Vec<Event>,
}

/// How the runner reaches the server.
pub trait Transport: Send + Sync {
    /// Opens the control connection.
    fn control(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>>;
    /// Opens a data connection to a passive port the server announced.
    fn data(&self, port: u16) -> BoxFuture<'_, std::io::Result<BoxedIo>>;
    /// TLS client handshake; `resume` reuses the session cache of earlier handshakes.
    fn tls(&self, io: BoxedIo, resume: bool) -> BoxFuture<'_, std::io::Result<BoxedIo>>;
}

/// Per-target substitutions.
#[derive(Clone, Debug)]
pub struct Target {
    /// The client's address as the server sees it (`{own_ip}`).
    pub own_ip: String,
}

/// Decodes `\r \n \t \0 \\ \" \xNN` escapes, the `{own_ip}` placeholders and `{rep:N:c}`
/// (the character `c` repeated `N` times).
pub fn expand(s: &str, t: &Target) -> Vec<u8> {
    let mut s = s
        .replace("{own_ip_commas}", &t.own_ip.replace('.', ","))
        .replace("{own_ip}", &t.own_ip);
    while let Some(start) = s.find("{rep:") {
        let Some(len) = s[start..].find('}') else {
            break;
        };
        let inner = &s[start + 5..start + len];
        let (n, c) = inner.split_once(':').unwrap_or((inner, "a"));
        let n: usize = n.parse().unwrap_or(0);
        let rep = c.repeat(n);
        s.replace_range(start..start + len + 1, &rep);
    }
    unescape(&s)
}

/// Decodes the escapes written by [`escape`].
pub fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'r' => out.push(b'\r'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'0' => out.push(0),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' if i + 3 < b.len() => {
                    let h = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("00");
                    out.push(u8::from_str_radix(h, 16).unwrap_or(0));
                    i += 4;
                    continue;
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Printable form of bytes: ASCII 0x20–0x7e as is (backslash doubled), `\r \n \t`, `\xNN`.
pub fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(c as char),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

/// Length of the first complete reply in `buf` (RFC 959 §4.2), if any.
pub fn complete_reply(buf: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut code: Option<Vec<u8>> = None;
    while let Some(off) = buf[start..].iter().position(|&b| b == b'\n') {
        let line = &buf[start..start + off + 1];
        let end = start + off + 1;
        match &code {
            None => {
                if line.len() >= 4 && line[..3].iter().all(u8::is_ascii_digit) && line[3] == b'-' {
                    code = Some(line[..3].to_vec());
                } else {
                    return Some(end);
                }
            }
            Some(c) => {
                if line.len() >= 4 && line[..3] == c[..] && line[3] == b' ' {
                    return Some(end);
                }
            }
        }
        start = end;
    }
    None
}

/// Port announced by the last passive reply in `text`.
pub fn passive_port(text: &[u8]) -> Option<u16> {
    let s = String::from_utf8_lossy(text);
    for line in s.lines().rev() {
        if let Some(rest) = line.strip_prefix("229 ") {
            let inner = rest.split("(|||").nth(1)?.split('|').next()?;
            return inner.parse().ok();
        }
        if let Some(rest) = line.strip_prefix("227 ") {
            let inner = rest.split('(').nth(1)?.split(')').next()?;
            let n: Vec<u16> = inner
                .split(',')
                .filter_map(|x| x.trim().parse().ok())
                .collect();
            if n.len() == 6 {
                return Some(n[4] * 256 + n[5]);
            }
        }
    }
    None
}

struct Conn {
    io: Option<BoxedIo>,
    buf: Vec<u8>,
}

impl Conn {
    fn new(io: BoxedIo) -> Self {
        Self {
            io: Some(io),
            buf: Vec::new(),
        }
    }
}

enum ReadEnd {
    Reply,
    Eof,
    Timeout,
    Error,
}

/// Reads from `c` until `done(buf)` returns a length, EOF, error or the deadline.
async fn read_until(
    c: &mut Conn,
    deadline: Instant,
    done: &dyn Fn(&[u8]) -> Option<usize>,
) -> (Vec<u8>, ReadEnd) {
    loop {
        if let Some(n) = done(&c.buf) {
            let out: Vec<u8> = c.buf.drain(..n).collect();
            return (out, ReadEnd::Reply);
        }
        let Some(io) = c.io.as_mut() else {
            return (std::mem::take(&mut c.buf), ReadEnd::Eof);
        };
        let mut chunk = vec![0u8; 16 * 1024];
        match tokio::time::timeout_at(deadline, io.read(&mut chunk)).await {
            Err(_) => return (std::mem::take(&mut c.buf), ReadEnd::Timeout),
            Ok(Ok(0)) => {
                c.io = None;
                return (std::mem::take(&mut c.buf), ReadEnd::Eof);
            }
            Ok(Ok(n)) => {
                if c.buf.len() < MAX_RECORDED * 4 {
                    c.buf.extend_from_slice(&chunk[..n]);
                }
            }
            Ok(Err(_)) => {
                c.io = None;
                return (std::mem::take(&mut c.buf), ReadEnd::Error);
            }
        }
    }
}

/// A corpus-style read: until close, or until idle after the first byte.
async fn recv_corpus(c: &mut Conn, spec: &RecvSpec) -> (Vec<u8>, &'static str) {
    let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
    let mut out = std::mem::take(&mut c.buf);
    let until_close = spec.until == "close";
    loop {
        let Some(io) = c.io.as_mut() else {
            return (out, "eof");
        };
        let wait_until = if out.is_empty() || until_close {
            deadline
        } else {
            (Instant::now() + Duration::from_millis(spec.idle_ms)).min(deadline)
        };
        let mut chunk = vec![0u8; 16 * 1024];
        match tokio::time::timeout_at(wait_until, io.read(&mut chunk)).await {
            Err(_) => {
                let end = if Instant::now() >= deadline {
                    if out.is_empty() { "quiet" } else { "timeout" }
                } else {
                    "idle"
                };
                return (out, end);
            }
            Ok(Ok(0)) => {
                c.io = None;
                return (out, "eof");
            }
            Ok(Ok(n)) => {
                if out.len() < MAX_RECORDED {
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            Ok(Err(_)) => {
                c.io = None;
                return (out, "error");
            }
        }
    }
}

fn end_name(e: &ReadEnd) -> &'static str {
    match e {
        ReadEnd::Reply => "reply",
        ReadEnd::Eof => "eof",
        ReadEnd::Timeout => "timeout",
        ReadEnd::Error => "error",
    }
}

/// Runs one scenario and records what the client observed.
pub async fn run(s: &Scenario, transport: &dyn Transport, target: &Target) -> Transcript {
    let mut events = Vec::new();
    let mut ev = |step: usize, ch: &str, data: &[u8], end: &str, since: Instant| {
        let ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX);
        events.push(Event {
            step,
            ch: ch.to_owned(),
            data: escape(data),
            end: end.to_owned(),
            ms,
        });
    };
    let mut ctl = match transport.control().await {
        Ok(io) => Conn::new(io),
        Err(e) => {
            ev(0, "c", e.to_string().as_bytes(), "refused", Instant::now());
            return Transcript {
                id: s.id.clone(),
                events,
            };
        }
    };
    let mut data: Option<Conn> = None;
    let mut seen_ctl: Vec<u8> = Vec::new();
    let mut mark = Instant::now();
    let steps = s.expanded();
    for (i, step) in steps.iter().enumerate() {
        match step {
            Step::Send(text) => {
                let bytes = expand(text, target);
                mark = Instant::now();
                let ok = match ctl.io.as_mut() {
                    Some(io) => io.write_all(&bytes).await.is_ok() && io.flush().await.is_ok(),
                    None => false,
                };
                if !ok {
                    ev(i, "c", b"", "error", mark);
                }
            }
            Step::Reply | Step::ReplyWithin(_) => {
                let wait = match step {
                    Step::ReplyWithin(ms) => *ms,
                    _ => DEFAULT_WAIT_MS,
                };
                let deadline = Instant::now() + Duration::from_millis(wait);
                let (bytes, end) = read_until(&mut ctl, deadline, &complete_reply).await;
                seen_ctl.extend_from_slice(&bytes);
                ev(i, "c", &bytes, end_name(&end), mark);
            }
            Step::Quiet(ms) => {
                let deadline = Instant::now() + Duration::from_millis(*ms);
                let (bytes, end) = read_until(&mut ctl, deadline, &|_| None).await;
                seen_ctl.extend_from_slice(&bytes);
                let end = match end {
                    ReadEnd::Timeout if bytes.is_empty() => "quiet",
                    ReadEnd::Timeout => "idle",
                    other => end_name(&other),
                };
                ev(i, "c", &bytes, end, mark);
            }
            Step::Eof(ms) => {
                let deadline = Instant::now() + Duration::from_millis(*ms);
                let (bytes, end) = read_until(&mut ctl, deadline, &|_| None).await;
                ev(i, "c", &bytes, end_name(&end), mark);
            }
            Step::DataConnect => {
                mark = Instant::now();
                let Some(port) = passive_port(&seen_ctl) else {
                    ev(i, "d", b"no passive reply", "error", mark);
                    continue;
                };
                match transport.data(port).await {
                    Ok(io) => {
                        data = Some(Conn::new(io));
                        ev(i, "d", b"", "connected", mark);
                    }
                    Err(_) => ev(i, "d", b"", "refused", mark),
                }
            }
            Step::DataRead => {
                let Some(d) = data.as_mut() else {
                    ev(i, "d", b"no data connection", "error", mark);
                    continue;
                };
                let deadline = Instant::now() + Duration::from_millis(DEFAULT_WAIT_MS);
                let (bytes, end) = read_until(d, deadline, &|_| None).await;
                let recorded = if bytes.len() > MAX_RECORDED {
                    format!("<{} bytes>", bytes.len()).into_bytes()
                } else {
                    bytes
                };
                ev(i, "d", &recorded, end_name(&end), mark);
                data = None;
            }
            Step::DataReadBytes(n) => {
                let Some(d) = data.as_mut() else {
                    ev(i, "d", b"no data connection", "error", mark);
                    continue;
                };
                let n = *n;
                let deadline = Instant::now() + Duration::from_millis(DEFAULT_WAIT_MS);
                let (bytes, end) =
                    read_until(d, deadline, &move |b: &[u8]| (b.len() >= n).then_some(n)).await;
                let end = match end {
                    ReadEnd::Reply => "bytes",
                    other => end_name(&other),
                };
                ev(
                    i,
                    "d",
                    format!("<{} bytes>", bytes.len()).as_bytes(),
                    end,
                    mark,
                );
            }
            Step::DataSend(text) => {
                let bytes = expand(text, target);
                let ok = match data.as_mut().and_then(|d| d.io.as_mut()) {
                    Some(io) => io.write_all(&bytes).await.is_ok() && io.flush().await.is_ok(),
                    None => false,
                };
                if !ok {
                    ev(i, "d", b"", "error", mark);
                }
            }
            Step::DataClose => {
                if let Some(mut d) = data.take()
                    && let Some(mut io) = d.io.take()
                {
                    let _ = io.shutdown().await;
                }
            }
            Step::StartTls => {
                let Some(io) = ctl.io.take() else {
                    ev(i, "c", b"", "error", mark);
                    continue;
                };
                match transport.tls(io, true).await {
                    Ok(io) => {
                        ctl.io = Some(io);
                        ev(i, "c", b"", "tls", mark);
                    }
                    Err(_) => ev(i, "c", b"", "tls-failed", mark),
                }
            }
            Step::DataTls | Step::DataTlsFresh => {
                let resume = matches!(step, Step::DataTls);
                let Some(io) = data.as_mut().and_then(|d| d.io.take()) else {
                    ev(i, "d", b"", "error", mark);
                    continue;
                };
                // Let a TLS 1.3 session ticket sent after the control handshake arrive: the
                // control connection has been read since, so the client has processed it.
                match transport.tls(io, resume).await {
                    Ok(io) => {
                        if let Some(d) = data.as_mut() {
                            d.io = Some(io);
                        }
                        ev(i, "d", b"", "tls", mark);
                    }
                    Err(_) => {
                        data = None;
                        ev(i, "d", b"", "tls-failed", mark);
                    }
                }
            }
            Step::Sleep(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
            Step::Recv(spec) => {
                let (bytes, end) = recv_corpus(&mut ctl, spec).await;
                seen_ctl.extend_from_slice(&bytes);
                ev(i, "c", &bytes, end, mark);
            }
            Step::Cmd(_) | Step::Login(_) | Step::Xfer(_) | Step::XferEpsv(_) | Step::Quit => {
                unreachable!("composite steps are expanded")
            }
        }
    }
    Transcript {
        id: s.id.clone(),
        events,
    }
}

/// Standard normalisation of one recorded chunk: the client's own address (outside passive
/// replies) becomes `{own_ip}`, and passive ports become `{port}` (they are chosen at random
/// by both the reference and the engine).
pub fn normalise_chunk(data: &str, own_ip: &str, extra: &[(regex::Regex, String)]) -> String {
    let mut out = String::with_capacity(data.len());
    for (n, line) in data.split_inclusive("\\n").enumerate() {
        let _ = n;
        let l = if line.starts_with("227 ") {
            mask_pasv(line)
        } else if line.starts_with("229 ") {
            mask_epsv(line)
        } else if !own_ip.is_empty() {
            line.replace(own_ip, "{own_ip}")
        } else {
            line.to_owned()
        };
        out.push_str(&l);
    }
    for (re, rep) in extra {
        out = re.replace_all(&out, rep.as_str()).into_owned();
    }
    out
}

fn mask_pasv(line: &str) -> String {
    let (Some(open), Some(close)) = (line.find('('), line.find(')')) else {
        return line.to_owned();
    };
    if close < open {
        return line.to_owned();
    }
    let inner = &line[open + 1..close];
    let parts: Vec<&str> = inner.split(',').collect();
    if parts.len() != 6 {
        return line.to_owned();
    }
    format!(
        "{}({},{},{},{},{{p1}},{{p2}}){}",
        &line[..open],
        parts[0],
        parts[1],
        parts[2],
        parts[3],
        &line[close + 1..]
    )
}

fn mask_epsv(line: &str) -> String {
    let Some(start) = line.find("(|||") else {
        return line.to_owned();
    };
    let digits_start = start + 4;
    let rest = &line[digits_start..];
    let Some(end) = rest.find('|') else {
        return line.to_owned();
    };
    format!("{}{{port}}{}", &line[..digits_start], &rest[end..])
}

/// Applies the normalisation to a transcript and drops timings.
pub fn normalise(t: &Transcript, s: &Scenario, own_ip: &str) -> Transcript {
    let extra: Vec<(regex::Regex, String)> = s
        .normalise
        .iter()
        .map(|(p, r)| {
            (
                regex::Regex::new(p).expect("valid normalisation regex"),
                r.clone(),
            )
        })
        .collect();
    Transcript {
        id: t.id.clone(),
        events: t
            .events
            .iter()
            .map(|e| Event {
                data: normalise_chunk(&e.data, own_ip, &extra),
                ms: 0,
                ..e.clone()
            })
            .collect(),
    }
}

/// Differences between two normalised transcripts, one line each.
pub fn compare(reference: &Transcript, candidate: &Transcript) -> Vec<String> {
    let mut out = Vec::new();
    let n = reference.events.len().max(candidate.events.len());
    for i in 0..n {
        match (reference.events.get(i), candidate.events.get(i)) {
            (Some(r), Some(c)) => {
                if r.step != c.step || r.ch != c.ch || r.end != c.end || r.data != c.data {
                    out.push(format!(
                        "{}: event {i} (step {}): reference [{} {}] {:?} vs candidate [{} {}] {:?}",
                        reference.id, r.step, r.ch, r.end, r.data, c.ch, c.end, c.data
                    ));
                }
            }
            (Some(r), None) => out.push(format!(
                "{}: event {i} (step {}) missing in candidate: [{} {}] {:?}",
                reference.id, r.step, r.ch, r.end, r.data
            )),
            (None, Some(c)) => out.push(format!(
                "{}: extra candidate event {i} (step {}): [{} {}] {:?}",
                reference.id, c.step, c.ch, c.end, c.data
            )),
            (None, None) => {}
        }
    }
    out
}

/// Loads a scenario file.
pub fn load_scenarios(path: &std::path::Path) -> ScenarioFile {
    let text = std::fs::read_to_string(path).expect("scenario file readable");
    parse_scenarios(&text)
}

/// Parses a scenario file (`- login: ...` single-key maps for steps with an argument).
pub fn parse_scenarios(text: &str) -> ScenarioFile {
    let de = serde_yaml_ng::Deserializer::from_str(text);
    serde_yaml_ng::with::singleton_map_recursive::deserialize(de).expect("scenario file parses")
}

/// Loads recorded transcripts keyed by scenario id.
pub fn load_transcripts(path: &std::path::Path) -> BTreeMap<String, Transcript> {
    let text = std::fs::read_to_string(path).expect("transcripts readable");
    let list: Vec<Transcript> = serde_json::from_str(&text).expect("transcripts parse");
    list.into_iter().map(|t| (t.id.clone(), t)).collect()
}

/// A shareable transport.
pub type SharedTransport = Arc<dyn Transport>;
