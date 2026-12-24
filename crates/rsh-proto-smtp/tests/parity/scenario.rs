//! Client scenarios for parity checks against a reference SMTP server.
//!
//! One runner drives a real server over TCP (`examples/lab_scenarios.rs`) and the engine over
//! TCP as served by `examples/lab_candidate.rs`, so both sides are observed through exactly
//! the same client actions. The runner records what a client sees: every reply line, when it
//! arrived, and how the connection ended. [`normalise`] turns a raw observation into the form
//! that is checked in: variable values replaced by placeholders, prompt replies stripped of
//! their arrival time, and runs of identical prompt replies collapsed.
#![allow(dead_code)]

use std::time::Duration;

use base64::Engine as _;
use rsh_base::BoxedIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

/// Replies arriving later than this after the step started keep their arrival time.
pub const DELAY_THRESHOLD_MS: u64 = 500;
/// Default wait for the replies a step expects.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Default wait for unexpected extra bytes, or a close, after the expected replies.
pub const DEFAULT_GRACE_MS: u64 = 400;
/// Largest number of bytes one scenario may send in one step (repeat included).
const MAX_SEND: usize = 64 << 20;
/// Largest number of bytes kept per read step.
const MAX_READ: usize = 4 << 20;

/// A file of scenarios.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFile {
    /// `rsh-proto-smtp/scenarios@1`.
    pub schema: String,
    /// What the file is for.
    #[serde(default)]
    pub description: String,
    /// The scenarios, each on its own connection.
    pub scenarios: Vec<Scenario>,
}

/// One connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Identifier, unique in the file.
    pub id: String,
    /// What the scenario shows.
    pub description: String,
    /// Takes minutes against a real server (timeouts); skipped unless asked for.
    #[serde(default, skip_serializing_if = "is_false")]
    pub slow: bool,
    /// Arrival times of authentication replies (`235`, `334`, `454`, `535`) are dropped: the
    /// reference's authentication server delays them by an amount that depends on earlier
    /// failures from the same address.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vary_auth_delays: bool,
    /// Steps, in order.
    pub steps: Vec<Step>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One step. Exactly one action key is set: `send`/`send_b64`, `cram`, `read`, `starttls`,
/// `sleep_ms` or `half_close`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Text to send (UTF-8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send: Option<String>,
    /// Bytes to send, base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_b64: Option<String>,
    /// Send the bytes this many times in one write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<u32>,
    /// Read this many complete replies, then wait `grace_ms` for anything more or a close.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<u32>,
    /// Longest wait for the replies of a `read` step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Wait after the expected replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_ms: Option<u64>,
    /// Answer the CRAM-MD5 challenge of the last reply read (`334 <base64>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cram: Option<Cram>,
    /// Upgrade to TLS (client side of STARTTLS).
    #[serde(default, skip_serializing_if = "is_false")]
    pub starttls: bool,
    /// Pause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleep_ms: Option<u64>,
    /// Shut the write side down.
    #[serde(default, skip_serializing_if = "is_false")]
    pub half_close: bool,
}

/// Credentials a `cram` step answers with.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cram {
    /// User name.
    pub user: String,
    /// Shared secret.
    pub password: String,
}

/// The CRAM-MD5 response line (base64 of `user SP hex(hmac-md5(password, challenge))`) to
/// the challenge in the reply line `334 <base64>`.
pub fn cram_answer(line: &str, c: &Cram) -> Option<Vec<u8>> {
    use hmac::{Hmac, KeyInit, Mac};
    let challenge = base64::engine::general_purpose::STANDARD
        .decode(line.strip_prefix("334 ")?.trim_end())
        .ok()?;
    let mut mac = <Hmac<md5::Md5> as KeyInit>::new_from_slice(c.password.as_bytes()).ok()?;
    mac.update(&challenge);
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut out = base64::engine::general_purpose::STANDARD
        .encode(format!("{} {hex}", c.user))
        .into_bytes();
    out.extend_from_slice(b"\r\n");
    Some(out)
}

/// How a read step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// The expected replies arrived and the connection stayed open.
    Open,
    /// The server closed the connection (FIN).
    Eof,
    /// The connection was reset.
    Reset,
    /// Fewer replies than expected arrived before the timeout.
    Timeout,
    /// Another transport error.
    Error,
}

/// One reply line (or several identical prompt ones).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    /// The reply line, CRLF included, with bytes outside printable ASCII escaped as `\xNN`.
    pub text: String,
    /// Identical consecutive lines collapsed into this one.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub count: u32,
    /// Arrival after the start of the step, in ms, when at least [`DELAY_THRESHOLD_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
}

fn one() -> u32 {
    1
}

fn is_one(n: &u32) -> bool {
    *n == 1
}

/// What one read step observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadObs {
    /// Index of the step in the scenario.
    pub step: usize,
    /// Reply lines received (complete lines only).
    pub lines: Vec<Line>,
    /// Bytes received after the last complete line (escaped), if any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partial: String,
    /// How the step ended.
    pub end: End,
}

/// TLS parameters a STARTTLS step negotiated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsObs {
    /// Index of the step.
    pub step: usize,
    /// Negotiated version, or the error.
    pub version: String,
    /// Negotiated cipher suite.
    pub cipher: String,
    /// Certificates the server sent.
    pub certs: usize,
}

/// Everything a scenario observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    /// Scenario identifier.
    pub id: String,
    /// One entry per read step that ran.
    pub reads: Vec<ReadObs>,
    /// Step at which the scenario stopped because the connection had ended, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<usize>,
    /// STARTTLS handshakes (not part of the byte comparison).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls: Vec<TlsObs>,
    /// Values replaced by placeholders during normalisation (not part of the comparison).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variables: Vec<String>,
}

/// File of transcripts.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptFile {
    /// `rsh-proto-smtp/transcripts@1`.
    pub schema: String,
    /// Where they come from.
    pub source: String,
    /// Normalised transcripts.
    pub transcripts: Vec<Transcript>,
}

/// Client side of STARTTLS.
pub trait ClientTls: Send + Sync {
    /// Upgrades `io`, returning the new stream and what was negotiated.
    fn connect(
        &self,
        io: BoxedIo,
    ) -> rsh_base::BoxFuture<'_, std::io::Result<(BoxedIo, String, String, usize)>>;
}

/// Escapes received bytes for storage: printable ASCII as is (backslash doubled), CR and LF
/// as themselves, everything else as `\xNN`.
pub fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'\r' | b'\n' | 0x20..=0x7e => s.push(char::from(b)),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s
}

/// The bytes a send step writes.
pub fn send_bytes(step: &Step) -> Option<Vec<u8>> {
    let one = match (&step.send, &step.send_b64) {
        (Some(t), _) => t.as_bytes().to_vec(),
        (None, Some(b)) => base64::engine::general_purpose::STANDARD.decode(b).ok()?,
        (None, None) => return None,
    };
    let n = step.repeat.unwrap_or(1).max(1) as usize;
    if one.len().saturating_mul(n) > MAX_SEND {
        return None;
    }
    Some(one.repeat(n))
}

/// Ends of complete lines (index just past LF) in `buf`.
fn split_lines(buf: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut lines = Vec::new();
    let mut rest = buf;
    while let Some(i) = rest.iter().position(|&b| b == b'\n') {
        let (l, r) = rest.split_at(i + 1);
        lines.push(l);
        rest = r;
    }
    (lines, rest)
}

/// Whether `line` ends an SMTP reply (`ddd ` or anything that is not `ddd-`).
fn ends_reply(line: &[u8]) -> bool {
    !(line.len() >= 4 && line.iter().take(3).all(u8::is_ascii_digit) && line.get(3) == Some(&b'-'))
}

/// Runs `scenario` over `io`. Time is measured with tokio's clock, so a paused runtime gives
/// virtual arrival times.
pub async fn run(scenario: &Scenario, io: BoxedIo, tls: &dyn ClientTls) -> Transcript {
    let mut io = Some(io);
    let mut out = Transcript {
        id: scenario.id.clone(),
        reads: Vec::new(),
        stopped_at: None,
        tls: Vec::new(),
        variables: Vec::new(),
    };
    let mut pending: Vec<u8> = Vec::new();
    let mut closed = false;
    for (i, step) in scenario.steps.iter().enumerate() {
        if closed {
            out.stopped_at = Some(i);
            break;
        }
        let Some(stream) = io.as_mut() else { break };
        if let Some(bytes) = send_bytes(step) {
            if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
                out.stopped_at = Some(i);
                break;
            }
            continue;
        }
        if let Some(c) = &step.cram {
            let answer = out
                .reads
                .last()
                .and_then(|r| r.lines.last())
                .and_then(|l| cram_answer(&l.text, c))
                .unwrap_or_else(|| b"*\r\n".to_vec());
            if stream.write_all(&answer).await.is_err() || stream.flush().await.is_err() {
                out.stopped_at = Some(i);
                break;
            }
            continue;
        }
        if let Some(ms) = step.sleep_ms {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            continue;
        }
        if step.half_close {
            let _ = stream.shutdown().await;
            continue;
        }
        if step.starttls {
            let Some(raw) = io.take() else { break };
            match tls.connect(raw).await {
                Ok((s, version, cipher, certs)) => {
                    out.tls.push(TlsObs {
                        step: i,
                        version,
                        cipher,
                        certs,
                    });
                    io = Some(s);
                }
                Err(e) => {
                    out.tls.push(TlsObs {
                        step: i,
                        version: format!("error: {e}"),
                        cipher: String::new(),
                        certs: 0,
                    });
                    out.stopped_at = Some(i);
                    break;
                }
            }
            continue;
        }
        if let Some(want) = step.read {
            let obs = read_step(i, step, want, stream, &mut pending).await;
            closed = !matches!(obs.end, End::Open);
            out.reads.push(obs);
        }
    }
    if let Some(mut s) = io {
        let _ = s.shutdown().await;
    }
    out
}

async fn read_step(
    index: usize,
    step: &Step,
    want: u32,
    io: &mut BoxedIo,
    pending: &mut Vec<u8>,
) -> ReadObs {
    let start = Instant::now();
    let timeout = Duration::from_millis(step.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));
    let grace = Duration::from_millis(step.grace_ms.unwrap_or(DEFAULT_GRACE_MS));
    let mut lines: Vec<Line> = Vec::new();
    let mut replies = 0u32;
    let mut buf = std::mem::take(pending);
    let mut chunk = vec![0u8; 16 * 1024];
    let end;
    let mut total = 0usize;
    let mut in_grace = false;
    loop {
        // Take every complete line out of the buffer.
        let at = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (complete, rest) = split_lines(&buf);
        let consumed = buf.len() - rest.len();
        for l in complete {
            if ends_reply(l) {
                replies = replies.saturating_add(1);
            }
            lines.push(Line {
                text: escape(l),
                count: 1,
                at_ms: Some(at),
            });
        }
        buf.drain(..consumed);
        if replies >= want {
            in_grace = true;
        }
        let wait = if in_grace {
            grace
        } else {
            match timeout.checked_sub(start.elapsed()) {
                Some(w) if !w.is_zero() => w,
                _ => {
                    end = End::Timeout;
                    break;
                }
            }
        };
        match tokio::time::timeout(wait, io.read(&mut chunk)).await {
            Err(_) => {
                end = if in_grace { End::Open } else { End::Timeout };
                break;
            }
            Ok(Ok(0)) => {
                end = End::Eof;
                break;
            }
            Ok(Ok(n)) => {
                total = total.saturating_add(n);
                if total > MAX_READ {
                    end = End::Error;
                    break;
                }
                buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                end = End::Reset;
                break;
            }
            Ok(Err(_)) => {
                end = End::Error;
                break;
            }
        }
    }
    let partial = escape(&buf);
    ReadObs {
        step: index,
        lines,
        partial,
        end,
    }
}

/// A variable part of a reply: where it is, how to recognise and check it.
pub struct Variable {
    /// Placeholder written instead of the value.
    pub name: &'static str,
    /// Text right before the value.
    pub after: &'static str,
    /// Check of a value.
    pub check: fn(&str) -> bool,
}

/// Postfix short queue identifier: five upper-case hexadecimal digits of the microseconds
/// (below 0xF4240) followed by the queue file's inode number in upper-case hexadecimal.
pub fn postfix_queue_id(v: &str) -> bool {
    let ok_len = (6..=21).contains(&v.len());
    let hex = v
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    let usec = v
        .get(..5)
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .is_some_and(|u| u < 1_000_000);
    ok_len && hex && usec
}

/// Variables of the Postfix persona.
pub const POSTFIX_VARIABLES: &[Variable] = &[Variable {
    name: "{queue_id}",
    after: "queued as ",
    check: postfix_queue_id,
}];

/// Normalises a raw transcript: variable values become placeholders (the values are kept in
/// `variables`, with `!` in front of any that fails its check), prompt replies lose their
/// arrival time, and identical consecutive prompt lines are collapsed.
pub fn normalise(mut t: Transcript, vars: &[Variable]) -> Transcript {
    for r in &mut t.reads {
        let mut lines: Vec<Line> = Vec::with_capacity(r.lines.len());
        for mut l in r.lines.drain(..) {
            for v in vars {
                if let Some(pos) = l.text.find(v.after) {
                    let from = pos + v.after.len();
                    let rest = l.text.get(from..).unwrap_or("");
                    let len = rest
                        .find(|c: char| !c.is_ascii_alphanumeric())
                        .unwrap_or(rest.len());
                    let value = rest.get(..len).unwrap_or("").to_owned();
                    let mark = if (v.check)(&value) { "" } else { "!" };
                    t.variables.push(format!("{mark}{}={value}", v.name));
                    l.text = format!(
                        "{}{}{}",
                        l.text.get(..from).unwrap_or(""),
                        v.name,
                        rest.get(len..).unwrap_or("")
                    );
                }
            }
            if let Some(challenge) = cram_challenge(&l.text) {
                let mark = if challenge.1 { "" } else { "!" };
                t.variables
                    .push(format!("{mark}{{cram_challenge}}={}", challenge.0));
                l.text = "334 {cram_challenge}\r\n".to_owned();
            }
            if l.at_ms.is_some_and(|a| a < DELAY_THRESHOLD_MS) {
                l.at_ms = None;
            }
            match lines.last_mut() {
                Some(prev) if prev.at_ms.is_none() && l.at_ms.is_none() && prev.text == l.text => {
                    prev.count = prev.count.saturating_add(l.count);
                }
                _ => lines.push(l),
            }
        }
        r.lines = lines;
    }
    t
}

/// A `334` line carrying a CRAM-MD5 challenge (it decodes to `<...>`): the decoded text and
/// whether it has the shape `<digits.digits@host>` that Dovecot sends.
fn cram_challenge(line: &str) -> Option<(String, bool)> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(line.strip_prefix("334 ")?.trim_end())
        .ok()?;
    let text = String::from_utf8(b).ok()?;
    let inner = text.strip_prefix('<')?.strip_suffix('>')?;
    let shaped = inner.split_once('@').is_some_and(|(stamp, host)| {
        !host.is_empty()
            && stamp.split_once('.').is_some_and(|(a, b)| {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
            })
    });
    Some((text.clone(), shaped))
}

/// Drops the arrival time of authentication replies (see [`Scenario::vary_auth_delays`]).
pub fn drop_auth_delays(mut t: Transcript) -> Transcript {
    for r in &mut t.reads {
        for l in &mut r.lines {
            if ["235 ", "334 ", "454 ", "535 "]
                .iter()
                .any(|c| l.text.starts_with(c))
            {
                l.at_ms = None;
            }
        }
    }
    t
}

/// Tolerance on a delayed reply's arrival time.
pub fn tolerance_ms(reference: u64) -> u64 {
    300u64.max(reference / 50)
}

/// Differences between a reference transcript and a candidate one, empty when they match:
/// same lines in the same order, same partial bytes, same end of every step, delayed replies
/// on both sides within [`tolerance_ms`], and every variable valid.
pub fn compare(reference: &Transcript, candidate: &Transcript) -> Vec<String> {
    let mut d = Vec::new();
    let id = &reference.id;
    if reference.stopped_at != candidate.stopped_at {
        d.push(format!(
            "{id}: stopped at {:?}, candidate {:?}",
            reference.stopped_at, candidate.stopped_at
        ));
    }
    for v in &candidate.variables {
        if v.starts_with('!') {
            d.push(format!("{id}: candidate variable fails its check: {v}"));
        }
    }
    if reference.reads.len() != candidate.reads.len() {
        d.push(format!(
            "{id}: {} read steps, candidate {}",
            reference.reads.len(),
            candidate.reads.len()
        ));
    }
    for (r, c) in reference.reads.iter().zip(&candidate.reads) {
        let s = r.step;
        if r.end != c.end {
            d.push(format!(
                "{id} step {s}: ends {:?}, candidate {:?}",
                r.end, c.end
            ));
        }
        if r.partial != c.partial {
            d.push(format!(
                "{id} step {s}: partial {:?}, candidate {:?}",
                r.partial, c.partial
            ));
        }
        if r.lines.len() != c.lines.len() {
            d.push(format!(
                "{id} step {s}: {} lines, candidate {}\n  reference: {:?}\n  candidate: {:?}",
                r.lines.len(),
                c.lines.len(),
                r.lines,
                c.lines
            ));
            continue;
        }
        for (k, (a, b)) in r.lines.iter().zip(&c.lines).enumerate() {
            if a.text != b.text || a.count != b.count {
                d.push(format!(
                    "{id} step {s} line {k}: {:?} x{}, candidate {:?} x{}",
                    a.text, a.count, b.text, b.count
                ));
            }
            match (a.at_ms, b.at_ms) {
                (None, None) => {}
                (Some(x), Some(y)) if x.abs_diff(y) <= tolerance_ms(x) => {}
                (x, y) => d.push(format!(
                    "{id} step {s} line {k}: arrives at {x:?} ms, candidate {y:?} ms"
                )),
            }
        }
    }
    d
}
