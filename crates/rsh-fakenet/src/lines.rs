//! Configurable answers for line protocols (IRC and similar command-and-control channels):
//! a greeting, then one reply per received line chosen by its first token, with templates.
//!
//! Everything the client sees comes from the [`LineProfile`]; nothing is built in. Values
//! taken from the client and substituted into replies have CR, LF and NUL removed, so a client
//! cannot inject extra protocol lines, and every expanded line is bounded.
//!
//! # Templates
//!
//! `{1}`…`{9}`: the line's arguments (whitespace separated; an argument starting with `:` takes
//! the rest of the line, as in IRC); `{cmd}`: the command as sent; `{rest}`: everything after
//! the command; `{trailing}`: the text after the first ` :`; `{name}`: a profile variable or a
//! variable captured from an earlier line; `{{` and `}}`: literal braces. Unknown names expand
//! to nothing.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxedIo, CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::ConfigError;
use crate::events::{Answer, FakeNetEvent, Protocol};
use crate::server::{ConnState, Shared};
use crate::sinks::ArtifactKind;
use crate::util::truncate_str;

/// Captured variables per connection.
const MAX_VARS: usize = 32;
/// Longest captured value.
const MAX_VAR_BYTES: usize = 256;
/// Commands listed in the verdict.
const MAX_NOTED_COMMANDS: usize = 32;

/// Stores argument `arg` of a matching line in variable `var`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub var: String,
    /// 1-based argument index.
    pub arg: usize,
}

/// Reports a matching line as a credential (`PASS secret`, `OPER name secret`…).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineCredential {
    /// Mechanism recorded (`password` by default).
    #[serde(default = "d_mechanism")]
    pub mechanism: String,
    /// Argument holding the user name, if any (1-based).
    #[serde(default)]
    pub user_arg: Option<usize>,
    /// Variable holding the user name when no argument does (for example `nick`).
    #[serde(default)]
    pub user_var: Option<String>,
    /// Argument holding the secret (1-based).
    pub secret_arg: usize,
}

fn d_mechanism() -> String {
    "password".to_owned()
}

/// One rule: the first rule whose command matches the line's first token wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LineRule {
    /// First token, ASCII case-insensitive; `*` matches every line.
    pub command: String,
    /// When set, the rest of the line must contain this text (ASCII case-insensitive).
    pub contains: Option<String>,
    /// Lines sent in reply (templates), each followed by the profile's line ending.
    pub reply: Vec<String>,
    /// Variables captured from the line before the reply is expanded.
    pub capture: Vec<Capture>,
    /// Report the line as a credential.
    pub credential: Option<LineCredential>,
    /// Close the connection after the reply.
    pub close: bool,
}

impl Default for LineRule {
    fn default() -> Self {
        Self {
            command: "*".into(),
            contains: None,
            reply: Vec::new(),
            capture: Vec::new(),
            credential: None,
            close: false,
        }
    }
}

/// A line-protocol persona (`PortBehaviour::lines`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LineProfile {
    /// Recorded protocol label (`irc`…).
    pub label: String,
    /// Lines sent on connect (templates).
    pub greeting: Vec<String>,
    /// Send the greeting only after the client's first line (most IRC servers wait for the
    /// registration).
    pub greet_after_first_line: bool,
    pub rules: Vec<LineRule>,
    /// Sent for lines no rule matches (templates; empty: nothing).
    pub default_reply: Vec<String>,
    /// Appended to every line sent.
    pub line_ending: String,
    /// Profile variables (`server`, `network`…).
    pub vars: BTreeMap<String, String>,
    /// Longest line read; a longer line is answered as a whole when its end arrives, and the
    /// excess is dropped.
    pub max_line_bytes: usize,
    /// Lines answered on one connection; the connection is closed after.
    pub max_lines: u32,
    /// Longest expanded reply line.
    pub max_reply_bytes: usize,
}

impl Default for LineProfile {
    fn default() -> Self {
        Self {
            label: "lines".into(),
            greeting: Vec::new(),
            greet_after_first_line: false,
            rules: Vec::new(),
            default_reply: Vec::new(),
            line_ending: "\r\n".into(),
            vars: BTreeMap::new(),
            max_line_bytes: 4096,
            max_lines: 1000,
            max_reply_bytes: 2048,
        }
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl LineProfile {
    /// Validates names and bounds.
    pub fn validate(&self, what: &str) -> Result<(), ConfigError> {
        let err = |m: String| Err(ConfigError::new(format!("{what}.lines: {m}")));
        if !(16..=65_536).contains(&self.max_line_bytes)
            || !(16..=65_536).contains(&self.max_reply_bytes)
            || self.max_lines == 0
            || self.max_lines > 1_000_000
        {
            return err(
                "max_line_bytes and max_reply_bytes 16..=65536, max_lines 1..=1000000".into(),
            );
        }
        if self.line_ending.is_empty() || self.line_ending.len() > 4 {
            return err("line_ending must be 1..=4 bytes".into());
        }
        if self.vars.len() > MAX_VARS || self.vars.keys().any(|k| !is_name(k)) {
            return err(format!("at most {MAX_VARS} vars with names [A-Za-z0-9_-]"));
        }
        if self.rules.len() > 256 {
            return err("at most 256 rules".into());
        }
        let total_lines = self.greeting.len()
            + self.default_reply.len()
            + self.rules.iter().map(|r| r.reply.len()).sum::<usize>();
        if total_lines > 4096 {
            return err("at most 4096 template lines".into());
        }
        for (i, r) in self.rules.iter().enumerate() {
            if r.command.is_empty()
                || r.command.len() > 64
                || r.command.contains(char::is_whitespace)
            {
                return err(format!("rules[{i}]: bad command"));
            }
            for c in &r.capture {
                if !is_name(&c.var) || !(1..=9).contains(&c.arg) {
                    return err(format!(
                        "rules[{i}]: capture needs a var name and arg 1..=9"
                    ));
                }
            }
            if let Some(c) = &r.credential {
                let arg_ok = |a: usize| (1..=9).contains(&a);
                if !arg_ok(c.secret_arg)
                    || c.user_arg.is_some_and(|a| !arg_ok(a))
                    || c.user_var.as_deref().is_some_and(|v| !is_name(v))
                    || !is_name(&c.mechanism)
                {
                    return err(format!("rules[{i}]: bad credential capture"));
                }
            }
        }
        Ok(())
    }

    fn rule_for(&self, cmd: &str, rest: &str) -> Option<&LineRule> {
        let lrest = rest.to_ascii_lowercase();
        self.rules.iter().find(|r| {
            (r.command == "*" || r.command.eq_ignore_ascii_case(cmd))
                && r.contains
                    .as_deref()
                    .is_none_or(|c| lrest.contains(&c.to_ascii_lowercase()))
        })
    }
}

/// A parsed client line.
struct Parsed<'a> {
    cmd: &'a str,
    rest: &'a str,
    args: Vec<&'a str>,
    trailing: &'a str,
}

fn parse(line: &str) -> Parsed<'_> {
    let line = line.trim_start();
    // IRC lines may start with a `:prefix`.
    let line = match line.strip_prefix(':') {
        Some(p) => p.split_once(' ').map(|(_, r)| r.trim_start()).unwrap_or(""),
        None => line,
    };
    let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
    let rest = rest.trim_start();
    let mut args = Vec::new();
    let mut remaining = rest;
    while !remaining.is_empty() && args.len() < 9 {
        if let Some(t) = remaining.strip_prefix(':') {
            args.push(t);
            break;
        }
        let (a, r) = remaining.split_once(' ').unwrap_or((remaining, ""));
        args.push(a);
        remaining = r.trim_start();
    }
    let trailing = rest
        .strip_prefix(':')
        .or_else(|| rest.split_once(" :").map(|(_, t)| t))
        .unwrap_or("");
    Parsed {
        cmd,
        rest,
        args,
        trailing,
    }
}

/// Removes the bytes that would let a client value end the line.
fn clean(v: &str) -> String {
    truncate_str(
        &v.chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
            .collect::<String>(),
        MAX_VAR_BYTES,
    )
}

fn expand(
    template: &str,
    p: Option<&Parsed<'_>>,
    vars: &BTreeMap<String, String>,
    profile: &LineProfile,
) -> String {
    let max = profile.max_reply_bytes;
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if out.len() >= max {
            break;
        }
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut name = String::new();
                for n in chars.by_ref() {
                    if n == '}' || name.len() > 32 {
                        break;
                    }
                    name.push(n);
                }
                let value = match (name.as_str(), p) {
                    ("cmd", Some(p)) => clean(p.cmd),
                    ("rest", Some(p)) => clean(p.rest),
                    ("trailing", Some(p)) => clean(p.trailing),
                    (n, Some(p)) if n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()) => n
                        .parse::<usize>()
                        .ok()
                        .and_then(|i| i.checked_sub(1))
                        .and_then(|i| p.args.get(i))
                        .map(|a| clean(a))
                        .unwrap_or_default(),
                    (n, _) => vars
                        .get(n)
                        .or_else(|| profile.vars.get(n))
                        .cloned()
                        .unwrap_or_default(),
                };
                out.push_str(&value);
            }
            c => out.push(c),
        }
    }
    truncate_str(&out, max)
}

async fn send(
    io: &mut BoxedIo,
    lines: &[String],
    p: Option<&Parsed<'_>>,
    vars: &BTreeMap<String, String>,
    profile: &LineProfile,
) -> std::io::Result<usize> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(expand(l, p, vars, profile).as_bytes());
        out.extend_from_slice(profile.line_ending.as_bytes());
    }
    if !out.is_empty() {
        io.write_all(&out).await?;
        io.flush().await?;
    }
    Ok(out.len())
}

/// Serves a line-protocol persona. `initial` holds bytes already consumed by the sniffer.
pub(crate) async fn serve(
    shared: &Shared,
    st: &mut ConnState,
    mut io: BoxedIo,
    initial: Vec<u8>,
    profile: &LineProfile,
) {
    let limits = &shared.cfg.limits;
    let idle = Duration::from_millis(limits.idle_timeout_ms);
    let protocol = if profile.label.eq_ignore_ascii_case("irc") {
        Protocol::Irc
    } else {
        Protocol::Generic
    };
    let keep = limits.max_record_bytes;
    let mut kept: Vec<u8> = initial.iter().take(keep).copied().collect();
    let mut total: u64 = initial.len() as u64;
    let mut buf: Vec<u8> = initial;
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut notes = Vec::new();
    let mut commands: Vec<String> = Vec::new();
    let mut answered: u32 = 0;
    let mut greeted = false;
    let mut closed_by_rule = false;
    if !profile.greet_after_first_line {
        greeted = true;
        if send(&mut io, &profile.greeting, None, &vars, profile)
            .await
            .is_err()
        {
            notes.push("greeting write failed".to_owned());
        }
    }
    let mut chunk = vec![0u8; 4096];
    let mut overflow = false;
    'conn: loop {
        // Answer every complete line already buffered.
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let raw: Vec<u8> = buf.drain(..=pos).collect();
            // The end of an over-long line arrived: it is answered as one (truncated) line.
            overflow = false;
            let text = String::from_utf8_lossy(&raw);
            let line = text.trim_end_matches(['\r', '\n']);
            if line.trim().is_empty() {
                continue;
            }
            let parsed = parse(line);
            if !greeted {
                greeted = true;
                if send(&mut io, &profile.greeting, Some(&parsed), &vars, profile)
                    .await
                    .is_err()
                {
                    break 'conn;
                }
            }
            if commands.len() < MAX_NOTED_COMMANDS {
                commands.push(truncate_str(&clean(parsed.cmd), 32));
            }
            let rule = profile.rule_for(parsed.cmd, parsed.rest);
            if let Some(r) = rule {
                for c in &r.capture {
                    if let Some(v) = c.arg.checked_sub(1).and_then(|i| parsed.args.get(i))
                        && (vars.len() < MAX_VARS || vars.contains_key(&c.var))
                    {
                        vars.insert(c.var.clone(), clean(v));
                    }
                }
                if let Some(c) = &r.credential {
                    let secret = c
                        .secret_arg
                        .checked_sub(1)
                        .and_then(|i| parsed.args.get(i))
                        .map(|s| (*s).to_owned());
                    if let Some(secret) = secret {
                        let username = c
                            .user_arg
                            .and_then(|a| a.checked_sub(1))
                            .and_then(|i| parsed.args.get(i))
                            .map(|u| clean(u))
                            .or_else(|| c.user_var.as_ref().and_then(|v| vars.get(v).cloned()));
                        shared.emit(FakeNetEvent::Credential {
                            ctx: st.ctx_now(shared),
                            service: profile.label.clone(),
                            credential: CapturedCredential {
                                mechanism: c.mechanism.clone(),
                                username,
                                domain: None,
                                workstation: None,
                                secret: CapturedSecret::Plaintext { password: secret },
                            },
                        });
                    }
                }
            }
            let reply = rule.map(|r| &r.reply).unwrap_or(&profile.default_reply);
            if send(&mut io, reply, Some(&parsed), &vars, profile)
                .await
                .is_err()
            {
                break 'conn;
            }
            answered = answered.saturating_add(1);
            if rule.is_some_and(|r| r.close) {
                closed_by_rule = true;
                break 'conn;
            }
            if answered >= profile.max_lines {
                notes.push("line limit reached".to_owned());
                break 'conn;
            }
        }
        if buf.len() > profile.max_line_bytes {
            // Keep the start of the line, drop the rest until its end arrives.
            buf.truncate(profile.max_line_bytes);
            if !overflow {
                notes.push("over-long line truncated".to_owned());
            }
            overflow = true;
        }
        let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
        match tokio::time::timeout_at(deadline, io.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let data = chunk.get(..n).unwrap_or_default();
                total = total.saturating_add(n as u64);
                let room = keep.saturating_sub(kept.len());
                kept.extend_from_slice(data.get(..n.min(room)).unwrap_or_default());
                if overflow {
                    // Discard until the end of the over-long line.
                    if let Some(pos) = data.iter().position(|b| *b == b'\n') {
                        buf.push(b'\n');
                        buf.extend_from_slice(
                            data.get(pos.saturating_add(1)..).unwrap_or_default(),
                        );
                    }
                } else {
                    buf.extend_from_slice(data);
                }
            }
            Ok(Err(e)) => {
                notes.push(format!("read error: {e}"));
                break;
            }
            Err(_) => {
                notes.push("idle or connection timeout".to_owned());
                break;
            }
        }
    }
    let _ = io.shutdown().await;
    if closed_by_rule {
        notes.push("closed by rule".to_owned());
    }
    if !kept.is_empty() {
        shared.emit(FakeNetEvent::ClientBanner {
            ctx: st.ctx_now(shared),
            protocol,
            bytes: kept.iter().take(512).copied().collect(),
        });
        shared
            .store(
                st,
                Bytes::from(kept.clone()),
                ArtifactKind::StreamCapture {
                    protocol: profile.label.clone(),
                },
            )
            .await;
    }
    if !commands.is_empty() {
        notes.push(format!("commands: {}", commands.join(" ")));
    }
    let mut summary = shared.summarize(&kept, total);
    summary.truncated = total > kept.len() as u64;
    let mut v = shared.verdict(
        st,
        protocol,
        format!(
            "{} {answered} lines answered on port {}",
            profile.label, st.ctx.destination_port
        ),
        Answer::Sinkholed,
    );
    v.payload = (total > 0).then_some(summary);
    v.notes = notes;
    shared.emit(FakeNetEvent::Verdict(v));
}
