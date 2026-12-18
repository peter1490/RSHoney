//! SMTP sink: accepts and stores every message, never relays. Captures `AUTH` credentials
//! and supports `STARTTLS` through the sink CA.
//!
//! Default reply texts are the generic examples of RFC 5321, RFC 3207 and RFC 4954 with
//! RFC 3463 enhanced codes, not any product's wording.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use rsh_base::{BoxedIo, CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};

use crate::config::ConfigError;
use crate::events::{AnomalyKind, Answer, FakeNetEvent, MailEnvelope, Protocol};
use crate::io::{Line, LineIo};
use crate::server::{ConnState, Shared};
use crate::sinks::ArtifactKind;
use crate::util::{lossy, sha256_hex, truncate_str};

/// Reply texts. `{hostname}` and `{id}` (queue identifier) are substituted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmtpReplies {
    pub greeting: String,
    pub helo: String,
    pub ok: String,
    pub mail_ok: String,
    pub rcpt_ok: String,
    pub data_start: String,
    pub queued: String,
    pub bye: String,
    pub vrfy: String,
    pub unknown: String,
    pub bad_sequence: String,
    pub syntax: String,
    pub starttls_ready: String,
    pub tls_unavailable: String,
    pub auth_ok: String,
    pub auth_failed: String,
    pub auth_unsupported: String,
    pub auth_user_prompt: String,
    pub auth_pass_prompt: String,
    pub too_big: String,
    pub too_many_rcpt: String,
    pub line_too_long: String,
    pub closing: String,
}

impl Default for SmtpReplies {
    fn default() -> Self {
        Self {
            greeting: "220 {hostname} ESMTP Service ready".into(),
            helo: "250 {hostname}".into(),
            ok: "250 2.0.0 OK".into(),
            mail_ok: "250 2.1.0 Sender OK".into(),
            rcpt_ok: "250 2.1.5 Recipient OK".into(),
            data_start: "354 Start mail input; end with <CRLF>.<CRLF>".into(),
            queued: "250 2.0.0 OK queued as {id}".into(),
            bye: "221 2.0.0 Service closing transmission channel".into(),
            vrfy: "252 2.1.5 Cannot VRFY user".into(),
            unknown: "502 5.5.1 Command not implemented".into(),
            bad_sequence: "503 5.5.1 Bad sequence of commands".into(),
            syntax: "501 5.5.4 Syntax error in parameters or arguments".into(),
            starttls_ready: "220 2.0.0 Ready to start TLS".into(),
            tls_unavailable: "454 4.7.0 TLS not available due to temporary reason".into(),
            auth_ok: "235 2.7.0 Authentication successful".into(),
            auth_failed: "535 5.7.8 Authentication credentials invalid".into(),
            auth_unsupported: "504 5.5.4 Unrecognized authentication type".into(),
            auth_user_prompt: "334 VXNlcm5hbWU6".into(),
            auth_pass_prompt: "334 UGFzc3dvcmQ6".into(),
            too_big: "552 5.3.4 Message size exceeds fixed maximum message size".into(),
            too_many_rcpt: "452 4.5.3 Too many recipients".into(),
            line_too_long: "500 5.5.6 Line too long".into(),
            closing: "421 4.7.0 {hostname} Service not available, closing transmission channel"
                .into(),
        }
    }
}

/// SMTP sink persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmtpPersona {
    pub hostname: String,
    /// EHLO response lines without codes; the first is the greeting line. A `STARTTLS` line
    /// is dropped automatically when TLS is unavailable or already active.
    pub ehlo_lines: Vec<String>,
    pub replies: SmtpReplies,
    /// Accept every `AUTH` attempt (otherwise reject them all).
    pub accept_auth: bool,
    /// Honour `STARTTLS` when the sink CA is enabled.
    pub starttls: bool,
    pub max_line_bytes: usize,
    pub max_message_bytes: usize,
    pub max_recipients: usize,
    pub max_messages: u32,
    pub max_commands: u32,
    pub max_errors: u32,
    /// Length of generated queue identifiers (upper-case hex).
    pub queue_id_len: usize,
}

impl Default for SmtpPersona {
    fn default() -> Self {
        Self {
            hostname: "mail.localdomain".into(),
            ehlo_lines: vec![
                "{hostname}".into(),
                "SIZE 10240000".into(),
                "8BITMIME".into(),
                "STARTTLS".into(),
                "AUTH PLAIN LOGIN CRAM-MD5".into(),
            ],
            replies: SmtpReplies::default(),
            accept_auth: true,
            starttls: true,
            max_line_bytes: 4_096,
            max_message_bytes: 10 << 20,
            max_recipients: 100,
            max_messages: 20,
            max_commands: 500,
            max_errors: 20,
            queue_id_len: 10,
        }
    }
}

impl SmtpPersona {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.ehlo_lines.is_empty() {
            return Err(ConfigError::new("smtp.ehlo_lines must not be empty"));
        }
        if self.max_line_bytes < 512 {
            return Err(ConfigError::new("smtp.max_line_bytes must be >= 512"));
        }
        if self.queue_id_len == 0 || self.queue_id_len > 64 {
            return Err(ConfigError::new("smtp.queue_id_len must be in 1..=64"));
        }
        let all = [
            &self.replies.greeting,
            &self.replies.helo,
            &self.replies.ok,
            &self.replies.queued,
            &self.replies.closing,
        ];
        if all
            .iter()
            .chain(self.ehlo_lines.iter().collect::<Vec<_>>().iter())
            .any(|s| s.bytes().any(|b| b == b'\r' || b == b'\n'))
        {
            return Err(ConfigError::new("smtp: replies must be single lines"));
        }
        Ok(())
    }

    fn text(&self, template: &str, id: &str) -> String {
        template
            .replace("{hostname}", &self.hostname)
            .replace("{id}", id)
    }
}

struct Session<'a> {
    shared: &'a Shared,
    persona: &'a SmtpPersona,
    r: LineIo,
    helo: Option<String>,
    mail_from: Option<String>,
    rcpts: Vec<String>,
    auth_user: Option<String>,
    messages: u32,
    errors: u32,
}

impl Session<'_> {
    async fn reply(&mut self, template: &str) -> std::io::Result<()> {
        let mut line = self.persona.text(template, "");
        line.push_str("\r\n");
        self.r.write_all(line.as_bytes()).await
    }

    async fn reply_raw(&mut self, text: &str) -> std::io::Result<()> {
        self.r.write_all(text.as_bytes()).await
    }

    fn reset(&mut self) {
        self.mail_from = None;
        self.rcpts.clear();
    }
}

/// Extracts the address of `MAIL FROM:<a> …` / `RCPT TO:<a> …`.
fn path_arg(args: &str, keyword: &str) -> Option<String> {
    let rest = args.trim_start();
    let head = rest.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = rest.get(keyword.len()..)?.trim_start();
    if let Some(inner) = rest.strip_prefix('<') {
        let end = inner.find('>')?;
        return Some(inner.get(..end)?.to_owned());
    }
    rest.split_whitespace().next().map(str::to_owned)
}

fn queue_id(shared: &Shared, len: usize) -> String {
    let mut bytes = vec![0u8; len.div_ceil(2)];
    shared.env.fill_random(&mut bytes);
    let mut id = hex::encode_upper(bytes);
    id.truncate(len);
    id
}

fn b64(line: &[u8]) -> Option<Vec<u8>> {
    STANDARD.decode(line.trim_ascii()).ok()
}

/// Serves an SMTP session on `io` (`st.ctx.tls` tells whether it is already TLS).
pub(crate) async fn serve(shared: &Shared, st: &mut ConnState, io: BoxedIo) {
    let persona = &shared.cfg.smtp;
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    let mut s = Session {
        shared,
        persona,
        r: LineIo::new(io, idle),
        helo: None,
        mail_from: None,
        rcpts: Vec::new(),
        auth_user: None,
        messages: 0,
        errors: 0,
    };
    let mut commands: u32 = 0;
    let mut first_command: Option<Vec<u8>> = None;
    let mut closing_note: Option<String> = None;
    if s.reply(&persona.replies.greeting).await.is_err() {
        finish(shared, st, &s, first_command, Some("write failed".into()));
        return;
    }
    loop {
        if commands >= persona.max_commands || s.errors >= persona.max_errors {
            let _ = s.reply(&persona.replies.closing).await;
            closing_note = Some("command or error limit reached".into());
            break;
        }
        let line = match s.r.read_line(persona.max_line_bytes).await {
            Ok(Line::Complete(l)) => l,
            Ok(Line::TooLong(_)) => {
                s.errors = s.errors.saturating_add(1);
                shared.anomaly(
                    st,
                    Protocol::Smtp,
                    AnomalyKind::LimitExceeded,
                    "command line too long",
                );
                if s.reply(&persona.replies.line_too_long).await.is_err() {
                    break;
                }
                continue;
            }
            Ok(Line::Eof(_)) => break,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    let _ = s.reply(&persona.replies.closing).await;
                    closing_note = Some("idle timeout".into());
                }
                break;
            }
        };
        commands = commands.saturating_add(1);
        if first_command.is_none() {
            first_command = Some(line.clone());
        }
        let text = lossy(&line, persona.max_line_bytes);
        let (verb, args) = match text.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.to_owned()),
            None => (text.to_ascii_uppercase(), String::new()),
        };
        let res = match verb.as_str() {
            "HELO" => {
                s.helo = Some(truncate_str(args.trim(), 255));
                s.reset();
                s.reply(&persona.replies.helo).await
            }
            "EHLO" => {
                s.helo = Some(truncate_str(args.trim(), 255));
                s.reset();
                let tls_possible = shared.tls.is_some() && persona.starttls && !st.ctx.tls;
                let lines: Vec<String> = persona
                    .ehlo_lines
                    .iter()
                    .filter(|l| tls_possible || !l.eq_ignore_ascii_case("STARTTLS"))
                    .map(|l| persona.text(l, ""))
                    .collect();
                let mut out = String::new();
                for (i, l) in lines.iter().enumerate() {
                    let sep = if i + 1 == lines.len() { ' ' } else { '-' };
                    out.push_str(&format!("250{sep}{l}\r\n"));
                }
                s.reply_raw(&out).await
            }
            "MAIL" => match path_arg(&args, "FROM:") {
                Some(addr) if s.mail_from.is_none() => {
                    s.mail_from = Some(truncate_str(&addr, 512));
                    s.reply(&persona.replies.mail_ok).await
                }
                Some(_) => {
                    s.errors = s.errors.saturating_add(1);
                    s.reply(&persona.replies.bad_sequence).await
                }
                None => {
                    s.errors = s.errors.saturating_add(1);
                    s.reply(&persona.replies.syntax).await
                }
            },
            "RCPT" => match (path_arg(&args, "TO:"), s.mail_from.is_some()) {
                (_, false) => {
                    s.errors = s.errors.saturating_add(1);
                    s.reply(&persona.replies.bad_sequence).await
                }
                (None, true) => {
                    s.errors = s.errors.saturating_add(1);
                    s.reply(&persona.replies.syntax).await
                }
                (Some(addr), true) => {
                    if s.rcpts.len() >= persona.max_recipients {
                        s.reply(&persona.replies.too_many_rcpt).await
                    } else {
                        s.rcpts.push(truncate_str(&addr, 512));
                        s.reply(&persona.replies.rcpt_ok).await
                    }
                }
            },
            "DATA" => {
                if s.mail_from.is_none() || s.rcpts.is_empty() {
                    s.errors = s.errors.saturating_add(1);
                    s.reply(&persona.replies.bad_sequence).await
                } else {
                    data(&mut s, st).await
                }
            }
            "RSET" => {
                s.reset();
                s.reply(&persona.replies.ok).await
            }
            "NOOP" => s.reply(&persona.replies.ok).await,
            "VRFY" | "EXPN" => s.reply(&persona.replies.vrfy).await,
            "QUIT" => {
                let _ = s.reply(&persona.replies.bye).await;
                break;
            }
            "STARTTLS" => {
                if !st.ctx.tls && persona.starttls && shared.tls.is_some() {
                    if s.reply(&persona.replies.starttls_ready).await.is_err() {
                        break;
                    }
                    if s.r.buffered() > 0 {
                        shared.anomaly(
                            st,
                            Protocol::Smtp,
                            AnomalyKind::PlaintextAfterStarttls,
                            "client pipelined data after STARTTLS; discarded",
                        );
                    }
                    let io = s.r.take_io();
                    match shared.terminate_tls(st, io, Vec::new()).await {
                        Some(tls_io) => {
                            s.r.replace_io(tls_io);
                            s.helo = None;
                            s.reset();
                            Ok(())
                        }
                        None => {
                            closing_note = Some("STARTTLS handshake failed".into());
                            break;
                        }
                    }
                } else {
                    s.reply(&persona.replies.tls_unavailable).await
                }
            }
            "AUTH" => auth(&mut s, st, &args).await,
            _ => {
                s.errors = s.errors.saturating_add(1);
                s.reply(&persona.replies.unknown).await
            }
        };
        if res.is_err() {
            break;
        }
        if s.messages >= persona.max_messages && s.mail_from.is_none() {
            let _ = s.reply(&persona.replies.closing).await;
            closing_note = Some("message limit reached".into());
            break;
        }
    }
    finish(shared, st, &s, first_command, closing_note);
}

fn finish(
    shared: &Shared,
    st: &ConnState,
    s: &Session<'_>,
    first_command: Option<Vec<u8>>,
    note: Option<String>,
) {
    if let Some(first) = first_command {
        shared.emit(FakeNetEvent::ClientBanner {
            ctx: st.ctx_now(shared),
            protocol: Protocol::Smtp,
            bytes: first,
        });
    }
    let mut v = shared.verdict(
        st,
        Protocol::Smtp,
        format!(
            "SMTP session helo={} messages={}",
            s.helo.as_deref().unwrap_or("-"),
            s.messages
        ),
        Answer::Sinkholed,
    );
    v.notes.extend(note);
    shared.emit(FakeNetEvent::Verdict(v));
}

async fn data(s: &mut Session<'_>, st: &mut ConnState) -> std::io::Result<()> {
    let persona = s.persona;
    let shared = s.shared;
    s.reply(&persona.replies.data_start).await?;
    let mut message: Vec<u8> = Vec::new();
    let mut size: u64 = 0;
    let mut too_big = false;
    let mut long_lines = false;
    loop {
        let line = match s.r.read_line(persona.max_line_bytes).await? {
            Line::Complete(l) => l,
            Line::TooLong(head) => {
                long_lines = true;
                head
            }
            Line::Eof(_) => {
                s.reset();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in DATA",
                ));
            }
        };
        if line == b"." {
            break;
        }
        let content = match line.strip_prefix(b".") {
            Some(rest) => rest,
            None => &line[..],
        };
        size = size.saturating_add(content.len() as u64 + 2);
        if size > persona.max_message_bytes as u64 {
            too_big = true;
            continue;
        }
        message.extend_from_slice(content);
        message.extend_from_slice(b"\r\n");
    }
    if long_lines {
        shared.anomaly(
            st,
            Protocol::Smtp,
            AnomalyKind::Malformed,
            "message line over limit (truncated)",
        );
    }
    if too_big {
        shared.anomaly(
            st,
            Protocol::Smtp,
            AnomalyKind::LimitExceeded,
            "message over size limit",
        );
        s.reset();
        return s.reply(&persona.replies.too_big).await;
    }
    let id = queue_id(shared, persona.queue_id_len);
    let sha = sha256_hex(&message);
    let mail_from = s.mail_from.clone().unwrap_or_default();
    let rcpts = s.rcpts.clone();
    shared
        .store(
            st,
            Bytes::from(message.clone()),
            ArtifactKind::MailMessage {
                mail_from: mail_from.clone(),
                rcpt_to: rcpts.clone(),
            },
        )
        .await;
    let mut v = shared.verdict(
        st,
        Protocol::Smtp,
        format!("MAIL FROM:<{mail_from}> rcpt={}", rcpts.len()),
        Answer::Sinkholed,
    );
    v.bytes_in = size;
    v.bytes_out = 0;
    v.payload = Some(shared.summarize(&message, message.len() as u64));
    v.mail = Some(MailEnvelope {
        helo: s.helo.clone(),
        mail_from,
        rcpt_to: rcpts,
        size: message.len() as u64,
        sha256: sha,
        queue_id: id.clone(),
        tls: st.ctx.tls,
        auth_user: s.auth_user.clone(),
    });
    shared.emit(FakeNetEvent::Verdict(v));
    s.messages = s.messages.saturating_add(1);
    s.reset();
    let text = persona.text(&persona.replies.queued, &id);
    s.reply_raw(&format!("{text}\r\n")).await
}

async fn read_auth_line(s: &mut Session<'_>) -> std::io::Result<Option<Vec<u8>>> {
    match s.r.read_line(s.persona.max_line_bytes).await? {
        Line::Complete(l) if l == b"*" => Ok(None),
        Line::Complete(l) => Ok(Some(l)),
        Line::TooLong(_) => Ok(None),
        Line::Eof(_) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof in AUTH",
        )),
    }
}

fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

async fn auth(s: &mut Session<'_>, st: &mut ConnState, args: &str) -> std::io::Result<()> {
    let persona = s.persona;
    let shared = s.shared;
    let mut parts = args.split_whitespace();
    let mech = parts.next().unwrap_or("").to_ascii_uppercase();
    let initial = parts.next().map(str::to_owned);
    let credential = match mech.as_str() {
        "PLAIN" => {
            let raw = match initial {
                Some(i) if i != "=" => Some(i.into_bytes()),
                Some(_) => Some(Vec::new()),
                None => {
                    s.reply_raw("334 \r\n").await?;
                    read_auth_line(s).await?
                }
            };
            let Some(decoded) = raw.as_deref().and_then(b64) else {
                return s.reply(&persona.replies.syntax).await;
            };
            let mut fields = decoded.split(|&b| b == 0);
            let authzid = fields.next().unwrap_or_default();
            let user = fields.next().unwrap_or_default();
            let pass = fields.next().unwrap_or_default();
            CapturedCredential {
                mechanism: "plain".into(),
                username: Some(text_of(user)),
                domain: (!authzid.is_empty()).then(|| text_of(authzid)),
                workstation: None,
                secret: match String::from_utf8(pass.to_vec()) {
                    Ok(p) => CapturedSecret::Plaintext { password: p },
                    Err(e) => CapturedSecret::PlaintextBytes {
                        password: e.into_bytes(),
                    },
                },
            }
        }
        "LOGIN" => {
            let user_raw = match initial {
                Some(i) => Some(i.into_bytes()),
                None => {
                    s.reply(&persona.replies.auth_user_prompt).await?;
                    read_auth_line(s).await?
                }
            };
            let Some(user) = user_raw.as_deref().and_then(b64) else {
                return s.reply(&persona.replies.syntax).await;
            };
            s.reply(&persona.replies.auth_pass_prompt).await?;
            let Some(pass) = read_auth_line(s).await?.as_deref().and_then(b64) else {
                return s.reply(&persona.replies.syntax).await;
            };
            CapturedCredential {
                mechanism: "login".into(),
                username: Some(text_of(&user)),
                domain: None,
                workstation: None,
                secret: match String::from_utf8(pass) {
                    Ok(p) => CapturedSecret::Plaintext { password: p },
                    Err(e) => CapturedSecret::PlaintextBytes {
                        password: e.into_bytes(),
                    },
                },
            }
        }
        "CRAM-MD5" => {
            let mut rnd = [0u8; 8];
            shared.env.fill_random(&mut rnd);
            let challenge = format!(
                "<{}.{}@{}>",
                u64::from_be_bytes(rnd) % 10_000_000_000,
                rsh_base::unix_seconds(shared.env.as_ref()),
                persona.hostname
            );
            s.reply_raw(&format!("334 {}\r\n", STANDARD.encode(&challenge)))
                .await?;
            let Some(resp) = read_auth_line(s).await?.as_deref().and_then(b64) else {
                return s.reply(&persona.replies.syntax).await;
            };
            let text = text_of(&resp);
            let (user, digest) = text.rsplit_once(' ').unwrap_or((text.as_str(), ""));
            CapturedCredential {
                mechanism: "cram-md5".into(),
                username: Some(user.to_owned()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: "cram-md5".into(),
                    challenge: challenge.clone().into_bytes(),
                    response: digest.as_bytes().to_vec(),
                    crackable: Some(format!(
                        "$cram_md5${}${}",
                        STANDARD.encode(&challenge),
                        STANDARD.encode(&resp)
                    )),
                },
            }
        }
        _ => return s.reply(&persona.replies.auth_unsupported).await,
    };
    let username = credential.username.clone();
    shared.emit(FakeNetEvent::Credential {
        ctx: st.ctx_now(shared),
        service: "smtp".into(),
        credential,
    });
    if persona.accept_auth {
        s.auth_user = username;
        s.reply(&persona.replies.auth_ok).await
    } else {
        s.errors = s.errors.saturating_add(1);
        s.reply(&persona.replies.auth_failed).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_args() {
        assert_eq!(
            path_arg("FROM:<a@b.c> SIZE=10", "FROM:"),
            Some("a@b.c".into())
        );
        assert_eq!(path_arg("from: <x@y>", "FROM:"), Some("x@y".into()));
        assert_eq!(path_arg("TO:bare@addr", "TO:"), Some("bare@addr".into()));
        assert_eq!(path_arg("FROM:<>", "FROM:"), Some(String::new()));
        assert_eq!(path_arg("TO:<unterminated", "TO:"), None);
        assert_eq!(path_arg("X", "FROM:"), None);
        assert_eq!(path_arg("", "FROM:"), None);
    }

    #[test]
    fn default_persona_is_valid() {
        SmtpPersona::default().validate().unwrap();
    }
}
