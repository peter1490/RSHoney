//! The SMTP command state machine.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Env, Mechanism, TlsSummary,
    TokenStep,
};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::auth;
use crate::command::{self, PathArgs, PathError, VerbParse, trim_ws};
use crate::data::DotDecoder;
use crate::events::{
    AnomalyKind, EndReason, LineEndingSeen, SmtpEvent, SmtpEventKind, StartTlsOutcome,
};
use crate::handler::{ConnectionSlot, Rated, SmtpHandler};
use crate::persona::{
    AuthCheck, BareLfPolicy, BdatCheck, ClientRates, DataCheck, DsnSyntax, EndOfData,
    EnvelopeSyntax, ErrorCount, ErrorEnforce, EtrnCheck, FinalToken, FlushPolicy,
    ForbiddenCommands, HeloCharset, HeloValidation, MailCheck, MechanismKind, OverLongLine,
    OversizeAction, ProxyCheck, ProxyCommandConfig, ProxyForm, ProxyValue, RcptCheck, SizeCount,
    SmtpPersona, SoftDelayScope, StartTlsCheck, StartTlsPipelined, SyntaxRules, VerifyBehaviour,
    ViolationAction, XclientEffects,
};
use crate::policy::{QueryPurpose, RecipientDecision, RecipientQuery};
use crate::reply::{EnhancedPlacement, Reply};
use crate::secrets::{self, Attempt, Awaits, Found, Reading, Role, Text};
use crate::sink::{
    DsnRequest, Envelope, MailParam, MessageOutcome, MessageWriter, RecipientDsn, Transfer,
};
use crate::stream::{EXCERPT, Line, READ_CHUNK, Stream, StreamError};
use crate::template::{RenderContext, Template};
use crate::{SERVICE, SmtpSummary};

/// Most reply codes recorded per command event.
const MAX_REPLY_CODES: usize = 16;
/// Most distinct capability-use events per connection.
const MAX_CAPABILITY_EVENTS: usize = 64;
/// Most XCLIENT / XFORWARD attributes kept per connection.
const MAX_PROXY_ATTRS: usize = 16;
/// Longest anomaly detail built from client text, in characters.
const MAX_DETAIL_CHARS: usize = 256;

/// What the loop does next.
#[derive(Debug)]
pub(crate) enum Flow {
    Continue,
    Close(EndReason),
}

/// Per-reply template values beyond the session ones.
#[derive(Default)]
struct Extra<'a> {
    sender: Option<&'a str>,
    recipient: Option<&'a str>,
    command: Option<&'a str>,
    queue_id: Option<&'a str>,
    size: Option<u64>,
    chunk_size: Option<u64>,
    mechanism: Option<&'a str>,
    challenge: Option<&'a str>,
    param: Option<&'a str>,
    value: Option<&'a str>,
    address: Option<&'a str>,
    domain: Option<&'a str>,
    notify: Option<&'a str>,
    orcpt: Option<&'a str>,
}

struct Helo {
    name: String,
    esmtp: bool,
}

/// Why an XCLIENT or XFORWARD line was refused.
struct ProxyRefusal<'a> {
    reply: &'a Reply,
    name: Option<String>,
    value: Option<String>,
}

/// The attributes of an XCLIENT or XFORWARD line, or the first thing wrong with it.
fn proxy_attributes<'a>(
    c: &'a ProxyCommandConfig,
    arg: &[u8],
) -> Result<Vec<MailParam>, ProxyRefusal<'a>> {
    let refuse = |reply: &'a Reply, name: Option<&str>, value: Option<&str>| ProxyRefusal {
        reply,
        name: name.map(str::to_owned),
        value: value.map(str::to_owned),
    };
    let unknown = c.bad_attribute.as_ref().unwrap_or(&c.syntax);
    let not_a_pair = c.not_a_pair.as_ref().unwrap_or(unknown);
    let mut attrs: Vec<MailParam> = Vec::new();
    for tok in arg
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|t| !t.is_empty())
    {
        if attrs.len() >= MAX_PROXY_ATTRS {
            return Err(refuse(&c.syntax, None, None));
        }
        let Some(eq) = tok.iter().position(|&b| b == b'=') else {
            return Err(refuse(not_a_pair, None, None));
        };
        let (name, value) = tok.split_at(eq);
        let value = value.get(1..).unwrap_or(&[]);
        if c.require_value && value.is_empty() {
            return Err(refuse(not_a_pair, None, None));
        }
        // With a list of attributes anything else is simply an unknown name.
        if c.attributes.is_empty()
            && (name.is_empty()
                || !name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'))
        {
            return Err(refuse(not_a_pair, None, None));
        }
        if c.max_value_length.is_some_and(|max| value.len() > max) {
            let reply = c
                .value_too_long
                .as_ref()
                .or(c.bad_value.as_ref())
                .unwrap_or(&c.syntax);
            return Err(refuse(reply, None, None));
        }
        let sent = String::from_utf8_lossy(name).into_owned();
        let name = sent.to_ascii_uppercase();
        if !c.attributes.is_empty() && !c.attributes.contains(&name) {
            return Err(refuse(unknown, Some(&sent), None));
        }
        let mut bytes = command::xtext_decode_bytes(&String::from_utf8_lossy(value))
            .unwrap_or_else(|| value.to_vec());
        if c.values_end_at_nul
            && let Some(nul) = bytes.iter().position(|&b| b == 0)
        {
            bytes.truncate(nul);
        }
        let value = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(rule) = c.values.get(&name)
            && !proxy_value_ok(rule, &value)
        {
            let reply = c.bad_value.as_ref().unwrap_or(&c.syntax);
            let shown = match c.value_mask {
                Some(mask) => masked(&bytes, mask, &rule.echo_masked),
                None => value,
            };
            return Err(refuse(reply, Some(&name), Some(&shown)));
        }
        attrs.retain(|a| a.keyword != name);
        attrs.push(MailParam {
            keyword: name,
            value: Some(value),
        });
    }
    Ok(attrs)
}

/// A refused value as the reply shows it: `mask` for each byte that is not part of a
/// printable UTF-8 character and for each character of `also`.
fn masked(bytes: &[u8], mask: char, also: &str) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            out.push(if c.is_ascii_control() || also.contains(c) {
                mask
            } else {
                c
            });
        }
        out.extend(chunk.invalid().iter().map(|_| mask));
    }
    out
}

/// Keeps one entry per attribute, the latest claim.
fn merge_attributes(kept: &mut Vec<MailParam>, new: Vec<MailParam>) {
    for a in new {
        kept.retain(|x| x.keyword != a.keyword);
        if kept.len() < MAX_PROXY_ATTRS {
            kept.push(a);
        }
    }
}

/// The address an `ADDR` value names: dotted IPv4, or `IPV6:` and an IPv6 address.
fn claimed_ip(value: &str) -> Option<IpAddr> {
    match value.split_at_checked(5) {
        Some((tag, rest)) if tag.eq_ignore_ascii_case("IPV6:") => {
            rest.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        }
        _ => value.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
    }
}

fn proxy_value_ok(rule: &ProxyValue, value: &str) -> bool {
    if rule.words.iter().any(|w| w.eq_ignore_ascii_case(value)) {
        return true;
    }
    if rule.max_length.is_some_and(|max| value.len() > max) {
        return false;
    }
    match rule.form {
        None => false,
        Some(ProxyForm::Ipv4) => value.parse::<Ipv4Addr>().is_ok(),
        Some(ProxyForm::Ip) => claimed_ip(value).is_some(),
        Some(ProxyForm::Number) => !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
        Some(ProxyForm::Hostname) => is_hostname(value),
    }
}

fn is_hostname(value: &str) -> bool {
    !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether an EHLO keyword line is the one for `keyword`.
fn first_word_is(line: &Template, keyword: &str) -> bool {
    line.source()
        .split(|c: char| c.is_whitespace() || c == '=')
        .find(|w| !w.is_empty())
        .is_some_and(|w| w.eq_ignore_ascii_case(keyword))
}

/// Capabilities derived from one EHLO keyword list.
#[derive(Default, Clone)]
struct Caps {
    keywords: BTreeSet<String>,
    auth_mechs: Vec<String>,
}

impl Caps {
    fn from_list(list: &[Template]) -> Self {
        let mut c = Caps::default();
        for t in list {
            let mut toks = t.source().split_whitespace();
            let Some(first) = toks.next() else { continue };
            let (kw, inline) = match first.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (first, None),
            };
            let kw = kw.to_ascii_uppercase();
            if kw == "AUTH" {
                for m in inline.into_iter().chain(toks) {
                    let m = m.to_ascii_uppercase();
                    if !m.is_empty() && !c.auth_mechs.contains(&m) {
                        c.auth_mechs.push(m);
                    }
                }
            }
            c.keywords.insert(kw);
        }
        c
    }

    fn has(&self, kw: &str) -> bool {
        self.keywords.contains(kw)
    }
}

/// A message being received (DATA or BDAT).
struct Incoming {
    envelope: Envelope,
    writer: Option<Box<dyn MessageWriter>>,
    sink_error: bool,
    size: u64,
    stored: u64,
    hasher: Sha256,
    truncated: bool,
    lines: LineCount,
}

/// Size with every line counted as content plus CRLF ([`SizeCount::NormalisedLines`]).
#[derive(Default)]
struct LineCount {
    total: u64,
    current: u64,
    last_cr: bool,
}

impl LineCount {
    fn feed(&mut self, chunk: &[u8]) {
        for piece in chunk.split_inclusive(|&b| b == b'\n') {
            match piece.split_last() {
                Some((b'\n', content)) => {
                    let cr = match content.last() {
                        Some(&b) => b == b'\r',
                        None => self.last_cr,
                    };
                    let len = self
                        .current
                        .saturating_add(content.len() as u64)
                        .saturating_sub(u64::from(cr));
                    self.total = self.total.saturating_add(len).saturating_add(2);
                    self.current = 0;
                    self.last_cr = false;
                }
                Some((&last, _)) => {
                    self.current = self.current.saturating_add(piece.len() as u64);
                    self.last_cr = last == b'\r';
                }
                None => {}
            }
        }
    }

    fn value(&self) -> u64 {
        if self.current > 0 {
            self.total.saturating_add(self.current).saturating_add(2)
        } else {
            self.total
        }
    }
}

impl Incoming {
    /// `{size}` of the message under the persona's counting rule.
    fn counted(&self, rule: SizeCount) -> u64 {
        match rule {
            SizeCount::Raw => self.size,
            SizeCount::NormalisedLines => self.lines.value(),
        }
    }

    async fn absorb(&mut self, chunk: &[u8], limit: Option<u64>) {
        if chunk.is_empty() {
            return;
        }
        self.lines.feed(chunk);
        let len = chunk.len() as u64;
        let room = limit.map_or(u64::MAX, |l| l.saturating_sub(self.stored));
        let take = usize::try_from(room.min(len)).unwrap_or(chunk.len());
        self.size = self.size.saturating_add(len);
        if limit.is_some_and(|l| self.size > l) {
            self.truncated = true;
        }
        let part = chunk.get(..take).unwrap_or(&[]);
        if part.is_empty() {
            return;
        }
        self.hasher.update(part);
        self.stored = self.stored.saturating_add(part.len() as u64);
        if !self.sink_error
            && let Some(w) = self.writer.as_mut()
            && w.write(part).await.is_err()
        {
            self.sink_error = true;
        }
    }

    /// Finishes the sink write. Returns the outcome and whether the sink stored it.
    async fn finish(
        self,
        complete: bool,
        will_accept: bool,
        queue_id: Option<String>,
    ) -> (Envelope, MessageOutcome, bool) {
        let outcome = MessageOutcome {
            size: self.size,
            stored: self.stored,
            sha256: hex::encode(self.hasher.finalize()),
            truncated: self.truncated,
            complete,
            will_accept,
            queue_id,
        };
        let ok = match self.writer {
            Some(w) => w.finish(outcome.clone()).await.is_ok() && !self.sink_error,
            None => false,
        };
        (self.envelope, outcome, ok)
    }
}

struct Transaction {
    mail_from: String,
    params: Vec<MailParam>,
    rcpts: Vec<String>,
    body: Option<String>,
    smtputf8: bool,
    declared_size: Option<u64>,
    bdat: Option<Incoming>,
    rcpt_params: Vec<Vec<MailParam>>,
    ret: Option<String>,
    envid: Option<String>,
    dsn_rcpts: Vec<RecipientDsn>,
}

/// What MAIL parameters declared.
#[derive(Default)]
struct MailFacts {
    body: Option<String>,
    smtputf8: bool,
    size: Option<u64>,
    ret: Option<String>,
    envid: Option<String>,
}

/// A refused MAIL or RCPT parameter: the reply and the parameter as sent.
type ParamRefusal<'a> = (&'a Reply, Option<String>);

/// A cut line holding a secret.
struct Cut {
    /// What has arrived of the whole line, up to `limits.max_secret_bytes`.
    bytes: Vec<u8>,
    /// The attempt under way when it began.
    attempt: Option<Attempt>,
    /// Handling its first piece made a credential event.
    recorded: bool,
}

/// Outcome of reading one SASL response line.
enum Sasl {
    Data(Vec<u8>),
    Cancel,
    Stop(Flow),
}

pub(crate) struct Session {
    conn: ConnInfo,
    persona: Arc<SmtpPersona>,
    handler: Arc<dyn SmtpHandler>,
    env: Arc<dyn Env>,
    stream: Stream,
    caps: [Caps; 4],
    start: Duration,
    deadline: Instant,
    seq: u64,
    helo: Option<Helo>,
    tls: Option<TlsSummary>,
    auth: Option<String>,
    tx: Option<Transaction>,
    messages: u32,
    errors: u32,
    error_limit_pending: bool,
    /// The line being read was cut at `limits.command_line_split`.
    split_line: bool,
    /// The authentication attempt under way, or one whose responses may still come.
    attempt: Option<Attempt>,
    /// A line holding a secret that arrives in pieces, being put back together.
    cut: Option<Cut>,
    /// The count of failures `auth.failure_penalty` held against the client when the current
    /// exchange began.
    penalty_seen: u32,
    /// The command being handled made its own credential event.
    recorded: bool,
    /// The command line being handled holds a secret.
    line_secret: bool,
    /// None of it, the verb included, goes in any event but a credential.
    line_hidden: bool,
    /// The start of a line that was dropped before the rest of it arrived.
    tail: Vec<u8>,
    /// The secret being read has its credential event already: it arrived in two parts.
    salvaged: bool,
    /// It holds one behind a bare CR or LF: no event carries what follows the first one.
    hidden_tail: bool,
    commands: u32,
    credentials: u32,
    replies_this_cmd: Vec<u16>,
    used_caps: BTreeSet<(String, Option<String>)>,
    /// A refused BDAT chunk left a failed transfer (`data.bdat_discarded`).
    bdat_failed: bool,
    junk: u32,
    /// What XCLIENT has claimed so far, one entry per attribute.
    xclient: Vec<MailParam>,
    xforward: Vec<MailParam>,
    /// The `ADDR` an XCLIENT claimed, where the persona lets claims act. `Some(None)`: the
    /// claim says the address is unknown.
    claimed_address: Option<Option<IpAddr>>,
    /// The `LOGIN` of the latest XCLIENT, where the persona counts it as authentication.
    xclient_login: Option<String>,
}

impl Session {
    pub fn new(
        io: rsh_base::BoxedIo,
        conn: ConnInfo,
        persona: Arc<SmtpPersona>,
        handler: Arc<dyn SmtpHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let k = &persona.ehlo.keywords;
        let caps = [
            Caps::from_list(k.for_state(false, false)),
            Caps::from_list(k.for_state(true, false)),
            Caps::from_list(k.for_state(false, true)),
            Caps::from_list(k.for_state(true, true)),
        ];
        let deadline = Instant::now() + Duration::from_secs(persona.limits.max_session_secs);
        let stream = Stream::new(
            io,
            handler.clone(),
            persona.limits.max_session_input_bytes,
            Duration::from_secs(persona.limits.write_timeout_secs),
            deadline,
            (
                Duration::from_millis(persona.limits.close_grace_ms),
                persona.limits.close_grace_bytes,
            ),
        );
        let start = env.monotonic();
        let tls = conn.tls.clone();
        Self {
            conn,
            persona,
            handler,
            env,
            stream,
            caps,
            start,
            deadline,
            seq: 0,
            helo: None,
            tls,
            auth: None,
            tx: None,
            messages: 0,
            errors: 0,
            error_limit_pending: false,
            split_line: false,
            attempt: None,
            cut: None,
            recorded: false,
            penalty_seen: 0,
            line_secret: false,
            line_hidden: false,
            tail: Vec::new(),
            salvaged: false,
            hidden_tail: false,
            commands: 0,
            credentials: 0,
            replies_this_cmd: Vec::new(),
            used_caps: BTreeSet::new(),
            bdat_failed: false,
            junk: 0,
            xclient: Vec::new(),
            xforward: Vec::new(),
            claimed_address: None,
            xclient_login: None,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Driver
    // -----------------------------------------------------------------------------------------

    pub async fn run(mut self) -> SmtpSummary {
        self.emit(SmtpEventKind::SessionStart {
            tls: self.tls.is_some(),
        });
        // Held until the session ends.
        let (_slot, over) = self.count_connection();
        // Counted even when the connection is already one too many.
        let too_often = self.over_rate(Rated::Connection);
        let first = match over.or(too_often) {
            Some(reply) => match self.send(&reply, &Extra::default()).await {
                Flow::Continue => Flow::Close(EndReason::PolicyClose),
                close => close,
            },
            None => self.greet().await,
        };
        let reason = match first {
            Flow::Continue => loop {
                if let Flow::Close(r) = self.next_command().await {
                    break r;
                }
            },
            Flow::Close(r) => r,
        };
        self.record_unprocessed();
        self.end_cut();
        self.abandon_attempt();
        self.abort_transaction().await;
        self.stream.close().await;
        // A write that failed is why the session ends, whatever stopped the reading after it.
        let reason = self.stream.gone_error().map_or(reason, write_failure);
        self.emit(SmtpEventKind::SessionEnd(reason.clone()));
        let elapsed = self.env.monotonic().saturating_sub(self.start);
        SmtpSummary {
            end_reason: reason,
            client_name: self.helo.as_ref().map(|h| h.name.clone()),
            esmtp: self.helo.as_ref().is_some_and(|h| h.esmtp),
            tls: self.tls.clone(),
            authenticated_as: self.auth.clone(),
            commands: self.commands,
            errors: self.errors,
            credentials: self.credentials,
            messages: self.messages,
            bytes_in: self.stream.bytes_in,
            bytes_out: self.stream.bytes_out,
            peak_buffered: self.stream.peak,
            duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Counts this connection for `limits.client_connections`; the reply is given when it
    /// is one too many.
    fn count_connection(&self) -> (Option<ConnectionSlot>, Option<Reply>) {
        let p = &self.persona;
        let exempt = p.xclient.as_ref().is_some_and(|x| x.allowed);
        let Some(limit) = p.limits.client_connections.as_ref().filter(|_| !exempt) else {
            return (None, None);
        };
        let Some(counter) = self.handler.connection_counter() else {
            return (None, None);
        };
        let slot = counter.enter(self.conn.local.port(), self.conn.peer.ip());
        let over = (slot.count() > limit.max).then(|| limit.reply.clone());
        (Some(slot), over)
    }

    /// `limits.client_rates`, unless this client is not limited: one that may send XCLIENT.
    fn client_rates(&self) -> Option<&ClientRates> {
        let p = &self.persona;
        if p.xclient.as_ref().is_some_and(|x| x.allowed) {
            return None;
        }
        p.limits.client_rates.as_ref()
    }

    /// Counts one event of `what`; how many the current window then holds.
    fn count_event(&self, what: Rated) -> Option<u32> {
        let window = Duration::from_secs(self.client_rates()?.window_secs);
        Some(self.handler.connection_counter()?.record(
            what,
            self.conn.local.port(),
            self.conn.peer.ip(),
            self.env.monotonic(),
            window,
        ))
    }

    /// Counts one event of `what`; the reply when it is one too many.
    fn over_rate(&self, what: Rated) -> Option<Reply> {
        let rates = self.client_rates()?;
        let limit = match what {
            Rated::Connection => &rates.connections,
            Rated::Auth => &rates.auth,
            Rated::Mail => &rates.mail,
            Rated::Recipient => &rates.recipients,
            // Two replies of its own.
            Rated::TlsSession => return None,
        };
        let limit = limit.as_ref()?;
        (self.count_event(what)? > limit.max).then(|| limit.reply.clone())
    }

    /// The reply to `STARTTLS` when the client has made too many TLS sessions.
    fn starttls_too_often(&self) -> Option<Reply> {
        let limit = self.client_rates()?.new_tls_sessions.as_ref()?;
        let count = self.handler.connection_counter()?.rate(
            Rated::TlsSession,
            self.conn.local.port(),
            self.conn.peer.ip(),
            self.env.monotonic(),
        );
        (count > limit.max).then(|| limit.refused.clone())
    }

    /// Counts the TLS session just made; the last words when it is one too many.
    fn tls_session_too_many(&self) -> Option<Reply> {
        let limit = self.client_rates()?.new_tls_sessions.as_ref()?;
        (self.count_event(Rated::TlsSession)? > limit.max).then(|| limit.closed.clone())
    }

    async fn greet(&mut self) -> Flow {
        let p = self.persona.clone();
        let g = &p.greeting;
        let window = if g.delay_ms > 0 {
            g.delay_ms
        } else {
            g.early_talker_window_ms
        };
        if window > 0 || g.early_talker_pending_check {
            let delay = Duration::from_millis(window);
            let started = Instant::now();
            let arrived = if window > 0 {
                self.stream.fill(delay).await
            } else {
                self.stream.fill_arrived().await
            };
            match arrived {
                Ok(()) => {
                    let raw = self.stream.excerpt();
                    let secret = self.holds_secret();
                    self.input_anomaly(
                        AnomalyKind::EarlyTalker,
                        "client sent data before the greeting".into(),
                        &raw,
                        secret,
                    );
                    match &g.early_talker {
                        ViolationAction::Tolerate => {
                            tokio::time::sleep(delay.saturating_sub(started.elapsed())).await;
                        }
                        ViolationAction::DiscardInput => {
                            tokio::time::sleep(delay.saturating_sub(started.elapsed())).await;
                            self.drop_input();
                        }
                        ViolationAction::Reject { reply } => {
                            return self.send_final(reply, EndReason::PolicyClose).await;
                        }
                    }
                }
                Err(StreamError::Timeout) => {}
                Err(e) => return self.read_failure(e, "greeting").await,
            }
        }
        self.send(&g.reply, &Extra::default()).await
    }

    async fn next_command(&mut self) -> Flow {
        let p = self.persona.clone();
        let Some(timeout) = self.remaining(p.timeouts.command()) else {
            return self.session_limit().await;
        };
        let line = match self
            .stream
            .read_line(
                p.limits.command_line_max,
                timeout,
                p.syntax.line_ending,
                p.limits.command_line_split.map(|s| s.bytes),
            )
            .await
        {
            Ok(l) => l,
            Err(e) => return self.read_failure(e, "command").await,
        };
        self.commands = self.commands.saturating_add(1);
        self.replies_this_cmd.clear();
        let content = command_text(&line.content, &p.syntax);
        let parsed = command::split_verb(content, &p.syntax);
        let verb_label = match &parsed {
            VerbParse::Empty => String::new(),
            VerbParse::Invalid { label } => label.clone(),
            VerbParse::Verb { verb, .. } => verb.clone(),
        };
        self.recorded = false;
        // Read for a secret before it is handled: what is buffered behind it, and what every
        // event may carry, depend on it.
        let (role, found) = self.take_line(&line);
        self.line_secret = role != Role::Plain || secrets::has_argument(&line.content);
        self.line_hidden = role == Role::Response;
        self.line_anomalies(&line, self.line_secret);
        let mut flow = self.handle_line(&line, content, parsed).await;
        if self.recorded
            && let Some(cut) = self.cut.as_mut()
        {
            cut.recorded = true;
        }
        if !line.more {
            self.end_cut();
        }
        // The last piece of a split line may end the connection.
        self.split_line |= line.more;
        if !line.more
            && std::mem::take(&mut self.split_line)
            && p.limits.command_line_split.is_some_and(|s| s.close_after)
            && matches!(flow, Flow::Continue)
        {
            flow = Flow::Close(EndReason::PolicyClose);
        }
        if let Some(found) = found
            && !self.recorded
        {
            self.record_found(found);
        }
        let (verb, raw, redacted) = match role {
            Role::Response => (String::new(), Vec::new(), true),
            Role::Auth { keep } => (verb_label, secrets::kept(&line.content, keep), true),
            // A user name given with AUTH goes with the credential it led to.
            Role::Plain if self.recorded && secrets::has_auth_argument(&line.content) => {
                (verb_label, secrets::kept(&line.content, 2), true)
            }
            Role::Plain => (verb_label, line.content.clone(), false),
        };
        self.line_secret = false;
        self.line_hidden = false;
        let replies = std::mem::take(&mut self.replies_this_cmd);
        self.emit(SmtpEventKind::Command {
            verb,
            raw,
            redacted,
            line_ending: line.ending,
            replies,
        });
        self.hidden_tail = false;
        flow
    }

    async fn handle_line(&mut self, line: &Line, content: &[u8], parsed: VerbParse<'_>) -> Flow {
        let p = self.persona.clone();
        if self.error_limit_pending {
            return self
                .send_final(&p.errors.reply, EndReason::ErrorLimit)
                .await;
        }
        if line.too_long {
            let excerpt = line
                .content
                .get(..line.content.len().min(EXCERPT))
                .unwrap_or(&[]);
            let secret = self.line_secret;
            self.input_anomaly(
                AnomalyKind::OverLongLine,
                format!("command line of {} bytes", line.length),
                excerpt,
                secret,
            );
            match &p.limits.over_long_line {
                OverLongLine::Reply { reply } => return self.send(reply, &Extra::default()).await,
                OverLongLine::Disconnect { reply: Some(r) } => {
                    return self.send_final(r, EndReason::PolicyClose).await;
                }
                OverLongLine::Disconnect { reply: None } => {
                    return Flow::Close(EndReason::PolicyClose);
                }
                OverLongLine::Truncate => {}
            }
        }
        if !matches!(parsed, VerbParse::Empty) {
            if let Some(r) = &p.replies.invalid_utf8
                && std::str::from_utf8(content).is_err()
            {
                let secret = self.line_secret;
                self.input_anomaly(
                    AnomalyKind::InvalidUtf8,
                    "command line is not valid UTF-8".into(),
                    content,
                    secret,
                );
                return self.send(r, &Extra::default()).await;
            }
            if let Some(f) = &p.replies.forbidden
                && let Some(why) = forbidden_line(f, content, &p.syntax)
            {
                let secret = self.line_secret;
                self.input_anomaly(AnomalyKind::ForbiddenCommand, why.into(), content, secret);
                return self.send(&f.reply, &Extra::default()).await;
            }
        }
        let (verb, known) = match &parsed {
            VerbParse::Verb { verb, .. } => (verb.as_str(), self.is_served(verb)),
            _ => ("", false),
        };
        let pipe = &p.pipelining;
        // The rest of a split line is input waiting, buffered yet or not.
        if (self.stream.buffered() > 0 || line.more)
            && verb != "STARTTLS"
            && !pipe.exempt.iter().any(|v| v == verb)
            && (known || pipe.check_unknown_commands)
        {
            if self.pipelining_violation(verb) {
                let raw = self.stream.excerpt();
                let secret = self.holds_secret();
                let after = if self.line_hidden {
                    "a SASL response".to_owned()
                } else {
                    format!("{verb:?}")
                };
                self.input_anomaly(
                    AnomalyKind::PipeliningViolation,
                    format!("input pipelined after {after}"),
                    &raw,
                    secret,
                );
                match &pipe.violation {
                    ViolationAction::Tolerate => {}
                    ViolationAction::DiscardInput => {
                        self.drop_input();
                    }
                    ViolationAction::Reject { reply } => {
                        return self.send(reply, &Extra::default()).await;
                    }
                }
            } else {
                self.capability_used("PIPELINING", None);
            }
        }
        match parsed {
            VerbParse::Empty => {
                let r = p
                    .replies
                    .empty_command
                    .as_ref()
                    .unwrap_or(&p.replies.unknown_command);
                self.send(r, &Extra::default()).await
            }
            VerbParse::Invalid { label } => {
                let extra = Extra {
                    command: Some(&label),
                    ..Extra::default()
                };
                self.send(&p.replies.unknown_command, &extra).await
            }
            VerbParse::Verb { verb, args } => match self.dispatch(&verb, args, line).await {
                Flow::Continue => self.count_junk(&verb).await,
                close => close,
            },
        }
    }

    /// The verb is answered by something other than the unknown-command reply.
    fn is_served(&self, verb: &str) -> bool {
        let p = &self.persona;
        if p.custom_commands.contains_key(verb) {
            return true;
        }
        if p.disabled_commands.iter().any(|v| v == verb) {
            return false;
        }
        match verb {
            "HELO" | "EHLO" | "MAIL" | "RCPT" | "DATA" | "RSET" | "NOOP" | "HELP" | "QUIT"
            | "VRFY" | "EXPN" | "STARTTLS" | "AUTH" => true,
            "BDAT" => self.caps().has("CHUNKING"),
            "ETRN" => p.etrn.is_some(),
            "XCLIENT" => p.xclient.is_some(),
            "XFORWARD" => p.xforward.is_some(),
            _ => false,
        }
    }

    /// Counts a command without effect; past the persona's limit it counts as an error.
    async fn count_junk(&mut self, verb: &str) -> Flow {
        let p = self.persona.clone();
        let Some(j) = &p.errors.junk else {
            return Flow::Continue;
        };
        if !j.commands.iter().any(|v| v == verb) {
            return Flow::Continue;
        }
        let before = self.junk;
        self.junk = self.junk.saturating_add(1);
        if before < j.limit {
            return Flow::Continue;
        }
        self.errors = self.errors.saturating_add(1);
        self.check_error_limit().await
    }

    async fn dispatch(&mut self, verb: &str, args: &[u8], line: &Line) -> Flow {
        let p = self.persona.clone();
        if let Some(r) = p.custom_commands.get(verb) {
            let extra = Extra {
                command: Some(verb),
                ..Extra::default()
            };
            return self.send(r, &extra).await;
        }
        if !self.is_served(verb) {
            let extra = Extra {
                command: Some(verb),
                ..Extra::default()
            };
            return self.send(&p.replies.unknown_command, &extra).await;
        }
        if let Some(required) = &p.starttls.required
            && self.tls.is_none()
            && !required.exempt.iter().any(|v| v == verb)
        {
            let extra = Extra {
                command: Some(verb),
                ..Extra::default()
            };
            return self.send(&required.reply, &extra).await;
        }
        match verb {
            "HELO" => self.cmd_hello(args, line, false).await,
            "EHLO" => self.cmd_hello(args, line, true).await,
            "MAIL" => self.cmd_mail(args).await,
            "RCPT" => self.cmd_rcpt(args).await,
            "DATA" => self.cmd_data(args).await,
            "BDAT" => self.cmd_bdat(args).await,
            "RSET" => self.cmd_rset(args).await,
            "NOOP" => self.send(&p.replies.noop, &Extra::default()).await,
            "HELP" => self.send(&p.replies.help, &Extra::default()).await,
            "QUIT" => {
                let _ = self.send_final(&p.replies.quit, EndReason::Quit).await;
                Flow::Close(EndReason::Quit)
            }
            "VRFY" => self.cmd_verify(args, QueryPurpose::Vrfy).await,
            "EXPN" => self.cmd_verify(args, QueryPurpose::Expn).await,
            "STARTTLS" => self.cmd_starttls(args).await,
            "AUTH" => self.cmd_auth(args).await,
            "ETRN" => self.cmd_etrn(args).await,
            "XCLIENT" => self.cmd_proxy(args, line, true).await,
            "XFORWARD" => self.cmd_proxy(args, line, false).await,
            _ => {
                let extra = Extra {
                    command: Some(verb),
                    ..Extra::default()
                };
                self.send(&p.replies.unknown_command, &extra).await
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Commands
    // -----------------------------------------------------------------------------------------

    async fn cmd_hello(&mut self, args: &[u8], line: &Line, esmtp: bool) -> Flow {
        let p = self.persona.clone();
        let name = trim_ws(args);
        if name.is_empty() {
            let r = if esmtp {
                &p.ehlo.syntax
            } else {
                &p.helo.syntax
            };
            return self.send(r, &Extra::default()).await;
        }
        if let Some(v) = &p.helo.validation
            && let Err(why) = validate_helo(name, v)
        {
            let secret = self.line_secret || secrets::holds(None, name);
            self.input_anomaly(
                AnomalyKind::InvalidHeloName,
                format!(
                    "{} name refused: {why}",
                    if esmtp { "EHLO" } else { "HELO" }
                ),
                name,
                secret,
            );
            let reply = if esmtp {
                v.ehlo_reply.as_ref().or(v.reply.as_ref())
            } else {
                v.reply.as_ref()
            };
            if let Some(r) = reply {
                let shown = String::from_utf8_lossy(name).into_owned();
                let extra = Extra {
                    param: Some(&shown),
                    ..Extra::default()
                };
                return self.send(r, &extra).await;
            }
        }
        let name: String = String::from_utf8_lossy(name).chars().take(255).collect();
        self.abort_transaction().await;
        self.helo = Some(Helo {
            name: name.clone(),
            esmtp,
        });
        self.emit(SmtpEventKind::ClientGreeting {
            verb: if esmtp { "EHLO" } else { "HELO" }.into(),
            name,
            raw: line.content.clone(),
        });
        if esmtp {
            let reply = self.ehlo_reply();
            self.send(&reply, &Extra::default()).await
        } else {
            self.send(&p.helo.reply, &Extra::default()).await
        }
    }

    fn ehlo_reply(&self) -> Reply {
        let p = &self.persona;
        let mut text = Vec::with_capacity(8);
        text.push(p.ehlo.first_line.clone());
        let withdrawn = self.xclient_withdrawn();
        text.extend(
            p.ehlo
                .keywords
                .for_state(self.tls.is_some(), self.auth.is_some())
                .iter()
                .filter(|t| !(withdrawn && first_word_is(t, "XCLIENT")))
                .cloned(),
        );
        Reply {
            code: 250,
            enhanced: None,
            text,
            enhanced_on: EnhancedPlacement::EveryLine,
            raw: None,
            delay_ms: 0,
            close: false,
            error: Some(false),
        }
    }

    async fn cmd_mail(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let parsed = command::parse_path(args, b"FROM:", &p.syntax, true, p.limits.max_path_length);
        for check in &p.check_order.mail {
            // Counted once `FROM:` and something after it are there.
            if matches!(check, MailCheck::Syntax)
                && !matches!(parsed, Err(PathError::Command))
                && let Some(r) = self.over_rate(Rated::Mail)
            {
                return self.send(&r, &Extra::default()).await;
            }
            let refusal = match check {
                MailCheck::NeedHelo => {
                    (p.syntax.require_helo && self.helo.is_none()).then_some(&p.replies.need_helo)
                }
                MailCheck::Nested => self.tx.is_some().then_some(&p.mail.nested),
                MailCheck::AfterBdat => p
                    .mail
                    .after_bdat
                    .as_ref()
                    .filter(|_| self.tx.is_none() && self.bdat_failed),
                MailCheck::TooManyMessages => p
                    .limits
                    .max_messages
                    .filter(|max| self.messages >= *max)
                    .map(|_| p.mail.too_many_messages.as_ref().unwrap_or(&p.mail.nested)),
                MailCheck::AuthRequired => (p.auth.required_for_mail
                    && self.decision_login().is_none())
                .then_some(&p.mail.auth_required),
                MailCheck::Syntax => match &parsed {
                    Err(PathError::Address) => {
                        Some(p.mail.address_syntax.as_ref().unwrap_or(&p.mail.syntax))
                    }
                    Err(PathError::Command | PathError::Params) => Some(&p.mail.syntax),
                    Ok(path) => (!path.address.is_empty() && self.unroutable(&p, &path.address))
                        .then(|| p.mail.address_syntax.as_ref().unwrap_or(&p.mail.syntax)),
                },
            };
            if let Some(r) = refusal {
                return self.send(r, &Extra::default()).await;
            }
        }
        let Ok(path) = parsed else {
            return self.send(&p.mail.syntax, &Extra::default()).await;
        };
        let mut checked = self.mail_params(&p, &path);
        if checked.is_ok()
            && (path.domain_non_ascii
                || (path.non_ascii && p.syntax.require_smtputf8_for_non_ascii))
            && !checked.as_ref().is_ok_and(|f| f.smtputf8)
        {
            checked = Err((
                p.mail.address_syntax.as_ref().unwrap_or(&p.mail.syntax),
                None,
            ));
        }
        if let Ok(f) = &checked
            && let (Some(declared), Some(max), true) = (
                f.size,
                p.limits.max_message_size,
                p.limits.check_declared_size_at_mail,
            )
            && declared > max
        {
            checked = Err((&p.mail.size_exceeded, None));
        }
        self.emit(SmtpEventKind::MailFrom {
            address: path.address.clone(),
            params: path.params.clone(),
            accepted: checked.is_ok(),
        });
        let facts = match checked {
            Ok(f) => f,
            Err((r, param)) => {
                let size = path
                    .params
                    .iter()
                    .find(|x| x.keyword == "SIZE")
                    .and_then(|x| x.value.as_deref())
                    .and_then(|v| v.parse::<u64>().ok());
                let extra = Extra {
                    sender: Some(&path.address),
                    size,
                    param: param.as_deref(),
                    ..Extra::default()
                };
                return self.send(r, &extra).await;
            }
        };
        if facts.size.is_some() {
            self.capability_used("SIZE", None);
        }
        if let Some(b) = &facts.body {
            self.capability_used("8BITMIME", Some(b.clone()));
        }
        if facts.smtputf8 {
            self.capability_used("SMTPUTF8", None);
        }
        if let Some(detail) = dsn_detail(&path.params) {
            self.capability_used("DSN", Some(detail));
        }
        self.bdat_failed = false;
        let size = facts.size;
        self.tx = Some(Transaction {
            mail_from: path.address.clone(),
            params: path.params,
            rcpts: Vec::new(),
            body: facts.body,
            smtputf8: facts.smtputf8,
            declared_size: facts.size,
            bdat: None,
            rcpt_params: Vec::new(),
            ret: facts.ret,
            envid: facts.envid,
            dsn_rcpts: Vec::new(),
        });
        let extra = Extra {
            sender: Some(&path.address),
            size,
            ..Extra::default()
        };
        self.send(&p.mail.ok, &extra).await
    }

    /// Checks the MAIL parameters against the advertised extensions and the persona's rules.
    fn mail_params<'p>(
        &self,
        p: &'p SmtpPersona,
        path: &PathArgs,
    ) -> Result<MailFacts, ParamRefusal<'p>> {
        let m = &p.mail;
        let esmtp = self.helo.as_ref().is_some_and(|h| h.esmtp);
        let caps = self.caps();
        let mut facts = MailFacts::default();
        let mut seen = BTreeSet::new();
        for (i, prm) in path.params.iter().enumerate() {
            let raw = path.raw_params.get(i).cloned();
            let kw = prm.keyword.as_str();
            let repeated = !seen.insert(kw);
            if repeated && !m.allow_duplicate_params {
                return Err((&m.param_syntax, raw));
            }
            let needed = match kw {
                "SIZE" => "SIZE",
                "BODY" => "8BITMIME",
                "SMTPUTF8" => "SMTPUTF8",
                "AUTH" => "AUTH",
                "RET" | "ENVID" => "DSN",
                _ => return Err((&m.param_not_implemented, raw)),
            };
            let exempt = m.params_without_extension.iter().any(|x| x == kw);
            if !exempt && (!caps.has(needed) || (p.syntax.params_require_ehlo && !esmtp)) {
                return Err((&m.param_not_implemented, raw));
            }
            let bad = m.param_value_errors.get(kw).unwrap_or(&m.param_syntax);
            let missing = m.param_missing_value.as_ref().unwrap_or(&m.param_syntax);
            let value = prm.value.as_deref();
            match (kw, value) {
                ("SMTPUTF8", None) => facts.smtputf8 = true,
                ("SMTPUTF8", Some(_)) => return Err((bad, raw)),
                (_, None) => return Err((missing, raw)),
                ("SIZE", Some(v)) => {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err((bad, raw));
                    }
                    match v.parse::<u64>() {
                        Ok(n) => facts.size = Some(n),
                        Err(_) => return Err((m.size_overflow.as_ref().unwrap_or(bad), raw)),
                    }
                }
                ("BODY", Some(v)) => {
                    let up = v.to_ascii_uppercase();
                    let ok = matches!(up.as_str(), "7BIT" | "8BITMIME")
                        || (up == "BINARYMIME" && caps.has("BINARYMIME"));
                    if !ok {
                        return Err((bad, raw));
                    }
                    facts.body = Some(up);
                }
                ("RET" | "ENVID", Some(_)) if repeated && m.dsn_syntax == DsnSyntax::Relaxed => {
                    return Err((bad, raw));
                }
                ("RET", Some(v)) => {
                    let up = v.to_ascii_uppercase();
                    if dsn_checked(m, "RET") && !matches!(up.as_str(), "FULL" | "HDRS") {
                        return Err((bad, raw));
                    }
                    facts.ret = Some(up);
                }
                ("ENVID", Some(v)) => {
                    let decoded = dsn_decode(m.dsn_syntax, v);
                    if dsn_checked(m, "ENVID") && !valid_envid(m.dsn_syntax, decoded.as_deref()) {
                        return Err((bad, raw));
                    }
                    facts.envid = Some(decoded.unwrap_or_else(|| v.to_owned()));
                }
                _ => {}
            }
        }
        Ok(facts)
    }

    async fn cmd_rcpt(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let parsed = command::parse_path(args, b"TO:", &p.syntax, false, p.limits.max_path_length);
        for check in &p.check_order.rcpt {
            if matches!(check, RcptCheck::Syntax)
                && !matches!(parsed, Err(PathError::Command))
                && let Some(r) = self.over_rate(Rated::Recipient)
            {
                return self.send(&r, &Extra::default()).await;
            }
            let refusal = match check {
                RcptCheck::NeedHelo => {
                    (p.syntax.require_helo && self.helo.is_none()).then_some(&p.replies.need_helo)
                }
                RcptCheck::NeedMail => self.tx.is_none().then_some(&p.rcpt.need_mail),
                RcptCheck::AfterBdat => p.rcpt.after_bdat.as_ref().filter(|_| {
                    self.bdat_failed || self.tx.as_ref().is_some_and(|t| t.bdat.is_some())
                }),
                RcptCheck::Syntax => parsed
                    .as_ref()
                    .err()
                    .map(|e| match e {
                        PathError::Address => {
                            p.rcpt.address_syntax.as_ref().unwrap_or(&p.rcpt.syntax)
                        }
                        PathError::Command | PathError::Params => &p.rcpt.syntax,
                    })
                    .or_else(|| {
                        let bad = parsed.as_ref().is_ok_and(|path| {
                            (p.syntax.reject_at_before_domain && at_before_domain(&path.address))
                                || self.unroutable(&p, &path.address)
                        });
                        bad.then(|| p.rcpt.address_syntax.as_ref().unwrap_or(&p.rcpt.syntax))
                    }),
            };
            if let Some(r) = refusal {
                return self.send(r, &Extra::default()).await;
            }
        }
        let Some((sender, rcpt_count, smtputf8)) = self
            .tx
            .as_ref()
            .map(|t| (t.mail_from.clone(), t.rcpts.len(), t.smtputf8))
        else {
            return self.send(&p.rcpt.need_mail, &Extra::default()).await;
        };
        let Ok(path) = parsed else {
            return self.send(&p.rcpt.syntax, &Extra::default()).await;
        };
        let shown = if p.recipients.unquote_local_part {
            unquote_local(&path.address)
        } else {
            path.address.clone()
        };
        let (mut rejection, notify, orcpt) = self.rcpt_params(&p, &path);
        if rejection.is_none()
            && (path.domain_non_ascii
                || (path.non_ascii && p.syntax.require_smtputf8_for_non_ascii))
            && !smtputf8
        {
            rejection = Some((
                p.rcpt.address_syntax.as_ref().unwrap_or(&p.rcpt.syntax),
                None,
            ));
        }
        if rejection.is_none() && rcpt_count >= p.limits.max_recipients as usize {
            rejection = Some((&p.rcpt.too_many, None));
        }
        if let Some((r, param)) = rejection {
            self.emit(SmtpEventKind::RcptTo {
                address: path.address,
                decision: None,
                accepted: false,
            });
            let extra = Extra {
                recipient: Some(&shown),
                sender: Some(&sender),
                param: param.as_deref(),
                ..Extra::default()
            };
            return self.send(r, &extra).await;
        }
        let handler = self.handler.clone();
        let decision = handler
            .recipient_policy()
            .check(RecipientQuery {
                conn: &self.conn,
                persona: &p,
                address: &shown,
                sender: Some(&sender),
                authenticated_as: self.decision_login(),
                client_address: self.client_address(),
                xclient: &self.xclient,
                xforward: &self.xforward,
                purpose: QueryPurpose::Rcpt,
            })
            .await;
        let refusal = self.unauthenticated_refusal(&p, &shown);
        let (accepted, reply) = match decision {
            _ if refusal.is_some() => (false, refusal.unwrap_or(&p.rcpt.relay_denied)),
            RecipientDecision::Accept => (true, &p.rcpt.ok),
            RecipientDecision::RejectUnknown if p.rcpt.reject_unknown => {
                (false, &p.rcpt.unknown_user)
            }
            RecipientDecision::RejectUnknown => (true, &p.rcpt.ok),
            RecipientDecision::RejectRelay => (false, &p.rcpt.relay_denied),
        };
        let m_dsn = p.mail.dsn_syntax;
        if accepted && let Some(tx) = self.tx.as_mut() {
            tx.rcpts.push(path.address.clone());
            tx.rcpt_params.push(path.params.clone());
            if notify.is_some() || orcpt.is_some() {
                tx.dsn_rcpts.push(RecipientDsn {
                    address: path.address.clone(),
                    notify: notify.as_deref().map(notify_items).unwrap_or_default(),
                    orcpt: orcpt
                        .as_deref()
                        .map(|o| dsn_decode(m_dsn, o).unwrap_or_else(|| o.to_owned())),
                });
            }
        }
        if let Some(detail) = dsn_detail(&path.params) {
            self.capability_used("DSN", Some(detail));
        }
        self.emit(SmtpEventKind::RcptTo {
            address: path.address,
            decision: Some(decision),
            accepted,
        });
        let extra = Extra {
            recipient: Some(&shown),
            sender: Some(&sender),
            notify: notify.as_deref(),
            orcpt: orcpt.as_deref(),
            ..Extra::default()
        };
        self.send(reply, &extra).await
    }

    /// Checks the RCPT parameters. Returns the refusal, if any, and the DSN values.
    fn rcpt_params<'p>(
        &self,
        p: &'p SmtpPersona,
        path: &PathArgs,
    ) -> (Option<ParamRefusal<'p>>, Option<String>, Option<String>) {
        let m = &p.mail;
        let esmtp = self.helo.as_ref().is_some_and(|h| h.esmtp);
        let caps = self.caps();
        let mut notify = None;
        let mut orcpt = None;
        let relaxed = m.dsn_syntax == DsnSyntax::Relaxed;
        for (i, prm) in path.params.iter().enumerate() {
            let raw = path.raw_params.get(i).cloned();
            let kw = prm.keyword.as_str();
            let known = matches!(kw, "NOTIFY" | "ORCPT");
            let exempt = m.params_without_extension.iter().any(|x| x == kw);
            if !known || (!exempt && (!caps.has("DSN") || (p.syntax.params_require_ehlo && !esmtp)))
            {
                return (Some((&m.param_not_implemented, raw)), notify, orcpt);
            }
            let Some(v) = prm.value.as_deref() else {
                let missing = m.param_missing_value.as_ref().unwrap_or(&m.param_syntax);
                return (Some((missing, raw)), notify, orcpt);
            };
            let bad = m.param_value_errors.get(kw).unwrap_or(&m.param_syntax);
            let repeated = if kw == "NOTIFY" {
                notify.is_some()
            } else {
                orcpt.is_some()
            };
            if repeated && relaxed {
                return (Some((bad, raw)), notify, orcpt);
            }
            if kw == "NOTIFY" {
                if dsn_checked(m, "NOTIFY") && !valid_notify(m.dsn_syntax, v) {
                    return (Some((bad, raw)), notify, orcpt);
                }
                notify = Some(v.to_owned());
            } else {
                if dsn_checked(m, "ORCPT") && !valid_orcpt(m.dsn_syntax, v) {
                    return (Some((bad, raw)), notify, orcpt);
                }
                orcpt = Some(v.to_owned());
            }
        }
        (None, notify, orcpt)
    }

    /// The envelope of the current transaction.
    fn envelope(&self, transfer: Transfer) -> Option<Envelope> {
        let tx = self.tx.as_ref()?;
        let dsn = (tx.ret.is_some() || tx.envid.is_some() || !tx.dsn_rcpts.is_empty()).then(|| {
            DsnRequest {
                ret: tx.ret.clone(),
                envid: tx.envid.clone(),
                recipients: tx.dsn_rcpts.clone(),
            }
        });
        Some(Envelope {
            client_name: self.helo.as_ref().map(|h| h.name.clone()),
            esmtp: self.helo.as_ref().is_some_and(|h| h.esmtp),
            mail_from: tx.mail_from.clone(),
            mail_params: tx.params.clone(),
            rcpt_to: tx.rcpts.clone(),
            authenticated_as: self.auth.clone(),
            tls: self.tls.is_some(),
            body: tx.body.clone(),
            smtputf8: tx.smtputf8,
            declared_size: tx.declared_size,
            transfer,
            rcpt_params: tx.rcpt_params.clone(),
            dsn,
            xclient: self.xclient.clone(),
            xforward: self.xforward.clone(),
        })
    }

    async fn open_message(&mut self, envelope: Envelope) -> Incoming {
        let handler = self.handler.clone();
        let writer = handler.mail_sink().open(&self.conn, &envelope).await.ok();
        Incoming {
            sink_error: writer.is_none(),
            writer,
            envelope,
            size: 0,
            stored: 0,
            hasher: Sha256::new(),
            truncated: false,
            lines: LineCount::default(),
        }
    }

    /// Finishes `msg`, emits the message event, and returns whether the sink stored it.
    async fn close_message(
        &mut self,
        msg: Incoming,
        complete: bool,
        will_accept: bool,
        queue_id: Option<String>,
    ) -> bool {
        let (envelope, outcome, ok) = msg.finish(complete, will_accept, queue_id).await;
        self.emit(SmtpEventKind::Message {
            envelope,
            size: outcome.size,
            stored: outcome.stored,
            sha256: outcome.sha256,
            truncated: outcome.truncated,
            complete,
            accepted: will_accept && ok,
            queue_id: outcome.queue_id,
        });
        ok
    }

    async fn cmd_data(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let need_mail = p.data.need_mail.as_ref().unwrap_or(&p.rcpt.need_mail);
        for check in &p.check_order.data {
            let refusal = {
                let tx = self.tx.as_ref();
                match check {
                    DataCheck::Syntax => (!trim_ws(args).is_empty()).then_some(&p.data.syntax),
                    DataCheck::NeedHelo => (p.syntax.require_helo && self.helo.is_none())
                        .then_some(&p.replies.need_helo),
                    DataCheck::NeedMail => tx.is_none().then_some(need_mail),
                    DataCheck::BadSequence => (self.bdat_failed
                        || tx.is_some_and(|t| {
                            t.bdat.is_some() || t.body.as_deref() == Some("BINARYMIME")
                        }))
                    .then_some(&p.replies.bad_sequence),
                    DataCheck::NeedRcpt => tx
                        .is_some_and(|t| t.rcpts.is_empty())
                        .then_some(&p.data.need_rcpt),
                }
            };
            if let Some(r) = refusal {
                return self.send(r, &Extra::default()).await;
            }
        }
        let Some(tx) = self.tx.as_ref() else {
            return self.send(need_mail, &Extra::default()).await;
        };
        let declared_8bit = tx.body.as_deref() == Some("8BITMIME");
        if let Flow::Close(r) = self.send(&p.data.start, &Extra::default()).await {
            return Flow::Close(r);
        }
        let Some(envelope) = self.envelope(Transfer::Data) else {
            return Flow::Continue;
        };
        let mut msg = self.open_message(envelope).await;
        let mut decoder = DotDecoder::new(p.data.end_of_data == EndOfData::AnyLineEnding);
        let mut out = Vec::with_capacity(READ_CHUNK + 2);
        let limit = p.limits.max_message_size;
        let mut deferred: Option<&Reply> = None;
        loop {
            if self.stream.buffered() == 0 {
                let Some(timeout) = self.remaining(p.timeouts.data()) else {
                    self.close_message(msg, false, false, None).await;
                    self.tx = None;
                    return self.session_limit().await;
                };
                if let Err(e) = self.stream.fill(timeout).await {
                    self.anomaly(
                        AnomalyKind::DataInterrupted,
                        format!("message interrupted after {} bytes", msg.size),
                        None,
                    );
                    self.close_message(msg, false, false, None).await;
                    self.tx = None;
                    return self.read_failure(e, "data").await;
                }
            }
            out.clear();
            let feed = decoder.feed(self.stream.buffered_slice(), &mut out);
            self.stream.consume(feed.consumed);
            msg.absorb(&out, limit).await;
            if decoder.saw_bare_lf
                && deferred.is_none()
                && let BareLfPolicy::Reject { reply } = &p.data.bare_lf
            {
                if reply.close {
                    self.close_message(msg, false, false, None).await;
                    self.tx = None;
                    return self.send(reply, &Extra::default()).await;
                }
                deferred = Some(reply);
            }
            if msg.truncated && p.data.oversize == OversizeAction::Disconnect {
                let size = msg.size;
                self.close_message(msg, false, false, None).await;
                self.tx = None;
                let extra = Extra {
                    size: Some(size),
                    ..Extra::default()
                };
                return self
                    .send_final_extra(&p.data.too_large, EndReason::PolicyClose, &extra)
                    .await;
            }
            if feed.done {
                break;
            }
        }
        self.data_anomalies(&decoder, declared_8bit);
        self.complete_message(msg, deferred, false).await
    }

    fn data_anomalies(&mut self, d: &DotDecoder, declared_8bit: bool) {
        if d.saw_bare_lf {
            self.anomaly(AnomalyKind::BareLf, "bare LF in message data".into(), None);
        }
        if d.saw_bare_cr {
            self.anomaly(AnomalyKind::BareCr, "bare CR in message data".into(), None);
        }
        if d.saw_nonstandard_terminator || d.ended_nonstandard {
            self.anomaly(
                AnomalyKind::NonStandardDataTerminator,
                if d.ended_nonstandard {
                    "message ended by a dot line with a non-CRLF line ending"
                } else {
                    "dot line with a non-CRLF line ending inside message data"
                }
                .into(),
                None,
            );
        }
        if d.saw_8bit && !declared_8bit {
            self.anomaly(
                AnomalyKind::EightBitWithoutBody,
                "8-bit data without BODY=8BITMIME".into(),
                None,
            );
        }
    }

    /// Ends a fully received message and sends the final reply.
    async fn complete_message(
        &mut self,
        msg: Incoming,
        deferred: Option<&Reply>,
        bdat: bool,
    ) -> Flow {
        let p = self.persona.clone();
        let truncated = msg.truncated;
        let size = msg.counted(p.data.size_count);
        let will_accept = !truncated && deferred.is_none();
        let queue_id = will_accept.then(|| self.render_template(&p.data.queue_id));
        let stored = self
            .close_message(msg, true, will_accept, queue_id.clone())
            .await;
        self.tx = None;
        self.bdat_failed = false;
        self.xforward.clear();
        let extra = Extra {
            queue_id: queue_id.as_deref(),
            size: Some(size),
            ..Extra::default()
        };
        if let Some(r) = deferred {
            return self.send(r, &extra).await;
        }
        if truncated {
            return self.send(&p.data.too_large, &extra).await;
        }
        if !stored {
            return self.send(&p.data.failed, &extra).await;
        }
        self.messages = self.messages.saturating_add(1);
        if p.errors.reset_on_message {
            self.errors = 0;
        }
        if p.errors.junk.as_ref().is_some_and(|j| j.reset_on_message) {
            self.junk = 0;
        }
        let reply = if bdat {
            p.data.bdat_accepted.as_ref().unwrap_or(&p.data.accepted)
        } else {
            &p.data.accepted
        };
        self.send(reply, &extra).await
    }

    async fn cmd_bdat(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let d = &p.data;
        let parsed = command::parse_bdat(args);
        let need_mail = d.need_mail.as_ref().unwrap_or(&p.rcpt.need_mail);
        let mut refusal: Option<&Reply> = None;
        for check in &p.check_order.bdat {
            match check {
                BdatCheck::Syntax => {
                    if parsed.is_err() {
                        return self.send(&d.bdat_syntax, &Extra::default()).await;
                    }
                    if let (Ok((0, false)), Some(r)) = (&parsed, &d.bdat_null) {
                        self.capability_used("CHUNKING", None);
                        self.bdat_failed = true;
                        return self.send(r, &Extra::default()).await;
                    }
                }
                BdatCheck::TooLarge => {
                    let so_far = if d.bdat_limit_includes_message {
                        let message = self.tx.as_ref().and_then(|t| t.bdat.as_ref());
                        message.map_or(0, |m| m.counted(d.size_count))
                    } else {
                        0
                    };
                    if let (Ok((size, _)), Some(r)) = (&parsed, &d.bdat_too_large)
                        && d.bdat_chunk_limit
                            .or(p.limits.max_message_size)
                            .is_some_and(|l| so_far.saturating_add(*size) > l)
                    {
                        let extra = Extra {
                            chunk_size: Some(*size),
                            ..Extra::default()
                        };
                        return self.send(r, &extra).await;
                    }
                }
                BdatCheck::AfterError => {
                    if let (Ok((size, last)), Some(r), true) =
                        (&parsed, &d.bdat_discarded, self.bdat_failed)
                    {
                        let (size, last) = (*size, *last);
                        self.capability_used("CHUNKING", None);
                        if let Err(f) = self.discard_exact(size).await {
                            return f;
                        }
                        if last {
                            self.abort_transaction().await;
                        }
                        let extra = Extra {
                            chunk_size: Some(size),
                            ..Extra::default()
                        };
                        return self.send(r, &extra).await;
                    }
                }
                BdatCheck::NeedHelo => {
                    if p.syntax.require_helo && self.helo.is_none() {
                        refusal = Some(&p.replies.need_helo);
                    }
                }
                BdatCheck::NeedMail => {
                    if self.tx.is_none() {
                        refusal = Some(need_mail);
                    }
                }
                BdatCheck::NeedRcpt => {
                    if self.tx.as_ref().is_some_and(|t| t.rcpts.is_empty()) {
                        refusal = Some(&d.need_rcpt);
                    }
                }
            }
            if refusal.is_some() {
                break;
            }
        }
        let Ok((size, last)) = parsed else {
            return self.send(&d.bdat_syntax, &Extra::default()).await;
        };
        self.capability_used("CHUNKING", None);
        if refusal.is_none() && self.tx.is_none() {
            refusal = Some(need_mail);
        }
        if let Some(r) = refusal {
            // The chunk is still read off the wire (RFC 3030), then refused.
            if let Err(f) = self.discard_exact(size).await {
                return f;
            }
            if d.bdat_discarded.is_some() {
                if last {
                    self.abort_transaction().await;
                } else {
                    self.bdat_failed = true;
                }
            }
            return self.send(r, &Extra::default()).await;
        }
        if self.tx.as_ref().is_some_and(|t| t.bdat.is_none()) {
            let Some(env) = self.envelope(Transfer::Bdat) else {
                return Flow::Continue;
            };
            let msg = self.open_message(env).await;
            if let Some(tx) = self.tx.as_mut() {
                tx.bdat = Some(msg);
            }
        }
        let limit = p.limits.max_message_size;
        let mut remaining = size;
        while remaining > 0 {
            if self.stream.buffered() == 0 {
                let timeout = self.remaining(p.timeouts.data());
                let res = match timeout {
                    Some(t) => self.stream.fill(t).await,
                    None => Err(StreamError::Timeout),
                };
                if let Err(e) = res {
                    self.anomaly(
                        AnomalyKind::DataInterrupted,
                        format!("BDAT chunk interrupted with {remaining} bytes missing"),
                        None,
                    );
                    if let Some(msg) = self.tx.take().and_then(|t| t.bdat) {
                        self.close_message(msg, false, false, None).await;
                    }
                    return self.read_failure(e, "data").await;
                }
            }
            let n = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(self.stream.buffered());
            let bytes = self.stream.take(n);
            remaining = remaining.saturating_sub(bytes.len() as u64);
            if let Some(msg) = self.tx.as_mut().and_then(|t| t.bdat.as_mut()) {
                msg.absorb(&bytes, limit).await;
                if msg.truncated && p.data.oversize == OversizeAction::Disconnect {
                    let size = msg.size;
                    if let Some(msg) = self.tx.take().and_then(|t| t.bdat) {
                        self.close_message(msg, false, false, None).await;
                    }
                    let extra = Extra {
                        size: Some(size),
                        ..Extra::default()
                    };
                    return self
                        .send_final_extra(&p.data.too_large, EndReason::PolicyClose, &extra)
                        .await;
                }
            }
        }
        let truncated = self
            .tx
            .as_ref()
            .and_then(|t| t.bdat.as_ref())
            .is_some_and(|m| m.truncated);
        if truncated || last {
            let Some(msg) = self.tx.as_mut().and_then(|t| t.bdat.take()) else {
                return Flow::Continue;
            };
            return self.complete_message(msg, None, true).await;
        }
        let total = self
            .tx
            .as_ref()
            .and_then(|t| t.bdat.as_ref())
            .map_or(0, |m| m.size);
        let extra = Extra {
            chunk_size: Some(size),
            size: Some(total),
            ..Extra::default()
        };
        self.send(&p.data.bdat_ok, &extra).await
    }

    /// Reads and drops exactly `n` bytes.
    async fn discard_exact(&mut self, mut n: u64) -> Result<(), Flow> {
        let p = self.persona.clone();
        while n > 0 {
            if self.stream.buffered() == 0 {
                let res = match self.remaining(p.timeouts.data()) {
                    Some(t) => self.stream.fill(t).await,
                    None => Err(StreamError::Timeout),
                };
                if let Err(e) = res {
                    return Err(self.read_failure(e, "data").await);
                }
            }
            let k = usize::try_from(n)
                .unwrap_or(usize::MAX)
                .min(self.stream.buffered());
            self.stream.consume(k);
            n = n.saturating_sub(k as u64);
        }
        Ok(())
    }

    async fn cmd_rset(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        if !trim_ws(args).is_empty() {
            return self.send(&p.replies.syntax_error, &Extra::default()).await;
        }
        self.abort_transaction().await;
        self.send(&p.replies.rset, &Extra::default()).await
    }

    async fn cmd_verify(&mut self, args: &[u8], purpose: QueryPurpose) -> Flow {
        let p = self.persona.clone();
        let behaviour = match purpose {
            QueryPurpose::Expn => &p.expn,
            _ => &p.vrfy,
        };
        let mut arg = String::from_utf8_lossy(trim_ws(args)).into_owned();
        if self.caps().has("SMTPUTF8")
            && let Some((head, opt)) = arg.rsplit_once([' ', '\t'])
            && opt.eq_ignore_ascii_case("SMTPUTF8")
        {
            arg = head.trim_end_matches([' ', '\t']).to_owned();
        }
        let (known, unknown, not_local, syntax, missing) = match behaviour {
            VerifyBehaviour::Static { reply } => {
                let extra = Extra {
                    recipient: Some(&arg),
                    ..Extra::default()
                };
                return self.send(reply, &extra).await;
            }
            VerifyBehaviour::Lookup {
                known,
                unknown,
                not_local,
                syntax,
                missing,
            } => (known, unknown, not_local, syntax, missing),
        };
        if arg.is_empty() {
            let r = missing.as_ref().unwrap_or(syntax);
            return self.send(r, &Extra::default()).await;
        }
        let shown = match p.syntax.envelope {
            EnvelopeSyntax::Literal => {
                let bare =
                    command::strip_source_route(arg.trim_start_matches('<').trim_end_matches('>'));
                if bare.chars().any(|c| c.is_control() || c == ' ') {
                    String::new()
                } else if p.recipients.unquote_local_part {
                    unquote_local(bare)
                } else {
                    bare.to_owned()
                }
            }
            EnvelopeSyntax::Tokens => crate::address::read_mailbox(arg.as_bytes())
                .map(|m| m.address)
                .ok()
                .filter(|a| !(p.syntax.refuse_leading_hyphen && a.starts_with('-')))
                .unwrap_or_default(),
        };
        if shown.is_empty()
            || (p.syntax.reject_at_before_domain && at_before_domain(&shown))
            || self.unroutable(&p, &shown)
        {
            let extra = Extra {
                recipient: Some(&arg),
                ..Extra::default()
            };
            return self.send(syntax, &extra).await;
        }
        let mut addr = shown.clone();
        if !addr.contains('@')
            && !addr.eq_ignore_ascii_case("postmaster")
            && let Some(d) = p.recipients.domains.first()
        {
            addr = format!("{addr}@{d}");
        }
        let handler = self.handler.clone();
        let decision = handler
            .recipient_policy()
            .check(RecipientQuery {
                conn: &self.conn,
                persona: &p,
                address: &addr,
                sender: None,
                authenticated_as: self.decision_login(),
                client_address: self.client_address(),
                xclient: &self.xclient,
                xforward: &self.xforward,
                purpose,
            })
            .await;
        // The recipient restrictions cover VRFY too; their reply names the bare address.
        let refusal = match purpose {
            QueryPurpose::Expn => None,
            _ => self.unauthenticated_refusal(&p, &shown),
        };
        let (reply, named) = match (refusal, decision) {
            (Some(refusal), _) => (refusal, &shown),
            (None, RecipientDecision::Accept) => (known, &arg),
            (None, RecipientDecision::RejectUnknown) => (unknown, &arg),
            (None, RecipientDecision::RejectRelay) => (not_local, &arg),
        };
        let extra = Extra {
            recipient: Some(named),
            address: Some(&shown),
            ..Extra::default()
        };
        self.send(reply, &extra).await
    }

    /// An address whose routing names no domain, where the persona follows routing.
    fn unroutable(&self, p: &SmtpPersona, address: &str) -> bool {
        let dir = &p.recipients;
        dir.resolve_routing
            && crate::policy::resolve_route(address.trim_end_matches('@'), |d| {
                crate::policy::is_own_domain(dir, d, self.conn.local.ip())
            })
            .is_none()
    }

    /// The reply of a service that takes recipients from authenticated clients only, when
    /// `address` is one it refuses. A bare `postmaster` is taken from anyone, as Postfix
    /// does.
    fn unauthenticated_refusal<'a>(&self, p: &'a SmtpPersona, address: &str) -> Option<&'a Reply> {
        let refusal = p.rcpt.unauthenticated.as_ref()?;
        let trusted = self.decision_login().is_some()
            || self
                .client_address()
                .is_some_and(|ip| p.recipients.relay_networks.iter().any(|n| n.contains(&ip)));
        (!trusted && !address.eq_ignore_ascii_case("postmaster")).then_some(refusal)
    }

    /// The first bytes of what should be a TLS hello, taken off the stream so that they can
    /// be given to the upgrader. An error says how the session ends: input that is no TLS
    /// hello closes it without an answer, or with the persona's alert. What is held while
    /// this is decided is one record at most (see [`crate::hello`]).
    async fn look_at_hello(&mut self, timeout: Duration) -> Result<bytes::BytesMut, EndReason> {
        let until = Instant::now() + timeout;
        let p = self.persona.clone();
        let alerts = p.starttls.hello_alerts.as_ref();
        let decoded = |h: Option<&String>| h.and_then(|h| hex::decode(h).ok());
        // Empty records passed over so far. They are no part of the handshake, so the
        // upgrader is not given them.
        let mut empty = 0u8;
        loop {
            if let Some(alerts) = alerts
                && let Some(most) = alerts.empty_records
            {
                while crate::hello::empty_record(self.stream.buffered_slice()) {
                    if empty >= most {
                        let alert = decoded(alerts.excess_empty_record.as_ref());
                        return Err(self.no_tls_hello(alert).await);
                    }
                    empty = empty.saturating_add(1);
                    self.stream.consume(crate::hello::HEADER);
                }
            }
            match crate::hello::judge(self.stream.buffered_slice(), alerts) {
                crate::hello::Hello::Wait(_) => {}
                crate::hello::Hello::Pass => {
                    let bytes = bytes::BytesMut::from(self.stream.buffered_slice());
                    self.stream.consume(bytes.len());
                    return Ok(bytes);
                }
                crate::hello::Hello::Reject(mut alert) => {
                    if alert.is_none() && empty > 0 {
                        alert = decoded(alerts.and_then(|a| a.version_after_empty_record.as_ref()));
                    }
                    return Err(self.no_tls_hello(alert).await);
                }
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stream.fill(left).await.is_err() {
                if self.stream.buffered() > 0 {
                    return Err(self.no_tls_hello(None).await);
                }
                self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Failed {
                    error: "no TLS hello".into(),
                }));
                return Err(EndReason::TlsFailed {
                    error: "no TLS hello".into(),
                });
            }
        }
    }

    /// Ends a STARTTLS whose input is no TLS hello, with `alert` if the product sends one.
    async fn no_tls_hello(&mut self, alert: Option<Vec<u8>>) -> EndReason {
        let raw = self.stream.excerpt();
        self.input_anomaly(
            AnomalyKind::InvalidTlsHello,
            "input after STARTTLS is not a TLS hello".into(),
            &raw,
            false,
        );
        self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Failed {
            error: "not a TLS hello".into(),
        }));
        if let Some(bytes) = alert {
            self.stream.queue(&bytes);
            let _ = self.stream.flush().await;
        }
        // What the client sent is taken in full before closing, so that the close is orderly.
        let n = self.stream.buffered();
        self.stream.consume(n);
        EndReason::TlsFailed {
            error: "not a TLS hello".into(),
        }
    }

    async fn cmd_starttls(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let s = &p.starttls;
        let handler = self.handler.clone();
        let upgrader = handler.tls_upgrader();
        for check in &p.check_order.starttls {
            let refusal = match check {
                StartTlsCheck::Syntax => (!trim_ws(args).is_empty()).then_some(&s.syntax),
                StartTlsCheck::AlreadyActive => self.tls.is_some().then_some(&s.already_active),
                StartTlsCheck::Unavailable => {
                    (upgrader.is_none() || !self.caps().has("STARTTLS")).then_some(&s.unavailable)
                }
            };
            if let Some(r) = refusal {
                return self.send(r, &Extra::default()).await;
            }
        }
        let Some(upgrader) = upgrader else {
            return self.send(&s.unavailable, &Extra::default()).await;
        };
        if self.tls.is_some() {
            return self.send(&s.already_active, &Extra::default()).await;
        }
        if let Some(r) = self.starttls_too_often() {
            return self.send(&r, &Extra::default()).await;
        }
        let pending = self.stream.buffered();
        let mut discarded = 0u64;
        if pending > 0 {
            let raw = self.stream.excerpt();
            let secret = self.holds_secret();
            self.input_anomaly(
                AnomalyKind::StartTlsInjection,
                format!("{pending} bytes pipelined after STARTTLS"),
                &raw,
                secret,
            );
            match &s.pipelined_input {
                StartTlsPipelined::Discard => {
                    discarded = self.drop_input() as u64;
                }
                StartTlsPipelined::Process => {}
                StartTlsPipelined::Reject { reply } => {
                    self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Refused));
                    return self.send(reply, &Extra::default()).await;
                }
            }
        }
        self.capability_used("STARTTLS", None);
        if let Flow::Close(r) = self.send(&s.ready, &Extra::default()).await {
            return Flow::Close(r);
        }
        if let Err(e) = self.stream.flush().await {
            return Flow::Close(write_failure(e));
        }
        // There is no handshake with a client that no longer takes anything.
        if self.stream.gone() {
            return Flow::Close(EndReason::ClientClosed);
        }
        let carried = self.stream.buffered() as u64;
        let mut peeked = bytes::BytesMut::new();
        if s.silent_on_non_tls && carried == 0 {
            match self.look_at_hello(p.timeouts.tls()).await {
                Ok(bytes) => peeked = bytes,
                Err(end) => return Flow::Close(end),
            }
        }
        let Some(io) = self.stream.take_io() else {
            return Flow::Close(EndReason::Io {
                error: "stream unavailable".into(),
            });
        };
        let io: rsh_base::BoxedIo = if peeked.is_empty() {
            io
        } else {
            Box::new(crate::stream::Prefixed {
                prefix: peeked,
                inner: io,
            })
        };
        let result = tokio::time::timeout(p.timeouts.tls(), upgrader.upgrade(io, &self.conn)).await;
        match result {
            Ok(Ok((io, summary))) => {
                self.stream.set_io(io);
                self.abort_transaction().await;
                // The rest of a line dropped before the handshake will never come.
                let tail = std::mem::take(&mut self.tail);
                self.account_dropped(&tail);
                self.abandon_attempt();
                self.helo = None;
                self.auth = None;
                self.tls = Some(summary.clone());
                self.conn.tls = Some(summary.clone());
                self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Upgraded {
                    tls: summary,
                    discarded_bytes: discarded,
                    carried_bytes: carried,
                }));
                match self.tls_session_too_many() {
                    Some(r) => self.send_final(&r, EndReason::PolicyClose).await,
                    None => Flow::Continue,
                }
            }
            Ok(Err(e)) => {
                self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Failed {
                    error: e.0.clone(),
                }));
                Flow::Close(EndReason::TlsFailed { error: e.0 })
            }
            Err(_) => {
                self.emit(SmtpEventKind::StartTls(StartTlsOutcome::Failed {
                    error: "handshake timeout".into(),
                }));
                Flow::Close(EndReason::Timeout {
                    state: "tls".into(),
                })
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // AUTH
    // -----------------------------------------------------------------------------------------

    async fn cmd_auth(&mut self, args: &[u8]) -> Flow {
        if let Some(r) = self.over_rate(Rated::Auth) {
            return self.send(&r, &Extra::default()).await;
        }
        let p = self.persona.clone();
        let a = &p.auth;
        let args = trim_ws(args);
        let (mech_raw, initial) = match args.iter().position(|&b| b == b' ' || b == b'\t') {
            Some(i) => {
                let (m, r) = args.split_at(i);
                (m, Some(trim_ws(r)))
            }
            None => (args, None),
        };
        let extra_words = initial.is_some_and(|r| r.iter().any(|&b| b == b' ' || b == b'\t'));
        let mech: String = String::from_utf8_lossy(mech_raw)
            .chars()
            .take(64)
            .collect::<String>()
            .to_ascii_uppercase();
        let extra_mech = if a.echo_mechanism_as_sent {
            String::from_utf8_lossy(mech_raw).chars().take(64).collect()
        } else {
            mech.clone()
        };
        let extra = Extra {
            mechanism: Some(&extra_mech),
            ..Extra::default()
        };
        let caps = self.caps().clone();
        for check in &p.check_order.auth {
            let refusal = match check {
                AuthCheck::NotAdvertised => (caps.auth_mechs.is_empty() && !a.accept_unadvertised)
                    .then(|| a.not_advertised.as_ref().unwrap_or(&a.unsupported)),
                AuthCheck::Syntax => mech_raw.is_empty().then_some(&a.syntax),
                AuthCheck::NeedHelo => {
                    (p.syntax.require_helo && self.helo.is_none()).then_some(&p.replies.need_helo)
                }
                // A login claimed by XCLIENT counts where the persona lets it act.
                AuthCheck::AlreadyAuthenticated => self
                    .decision_login()
                    .is_some()
                    .then_some(&a.already_authenticated),
                AuthCheck::InTransaction => self.tx.is_some().then_some(&a.in_transaction),
                AuthCheck::Mechanism => self.mechanism_refusal(&mech, &caps, initial.is_some()),
            };
            if let Some(r) = refusal {
                let r = r.clone();
                return self.send(&r, &extra).await;
            }
        }
        if let (true, Some(r)) = (extra_words, a.extra_words.as_ref()) {
            let r = r.clone();
            return self.send(&r, &extra).await;
        }
        let Some(kind) = a.mechanisms.get(&mech) else {
            return self.send(&a.unsupported, &extra).await;
        };
        self.capability_used("AUTH", Some(mech.clone()));
        // LOGIN may treat the explicit empty response as none, and CRAM-MD5 may drop one.
        let initial = match (kind, initial) {
            (MechanismKind::Login, Some(b)) if a.login_empty_initial_prompts && b == b"=" => None,
            (MechanismKind::CramMd5, Some(_)) if a.cram_md5_ignores_initial_response => None,
            (_, i) => i,
        };
        let initial = match initial {
            None => None,
            Some(b) => match auth::decode_b64(b) {
                Ok(v) => Some(v),
                Err(()) => {
                    // The AUTH command's own record has the bytes as a credential.
                    self.input_anomaly(
                        AnomalyKind::MalformedSasl,
                        "initial response is not base64".into(),
                        b,
                        true,
                    );
                    return self
                        .send(
                            a.bad_base64_initial.as_ref().unwrap_or(&a.bad_base64),
                            &extra,
                        )
                        .await;
                }
            },
        };
        let password = matches!(
            kind,
            MechanismKind::Plain | MechanismKind::Login | MechanismKind::CramMd5
        );
        if password && let Some(flow) = self.serve_penalty(&mech).await {
            return flow;
        }
        match kind {
            MechanismKind::Plain => self.auth_plain(&mech, initial).await,
            MechanismKind::Login => self.auth_login(&mech, initial).await,
            MechanismKind::CramMd5 => {
                if initial.is_some() {
                    return self.send(&a.syntax, &extra).await;
                }
                self.auth_cram(&mech).await
            }
            MechanismKind::TokenExchange { mechanism } => {
                self.auth_token(&mech, mechanism.clone(), initial).await
            }
            MechanismKind::Xoauth2 => self.auth_oauth(&mech, false, initial).await,
            MechanismKind::OAuthBearer => self.auth_oauth(&mech, true, initial).await,
        }
    }

    /// The persona's `auth.failure_penalty` before a password exchange: the client waits, or
    /// the mail server gives up on its authentication server first and the exchange ends.
    /// Keeps the count looked up for the verdict.
    async fn serve_penalty(&mut self, mech: &str) -> Option<Flow> {
        self.penalty_seen = 0;
        let p = self.persona.clone();
        let penalty = p.auth.failure_penalty.as_ref()?;
        let client = self.client_address()?;
        let seen = self.handler.connection_counter()?.penalty(
            client,
            self.env.monotonic(),
            Duration::from_secs(penalty.forget_secs),
        );
        let step = usize::try_from(seen.checked_sub(1)?).unwrap_or(usize::MAX);
        let delay = penalty
            .delays_ms
            .get(step)
            .or(penalty.delays_ms.last())
            .copied()?;
        self.penalty_seen = seen;
        match penalty.give_up.as_ref().filter(|g| delay > g.after_ms) {
            Some(g) => {
                self.hold(g.after_ms).await;
                let extra = Extra {
                    mechanism: Some(mech),
                    ..Extra::default()
                };
                Some(self.send(&g.reply, &extra).await)
            }
            None => {
                self.hold(delay).await;
                None
            }
        }
    }

    /// Waits `ms` before going on, for no longer than the session lasts and not for a client
    /// that no longer takes replies.
    async fn hold(&mut self, ms: u64) {
        if self.stream.flush().await.is_err() || self.stream.gone() {
            return;
        }
        let wait =
            Duration::from_millis(ms).min(self.deadline.saturating_duration_since(Instant::now()));
        let handler = self.handler.clone();
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = handler.shutdown_signal() => {}
        }
    }

    /// Reads a command line for what it can hold.
    fn take_line(&mut self, line: &Line) -> (Role, Option<Found>) {
        if self.cut.is_some() {
            self.extend_cut(&line.content);
            self.extend_cut(&line.rest);
            return (Role::Response, None);
        }
        // Where the start of the line was dropped, the client's line is the two together,
        // and none of what is left of it is carried if that holds a secret.
        let dropped = std::mem::take(&mut self.tail);
        if dropped.is_empty() {
            return self.take_whole(line, &line.content);
        }
        let mut whole = dropped;
        whole.extend_from_slice(&line.content);
        let (role, found) = self.take_whole(line, &whole);
        match role {
            Role::Plain => (role, found),
            _ => (Role::Response, found),
        }
    }

    fn take_whole(&mut self, line: &Line, content: &[u8]) -> (Role, Option<Found>) {
        // A bare CR or LF inside the line: each part is read for itself.
        let inner = trim_end_breaks(content);
        if inner.iter().any(|&b| matches!(b, b'\r' | b'\n'))
            && secrets::holds(self.attempt.as_ref(), inner)
        {
            self.account_dropped(inner);
            self.hidden_tail = true;
            return (Role::Response, None);
        }
        let text = Text {
            bytes: content,
            terminated: true,
            truncated: line.too_long || line.more,
        };
        let reading = secrets::read(self.attempt.as_ref(), &text, false);
        let before = self.attempt.clone();
        self.follow(&reading);
        // A line cut in pieces is read again when it is whole.
        if line.more && (reading.secret() || secrets::is_auth(content)) {
            let mut bytes = content.to_vec();
            bytes.extend_from_slice(&line.rest);
            self.cut = Some(Cut {
                bytes,
                attempt: before,
                recorded: false,
            });
            let role = match reading.role {
                Role::Plain => Role::Auth { keep: 2 },
                other => other,
            };
            return (role, None);
        }
        (reading.role, reading.found)
    }

    /// Takes the attempt to where a line leaves it, naming a user whose attempt ends here.
    fn follow(&mut self, reading: &Reading) {
        if reading.role == Role::Plain && reading.next != self.attempt {
            self.abandon_attempt();
        }
        self.attempt.clone_from(&reading.next);
    }

    /// Ends the attempt under way; a user name that no event has yet is reported.
    fn abandon_attempt(&mut self) {
        if let Some(a) = self.attempt.take()
            && !a.reported
            && let Some(username) = a.user
        {
            self.emit(SmtpEventKind::AuthAborted {
                mechanism: a.mechanism,
                username: Some(username),
            });
        }
    }

    fn extend_cut(&mut self, bytes: &[u8]) {
        let max = self.persona.limits.max_secret_bytes;
        if let Some(cut) = self.cut.as_mut() {
            let room = max.saturating_sub(cut.bytes.len());
            cut.bytes
                .extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or(&[]));
        }
    }

    /// The cut line is whole: one credential for it, unless its first piece made one.
    fn end_cut(&mut self) {
        let Some(cut) = self.cut.take() else {
            return;
        };
        let text = Text {
            bytes: &cut.bytes,
            terminated: true,
            truncated: false,
        };
        let reading = secrets::read(cut.attempt.as_ref(), &text, true);
        self.attempt.clone_from(&reading.next);
        if !cut.recorded
            && let Some(found) = reading.found
        {
            self.record_found(found);
        }
    }

    /// A response whose start was dropped: the credential is made of both parts, and what
    /// the engine reads of the second one makes none.
    fn salvage(&mut self, response: &[u8]) {
        let mut whole = std::mem::take(&mut self.tail);
        if whole.is_empty() {
            return;
        }
        whole.extend_from_slice(response);
        let text = Text {
            bytes: &whole,
            terminated: true,
            truncated: false,
        };
        if let Some(found) = secrets::read(self.attempt.as_ref(), &text, true).found {
            self.record_found(found);
            self.salvaged = true;
        }
    }

    /// A credential for a secret the engine did not put to the policy.
    fn record_found(&mut self, found: Found) {
        let credential = CapturedCredential {
            mechanism: found.mechanism,
            username: found.username,
            domain: None,
            workstation: self.helo.as_ref().map(|h| h.name.clone()),
            secret: found.secret,
        };
        self.record_credential(credential, None, AuthDecision::Reject);
    }

    /// A SASL response that could not be read: kept as sent, and never put to the policy.
    fn record_bytes(&mut self, mech: &str, bytes: &[u8]) {
        let before = self.attempt.take();
        if !std::mem::take(&mut self.salvaged) {
            self.record_found(Found {
                mechanism: mech.to_ascii_lowercase(),
                username: before.as_ref().and_then(|a| a.user.clone()),
                secret: CapturedSecret::PlaintextBytes {
                    password: bytes.to_vec(),
                },
            });
        }
        self.recorded = true;
        // Where that was the user name, the password may still follow.
        self.attempt = before
            .filter(|a| a.awaits == Awaits::Username)
            .map(|a| Attempt {
                awaits: Awaits::Password,
                reported: true,
                ..a
            });
    }

    /// Input the engine will never process: what it holds of a secret is recorded.
    fn account_dropped(&mut self, bytes: &[u8]) {
        for line in secrets::lines(bytes) {
            if self.cut.is_some() {
                self.extend_cut(line.bytes);
                if line.terminated {
                    self.end_cut();
                }
                continue;
            }
            let reading = secrets::read(self.attempt.as_ref(), &line, true);
            self.follow(&reading);
            if let Some(found) = reading.found {
                self.record_found(found);
            }
        }
    }

    /// The input not yet consumed may hold a secret.
    fn holds_secret(&self) -> bool {
        let buffered = self.stream.buffered_slice();
        self.cut.is_some()
            || if self.tail.is_empty() {
                secrets::holds(self.attempt.as_ref(), buffered)
            } else {
                let whole = [self.tail.as_slice(), buffered].concat();
                secrets::holds(self.attempt.as_ref(), &whole)
            }
    }

    /// Drops the input not yet consumed, keeping any secret in it, and returns its length.
    /// A line still arriving is kept aside until its rest is in.
    fn drop_input(&mut self) -> usize {
        let mut pending = std::mem::take(&mut self.tail);
        pending.extend_from_slice(self.stream.buffered_slice());
        let end = match pending.iter().rposition(|&b| matches!(b, b'\r' | b'\n')) {
            Some(i) => i.saturating_add(1),
            None if self.cut.is_some() => pending.len(),
            None => 0,
        };
        let (lines, rest) = pending.split_at(end.min(pending.len()));
        self.account_dropped(lines);
        let max = self.persona.limits.max_secret_bytes;
        self.tail = rest.get(..rest.len().min(max)).unwrap_or(&[]).to_vec();
        self.stream.discard_buffer()
    }

    /// At the end of a session: input that was never processed.
    fn record_unprocessed(&mut self) {
        if self.stream.buffered() > 0 {
            self.drop_input();
        }
        let tail = std::mem::take(&mut self.tail);
        self.account_dropped(&tail);
    }

    /// The reply refusing `mech` (not offered, not served, or an initial response where the
    /// persona forbids one), if any.
    fn mechanism_refusal(&self, mech: &str, caps: &Caps, has_initial: bool) -> Option<&Reply> {
        let a = &self.persona.auth;
        if !caps.auth_mechs.iter().any(|m| m == mech) && !a.accept_unadvertised {
            // Index 1: TLS, not authenticated (AUTH is refused once authenticated).
            let offered_under_tls = self
                .caps
                .get(1)
                .is_some_and(|c| c.auth_mechs.iter().any(|m| m == mech));
            let r = if self.tls.is_none() && offered_under_tls {
                a.encryption_required.as_ref().unwrap_or(&a.unsupported)
            } else if caps.auth_mechs.is_empty() {
                a.not_advertised.as_ref().unwrap_or(&a.unsupported)
            } else {
                &a.unsupported
            };
            return Some(r);
        }
        if !a.mechanisms.contains_key(mech) {
            return Some(&a.unsupported);
        }
        if has_initial && !a.allow_initial_response {
            return Some(&a.syntax);
        }
        None
    }

    /// XOAUTH2 or OAUTHBEARER (RFC 7628): the bearer token is the captured secret.
    async fn auth_oauth(&mut self, mech: &str, bearer: bool, initial: Option<Vec<u8>>) -> Flow {
        let p = self.persona.clone();
        let data = match initial {
            Some(d) => d,
            None => match self
                .prompt(
                    &p.auth.token_initial_prompt,
                    None,
                    mech,
                    Some((Awaits::Response, None)),
                )
                .await
            {
                Sasl::Data(d) => d,
                Sasl::Cancel => return self.cancelled(mech, None).await,
                Sasl::Stop(f) => return f,
            },
        };
        let parsed = if bearer {
            auth::parse_oauthbearer(&data)
        } else {
            auth::parse_xoauth2(&data)
        };
        let (username, token) = match parsed {
            Some(r) => (r.user.map(|u| auth::text(&u)), r.token.unwrap_or_default()),
            None => {
                self.input_anomaly(
                    AnomalyKind::MalformedSasl,
                    format!("{mech} response without an auth=Bearer field"),
                    &data,
                    true,
                );
                (None, data)
            }
        };
        let cred = CapturedCredential {
            mechanism: if bearer { "oauthbearer" } else { "xoauth2" }.into(),
            username,
            domain: None,
            workstation: self.helo.as_ref().map(|h| h.name.clone()),
            secret: auth::secret_from_bytes(token),
        };
        let decision = self.decide(&cred).await;
        if matches!(decision, AuthDecision::Reject)
            && let Some(tpl) = &p.auth.oauth_error
        {
            self.record_credential(cred, None, decision);
            self.recorded = true;
            let doc = self.render_template(tpl);
            let b64 = auth::encode_b64(doc.as_bytes());
            if let Sasl::Stop(f) = self
                .prompt(&p.auth.challenge_prompt, Some(&b64), mech, None)
                .await
            {
                return f;
            }
            let extra = Extra {
                mechanism: Some(mech),
                ..Extra::default()
            };
            return self.send(&p.auth.failed, &extra).await;
        }
        self.finish_auth(mech, cred, None, decision).await
    }

    async fn cmd_etrn(&mut self, args: &[u8]) -> Flow {
        let p = self.persona.clone();
        let Some(e) = &p.etrn else {
            return self
                .send(&p.replies.unknown_command, &Extra::default())
                .await;
        };
        let arg = String::from_utf8_lossy(trim_ws(args)).into_owned();
        let words = arg.split([' ', '\t']).filter(|w| !w.is_empty()).count();
        let domain = arg.strip_prefix(['@', '#']).unwrap_or(&arg).to_owned();
        for check in &p.check_order.etrn {
            let refusal = match check {
                EtrnCheck::InTransaction => self.tx.is_some().then_some(&e.in_transaction),
                EtrnCheck::NeedHelo => e.need_helo.as_ref().filter(|_| self.helo.is_none()),
                EtrnCheck::Syntax => {
                    if words != 1 {
                        Some(&e.syntax)
                    } else if !valid_domain(&domain) {
                        Some(e.invalid.as_ref().unwrap_or(&e.syntax))
                    } else {
                        None
                    }
                }
            };
            if let Some(r) = refusal {
                let extra = Extra {
                    domain: Some(&domain),
                    ..Extra::default()
                };
                return self.send(r, &extra).await;
            }
        }
        self.capability_used(
            "ETRN",
            Some(domain.chars().take(MAX_DETAIL_CHARS).collect()),
        );
        let listed = e.domains.iter().any(|d| d.eq_ignore_ascii_case(&domain));
        let extra = Extra {
            domain: Some(&domain),
            ..Extra::default()
        };
        self.send(if listed { &e.ok } else { &e.refused }, &extra)
            .await
    }

    /// The client address decisions are made on: the peer, unless XCLIENT claimed another.
    fn client_address(&self) -> Option<IpAddr> {
        self.claimed_address
            .unwrap_or_else(|| Some(self.conn.peer.ip()))
    }

    /// Who the client counts as: the AUTH principal, or else a login claimed by XCLIENT.
    fn decision_login(&self) -> Option<&str> {
        self.auth.as_deref().or(self.xclient_login.as_deref())
    }

    /// The claimed address has taken the client out of the networks allowed to send XCLIENT.
    fn xclient_withdrawn(&self) -> bool {
        let Some(claimed) = self.claimed_address else {
            return false;
        };
        let networks = self
            .persona
            .xclient
            .as_ref()
            .and_then(|c| c.effects.as_ref())
            .map_or(&[][..], |e| e.authorized_networks.as_slice());
        !networks.is_empty() && !claimed.is_some_and(|ip| networks.iter().any(|n| n.contains(&ip)))
    }

    /// Lets accepted XCLIENT claims act on later decisions, as far as the persona says.
    fn apply_xclient(&mut self, effects: &XclientEffects, attrs: &[MailParam]) {
        let get = |name: &str| {
            attrs
                .iter()
                .find(|a| a.keyword == name)
                .and_then(|a| a.value.as_deref())
        };
        if let Some(addr) = get("ADDR") {
            self.claimed_address = Some(claimed_ip(addr));
        }
        // XCLIENT replaces whoever was logged in, by SASL too.
        if effects.login_authenticates {
            self.auth = None;
        }
        // A login lasts until the next XCLIENT, unlike the client attributes.
        self.xclient_login = get("LOGIN")
            .filter(|v| {
                effects.login_authenticates
                    && !v.is_empty()
                    && !v.eq_ignore_ascii_case("[UNAVAILABLE]")
            })
            .map(|v| v.chars().take(MAX_DETAIL_CHARS).collect());
    }

    /// XCLIENT (`xclient`) or XFORWARD. The claimed attributes are reported and, when the
    /// persona accepts them, recorded for the envelope; the connection itself is unchanged.
    async fn cmd_proxy(&mut self, args: &[u8], line: &Line, xclient: bool) -> Flow {
        let p = self.persona.clone();
        let (verb, cfg) = if xclient {
            ("XCLIENT", &p.xclient)
        } else {
            ("XFORWARD", &p.xforward)
        };
        let Some(c) = cfg else {
            return self
                .send(&p.replies.unknown_command, &Extra::default())
                .await;
        };
        let arg = trim_ws(args);
        if !arg.is_empty() {
            let detail: String = String::from_utf8_lossy(arg)
                .chars()
                .take(MAX_DETAIL_CHARS)
                .collect();
            let kind = if xclient {
                AnomalyKind::XclientAttempt
            } else {
                AnomalyKind::XforwardAttempt
            };
            self.anomaly(kind, detail, Some(&line.content));
        }
        let authorized = c.allowed && !(xclient && self.xclient_withdrawn());
        for check in &p.check_order.proxy {
            let refusal = match check {
                ProxyCheck::InTransaction => self.tx.is_some().then_some(&c.in_transaction),
                ProxyCheck::Syntax => arg.is_empty().then_some(&c.syntax),
                ProxyCheck::Authorization => (!authorized).then_some(&c.unauthorized),
            };
            if let Some(r) = refusal {
                return self.send(r, &Extra::default()).await;
            }
        }
        let attrs = match proxy_attributes(c, arg) {
            Ok(attrs) => attrs,
            Err(e) => {
                let extra = Extra {
                    param: e.name.as_deref(),
                    value: e.value.as_deref(),
                    ..Extra::default()
                };
                return self.send(e.reply, &extra).await;
            }
        };
        let names = attrs
            .iter()
            .map(|a| a.keyword.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        self.capability_used(verb, Some(names));
        if xclient {
            self.abort_transaction().await;
            self.helo = None;
            if let Some(effects) = &c.effects {
                self.apply_xclient(effects, &attrs);
            }
            merge_attributes(&mut self.xclient, attrs);
        } else {
            merge_attributes(&mut self.xforward, attrs);
        }
        self.send(&c.ok, &Extra::default()).await
    }

    /// Sends `prompt` and reads one SASL response.
    /// Sends a prompt and reads the response. `expect` says what secret the response is:
    /// from here on what the client sends is taken for it, whether it is read here or
    /// dropped. `None` asks for an acknowledgement, which holds none.
    async fn prompt(
        &mut self,
        prompt: &Reply,
        challenge: Option<&str>,
        mech: &str,
        expect: Option<(Awaits, Option<&str>)>,
    ) -> Sasl {
        // Set before the prompt is out: the response may be in already.
        self.attempt = expect.map(|(awaits, user)| Attempt {
            mechanism: mech.to_owned(),
            user: user.map(str::to_owned),
            awaits,
            reported: false,
        });
        let extra = Extra {
            mechanism: Some(mech),
            challenge,
            ..Extra::default()
        };
        if let Flow::Close(r) = self.send(prompt, &extra).await {
            return Sasl::Stop(Flow::Close(r));
        }
        self.read_sasl(mech, expect.is_some()).await
    }

    /// Reads one SASL response. The attempt stays open when the reading fails, so that what
    /// did arrive is kept as a secret.
    async fn read_sasl(&mut self, mech: &str, secret: bool) -> Sasl {
        let p = self.persona.clone();
        let Some(timeout) = self.remaining(p.timeouts.auth()) else {
            return Sasl::Stop(self.session_limit().await);
        };
        let line = match self
            .stream
            .read_line(p.limits.auth_line_max, timeout, p.syntax.line_ending, None)
            .await
        {
            Ok(l) => l,
            Err(e) => return Sasl::Stop(self.read_failure(e, "auth").await),
        };
        self.line_anomalies(&line, true);
        if secret {
            self.salvage(&line.content);
        }
        let extra = Extra {
            mechanism: Some(mech),
            ..Extra::default()
        };
        if line.too_long {
            self.input_anomaly(
                AnomalyKind::OverLongLine,
                format!("SASL line of {} bytes", line.length),
                &line.content,
                true,
            );
            if secret {
                self.record_bytes(mech, &line.content);
            }
            let reply = p.auth.response_too_long.as_ref();
            return Sasl::Stop(self.send(reply.unwrap_or(&p.auth.bad_base64), &extra).await);
        }
        let content = trim_ws(&line.content);
        if content == b"*" {
            return Sasl::Cancel;
        }
        // `=` is the explicit empty response of an `AUTH` command (RFC 4954); some servers
        // refuse it as a line of its own.
        let decoded = if content == b"=" && p.auth.continuation_equals_is_invalid {
            Err(())
        } else {
            auth::decode_b64(content)
        };
        match decoded {
            Ok(v) => Sasl::Data(v),
            Err(()) => {
                self.input_anomaly(
                    AnomalyKind::MalformedSasl,
                    "SASL response is not base64".into(),
                    content,
                    true,
                );
                // A client that sends a command instead has given nothing away.
                if secrets::is_verb(content) {
                    self.attempt = None;
                } else if secret {
                    self.record_bytes(mech, content);
                }
                Sasl::Stop(self.send(&p.auth.bad_base64, &extra).await)
            }
        }
    }

    async fn cancelled(&mut self, mech: &str, username: Option<String>) -> Flow {
        let p = self.persona.clone();
        self.attempt = None;
        self.emit(SmtpEventKind::AuthAborted {
            mechanism: mech.to_owned(),
            username,
        });
        let extra = Extra {
            mechanism: Some(mech),
            ..Extra::default()
        };
        self.send(&p.auth.cancelled, &extra).await
    }

    async fn auth_plain(&mut self, mech: &str, initial: Option<Vec<u8>>) -> Flow {
        let p = self.persona.clone();
        let data = match initial {
            Some(d) => d,
            None => match self
                .prompt(
                    &p.auth.plain_prompt,
                    None,
                    mech,
                    Some((Awaits::Response, None)),
                )
                .await
            {
                Sasl::Data(d) => d,
                Sasl::Cancel => return self.cancelled(mech, None).await,
                Sasl::Stop(f) => return f,
            },
        };
        let (authzid, username, secret) = match auth::parse_plain(&data) {
            Some(pr) => (
                (!pr.authzid.is_empty()).then(|| auth::text(&pr.authzid)),
                Some(auth::text(&pr.authcid)),
                auth::secret_from_bytes(pr.password),
            ),
            None => {
                self.anomaly(
                    AnomalyKind::MalformedSasl,
                    "PLAIN response without two NUL separators".into(),
                    None,
                );
                (None, None, auth::secret_from_bytes(data))
            }
        };
        let cred = CapturedCredential {
            mechanism: "plain".into(),
            username,
            domain: None,
            workstation: self.helo.as_ref().map(|h| h.name.clone()),
            secret,
        };
        let foreign = p.auth.foreign_authzid_fails
            && authzid
                .as_ref()
                .is_some_and(|z| Some(z) != cred.username.as_ref());
        let decision = self.decide(&cred).await;
        let decision = if foreign {
            AuthDecision::Reject
        } else {
            decision
        };
        self.finish_auth(mech, cred, authzid, decision).await
    }

    async fn auth_login(&mut self, mech: &str, initial: Option<Vec<u8>>) -> Flow {
        let p = self.persona.clone();
        let user = match initial {
            Some(d) => d,
            None => match self
                .prompt(
                    &p.auth.login_username_prompt,
                    None,
                    mech,
                    Some((Awaits::Username, None)),
                )
                .await
            {
                Sasl::Data(d) => d,
                Sasl::Cancel => return self.cancelled(mech, None).await,
                Sasl::Stop(f) => return f,
            },
        };
        let username = auth::text(&user);
        if p.auth.login_empty_username_fails && user.is_empty() {
            let cred = CapturedCredential {
                mechanism: "login".into(),
                username: Some(username),
                domain: None,
                workstation: self.helo.as_ref().map(|h| h.name.clone()),
                secret: auth::secret_from_bytes(Vec::new()),
            };
            return self
                .finish_auth(mech, cred, None, AuthDecision::Reject)
                .await;
        }
        let asked = Some((Awaits::Password, Some(username.as_str())));
        let pass = match self
            .prompt(&p.auth.login_password_prompt, None, mech, asked)
            .await
        {
            Sasl::Data(d) => d,
            Sasl::Cancel => return self.cancelled(mech, Some(username)).await,
            Sasl::Stop(f) => {
                // The attempt stays open for what arrived of the password; the user is named.
                if let Some(a) = self.attempt.as_mut() {
                    a.reported = true;
                }
                self.emit(SmtpEventKind::AuthAborted {
                    mechanism: mech.to_owned(),
                    username: Some(username),
                });
                return f;
            }
        };
        let cred = CapturedCredential {
            mechanism: "login".into(),
            username: Some(username),
            domain: None,
            workstation: self.helo.as_ref().map(|h| h.name.clone()),
            secret: auth::secret_from_bytes(pass),
        };
        let decision = self.decide(&cred).await;
        self.finish_auth(mech, cred, None, decision).await
    }

    async fn auth_cram(&mut self, mech: &str) -> Flow {
        let p = self.persona.clone();
        let Some(tpl) = p.auth.cram_md5_challenge.as_ref() else {
            let extra = Extra {
                mechanism: Some(mech),
                ..Extra::default()
            };
            return self.send(&p.auth.unsupported, &extra).await;
        };
        let challenge = self.render_template(tpl).into_bytes();
        let b64 = auth::encode_b64(&challenge);
        let asked = Some((Awaits::Response, None));
        let resp = match self
            .prompt(&p.auth.challenge_prompt, Some(&b64), mech, asked)
            .await
        {
            Sasl::Data(d) => d,
            Sasl::Cancel => return self.cancelled(mech, None).await,
            Sasl::Stop(f) => return f,
        };
        let (user, digest) = auth::split_cram(&resp);
        if digest.is_empty() {
            self.anomaly(
                AnomalyKind::MalformedSasl,
                "CRAM-MD5 response without a digest".into(),
                None,
            );
        }
        let username = auth::text(&user);
        let cred = CapturedCredential {
            mechanism: "cram-md5".into(),
            username: Some(username.clone()),
            domain: None,
            workstation: self.helo.as_ref().map(|h| h.name.clone()),
            secret: CapturedSecret::ChallengeResponse {
                scheme: "cram-md5".into(),
                challenge: challenge.clone(),
                response: digest.clone(),
                crackable: Some(auth::cram_crackable(&challenge, &resp)),
            },
        };
        let mut decision = self.decide(&cred).await;
        if matches!(decision, AuthDecision::Accept { .. }) {
            let handler = self.handler.clone();
            let verified = handler
                .auth_policy()
                .known_password(SERVICE, &username, None)
                .and_then(|pw| auth::cram_md5_digest(pw.as_bytes(), &challenge))
                .is_some_and(|expected| {
                    expected.as_bytes().eq_ignore_ascii_case(digest.as_slice())
                });
            if !verified {
                decision = AuthDecision::Reject;
            }
        }
        self.finish_auth(mech, cred, None, decision).await
    }

    async fn auth_token(&mut self, mech: &str, m: Mechanism, initial: Option<Vec<u8>>) -> Flow {
        let p = self.persona.clone();
        let extra_failed = Extra {
            mechanism: Some(mech),
            ..Extra::default()
        };
        let handler = self.handler.clone();
        let Some(factory) = handler.token_exchange() else {
            return self.send(&p.auth.unsupported, &extra_failed).await;
        };
        let mut exchange = factory.start(m, SERVICE, &self.conn);
        let mut input = match initial {
            Some(d) => d,
            None => match self
                .prompt(
                    &p.auth.token_initial_prompt,
                    None,
                    mech,
                    Some((Awaits::Response, None)),
                )
                .await
            {
                Sasl::Data(d) => d,
                Sasl::Cancel => return self.cancelled(mech, None).await,
                Sasl::Stop(f) => return f,
            },
        };
        for _ in 0..p.limits.max_auth_legs {
            match exchange.step(&input) {
                TokenStep::Continue(token) => {
                    let b64 = auth::encode_b64(&token);
                    input = match self
                        .prompt(
                            &p.auth.challenge_prompt,
                            Some(&b64),
                            mech,
                            Some((Awaits::Response, None)),
                        )
                        .await
                    {
                        Sasl::Data(d) => d,
                        Sasl::Cancel => return self.cancelled(mech, None).await,
                        Sasl::Stop(f) => return f,
                    };
                }
                TokenStep::Complete {
                    output,
                    credential,
                    decision,
                    ..
                } => {
                    let accepted = matches!(decision, AuthDecision::Accept { .. });
                    if accepted
                        && p.auth.final_token == FinalToken::Challenge
                        && let Some(out) = output.filter(|o| !o.is_empty())
                    {
                        let b64 = auth::encode_b64(&out);
                        match self
                            .prompt(&p.auth.challenge_prompt, Some(&b64), mech, None)
                            .await
                        {
                            Sasl::Data(_) => {}
                            Sasl::Cancel => {
                                self.record_credential(credential, None, decision);
                                return self.cancelled(mech, None).await;
                            }
                            Sasl::Stop(f) => {
                                self.record_credential(credential, None, decision);
                                return f;
                            }
                        }
                    }
                    return self.finish_auth(mech, credential, None, decision).await;
                }
                TokenStep::Failed { reason, .. } => {
                    self.anomaly(AnomalyKind::TokenExchangeFailed, reason, None);
                    self.record_bytes(mech, auth::encode_b64(&input).as_bytes());
                    return self.send(&p.auth.failed, &extra_failed).await;
                }
            }
        }
        self.anomaly(
            AnomalyKind::TokenExchangeFailed,
            "too many exchange legs".into(),
            None,
        );
        self.record_bytes(mech, auth::encode_b64(&input).as_bytes());
        self.send(&p.auth.failed, &extra_failed).await
    }

    /// Asks the credential policy, for no longer than `limits.auth_wait_ms`, the session
    /// limit or the grace a gone client is given; without an answer the attempt is refused.
    /// Borrows only the connection field so the session future stays `Send`.
    async fn decide(&mut self, cred: &CapturedCredential) -> AuthDecision {
        let handler = self.handler.clone();
        let conn = &self.conn;
        let mut wait = Duration::from_millis(self.persona.limits.auth_wait_ms)
            .min(self.deadline.saturating_duration_since(Instant::now()));
        if let Some(grace) = self.stream.grace_left() {
            wait = wait.min(grace);
        }
        let check = tokio::time::timeout(wait, handler.auth_policy().check(conn, SERVICE, cred));
        tokio::select! {
            biased;
            answer = check => answer.unwrap_or(AuthDecision::Reject),
            () = handler.shutdown_signal() => AuthDecision::Reject,
        }
    }

    fn record_credential(
        &mut self,
        credential: CapturedCredential,
        authzid: Option<String>,
        decision: AuthDecision,
    ) {
        self.credentials = self.credentials.saturating_add(1);
        self.emit(SmtpEventKind::Credential {
            credential,
            authzid,
            decision,
        });
    }

    async fn finish_auth(
        &mut self,
        mech: &str,
        credential: CapturedCredential,
        authzid: Option<String>,
        decision: AuthDecision,
    ) -> Flow {
        let p = self.persona.clone();
        if matches!(decision, AuthDecision::Reject)
            && matches!(
                credential.mechanism.as_str(),
                "plain" | "login" | "cram-md5"
            )
        {
            self.penalise(attempt_digest(&credential));
        }
        if !std::mem::take(&mut self.salvaged) {
            self.record_credential(credential, authzid, decision.clone());
        }
        self.recorded = true;
        self.attempt = None;
        let extra = Extra {
            mechanism: Some(mech),
            ..Extra::default()
        };
        match decision {
            AuthDecision::Accept { principal } => {
                if let (Some(_), Some(client), Some(counter)) = (
                    p.auth.failure_penalty.as_ref(),
                    self.client_address(),
                    self.handler.connection_counter(),
                ) {
                    counter.forgive(client);
                }
                self.auth = Some(principal);
                self.send(&p.auth.success, &extra).await
            }
            AuthDecision::Reject => self.send(&p.auth.failed, &extra).await,
        }
    }

    /// Holds a failed password exchange against the client, for `auth.failure_penalty`.
    fn penalise(&mut self, attempt: Option<u64>) {
        let Some(penalty) = self.persona.auth.failure_penalty.as_ref() else {
            return;
        };
        let (Some(client), Some(counter)) =
            (self.client_address(), self.handler.connection_counter())
        else {
            return;
        };
        counter.penalise(
            client,
            self.env.monotonic(),
            self.penalty_seen,
            attempt,
            usize::try_from(penalty.remembered).unwrap_or(usize::MAX),
            Duration::from_secs(penalty.record_secs),
        );
    }

    // -----------------------------------------------------------------------------------------
    // Replies, errors, events
    // -----------------------------------------------------------------------------------------

    fn caps(&self) -> &Caps {
        let i = usize::from(self.tls.is_some()) + 2 * usize::from(self.auth.is_some());
        &self.caps[i]
    }

    fn pipelining_violation(&self, verb: &str) -> bool {
        let allowed = self.helo.as_ref().is_some_and(|h| h.esmtp) && self.caps().has("PIPELINING");
        let group_end = match &self.persona.pipelining.group_end {
            Some(list) => list.iter().any(|v| v == verb),
            None => matches!(
                verb,
                "EHLO" | "HELO" | "DATA" | "VRFY" | "EXPN" | "TURN" | "QUIT" | "NOOP" | "AUTH"
            ),
        };
        !allowed || group_end
    }

    /// Time left for a wait: the state timeout, capped by the session deadline.
    fn remaining(&self, state: Duration) -> Option<Duration> {
        let left = self.deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        Some(state.min(left))
    }

    fn render_context(&self) -> RenderContext<'_> {
        let p = &self.persona;
        let mut c = RenderContext::new(
            self.env.as_ref(),
            &self.conn,
            &p.identity.hostname,
            p.date_format.as_ref(),
        );
        c.max_size = p.limits.max_message_size;
        c.helo = self.helo.as_ref().map(|h| h.name.as_str());
        c.sender = self.tx.as_ref().map(|t| t.mail_from.as_str());
        c.ret = self.tx.as_ref().and_then(|t| t.ret.as_deref());
        c.envid = self.tx.as_ref().and_then(|t| t.envid.as_deref());
        c.echo_max = p.limits.echo_max_chars;
        c.keep_controls = p.syntax.echo_control_bytes;
        c
    }

    fn render_template(&self, t: &Template) -> String {
        t.render_string(&self.render_context())
    }

    fn render(&self, reply: &Reply, extra: &Extra<'_>) -> Vec<u8> {
        let mut c = self.render_context();
        if extra.sender.is_some() {
            c.sender = extra.sender;
        }
        c.recipient = extra.recipient;
        c.command = extra.command;
        c.queue_id = extra.queue_id;
        c.size = extra.size;
        c.chunk_size = extra.chunk_size;
        c.mechanism = extra.mechanism;
        c.challenge = extra.challenge;
        c.param = extra.param;
        c.value = extra.value;
        c.address = extra.address;
        c.domain = extra.domain;
        c.notify = extra.notify;
        c.orcpt = extra.orcpt;
        reply.render(&c)
    }

    fn counts_as_error(&self, reply: &Reply) -> bool {
        reply.error.unwrap_or(match self.persona.errors.count {
            ErrorCount::Negative => reply.code >= 400,
            ErrorCount::Permanent => reply.code >= 500,
            ErrorCount::Flagged => false,
        })
    }

    /// The soft-limit delay applies to the next reply (`counts`: it is an error reply). The
    /// count is taken before the reply's own error is added.
    fn soft_delay_due(&self, counts: bool) -> bool {
        let e = &self.persona.errors;
        let reached = e.soft_delay_ms > 0 && e.soft_limit.is_some_and(|s| self.errors >= s);
        match e.soft_delay_scope {
            SoftDelayScope::Errors => counts && reached,
            SoftDelayScope::AllReplies => reached,
        }
    }

    /// Sends a reply under the persona's delay, error and close rules.
    async fn send(&mut self, reply: &Reply, extra: &Extra<'_>) -> Flow {
        let p = self.persona.clone();
        let bytes = self.render(reply, extra);
        let counts = self.counts_as_error(reply);
        let soft = self.soft_delay_due(counts);
        if counts {
            self.errors = self.errors.saturating_add(1);
        }
        self.record_reply(reply.code);
        if let Err(e) = self.write_reply(&bytes, reply.delay_ms, soft).await {
            return Flow::Close(write_failure(e));
        }
        if (p.pipelining.flush == FlushPolicy::EachReply || reply.close)
            && let Err(e) = self.stream.flush().await
        {
            return Flow::Close(write_failure(e));
        }
        if reply.close {
            return Flow::Close(EndReason::PolicyClose);
        }
        if counts {
            return self.check_error_limit().await;
        }
        Flow::Continue
    }

    /// Enforces the hard error limit once it is reached.
    async fn check_error_limit(&mut self) -> Flow {
        let p = self.persona.clone();
        if p.errors.limit.is_some_and(|l| self.errors >= l) && !self.error_limit_pending {
            self.emit(SmtpEventKind::ErrorLimitReached {
                errors: self.errors,
            });
            match p.errors.enforce {
                ErrorEnforce::Immediately => {
                    return self
                        .send_final(&p.errors.reply, EndReason::ErrorLimit)
                        .await;
                }
                ErrorEnforce::NextCommand => self.error_limit_pending = true,
            }
        }
        Flow::Continue
    }

    /// Queues rendered reply bytes after the reply's own delay and, when `soft`, the
    /// soft-limit delay (before every line when the persona says so).
    async fn write_reply(
        &mut self,
        bytes: &[u8],
        own_delay: u64,
        soft: bool,
    ) -> Result<(), StreamError> {
        let e = &self.persona.errors;
        let soft_ms = if soft { e.soft_delay_ms } else { 0 };
        if soft_ms > 0 && e.soft_delay_per_line {
            let mut delay = own_delay.saturating_add(soft_ms);
            for line in bytes.split_inclusive(|&b| b == b'\n') {
                self.delayed_queue(line, delay).await?;
                delay = soft_ms;
            }
            Ok(())
        } else {
            self.delayed_queue(bytes, own_delay.saturating_add(soft_ms))
                .await
        }
    }

    async fn delayed_queue(&mut self, bytes: &[u8], delay_ms: u64) -> Result<(), StreamError> {
        if delay_ms == 0 {
            self.stream.queue(bytes);
            return Ok(());
        }
        // No delay is served to a client that no longer takes replies: the rest of its input
        // has to be read within the grace it is given.
        if self.stream.gone() {
            return Ok(());
        }
        let delay = Duration::from_millis(delay_ms);
        if self.persona.pipelining.flush_before_delay {
            self.stream.flush().await?;
            if !self.stream.gone() {
                tokio::time::sleep(delay).await;
            }
            self.stream.queue(bytes);
            Ok(())
        } else {
            tokio::time::sleep(delay).await;
            self.stream.queue(bytes);
            self.stream.flush().await
        }
    }

    /// Sends a reply and closes with `reason`, whatever the reply's own flags say. Not counted
    /// as an error.
    async fn send_final(&mut self, reply: &Reply, reason: EndReason) -> Flow {
        self.send_final_extra(reply, reason, &Extra::default())
            .await
    }

    async fn send_final_extra(
        &mut self,
        reply: &Reply,
        reason: EndReason,
        extra: &Extra<'_>,
    ) -> Flow {
        let bytes = self.render(reply, extra);
        let soft = self.persona.errors.soft_delay_scope == SoftDelayScope::AllReplies
            && self.soft_delay_due(false);
        self.record_reply(reply.code);
        if let Err(e) = self.write_reply(&bytes, reply.delay_ms, soft).await {
            return Flow::Close(write_failure(e));
        }
        match self.stream.flush().await {
            Ok(()) => Flow::Close(reason),
            Err(e) => Flow::Close(write_failure(e)),
        }
    }

    fn record_reply(&mut self, code: u16) {
        if self.replies_this_cmd.len() < MAX_REPLY_CODES {
            self.replies_this_cmd.push(code);
        }
    }

    async fn read_failure(&mut self, e: StreamError, state: &str) -> Flow {
        let p = self.persona.clone();
        match e {
            StreamError::Timeout if Instant::now() >= self.deadline => self.session_limit().await,
            StreamError::Timeout => {
                let reason = EndReason::Timeout {
                    state: state.into(),
                };
                match &p.replies.timeout {
                    Some(r) => {
                        let _ = self.send_final(r, reason.clone()).await;
                        Flow::Close(reason)
                    }
                    None => Flow::Close(reason),
                }
            }
            StreamError::Eof { partial } => {
                if !partial.is_empty() {
                    let mut whole = std::mem::take(&mut self.tail);
                    whole.extend_from_slice(&partial);
                    let secret = state == "auth"
                        || self.cut.is_some()
                        || secrets::holds(self.attempt.as_ref(), &whole);
                    self.input_anomaly(
                        AnomalyKind::UnterminatedLine,
                        "connection closed in the middle of a line".into(),
                        &partial,
                        secret,
                    );
                    self.account_dropped(&whole);
                }
                Flow::Close(EndReason::ClientClosed)
            }
            StreamError::Shutdown => {
                let _ = self
                    .send_final(&p.replies.shutdown, EndReason::Shutdown)
                    .await;
                Flow::Close(EndReason::Shutdown)
            }
            other => Flow::Close(write_failure(other)),
        }
    }

    async fn session_limit(&mut self) -> Flow {
        let p = self.persona.clone();
        if let Some(r) = &p.replies.timeout {
            let _ = self.send_final(r, EndReason::SessionLimit).await;
        }
        Flow::Close(EndReason::SessionLimit)
    }

    /// Drops the current transaction, finishing a BDAT message in progress as incomplete and
    /// ending a failed BDAT transfer.
    async fn abort_transaction(&mut self) {
        self.bdat_failed = false;
        self.xforward.clear();
        if let Some(msg) = self.tx.take().and_then(|t| t.bdat) {
            self.close_message(msg, false, false, None).await;
        }
    }

    fn line_anomalies(&mut self, line: &Line, secret: bool) {
        let content = &line.content;
        if line.ending == LineEndingSeen::Lf {
            self.input_anomaly(
                AnomalyKind::BareLfLineEnding,
                "line ended by LF without CR".into(),
                content,
                secret,
            );
        }
        if content.contains(&b'\n') {
            self.input_anomaly(
                AnomalyKind::BareLf,
                "LF inside a command line".into(),
                content,
                secret,
            );
        }
        if content.contains(&b'\r') {
            self.input_anomaly(
                AnomalyKind::BareCr,
                "CR inside a command line".into(),
                content,
                secret,
            );
        }
        if content.contains(&0) {
            self.input_anomaly(
                AnomalyKind::NulByte,
                "NUL in a command line".into(),
                content,
                secret,
            );
        }
    }

    /// An anomaly about bytes the client sent. Bytes that can hold a secret are not carried:
    /// the anomaly says how many there were, and a credential or command event has them.
    fn input_anomaly(&mut self, kind: AnomalyKind, detail: String, raw: &[u8], secret: bool) {
        if secret {
            let detail = format!("{detail} ({} bytes withheld)", raw.len());
            self.anomaly(kind, detail, None);
        } else {
            self.anomaly(kind, detail, Some(raw));
        }
    }

    fn capability_used(&mut self, capability: &str, detail: Option<String>) {
        if self.used_caps.len() >= MAX_CAPABILITY_EVENTS {
            return;
        }
        if self
            .used_caps
            .insert((capability.to_owned(), detail.clone()))
        {
            self.emit(SmtpEventKind::CapabilityUsed {
                capability: capability.to_owned(),
                detail,
            });
        }
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: String, raw: Option<&[u8]>) {
        let raw = raw.map(|r| r.get(..r.len().min(EXCERPT)).unwrap_or(&[]).to_vec());
        tracing::debug!(?kind, %detail, "smtp anomaly");
        self.emit(SmtpEventKind::Anomaly { kind, detail, raw });
    }

    fn emit(&mut self, mut kind: SmtpEventKind) {
        if self.hidden_tail {
            cut_at_break(&mut kind);
        }
        let elapsed = self.env.monotonic().saturating_sub(self.start);
        let event = SmtpEvent {
            seq: self.seq,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            kind,
        };
        self.seq = self.seq.saturating_add(1);
        self.handler.on_event(&self.conn, &event);
    }
}

/// Why a session ends when `e` stops it.
fn write_failure(e: StreamError) -> EndReason {
    match e {
        StreamError::WriteTimeout | StreamError::Timeout => EndReason::Timeout {
            state: "write".into(),
        },
        StreamError::Io(error) => EndReason::Io { error },
        StreamError::Eof { .. } => EndReason::ClientClosed,
        StreamError::InputLimit => EndReason::InputLimit,
        StreamError::Shutdown => EndReason::Shutdown,
    }
}

/// What tells one password attempt from another: a digest of the user and the password.
/// `None` where no password is seen (CRAM-MD5).
fn attempt_digest(credential: &CapturedCredential) -> Option<u64> {
    let password: &[u8] = match &credential.secret {
        CapturedSecret::Plaintext { password } => password.as_bytes(),
        CapturedSecret::PlaintextBytes { password } => password,
        _ => return None,
    };
    let mut h = Sha256::new();
    h.update(
        credential
            .username
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
    );
    h.update([0]);
    h.update(password);
    let digest = h.finalize();
    digest.first_chunk::<8>().map(|b| u64::from_le_bytes(*b))
}

/// The part of a command line that is parsed, under the persona's NUL and CR rules.
fn command_text<'a>(line: &'a [u8], rules: &SyntaxRules) -> &'a [u8] {
    let mut s = line;
    if rules.truncate_at_nul
        && let Some(i) = s.iter().position(|&b| b == 0)
    {
        s = s.get(..i).unwrap_or(&[]);
    }
    if rules.strip_trailing_cr {
        while let [rest @ .., b'\r'] = s {
            s = rest;
        }
    }
    s
}

/// Why a line is refused before parsing, if it is.
fn forbidden_line(f: &ForbiddenCommands, line: &[u8], rules: &SyntaxRules) -> Option<&'static str> {
    let mut s = line;
    if rules.allow_leading_whitespace {
        s = trim_ws(s);
    }
    let first_end = s
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(s.len());
    let first = s.get(..first_end).unwrap_or(&[]);
    if first.is_empty() {
        return None;
    }
    if f.verbs
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(first))
    {
        return Some("forbidden verb");
    }
    if f.header_lines && first.contains(&b':') {
        return Some("mail header sent as a command");
    }
    if f.non_letter_start && !first.first().is_some_and(u8::is_ascii_alphabetic) {
        return Some("command does not start with a letter");
    }
    None
}

/// Checks a HELO/EHLO argument against the persona's rules.
fn validate_helo(name: &[u8], v: &HeloValidation) -> Result<(), &'static str> {
    if v.single_word && name.iter().any(|&b| b == b' ' || b == b'\t') {
        return Err("more than one word");
    }
    if v.max_length.is_some_and(|m| name.len() > m) {
        return Err("too long");
    }
    if name.first() == Some(&b'[') {
        let Some(inner) = name.strip_prefix(b"[").and_then(|x| x.strip_suffix(b"]")) else {
            return Err("unterminated address literal");
        };
        if v.validate_literals {
            let text = std::str::from_utf8(inner).map_err(|_| "invalid address literal")?;
            let ok = match text.get(..5) {
                Some(tag) if tag.eq_ignore_ascii_case("IPv6:") => text
                    .get(5..)
                    .is_some_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok()),
                _ => text.parse::<std::net::Ipv4Addr>().is_ok(),
            };
            if !ok {
                return Err("invalid address literal");
            }
        }
        return Ok(());
    }
    let allowed = |b: u8| match v.charset {
        HeloCharset::Any => !b.is_ascii_control(),
        HeloCharset::Hostname => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'),
        HeloCharset::StrictHostname => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'),
    };
    if !name
        .iter()
        .all(|&b| allowed(b) || (b == b' ' && !v.single_word))
    {
        return Err("characters not allowed");
    }
    if v.require_dot && !name.contains(&b'.') {
        return Err("no dot in the name");
    }
    Ok(())
}

fn dsn_checked(m: &crate::persona::MailConfig, keyword: &str) -> bool {
    m.dsn_checks.iter().any(|k| k == keyword)
}

/// The DSN parameters of a command as sent (`RET=HDRS ENVID=x`), if any.
fn dsn_detail(params: &[MailParam]) -> Option<String> {
    let parts: Vec<String> = params
        .iter()
        .filter(|x| matches!(x.keyword.as_str(), "RET" | "ENVID" | "NOTIFY" | "ORCPT"))
        .map(|x| match &x.value {
            Some(v) => format!("{}={v}", x.keyword),
            None => x.keyword.clone(),
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(" ").chars().take(MAX_DETAIL_CHARS).collect())
}

/// The `NOTIFY` items of an accepted value.
fn notify_items(v: &str) -> Vec<String> {
    v.split(',')
        .filter(|x| !x.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

/// `NOTIFY=NEVER` or a list of `SUCCESS`, `FAILURE`, `DELAY` (RFC 3461 §4.1).
fn valid_notify(syntax: DsnSyntax, v: &str) -> bool {
    let items: Vec<String> = match syntax {
        DsnSyntax::Rfc3461 => v.split(',').map(str::to_ascii_uppercase).collect(),
        DsnSyntax::Relaxed => notify_items(v),
    };
    let never = items.iter().filter(|x| x.as_str() == "NEVER").count();
    if never > 0 {
        return never == items.len() && (syntax == DsnSyntax::Relaxed || never == 1);
    }
    !items.is_empty()
        && items
            .iter()
            .all(|x| matches!(x.as_str(), "SUCCESS" | "FAILURE" | "DELAY"))
}

/// An xtext value: RFC 3461 form, or any bytes with `+` followed by two hex digits of either
/// case. `None` when the escapes are not well formed (or, for RFC 3461, it is not xtext).
fn dsn_decode(syntax: DsnSyntax, v: &str) -> Option<String> {
    match syntax {
        DsnSyntax::Rfc3461 => command::xtext_decode(v),
        DsnSyntax::Relaxed => {
            let mut out = Vec::with_capacity(v.len());
            let mut rest = v.as_bytes();
            while let [c, tail @ ..] = rest {
                if *c == b'+' {
                    let hex = std::str::from_utf8(tail.get(..2)?).ok()?;
                    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    rest = tail.get(2..)?;
                } else {
                    out.push(*c);
                    rest = tail;
                }
            }
            Some(String::from_utf8_lossy(&out).into_owned())
        }
    }
}

fn valid_envid(syntax: DsnSyntax, decoded: Option<&str>) -> bool {
    match (syntax, decoded) {
        (_, None) => false,
        (DsnSyntax::Rfc3461, Some(d)) => d.len() <= 100,
        (DsnSyntax::Relaxed, Some(d)) => {
            !d.is_empty() && d.bytes().all(|b| (0x20..=0x7e).contains(&b))
        }
    }
}

/// `ORCPT=addr-type;xtext` (RFC 3461 §4.2).
fn valid_orcpt(syntax: DsnSyntax, v: &str) -> bool {
    let Some((kind, addr)) = v.split_once(';') else {
        return false;
    };
    let decoded = dsn_decode(syntax, addr);
    match syntax {
        DsnSyntax::Rfc3461 => {
            !kind.is_empty()
                && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && decoded.is_some_and(|a| !a.is_empty())
        }
        DsnSyntax::Relaxed => !kind.is_empty() && decoded.is_some(),
    }
}

/// A domain name (letters, digits and hyphens in dot-separated labels) or an address literal.
fn valid_domain(d: &str) -> bool {
    if let Some(inner) = d.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return !inner.is_empty() && !inner.contains([' ', '[', ']']);
    }
    !d.is_empty()
        && d.len() <= 255
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// `"local part"@domain` → `local part@domain`.
fn unquote_local(addr: &str) -> String {
    match addr.rsplit_once('@') {
        Some((local, domain))
            if local.len() >= 2 && local.starts_with('"') && local.ends_with('"') =>
        {
            let inner = local.get(1..local.len().saturating_sub(1)).unwrap_or(local);
            format!(
                "{}@{domain}",
                inner.replace("\\\"", "\"").replace("\\\\", "\\")
            )
        }
        None if addr.len() >= 2 && addr.starts_with('"') && addr.ends_with('"') => addr
            .get(1..addr.len().saturating_sub(1))
            .unwrap_or(addr)
            .to_owned(),
        _ => addr.to_owned(),
    }
}

/// `AUTH <mech> <initial>` → `AUTH <mech>`, or `None` when there is no initial response.
/// The line without the terminator bytes it may still end with.
fn trim_end_breaks(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b'\r' | b'\n'] = s {
        s = rest;
    }
    s
}

/// Leaves what a command line's events carry of it up to its first bare CR or LF.
fn cut_at_break(kind: &mut SmtpEventKind) {
    fn text(s: &mut String) {
        if let Some(i) = s.find(['\r', '\n']) {
            s.truncate(i);
        }
    }
    match kind {
        SmtpEventKind::ClientGreeting { name, raw, .. } => {
            text(name);
            if let Some(i) = raw.iter().position(|&b| matches!(b, b'\r' | b'\n')) {
                raw.truncate(i);
            }
        }
        SmtpEventKind::MailFrom {
            address, params, ..
        } => {
            text(address);
            params.clear();
        }
        SmtpEventKind::RcptTo { address, .. } => text(address),
        _ => {}
    }
}

/// Whether the local part of `address` ends in `@` (`a@@domain`).
fn at_before_domain(address: &str) -> bool {
    address
        .rsplit_once('@')
        .is_some_and(|(local, _)| local.ends_with('@'))
}
