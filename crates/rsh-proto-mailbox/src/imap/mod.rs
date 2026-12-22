//! IMAP4rev1 server engine.
//!
//! [`serve_connection`] runs one connection to its end: greeting, command assembly with
//! literals, the not-authenticated / authenticated / selected state machine, STARTTLS, SASL
//! capture, mailbox access through the [`crate::MailStore`], and telemetry. Every byte sent
//! comes from the [`ImapPersona`].

mod acl;
mod fetch;
mod mailbox;
mod metadata;
mod notify;
mod parser;
mod wire;

pub(crate) use notify::event_bit;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, ConnInfo, Env, Io};
use tokio::time::Instant;

use crate::events::{
    AnomalyKind, ClientProfile, EndReason, LineEndingSeen, MailboxEvent, MailboxEventKind,
    Protocol, StartTlsOutcome,
};
use crate::handler::MailboxHandler;
use crate::persona::{
    ImapCheck, ImapPersona, ImapReply, ImapStatus, MailboxEncoding, MechanismKind, OversizeNonSync,
    StartTlsPipelined, ViolationAction,
};
use crate::sasl::{self, SaslHost, SaslOutcome, SaslParams, Step};
use crate::stream::{EXCERPT, Line, Stream, StreamError};
use crate::template::{RenderContext, Values};
use crate::{ImapError, ImapSummary, MailboxSummary};

use parser::{AppendStart, Args, Command, FailKind, ParseLimits};

/// Service name handed to the authentication policy.
const SERVICE: &str = "imap";
/// Entries kept per list in the client profile.
const PROFILE_CAP: usize = 32;
/// Anomaly events per connection.
const ANOMALY_CAP: u32 = 256;
/// Largest non-synchronising literal allowed by LITERAL- (RFC 7888).
const LITERAL_MINUS_MAX: u64 = 4096;

/// Serves one IMAP connection until it ends.
///
/// The persona is validated first; an invalid persona is an error before any byte is sent.
/// The connection's TLS state is taken from `conn.tls` (set it for implicit-TLS ports).
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<ImapPersona>,
    handler: Arc<dyn MailboxHandler>,
    env: Arc<dyn Env>,
) -> Result<ImapSummary, ImapError> {
    persona.validate()?;
    let session = Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}

/// The end of a connection, propagated with `?`.
struct End(EndReason);

type R<T = ()> = Result<T, End>;

enum State {
    NotAuth,
    Auth,
    Selected(mailbox::Selected),
}

#[derive(Default)]
struct CurCmd {
    tag: Option<String>,
    verb: String,
    status: Option<String>,
    code: Option<String>,
    /// Span of the command bytes to hide in the event.
    redact: Option<std::ops::Range<usize>>,
}

#[derive(Default)]
struct Stats {
    commands: u32,
    errors: u32,
    credentials: u32,
    messages_read: u32,
    content_bytes: u64,
    appended: u32,
}

/// What the assembler produced.
enum Input {
    Command {
        bytes: Vec<u8>,
        literals: u32,
    },
    Append {
        start: AppendStart,
        prefix: Vec<u8>,
        literals: u32,
    },
    /// Already answered.
    Skip,
}

pub(crate) struct Session {
    p: Arc<ImapPersona>,
    handler: Arc<dyn MailboxHandler>,
    env: Arc<dyn Env>,
    conn: ConnInfo,
    stream: Stream,
    started: Instant,
    deadline: Instant,
    seq: u64,
    state: State,
    principal: Option<String>,
    bad: u32,
    failures: u32,
    anomalies: u32,
    /// The registration of NOTIFY SET.
    notify: Option<notify::Watch>,
    enabled: Vec<String>,
    profile: ClientProfile,
    stats: Stats,
    cur: CurCmd,
    pending_end: Option<EndReason>,
    /// How the server ended the session, once it has.
    ended: Option<EndReason>,
    /// The `Unanswered` event was emitted.
    announced: bool,
    /// The server ended the session itself: of what follows, only passwords, messages and
    /// the unfinished line are recorded, and the other commands are counted.
    quiet: bool,
    /// Commands counted while quiet.
    unrecorded: u32,
    /// The last command recorded unserved was IDLE: the `DONE` behind it is not a command.
    unserved_idle: bool,
    limits: ParseLimits,
    /// CONDSTORE is enabled (RFC 7162 §3.1).
    condstore: bool,
    /// CONDSTORE was just enabled with a mailbox selected: HIGHESTMODSEQ is still to be sent.
    modseq_unannounced: bool,
    /// QRESYNC is enabled (RFC 7162 §3.2).
    qresync: bool,
    /// UTF8=ACCEPT is enabled (RFC 6855): mailbox names are UTF-8 on the wire.
    utf8_accept: bool,
    /// COMPRESS=DEFLATE is active.
    compressed: bool,
    /// IMAP4rev2 is enabled (RFC 9051): UTF-8 names, ESEARCH, no \Recent.
    rev2: bool,
}

/// What IMAP4rev2 folded into the base protocol (RFC 9051, appendix E item 2). Only the FETCH
/// side of BINARY is part of it.
const REV2_FOLDED: &[&str] = &[
    "NAMESPACE",
    "UNSELECT",
    "UIDPLUS",
    "ESEARCH",
    "SEARCHRES",
    "ENABLE",
    "IDLE",
    "SASL-IR",
    "LIST-EXTENDED",
    "LIST-STATUS",
    "MOVE",
    "LITERAL-",
    "SPECIAL-USE",
    "STATUS=SIZE",
];

/// Where the arguments of a command start: at the space behind the verb, or at the end.
fn after_verb(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b' ')
        .nth(1)
        .map_or(bytes.len(), |(i, _)| i)
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn capped(b: &[u8]) -> Vec<u8> {
    b.get(..b.len().min(EXCERPT)).unwrap_or(&[]).to_vec()
}

impl Session {
    fn new(
        io: rsh_base::BoxedIo,
        conn: ConnInfo,
        p: Arc<ImapPersona>,
        handler: Arc<dyn MailboxHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let l = &p.limits;
        let limits = ParseLimits {
            nesting: l.nesting_max,
            ranges: l.sequence_ranges_max,
            search_keys: l.search_keys_max,
            fetch_items: l.fetch_items_max,
            id_fields: l.id_fields_max,
            flags: l.flags_max,
            case_insensitive: p.syntax.verbs_case_insensitive,
            binary: [
                &p.capabilities.plain,
                &p.capabilities.tls,
                &p.capabilities.authenticated,
            ]
            .iter()
            .any(|l| l.iter().any(|c| c.eq_ignore_ascii_case("BINARY"))),
        };
        let started = Instant::now();
        let deadline = started + Duration::from_secs(l.session.max_secs);
        let mut stream = Stream::new(
            io,
            Arc::clone(&handler),
            l.session.max_input_bytes,
            Duration::from_secs(l.session.write_timeout_secs),
            deadline,
        );
        stream.set_close_grace(
            Duration::from_millis(l.session.close_grace_ms),
            l.session.close_grace_bytes,
        );
        Self {
            p,
            handler,
            env,
            conn,
            stream,
            started,
            deadline,
            seq: 0,
            state: State::NotAuth,
            principal: None,
            bad: 0,
            failures: 0,
            anomalies: 0,
            enabled: Vec::new(),
            notify: None,
            profile: ClientProfile::default(),
            stats: Stats::default(),
            cur: CurCmd::default(),
            pending_end: None,
            ended: None,
            announced: false,
            quiet: false,
            unrecorded: 0,
            unserved_idle: false,
            limits,
            condstore: false,
            qresync: false,
            utf8_accept: false,
            modseq_unannounced: false,
            compressed: false,
            rev2: false,
        }
    }

    async fn run(mut self) -> MailboxSummary {
        self.event(MailboxEventKind::SessionStart {
            tls: self.conn.tls.is_some(),
        });
        let reason = match self.serve().await {
            Ok(()) => EndReason::ClientClosed,
            Err(End(r)) => r,
        };
        self.stream.close().await;
        let reason = self.unserved(reason).await;
        let profile = std::mem::take(&mut self.profile);
        self.event(MailboxEventKind::ClientProfile(profile));
        self.event(MailboxEventKind::SessionEnd(reason.clone()));
        MailboxSummary {
            protocol: Protocol::Imap,
            end_reason: reason,
            tls: self.conn.tls.clone(),
            authenticated_as: self.principal.clone(),
            commands: self.stats.commands,
            errors: self.stats.errors,
            credentials: self.stats.credentials,
            messages_read: self.stats.messages_read,
            content_bytes: self.stats.content_bytes,
            appended: self.stats.appended,
            bytes_in: self.stream.bytes_in,
            bytes_out: self.stream.bytes_out,
            peak_buffered: self.stream.peak,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    async fn serve(&mut self) -> R {
        self.greet().await?;
        loop {
            let input = self.read_command().await?;
            // What others changed is told before the command is answered.
            let told = if matches!(input, Input::Skip) || self.stream.lost().is_some() {
                Ok(())
            } else {
                self.notify_poll(true).await
            };
            if self.stream.lost().is_some() {
                self.record_unserved(input).await;
                return told.and(Err(End(EndReason::ClientClosed)));
            }
            told?;
            match input {
                Input::Skip => {}
                Input::Command { bytes, literals } => self.execute(bytes, literals).await?,
                Input::Append {
                    start,
                    prefix,
                    literals,
                } => self.execute_append(start, prefix, literals).await?,
            }
            self.notify_absorb().await;
        }
    }

    // -----------------------------------------------------------------------------------
    // Context, events, responses
    // -----------------------------------------------------------------------------------

    fn ctx<'a>(&'a self, values: Values<'a>) -> RenderContext<'a> {
        RenderContext {
            env: &*self.env,
            conn: &self.conn,
            hostname: &self.p.identity.hostname,
            date_format: self.p.date_format.as_ref(),
            values,
        }
    }

    fn tls(&self) -> bool {
        self.conn.tls.is_some()
    }

    fn authenticated(&self) -> bool {
        !matches!(self.state, State::NotAuth)
    }

    fn caps(&self) -> &[String] {
        self.p
            .capabilities
            .for_state(self.tls(), self.authenticated())
    }

    /// Whether the client may use `c`: advertised in this state, or part of IMAP4rev2 once
    /// that is what the session speaks.
    fn has_cap(&self, c: &str) -> bool {
        self.caps().iter().any(|x| x.eq_ignore_ascii_case(c))
            || self.rev2 && REV2_FOLDED.iter().any(|x| x.eq_ignore_ascii_case(c))
    }

    /// A server that offers IMAP4rev2 alone speaks it without being asked to.
    fn only_rev2(&self) -> bool {
        let lists = |c: &str| self.caps().iter().any(|x| x.eq_ignore_ascii_case(c));
        lists("IMAP4rev2") && !lists("IMAP4rev1")
    }

    fn caps_text(&self) -> String {
        self.caps().join(" ")
    }

    /// CONDSTORE is advertised in this state and the persona describes its responses.
    fn condstore_available(&self) -> bool {
        self.p.condstore.is_some() && (self.has_cap("CONDSTORE") || self.has_cap("QRESYNC"))
    }

    /// A CONDSTORE-enabling command was used: turns the extension on. `false` when it is not
    /// available (the command is then a syntax error).
    fn enable_condstore(&mut self) -> bool {
        if self.condstore_available() {
            self.modseq_unannounced |= !self.condstore && matches!(self.state, State::Selected(_));
            self.condstore = true;
        }
        self.condstore
    }

    /// RFC 7162 §3.1: the first enabling command with a mailbox selected is answered with its
    /// HIGHESTMODSEQ, before the responses of that command.
    async fn announce_modseq(&mut self) -> R {
        if !std::mem::take(&mut self.modseq_unannounced) {
            return Ok(());
        }
        let p = Arc::clone(&self.p);
        let (Some(c), State::Selected(sel)) = (p.condstore.as_ref(), &self.state) else {
            return Ok(());
        };
        let folder = sel.folder.clone();
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let Ok(status) = handler.mail_store().status(&principal, &folder).await else {
            return Ok(());
        };
        let text = c.highest_modseq.render(&self.ctx(Values {
            modseq: Some(status.highest_modseq),
            ..Values::default()
        }));
        self.queue(format!("* {text}\r\n").as_bytes()).await
    }

    /// Whether unsolicited FETCH responses carry the UID: a QRESYNC server once CONDSTORE is
    /// enabled (RFC 7162 §3.2.4) and an IMAP4rev2 session (RFC 9051).
    fn uid_in_updates(&self) -> bool {
        self.rev2 || self.condstore && self.has_cap("QRESYNC")
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            State::NotAuth => "not_authenticated",
            State::Auth => "authenticated",
            State::Selected(_) => "selected",
        }
    }

    fn principal(&self) -> String {
        self.principal.clone().unwrap_or_default()
    }

    fn event(&mut self, kind: MailboxEventKind) {
        self.seq = self.seq.saturating_add(1);
        let ev = MailboxEvent {
            seq: self.seq,
            elapsed_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            protocol: Protocol::Imap,
            kind,
        };
        self.handler.on_event(&self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: impl Into<String>, raw: Option<&[u8]>) {
        if self.anomalies >= ANOMALY_CAP {
            return;
        }
        if self.quiet
            && !matches!(
                kind,
                AnomalyKind::UnterminatedLine | AnomalyKind::UnrecordedCommands
            )
        {
            return;
        }
        self.anomalies += 1;
        self.event(MailboxEventKind::Anomaly {
            kind,
            detail: detail.into(),
            raw: raw.map(capped),
        });
    }

    fn write_end(e: StreamError) -> End {
        End(match e {
            StreamError::WriteTimeout => EndReason::Io {
                error: "write timeout".into(),
            },
            StreamError::Io(error) => EndReason::Io { error },
            StreamError::Eof { .. } => EndReason::ClientClosed,
            StreamError::InputLimit => EndReason::InputLimit,
            StreamError::Shutdown => EndReason::Shutdown,
            StreamError::Timeout => EndReason::Io {
                error: "timeout".into(),
            },
        })
    }

    async fn queue(&mut self, bytes: &[u8]) -> R {
        self.stream.queue(bytes).await.map_err(Self::write_end)
    }

    async fn flush(&mut self) -> R {
        self.stream.flush().await.map_err(Self::write_end)
    }

    /// Sends a response without the BAD-limit check.
    async fn send_inner(&mut self, r: &ImapReply, prefix: &str, v: Values<'_>) -> R {
        if self.stream.silent() {
            return Ok(());
        }
        let (bytes, code) = {
            let v = Values {
                tag: v.tag.or(Some(prefix)),
                command: v.command.or(Some(self.cur.verb.as_str())),
                ..v
            };
            let ctx = self.ctx(v);
            let code = (prefix != "*").then(|| r.code_text(&ctx)).flatten();
            (r.render(prefix, &ctx), code)
        };
        if matches!(r.status, ImapStatus::Bad) {
            self.bad = self.bad.saturating_add(1);
        }
        if matches!(r.status, ImapStatus::Bad | ImapStatus::No) {
            self.stats.errors = self.stats.errors.saturating_add(1);
        }
        if prefix != "*" && self.cur.tag.as_deref() == Some(prefix) {
            self.cur.status = Some(r.status.as_str().to_owned());
            self.cur.code = code;
        }
        if r.delay_ms > 0 {
            self.flush().await?;
            tokio::time::sleep(Duration::from_millis(r.delay_ms)).await;
        }
        self.queue(&bytes).await?;
        if r.close {
            self.flush().await?;
            return Err(End(EndReason::PolicyClose));
        }
        Ok(())
    }

    /// Sends a response; closes when the BAD limit is reached.
    async fn send(&mut self, r: &ImapReply, prefix: &str, v: Values<'_>) -> R {
        if self.stream.silent() {
            return Ok(());
        }
        self.send_inner(r, prefix, v).await?;
        let p = Arc::clone(&self.p);
        if let Some(limit) = p.errors.bad_limit
            && self.bad >= limit
        {
            self.event(MailboxEventKind::ErrorLimitReached { errors: self.bad });
            self.send_inner(&p.errors.bad_limit_reply, "*", Values::default())
                .await?;
            self.flush().await?;
            return Err(End(EndReason::ErrorLimit));
        }
        Ok(())
    }

    /// Sends a tagged response with `{mailbox}`.
    async fn send_mb(&mut self, r: &ImapReply, tag: &str, mailbox: &str) -> R {
        self.send(
            r,
            tag,
            Values {
                mailbox: Some(mailbox),
                ..Values::default()
            },
        )
        .await
    }

    /// Queues `+ <text>`.
    async fn continuation(&mut self, text: String) -> R {
        let mut out = Vec::with_capacity(text.len() + 4);
        out.extend_from_slice(b"+ ");
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(b"\r\n");
        // A failed write loses the client. It may have sent the rest without waiting, so the
        // reading goes on.
        if self.queue(&out).await.is_ok() {
            let _ = self.flush().await;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // Reading
    // -----------------------------------------------------------------------------------

    /// Timeout for a read given a state timer, and whether the session deadline bounds it.
    fn read_timeout(&self, secs: u64) -> (Duration, bool) {
        let state = Duration::from_secs(secs);
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left <= state {
            (left, true)
        } else {
            (state, false)
        }
    }

    async fn on_timeout(&mut self, deadline: bool, state: &str) -> End {
        let p = Arc::clone(&self.p);
        if let Some(r) = &p.timeouts.autologout {
            let _ = self.send_inner(r, "*", Values::default()).await;
        }
        let _ = self.stream.flush().await;
        // The limit may have come in the middle of a line, after the state timer was chosen.
        End(if deadline || Instant::now() >= self.deadline {
            EndReason::SessionLimit
        } else {
            EndReason::Timeout {
                state: state.to_owned(),
            }
        })
    }

    async fn read_err(&mut self, e: StreamError, state: &str, deadline: bool) -> End {
        match e {
            StreamError::Timeout => self.on_timeout(deadline, state).await,
            StreamError::Shutdown => {
                let p = Arc::clone(&self.p);
                let _ = self
                    .send_inner(&p.errors.shutdown, "*", Values::default())
                    .await;
                let _ = self.stream.flush().await;
                End(EndReason::Shutdown)
            }
            StreamError::Eof { partial } => {
                if !partial.is_empty() {
                    self.partial_line(&partial);
                }
                End(EndReason::ClientClosed)
            }
            other => Self::write_end(other),
        }
    }

    async fn read_line_timed(&mut self, max: usize, secs: u64, state: &str) -> R<Line> {
        let (t, dl) = self.read_timeout(secs);
        let mode = self.p.syntax.line_ending;
        match self.stream.read_line(max, t, mode).await {
            Ok(l) => Ok(l),
            Err(e) => Err(self.read_err(e, state, dl).await),
        }
    }

    fn command_secs(&self) -> u64 {
        if self.authenticated() {
            self.p.timeouts.authenticated_secs
        } else {
            self.p.timeouts.not_authenticated_secs
        }
    }

    /// Reads exactly `n` bytes of literal data onto `out`, which keeps what arrived when the
    /// rest does not.
    async fn read_exact(&mut self, n: u64, out: &mut Vec<u8>) -> R {
        out.reserve(usize::try_from(n.min(1 << 20)).unwrap_or(0));
        let mut left = n;
        while left > 0 {
            let (t, dl) = self.read_timeout(self.p.timeouts.literal_secs);
            let want = usize::try_from(left.min(64 * 1024)).unwrap_or(64 * 1024);
            match self.stream.read_chunk(want, t).await {
                Ok(c) => {
                    left = left.saturating_sub(c.len() as u64);
                    out.extend_from_slice(&c);
                }
                Err(e) => {
                    self.anomaly(
                        AnomalyKind::LiteralInterrupted,
                        format!("{left} literal bytes missing"),
                        None,
                    );
                    return Err(self.read_err(e, "literal", dl).await);
                }
            }
        }
        Ok(())
    }

    /// Reads and drops `n` bytes.
    async fn drain(&mut self, n: u64) -> R {
        let mut left = n;
        while left > 0 {
            let (t, dl) = self.read_timeout(self.p.timeouts.literal_secs);
            let want = usize::try_from(left.min(64 * 1024)).unwrap_or(64 * 1024);
            match self.stream.read_chunk(want, t).await {
                Ok(c) => left = left.saturating_sub(c.len() as u64),
                Err(e) => return Err(self.read_err(e, "literal", dl).await),
            }
        }
        Ok(())
    }

    /// Drops a rejected literal: the data of a non-synchronising one and the rest of its
    /// command. A synchronising literal is refused by not sending the continuation.
    async fn reject_literal(&mut self, size: u64, nonsync: bool) -> R {
        if !nonsync {
            return Ok(());
        }
        self.drain(size).await?;
        let max_lines = self.p.limits.literals_per_command;
        for _ in 0..max_lines {
            let line = self
                .read_line_timed(
                    self.p.limits.line_max,
                    self.p.timeouts.literal_secs,
                    "literal",
                )
                .await?;
            match parser::literal_marker(&line.content) {
                Some((n, true)) if !line.too_long => self.drain(n).await?,
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    fn note_line(&mut self, line: &Line) {
        if line.ending == LineEndingSeen::Lf && !self.profile.bare_lf {
            self.profile.bare_lf = true;
            self.anomaly(
                AnomalyKind::BareLfLineEnding,
                "line ended with a bare LF",
                Some(&line.content),
            );
        }
        if line.content.contains(&0) {
            self.anomaly(
                AnomalyKind::NulByte,
                "NUL byte in a command line",
                Some(&line.content),
            );
        }
    }

    async fn over_long(&mut self, line: &Line) -> R {
        let p = Arc::clone(&self.p);
        self.anomaly(
            AnomalyKind::OverLongLine,
            format!("line of {} bytes", line.length),
            Some(&line.content),
        );
        let tag = if p.errors.over_long_line.tagged {
            parser::tag_of(&line.content).map(|t| lossy(&t))
        } else {
            None
        };
        let prefix = tag.unwrap_or_else(|| "*".to_owned());
        self.send(&p.errors.over_long_line.reply, &prefix, Values::default())
            .await
    }

    /// Reads one command with its literals.
    async fn read_command(&mut self) -> R<Input> {
        let p = Arc::clone(&self.p);
        let secs = self.command_secs();
        let state = self.state_name();
        let line = self
            .read_line_watching(p.limits.line_max, secs, state)
            .await?;
        self.note_line(&line);
        if line.too_long {
            self.over_long(&line).await?;
            return Ok(Input::Skip);
        }
        if line.content.is_empty() {
            if let Some(r) = &p.errors.empty_line {
                self.send(r, "*", Values::default()).await?;
            }
            return Ok(Input::Skip);
        }
        let mut cmd = line.content;
        let mut literals = 0u32;
        loop {
            let Some((size, nonsync)) = parser::literal_marker(&cmd) else {
                return Ok(Input::Command {
                    bytes: cmd,
                    literals,
                });
            };
            if let Some(start) = parser::parse_append_start(&cmd, &self.limits) {
                return Ok(Input::Append {
                    start,
                    prefix: cmd,
                    literals,
                });
            }
            literals = literals.saturating_add(1);
            let tag = parser::tag_of(&cmd).map(|t| lossy(&t));
            let tag_s = tag.clone().unwrap_or_else(|| "*".to_owned());
            if nonsync {
                self.profile.nonsync_literals = true;
            }
            let total = (cmd.len() as u64).saturating_add(size);
            if literals > p.limits.literals_per_command || total > p.limits.command_max as u64 {
                self.anomaly(
                    AnomalyKind::CommandTooLarge,
                    format!("command of {total} bytes with {literals} literals"),
                    Some(&cmd),
                );
                self.reject_literal(size, nonsync).await?;
                self.send(&p.errors.command_too_large, "*", Values::default())
                    .await?;
                return Ok(Input::Skip);
            }
            if size > p.limits.literal_max {
                self.anomaly(
                    AnomalyKind::OversizedLiteral,
                    format!("literal of {size} bytes"),
                    Some(&cmd),
                );
                let v = Values {
                    limit: Some(p.limits.literal_max),
                    ..Values::default()
                };
                if nonsync && p.literals.nonsync_too_large == OversizeNonSync::Disconnect {
                    self.send(&p.literals.too_large, &tag_s, v).await?;
                    self.flush().await?;
                    return Err(End(EndReason::PolicyClose));
                }
                self.reject_literal(size, nonsync).await?;
                self.send(&p.literals.too_large, &tag_s, v).await?;
                return Ok(Input::Skip);
            }
            if nonsync {
                let allowed = self.has_cap("LITERAL+")
                    || (self.has_cap("LITERAL-") && size <= LITERAL_MINUS_MAX);
                if !allowed {
                    self.anomaly(
                        AnomalyKind::UnadvertisedNonSyncLiteral,
                        format!("non-synchronising literal of {size} bytes"),
                        Some(&cmd),
                    );
                    match &p.literals.nonsync_unadvertised {
                        ViolationAction::Tolerate => {}
                        ViolationAction::DiscardInput => {
                            self.reject_literal(size, true).await?;
                            return Ok(Input::Skip);
                        }
                        ViolationAction::Reject { reply } => {
                            self.reject_literal(size, true).await?;
                            self.send(reply, &tag_s, Values::default()).await?;
                            return Ok(Input::Skip);
                        }
                    }
                }
            } else {
                let text = p.literals.continuation.render(&self.ctx(Values {
                    tag: tag.as_deref(),
                    ..Values::default()
                }));
                self.continuation(text).await?;
            }
            cmd.extend_from_slice(b"\r\n");
            if let Err(end) = self.read_exact(size, &mut cmd).await {
                self.partial_line(&cmd);
                return Err(end);
            }
            let rest = match self.read_line_timed(p.limits.line_max, secs, state).await {
                Ok(rest) => rest,
                Err(end) => {
                    self.partial_line(&cmd);
                    return Err(end);
                }
            };
            self.note_line(&rest);
            if rest.too_long {
                self.over_long(&rest).await?;
                return Ok(Input::Skip);
            }
            cmd.extend_from_slice(&rest.content);
            if cmd.len() > p.limits.command_max {
                self.anomaly(
                    AnomalyKind::CommandTooLarge,
                    format!("command of {} bytes", cmd.len()),
                    Some(&cmd),
                );
                self.send(&p.errors.command_too_large, "*", Values::default())
                    .await?;
                return Ok(Input::Skip);
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Greeting
    // -----------------------------------------------------------------------------------

    async fn greet(&mut self) -> R {
        let p = Arc::clone(&self.p);
        if p.greeting.delay_ms > 0 {
            let until = Instant::now() + Duration::from_millis(p.greeting.delay_ms);
            let mut early = false;
            loop {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                if self.stream.buffered() > p.limits.command_max {
                    tokio::time::sleep(left).await;
                    break;
                }
                match self.stream.fill(left).await {
                    Ok(()) => {
                        if !early {
                            early = true;
                            let ex = self.stream.excerpt();
                            self.anomaly(
                                AnomalyKind::EarlyTalker,
                                "client sent data before the greeting",
                                Some(&ex),
                            );
                        }
                        match &p.greeting.early_talker {
                            ViolationAction::Tolerate => {}
                            ViolationAction::DiscardInput => {
                                self.stream.discard_buffer();
                            }
                            ViolationAction::Reject { reply } => {
                                self.send(reply, "*", Values::default()).await?;
                                self.stream.discard_buffer();
                            }
                        }
                    }
                    Err(StreamError::Timeout) => break,
                    Err(e) => return Err(self.read_err(e, "greeting", false).await),
                }
            }
        }
        let caps = self.caps_text();
        self.send(
            &p.greeting.reply,
            "*",
            Values {
                capabilities: Some(&caps),
                ..Values::default()
            },
        )
        .await?;
        match p.greeting.reply.status {
            ImapStatus::Preauth => {
                // The persona's account (default: the store's empty principal) serves a
                // pre-authenticated session.
                self.principal = Some(p.greeting.preauth_principal.clone());
                self.state = State::Auth;
            }
            ImapStatus::Bye => {
                self.flush().await?;
                return Err(End(EndReason::PolicyClose));
            }
            _ => {}
        }
        self.flush().await
    }

    // -----------------------------------------------------------------------------------
    // Command dispatch
    // -----------------------------------------------------------------------------------

    fn record_profile(&mut self, tag: Option<&str>, verb: &str, lowercase: bool) {
        if let Some(t) = tag
            && self.profile.tags.len() < 8
        {
            self.profile.tags.push(t.chars().take(64).collect());
        }
        let list = if self.authenticated() {
            &mut self.profile.post_auth_verbs
        } else {
            &mut self.profile.pre_auth_verbs
        };
        if list.len() < PROFILE_CAP {
            list.push(verb.chars().take(32).collect());
        }
        if lowercase {
            self.profile.lowercase_verbs = true;
        }
    }

    fn emit_command(&mut self, bytes: &[u8], literals: u32) {
        let cur = std::mem::take(&mut self.cur);
        let (raw, redacted) = match &cur.redact {
            Some(span) if span.start <= bytes.len() => {
                let mut v = bytes.get(..span.start).unwrap_or(&[]).to_vec();
                v.extend_from_slice(b"***");
                v.extend_from_slice(bytes.get(span.end.min(bytes.len())..).unwrap_or(&[]));
                (capped(&v), true)
            }
            _ => (capped(bytes), false),
        };
        self.event(MailboxEventKind::Command {
            tag: cur.tag,
            verb: cur.verb,
            raw,
            length: bytes.len() as u64,
            redacted,
            literals,
            status: cur.status,
            code: cur.code,
        });
    }

    fn normalise_verb(&self, v: &str) -> String {
        if self.p.syntax.verbs_case_insensitive {
            v.to_ascii_uppercase()
        } else {
            v.to_owned()
        }
    }

    async fn execute(&mut self, bytes: Vec<u8>, literals: u32) -> R {
        let (tag, verb) = self.begin_command(&bytes);
        let credentials = self.stats.credentials;
        let res = self.execute_inner(&bytes, tag, &verb).await;
        self.end_command(&bytes, literals, credentials);
        res
    }

    /// Counts a command and starts its event; returns its tag and verb.
    fn begin_command(&mut self, bytes: &[u8]) -> (Option<String>, String) {
        self.stats.commands = self.stats.commands.saturating_add(1);
        let tag = parser::tag_of(bytes).map(|t| lossy(&t));
        let raw_verb = parser::raw_verb_of(bytes).unwrap_or_default();
        let verb = self.normalise_verb(&raw_verb);
        self.cur = CurCmd {
            tag: tag.clone(),
            verb: verb.clone(),
            ..CurCmd::default()
        };
        if verb == "LOGIN" || verb == "AUTHENTICATE" {
            // Hidden unless the parser narrows it to the secret.
            self.cur.redact = Some(after_verb(bytes)..bytes.len());
        }
        self.record_profile(
            tag.as_deref(),
            &verb,
            raw_verb.bytes().any(|b| b.is_ascii_lowercase()),
        );
        (tag, verb)
    }

    /// Emits the event of the command begun. `credentials` is their count before it.
    fn end_command(&mut self, bytes: &[u8], literals: u32, credentials: u32) {
        // Hidden only when a credential event has it.
        if self.cur.redact.is_some()
            && self.stats.credentials == credentials
            && !self.refused_credential(bytes)
        {
            self.cur.redact = None;
        }
        if self.quiet {
            self.unrecorded = self.unrecorded.saturating_add(1);
            return;
        }
        self.emit_command(bytes, literals);
    }

    // -----------------------------------------------------------------------------------
    // What was not served
    // -----------------------------------------------------------------------------------

    /// Records what the client had sent and was not served, and returns how the session
    /// ended. A lost client is read on, within the close grace; otherwise only what is
    /// already buffered is left.
    async fn unserved(&mut self, end: EndReason) -> EndReason {
        // A client that left, or one that stopped taking replies, and not a server decision.
        let left = matches!(
            end,
            EndReason::ClientClosed
                | EndReason::Timeout { .. }
                | EndReason::InputLimit
                | EndReason::Io { .. }
        );
        let end = match self.stream.lost() {
            Some(lost) if left => Self::write_end(lost.clone()).0,
            _ => end,
        };
        // What follows a failed handshake is not a command.
        if matches!(end, EndReason::TlsFailed { .. }) {
            return end;
        }
        if self.stream.lost().is_none() {
            self.stream.silence();
        }
        self.ended = Some(end.clone());
        self.quiet = self.stream.lost().is_none() || !left;
        while let Ok(input) = self.read_command().await {
            self.record_unserved(input).await;
        }
        let partial = self.stream.take_partial();
        if !partial.is_empty() {
            self.partial_line(&partial);
        }
        if self.unrecorded > 0 {
            let n = self.unrecorded;
            self.anomaly(
                AnomalyKind::UnrecordedCommands,
                format!("{n} more commands received after the session ended"),
                None,
            );
        }
        end
    }

    /// Says, once, that what follows is not answered.
    fn unanswered(&mut self) {
        if self.announced {
            return;
        }
        self.announced = true;
        let reason = match self.stream.lost() {
            Some(lost) => Self::write_end(lost.clone()).0,
            None => self.ended.clone().unwrap_or(EndReason::ClientClosed),
        };
        self.event(MailboxEventKind::Unanswered { reason });
    }

    /// Records a command that is not served: nothing is answered, run or put to the policy.
    async fn record_unserved(&mut self, input: Input) {
        match input {
            Input::Skip => {}
            Input::Command { bytes, literals } => {
                self.record_unserved_command(&bytes, literals).await;
            }
            Input::Append {
                start,
                prefix,
                literals,
            } => {
                self.unanswered();
                self.stats.commands = self.stats.commands.saturating_add(1);
                let tag = lossy(&start.tag);
                let raw_verb = parser::raw_verb_of(&prefix).unwrap_or_default();
                self.cur = CurCmd {
                    tag: Some(tag.clone()),
                    verb: "APPEND".into(),
                    ..CurCmd::default()
                };
                self.record_profile(
                    Some(&tag),
                    "APPEND",
                    raw_verb.bytes().any(|b| b.is_ascii_lowercase()),
                );
                // A message cut short is reported by what reads it.
                let _ = self.capture_append(&start, &tag).await;
                if self.quiet {
                    self.unrecorded = self.unrecorded.saturating_add(1);
                } else {
                    self.emit_command(&prefix, literals.saturating_add(1));
                }
            }
        }
    }

    async fn record_unserved_command(&mut self, bytes: &[u8], literals: u32) {
        let done = std::mem::take(&mut self.unserved_idle)
            && sasl::trim_ws(bytes).eq_ignore_ascii_case(b"DONE");
        if done {
            return;
        }
        self.unanswered();
        let (tag, verb) = self.begin_command(bytes);
        let credentials = self.stats.credentials;
        let mut exchange = None;
        if let Ok(cmd) = parser::parse_command(bytes, &self.limits) {
            if cmd.uid {
                self.cur.verb = format!("UID {}", cmd.verb);
            }
            // The secret is where it would be hidden had the command been served.
            match cmd.args {
                Args::Login { pass_span, .. } => self.cur.redact = Some(pass_span),
                Args::Authenticate {
                    mechanism,
                    initial,
                    initial_span,
                } => {
                    self.cur.redact = initial_span;
                    exchange = Some((mechanism, initial));
                }
                _ => {}
            }
        }
        self.unserved_idle = verb == "IDLE";
        // A login whose client speaks first is read as far as the client went.
        if let Some(tag) = tag
            && let Some((mechanism, initial)) = exchange
            && self
                .p
                .auth
                .mechanisms
                .get(&mechanism)
                .is_some_and(sasl::client_speaks_first)
        {
            let _ = self.cmd_authenticate(&tag, mechanism, initial).await;
        }
        self.end_command(bytes, literals, credentials);
    }

    /// An unfinished command is never run; a password in it is still a credential.
    fn partial_line(&mut self, partial: &[u8]) {
        let raw_verb = parser::raw_verb_of(partial).unwrap_or_default();
        let verb = self.normalise_verb(&raw_verb);
        let mut raw = partial.to_vec();
        if verb == "LOGIN" || verb == "AUTHENTICATE" {
            self.unanswered();
            let cur = std::mem::take(&mut self.cur);
            if self.refused_credential(partial) {
                raw = partial.get(..after_verb(partial)).unwrap_or(&[]).to_vec();
                raw.extend_from_slice(b"***");
            }
            self.cur = cur;
        }
        self.anomaly(
            AnomalyKind::UnterminatedLine,
            "connection closed inside a line",
            Some(&raw),
        );
    }

    /// Asks the policy, unless the client can no longer be answered.
    async fn decide(&mut self, credential: &CapturedCredential) -> AuthDecision {
        if self.stream.silent() {
            return AuthDecision::Reject;
        }
        self.handler
            .auth_policy()
            .check(&self.conn, SERVICE, credential)
            .await
    }

    /// Records the credential of a LOGIN or AUTHENTICATE that was refused without reading it
    /// (wrong state, mechanism not offered); `false` when there is none.
    fn refused_credential(&mut self, bytes: &[u8]) -> bool {
        let credential = match parser::parse_command(bytes, &self.limits).map(|c| c.args) {
            Ok(Args::Login { user, pass, .. }) => CapturedCredential {
                mechanism: "imap-login".into(),
                username: Some(sasl::text(&user)),
                domain: None,
                workstation: None,
                secret: sasl::secret_from_bytes(pass),
            },
            Ok(Args::Authenticate {
                mechanism,
                initial: Some(ir),
                ..
            }) => {
                let Some(c) = sasl::decode_b64(&ir)
                    .ok()
                    .and_then(|r| sasl::carried_credential(&mechanism, &r))
                else {
                    return false;
                };
                c
            }
            _ => return false,
        };
        self.record_credential(credential, None, AuthDecision::Reject);
        true
    }

    /// Capability an extension verb needs in the list of the state it is used in.
    fn verb_enabled(&self, verb: &str) -> bool {
        let c = &self.p.commands;
        let listed = c
            .not_authenticated
            .iter()
            .chain(&c.authenticated)
            .chain(&c.selected)
            .any(|v| v == verb);
        if !listed {
            return false;
        }
        let need = match verb {
            "IDLE" | "NAMESPACE" | "ID" | "ENABLE" | "UNSELECT" | "MOVE" | "NOTIFY" => verb,
            "GETQUOTA" | "GETQUOTAROOT" | "SETQUOTA" => "QUOTA",
            "COMPRESS" => "COMPRESS=DEFLATE",
            "GETACL" | "SETACL" | "DELETEACL" | "LISTRIGHTS" | "MYRIGHTS" => "ACL",
            "GETMETADATA" | "SETMETADATA" => "METADATA",
            _ => return true,
        };
        let pre = c.not_authenticated.iter().any(|v| v == verb);
        let list = if self.allowed_now(verb) {
            self.caps()
        } else {
            self.p.capabilities.for_state(self.tls(), !pre)
        };
        if self.rev2 && REV2_FOLDED.contains(&need) {
            return true;
        }
        list.iter().any(|x| {
            x.eq_ignore_ascii_case(need)
                || need == "METADATA" && x.eq_ignore_ascii_case("METADATA-SERVER")
                || need == "QUOTA"
                    && x.len() > 6
                    && x.get(..6).is_some_and(|h| h.eq_ignore_ascii_case("QUOTA="))
        })
    }

    fn allowed_now(&self, verb: &str) -> bool {
        let c = &self.p.commands;
        let list = match self.state {
            State::NotAuth => &c.not_authenticated,
            State::Auth => &c.authenticated,
            State::Selected(_) => &c.selected,
        };
        list.iter().any(|v| v == verb)
    }

    /// The error for a verb used in the wrong state, if it is.
    fn state_error(&self, verb: &str) -> Option<&ImapReply> {
        if self.allowed_now(verb) {
            return None;
        }
        let c = &self.p.commands;
        let e = &self.p.errors;
        let in_na = c.not_authenticated.iter().any(|v| v == verb);
        let in_a = c.authenticated.iter().any(|v| v == verb);
        let in_s = c.selected.iter().any(|v| v == verb);
        Some(match self.state {
            State::NotAuth if in_a || in_s => &e.needs_auth,
            State::Auth if in_s => &e.needs_selected,
            State::Auth | State::Selected(_) if in_na => &e.already_authenticated,
            _ => &e.unknown_command,
        })
    }

    async fn execute_inner(&mut self, bytes: &[u8], tag: Option<String>, verb: &str) -> R {
        let p = Arc::clone(&self.p);
        let Some(tag) = tag else {
            self.anomaly(
                AnomalyKind::InvalidTag,
                "command without a usable tag",
                Some(bytes),
            );
            return self
                .send(&p.errors.missing_tag, "*", Values::default())
                .await;
        };
        if verb.is_empty() {
            self.anomaly(AnomalyKind::SyntaxError, "missing command", Some(bytes));
            return self
                .send(&p.errors.syntax_error, &tag, Values::default())
                .await;
        }
        if !self.rev2 && self.authenticated() && self.only_rev2() {
            self.rev2 = true;
        }
        // RFC 6855 §3 and RFC 9051: once UTF-8 is accepted, anything else is BAD.
        if (self.utf8_accept || self.rev2) && std::str::from_utf8(bytes).is_err() {
            self.anomaly(AnomalyKind::SyntaxError, "not valid UTF-8", Some(bytes));
            return self
                .send(&p.errors.syntax_error, &tag, Values::default())
                .await;
        }
        let mut parsed = None;
        for check in &p.syntax.check_order {
            match check {
                ImapCheck::Enabled => {
                    if !self.verb_enabled(verb) {
                        return self
                            .send(&p.errors.unknown_command, &tag, Values::default())
                            .await;
                    }
                }
                ImapCheck::State => {
                    if let Some(r) = self.state_error(verb) {
                        let r = r.clone();
                        return self.send(&r, &tag, Values::default()).await;
                    }
                }
                ImapCheck::Arguments => {
                    // The FETCH side of BINARY is part of IMAP4rev2.
                    self.limits.binary |= self.rev2;
                    parsed = Some(parser::parse_command(bytes, &self.limits));
                    if matches!(parsed, Some(Err(_))) {
                        break;
                    }
                }
            }
        }
        let Some(parsed) = parsed else {
            return self
                .send(&p.errors.syntax_error, &tag, Values::default())
                .await;
        };
        match parsed {
            Ok(cmd) => self.dispatch(cmd, &tag, bytes).await,
            Err(f) => match f.kind {
                FailKind::BadTag => {
                    self.anomaly(AnomalyKind::InvalidTag, "bad tag", Some(bytes));
                    self.send(&p.errors.missing_tag, "*", Values::default())
                        .await
                }
                FailKind::Unknown => {
                    self.send(&p.errors.unknown_command, &tag, Values::default())
                        .await
                }
                FailKind::Syntax(d) => {
                    self.anomaly(AnomalyKind::SyntaxError, d, Some(bytes));
                    self.send(&p.errors.syntax_error, &tag, Values::default())
                        .await
                }
                FailKind::Limit(d) => {
                    let kind = if d.contains("nested") || d.contains("deep") {
                        AnomalyKind::NestingTooDeep
                    } else {
                        AnomalyKind::CommandTooLarge
                    };
                    self.anomaly(kind, d, Some(bytes));
                    self.send(&p.errors.command_too_large, "*", Values::default())
                        .await
                }
            },
        }
    }

    async fn dispatch(&mut self, cmd: Command, tag: &str, bytes: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        let uid = cmd.uid;
        let verb = cmd.verb.clone();
        if uid {
            self.cur.verb = format!("UID {verb}");
        }
        // Without SEARCHRES, `$` is not a sequence set.
        if cmd.args.uses_saved() && !self.searchres() {
            self.anomaly(AnomalyKind::SyntaxError, "$ without SEARCHRES", Some(bytes));
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        match (verb.as_str(), cmd.args) {
            ("CAPABILITY", _) => {
                let caps = self.caps_text();
                self.queue(format!("* CAPABILITY {caps}\r\n").as_bytes())
                    .await?;
                self.send(
                    &p.replies.capability_ok,
                    tag,
                    Values {
                        capabilities: Some(&caps),
                        ..Values::default()
                    },
                )
                .await
            }
            ("NOOP", _) => {
                self.resync().await?;
                self.send(&p.replies.noop_ok, tag, Values::default()).await
            }
            ("CHECK", _) => {
                self.resync().await?;
                self.send(&p.replies.check_ok, tag, Values::default()).await
            }
            ("LOGOUT", _) => {
                self.send_inner(&p.replies.logout_bye, "*", Values::default())
                    .await?;
                self.send_inner(&p.replies.logout_ok, tag, Values::default())
                    .await?;
                self.flush().await?;
                Err(End(EndReason::Logout))
            }
            ("STARTTLS", _) => self.cmd_starttls(tag).await,
            (
                "LOGIN",
                Args::Login {
                    user,
                    pass,
                    pass_span,
                },
            ) => {
                self.cur.redact = Some(pass_span);
                self.cmd_login(tag, &user, pass).await
            }
            (
                "AUTHENTICATE",
                Args::Authenticate {
                    mechanism,
                    initial,
                    initial_span,
                },
            ) => {
                self.cur.redact = initial_span;
                self.cmd_authenticate(tag, mechanism, initial).await
            }
            ("ID", Args::Id(fields)) => self.cmd_id(tag, fields).await,
            ("ENABLE", Args::Enable(caps)) => self.cmd_enable(tag, caps).await,
            ("NAMESPACE", _) => self.cmd_namespace(tag).await,
            ("LIST" | "LSUB", Args::List { reference, pattern }) => {
                self.cmd_list(tag, verb == "LSUB", &reference, &pattern)
                    .await
            }
            (
                "LIST",
                Args::ListExtended {
                    reference,
                    patterns,
                    selection,
                    returns,
                    status,
                },
            ) => {
                self.cmd_list_extended(tag, &reference, &patterns, &selection, &returns, status)
                    .await
            }
            ("STATUS", Args::Status { mailbox, items }) => {
                self.cmd_status(tag, &mailbox, &items).await
            }
            ("SELECT" | "EXAMINE", Args::Mailbox(m)) => {
                self.cmd_select(tag, &m, verb == "EXAMINE", Default::default())
                    .await
            }
            ("SELECT" | "EXAMINE", Args::Select { mailbox, params }) => {
                self.cmd_select(tag, &mailbox, verb == "EXAMINE", params)
                    .await
            }
            ("CREATE", Args::Mailbox(m)) => {
                self.cmd_folder(tag, crate::events::FolderOp::Create, &m, None)
                    .await
            }
            ("DELETE", Args::Mailbox(m)) => {
                self.cmd_folder(tag, crate::events::FolderOp::Delete, &m, None)
                    .await
            }
            ("SUBSCRIBE", Args::Mailbox(m)) => {
                self.cmd_folder(tag, crate::events::FolderOp::Subscribe, &m, None)
                    .await
            }
            ("UNSUBSCRIBE", Args::Mailbox(m)) => {
                self.cmd_folder(tag, crate::events::FolderOp::Unsubscribe, &m, None)
                    .await
            }
            ("RENAME", Args::Rename(a, b)) => {
                self.cmd_folder(tag, crate::events::FolderOp::Rename, &a, Some(&b))
                    .await
            }
            ("IDLE", _) => self.cmd_idle(tag).await,
            ("NOTIFY", Args::Notify(set)) => self.cmd_notify(tag, set).await,
            (
                "GETMETADATA",
                Args::GetMetadata {
                    mailbox,
                    entries,
                    depth,
                    max_size,
                },
            ) => {
                self.cmd_getmetadata(tag, &mailbox, &entries, depth, max_size)
                    .await
            }
            ("SETMETADATA", Args::SetMetadata { mailbox, changes }) => {
                self.cmd_setmetadata(tag, &mailbox, changes).await
            }
            (
                "GETACL" | "MYRIGHTS" | "LISTRIGHTS" | "SETACL" | "DELETEACL",
                Args::Acl {
                    mailbox,
                    identifier,
                    rights,
                },
            ) => {
                let command = match (verb.as_str(), identifier, rights) {
                    ("GETACL", ..) => acl::AclCommand::Get,
                    ("MYRIGHTS", ..) => acl::AclCommand::My,
                    ("LISTRIGHTS", Some(id), _) => acl::AclCommand::ListRights(id),
                    ("SETACL", Some(id), Some(r)) => acl::AclCommand::Set(id, r),
                    ("DELETEACL", Some(id), _) => acl::AclCommand::Delete(id),
                    _ => {
                        return self
                            .send(&p.errors.syntax_error, tag, Values::default())
                            .await;
                    }
                };
                self.cmd_acl(tag, &mailbox, command).await
            }
            ("GETQUOTA", Args::Quota(root)) => self.cmd_getquota(tag, &root).await,
            ("GETQUOTAROOT", Args::Quota(m)) => self.cmd_getquotaroot(tag, &m).await,
            ("SETQUOTA", Args::SetQuota { root, limits }) => {
                self.cmd_setquota(tag, &root, &limits).await
            }
            ("COMPRESS", Args::Compress(alg)) => self.cmd_compress(tag, &alg).await,
            ("CLOSE", _) => self.cmd_close(tag, true).await,
            ("UNSELECT", _) => self.cmd_close(tag, false).await,
            ("EXPUNGE", Args::None) => self.cmd_expunge(tag, None).await,
            ("EXPUNGE", Args::UidExpunge(set)) => {
                if !self.has_cap("UIDPLUS") {
                    return self
                        .send(&p.errors.unknown_command, tag, Values::default())
                        .await;
                }
                self.cmd_expunge(tag, Some(set)).await
            }
            (
                "SEARCH",
                Args::Search {
                    charset,
                    key,
                    span,
                    ret,
                },
            ) => {
                let raw = bytes.get(span).unwrap_or(&[]).to_vec();
                self.cmd_search(tag, uid, charset, key, raw, ret).await
            }
            (
                "FETCH",
                Args::Fetch {
                    set,
                    items,
                    changed_since,
                    vanished,
                },
            ) => {
                self.cmd_fetch(tag, uid, &set, items, changed_since, vanished)
                    .await
            }
            (
                "STORE",
                Args::Store {
                    set,
                    op,
                    silent,
                    flags,
                    unchanged_since,
                },
            ) => {
                let change = mailbox::StoreChange {
                    op,
                    silent,
                    flags,
                    unchanged_since,
                };
                self.cmd_store(tag, uid, &set, change).await
            }
            (
                "SORT",
                Args::Sort {
                    criteria,
                    charset,
                    key,
                    span,
                },
            ) => {
                if !self.has_cap("SORT") {
                    return self
                        .send(&p.errors.unknown_command, tag, Values::default())
                        .await;
                }
                let order = mailbox::Ordering::Sort(criteria);
                let raw = bytes.get(span).unwrap_or(&[]).to_vec();
                self.cmd_sort(tag, uid, order, charset, key, raw).await
            }
            (
                "THREAD",
                Args::Thread {
                    algorithm,
                    charset,
                    key,
                    span,
                },
            ) => {
                let references = self.has_cap("THREAD=REFERENCES");
                let subjects = self.has_cap("THREAD=ORDEREDSUBJECT");
                if !references && !subjects {
                    return self
                        .send(&p.errors.unknown_command, tag, Values::default())
                        .await;
                }
                let order = match algorithm.as_str() {
                    "REFERENCES" if references => mailbox::Ordering::References,
                    "ORDEREDSUBJECT" if subjects => mailbox::Ordering::OrderedSubject,
                    _ => {
                        return self
                            .send(&p.errors.syntax_error, tag, Values::default())
                            .await;
                    }
                };
                let raw = bytes.get(span).unwrap_or(&[]).to_vec();
                self.cmd_sort(tag, uid, order, charset, key, raw).await
            }
            ("COPY" | "MOVE", Args::Copy { set, mailbox }) => {
                let is_move = verb == "MOVE";
                if is_move && uid && !self.has_cap("MOVE") {
                    return self
                        .send(&p.errors.unknown_command, tag, Values::default())
                        .await;
                }
                self.cmd_copy(tag, uid, &set, &mailbox, is_move).await
            }
            _ => {
                self.anomaly(
                    AnomalyKind::SyntaxError,
                    "unexpected arguments",
                    Some(bytes),
                );
                self.send(&p.errors.syntax_error, tag, Values::default())
                    .await
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // STARTTLS
    // -----------------------------------------------------------------------------------

    async fn cmd_starttls(&mut self, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        if self.tls() {
            return self
                .send(&p.starttls.already_active, tag, Values::default())
                .await;
        }
        let handler = Arc::clone(&self.handler);
        // RFC 4978 §4: TLS is never layered over an active compression layer.
        let Some(upgrader) = handler
            .tls_upgrader()
            .filter(|_| self.has_cap("STARTTLS") && !self.compressed)
        else {
            self.event(MailboxEventKind::StartTls(StartTlsOutcome::Refused));
            return self
                .send(&p.starttls.unavailable, tag, Values::default())
                .await;
        };
        let pending = self.stream.buffered();
        let mut discarded = 0u64;
        let mut carried = 0u64;
        if pending > 0 {
            let ex = self.stream.excerpt();
            self.anomaly(
                AnomalyKind::StartTlsInjection,
                format!("{pending} bytes pipelined after STARTTLS"),
                Some(&ex),
            );
            match &p.starttls.pipelined_input {
                StartTlsPipelined::Discard => discarded = self.stream.discard_buffer() as u64,
                StartTlsPipelined::Process => carried = pending as u64,
                StartTlsPipelined::Reject { reply } => {
                    self.event(MailboxEventKind::StartTls(StartTlsOutcome::Refused));
                    return self.send(reply, tag, Values::default()).await;
                }
            }
        }
        self.send(&p.starttls.ok, tag, Values::default()).await?;
        self.flush().await?;
        let Some(io) = self.stream.take_io() else {
            return Err(End(EndReason::Io {
                error: "stream unavailable".into(),
            }));
        };
        let timeout = Duration::from_secs(p.timeouts.tls_handshake_secs);
        let res = tokio::time::timeout(timeout, upgrader.upgrade(io, &self.conn)).await;
        match res {
            Ok(Ok((io, tls))) => {
                self.stream.set_io(io);
                self.conn.tls = Some(tls.clone());
                self.event(MailboxEventKind::StartTls(StartTlsOutcome::Upgraded {
                    tls,
                    discarded_bytes: discarded,
                    carried_bytes: carried,
                }));
                Ok(())
            }
            Ok(Err(e)) => {
                self.event(MailboxEventKind::StartTls(StartTlsOutcome::Failed {
                    error: e.0.clone(),
                }));
                Err(End(EndReason::TlsFailed { error: e.0 }))
            }
            Err(_) => {
                let error = "handshake timeout".to_owned();
                self.event(MailboxEventKind::StartTls(StartTlsOutcome::Failed {
                    error: error.clone(),
                }));
                Err(End(EndReason::TlsFailed { error }))
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Authentication
    // -----------------------------------------------------------------------------------

    fn record_credential(
        &mut self,
        credential: CapturedCredential,
        authzid: Option<String>,
        decision: AuthDecision,
    ) {
        self.stats.credentials = self.stats.credentials.saturating_add(1);
        if self.stream.silent() {
            self.unanswered();
        }
        self.event(MailboxEventKind::Credential {
            credential,
            authzid,
            decision,
        });
    }

    async fn auth_failed(&mut self) -> R {
        let p = Arc::clone(&self.p);
        self.failures = self.failures.saturating_add(1);
        if let Some(max) = p.auth.max_failures
            && self.failures >= max
        {
            if let Some(r) = &p.auth.too_many_failures {
                self.send_inner(r, "*", Values::default()).await?;
            }
            self.flush().await?;
            return Err(End(EndReason::AuthFailureLimit));
        }
        Ok(())
    }

    async fn finish_auth(
        &mut self,
        tag: &str,
        decision: AuthDecision,
        username: &str,
        mechanism: Option<&str>,
    ) -> R {
        // Nothing is opened for a client that cannot be told.
        if self.stream.silent() {
            return Ok(());
        }
        let p = Arc::clone(&self.p);
        match decision {
            AuthDecision::Accept { principal } => {
                self.principal = Some(principal);
                self.state = State::Auth;
                let caps = self.caps_text();
                if p.auth.untagged_capability_on_success {
                    self.queue(format!("* CAPABILITY {caps}\r\n").as_bytes())
                        .await?;
                }
                let r = if mechanism.is_some() {
                    &p.auth.authenticate_ok
                } else {
                    &p.auth.login_ok
                };
                self.send(
                    r,
                    tag,
                    Values {
                        capabilities: Some(&caps),
                        user: Some(username),
                        mechanism,
                        ..Values::default()
                    },
                )
                .await
            }
            AuthDecision::Reject => {
                let r = if mechanism.is_some() {
                    &p.auth.authenticate_failed
                } else {
                    &p.auth.login_failed
                };
                self.send(
                    r,
                    tag,
                    Values {
                        user: Some(username),
                        mechanism,
                        ..Values::default()
                    },
                )
                .await?;
                self.auth_failed().await
            }
        }
    }

    async fn cmd_login(&mut self, tag: &str, user: &[u8], pass: Vec<u8>) -> R {
        let p = Arc::clone(&self.p);
        let username = sasl::text(user);
        let credential = CapturedCredential {
            mechanism: "imap-login".into(),
            username: Some(username.clone()),
            domain: None,
            workstation: None,
            secret: sasl::secret_from_bytes(pass),
        };
        if self.has_cap("LOGINDISABLED") {
            self.record_credential(credential, None, AuthDecision::Reject);
            return self
                .send(
                    &p.auth.login_disabled,
                    tag,
                    Values {
                        user: Some(&username),
                        ..Values::default()
                    },
                )
                .await;
        }
        let decision = self.decide(&credential).await;
        self.record_credential(credential, None, decision.clone());
        self.finish_auth(tag, decision, &username, None).await
    }

    async fn cmd_authenticate(&mut self, tag: &str, mech: String, initial: Option<Vec<u8>>) -> R {
        let p = Arc::clone(&self.p);
        let mv = Values {
            mechanism: Some(&mech),
            ..Values::default()
        };
        let advertised = self.has_cap(&format!("AUTH={mech}"));
        let Some(kind) = p
            .auth
            .mechanisms
            .get(&mech)
            .filter(|_| advertised || p.auth.accept_unadvertised)
        else {
            return self.send(&p.auth.unsupported, tag, mv).await;
        };
        let initial = match initial {
            None => None,
            Some(ir) => {
                self.profile.sasl_ir = true;
                if !self.has_cap("SASL-IR") {
                    return self.send(&p.auth.unsupported, tag, mv).await;
                }
                match sasl::decode_b64(&ir) {
                    Ok(d) => Some(d),
                    Err(()) => {
                        self.anomaly(
                            AnomalyKind::MalformedSasl,
                            "initial response is not base64",
                            Some(&ir),
                        );
                        return self.send(&p.auth.bad_base64, tag, mv).await;
                    }
                }
            }
        };
        let (cram, up, pw, oauth) = {
            let ctx = self.ctx(Values {
                mechanism: Some(&mech),
                ..Values::default()
            });
            (
                p.auth
                    .cram_md5_challenge
                    .as_ref()
                    .map(|t| t.render(&ctx).into_bytes()),
                p.auth.login_username_prompt.render(&ctx).into_bytes(),
                p.auth.login_password_prompt.render(&ctx).into_bytes(),
                p.auth
                    .oauth_failure
                    .as_ref()
                    .map(|t| t.render(&ctx).into_bytes()),
            )
        };
        let params = SaslParams {
            kind,
            name: &mech,
            initial,
            cram_challenge: cram,
            login_username_prompt: up,
            login_password_prompt: pw,
            oauth_failure: oauth,
            final_token: p.auth.final_token,
            max_legs: p.limits.auth_legs_max,
            service: SERVICE,
            scram_random: if matches!(kind, MechanismKind::Scram { .. }) {
                let mut r = vec![0u8; sasl::SCRAM_RANDOM];
                self.env.fill_random(&mut r);
                r
            } else {
                Vec::new()
            },
        };
        let handler = Arc::clone(&self.handler);
        let conn = self.conn.clone();
        let outcome = sasl::run(self, handler, &conn, params).await;
        match outcome {
            SaslOutcome::Done {
                credential,
                authzid,
                decision,
            } => {
                let username = credential.username.clone().unwrap_or_default();
                self.record_credential(credential, authzid, decision.clone());
                if let Some(r) = self.pending_end.take() {
                    return Err(End(r));
                }
                self.finish_auth(tag, decision, &username, Some(&mech))
                    .await
            }
            SaslOutcome::Cancelled { username } => {
                self.event(MailboxEventKind::AuthAborted {
                    mechanism: mech.clone(),
                    username,
                });
                self.send(&p.auth.cancelled, tag, mv).await
            }
            SaslOutcome::BadBase64 => self.send(&p.auth.bad_base64, tag, mv).await,
            SaslOutcome::Failed => {
                self.send(&p.auth.authenticate_failed, tag, mv).await?;
                self.auth_failed().await
            }
            SaslOutcome::Unsupported => self.send(&p.auth.unsupported, tag, mv).await,
            SaslOutcome::Stopped { username } => {
                self.event(MailboxEventKind::AuthAborted {
                    mechanism: mech.clone(),
                    username,
                });
                Err(End(self
                    .pending_end
                    .take()
                    .unwrap_or(EndReason::ClientClosed)))
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // ID, ENABLE, NAMESPACE
    // -----------------------------------------------------------------------------------

    async fn cmd_id(&mut self, tag: &str, fields: Option<parser::IdFields>) -> R {
        let p = Arc::clone(&self.p);
        let cap = |b: &[u8], n: usize| lossy(b.get(..b.len().min(n)).unwrap_or(&[]));
        let f: Option<Vec<(String, Option<String>)>> = fields.map(|v| {
            v.iter()
                .map(|(k, val)| (cap(k, 64), val.as_deref().map(|x| cap(x, 1024))))
                .collect()
        });
        self.profile.id = f.clone();
        self.event(MailboxEventKind::ClientId { fields: f });
        let st = self.string_style();
        let mut out = b"* ID ".to_vec();
        match &p.id.fields {
            None => out.extend_from_slice(b"NIL"),
            Some(list) => {
                out.push(b'(');
                for (i, f) in list.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    wire::string(&mut out, f.name.as_bytes(), st);
                    out.push(b' ');
                    let v = f
                        .value
                        .as_ref()
                        .map(|t| t.render(&self.ctx(Values::default())));
                    wire::nstring(&mut out, v.as_deref().map(str::as_bytes), st);
                }
                out.push(b')');
            }
        }
        out.extend_from_slice(b"\r\n");
        self.queue(&out).await?;
        self.send(&p.id.ok, tag, Values::default()).await
    }

    async fn cmd_enable(&mut self, tag: &str, requested: Vec<String>) -> R {
        let p = Arc::clone(&self.p);
        let mut newly: Vec<String> = Vec::new();
        for c in &requested {
            if let Some(e) = p
                .enable
                .enableable
                .iter()
                .find(|e| e.eq_ignore_ascii_case(c))
                && !self.enabled.contains(e)
                && !newly.contains(e)
            {
                newly.push(e.clone());
            }
        }
        for c in &newly {
            if c.eq_ignore_ascii_case("CONDSTORE") {
                self.enable_condstore();
            } else if c.eq_ignore_ascii_case("QRESYNC")
                && self.has_cap("QRESYNC")
                && self.enable_condstore()
            {
                self.qresync = true;
            } else if c.eq_ignore_ascii_case("UTF8=ACCEPT") && self.has_cap("UTF8=ACCEPT") {
                self.utf8_accept = true;
            } else if c.eq_ignore_ascii_case("IMAP4rev2") && self.has_cap("IMAP4rev2") {
                self.rev2 = true;
            }
        }
        self.enabled.extend(newly.iter().cloned());
        if self.profile.enabled.len() < PROFILE_CAP {
            self.profile.enabled.extend(newly.iter().cloned());
        }
        let mut line = String::from("* ENABLED");
        for c in &newly {
            line.push(' ');
            line.push_str(c);
        }
        line.push_str("\r\n");
        self.queue(line.as_bytes()).await?;
        self.announce_modseq().await?;
        self.event(MailboxEventKind::Enabled {
            requested,
            enabled: newly,
        });
        self.send(&p.enable.ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // COMPRESS (RFC 4978)
    // -----------------------------------------------------------------------------------

    async fn cmd_compress(&mut self, tag: &str, algorithm: &str) -> R {
        let p = Arc::clone(&self.p);
        let Some(c) = p.compress.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        if self.compressed {
            return self.send(&c.already_active, tag, Values::default()).await;
        }
        if algorithm != "DEFLATE" {
            return self
                .send(
                    &c.unknown_algorithm,
                    tag,
                    Values {
                        arg: Some(algorithm),
                        ..Values::default()
                    },
                )
                .await;
        }
        self.send(&c.ok, tag, Values::default()).await?;
        self.flush().await?;
        let Some(io) = self.stream.take_io() else {
            return Err(End(EndReason::Io {
                error: "stream unavailable".into(),
            }));
        };
        // Bytes the client sent after the command are already compressed.
        let pending = self.stream.take_buffer();
        self.stream
            .set_io(Box::new(crate::compress::DeflateIo::new(io, &pending)));
        self.compressed = true;
        Ok(())
    }

    async fn cmd_namespace(&mut self, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let delim = self.handler.mail_store().delimiter().to_string();
        let st = self.string_style();
        let mut out = b"* NAMESPACE".to_vec();
        for ns in [
            &p.namespace.personal,
            &p.namespace.other,
            &p.namespace.shared,
        ] {
            out.push(b' ');
            match ns {
                None => out.extend_from_slice(b"NIL"),
                Some(list) => {
                    out.push(b'(');
                    for e in list {
                        out.push(b'(');
                        let prefix = self.wire_name(&e.prefix);
                        wire::string(&mut out, &prefix, st);
                        out.push(b' ');
                        if e.nil_delimiter {
                            out.extend_from_slice(b"NIL");
                        } else {
                            wire::string(&mut out, delim.as_bytes(), st);
                        }
                        out.push(b')');
                    }
                    out.push(b')');
                }
            }
        }
        out.extend_from_slice(b"\r\n");
        self.queue(&out).await?;
        self.send(&p.namespace.ok, tag, Values::default()).await
    }

    fn string_style(&self) -> wire::StringStyle {
        wire::StringStyle {
            max_quoted: self.p.syntax.max_quoted_len,
            allow_8bit: self.utf8_names(),
        }
    }

    /// Mailbox names travel as UTF-8: the persona's encoding, or UTF8=ACCEPT enabled.
    fn utf8_names(&self) -> bool {
        self.utf8_accept || self.rev2 || self.p.syntax.mailbox_encoding == MailboxEncoding::Utf8
    }

    /// A store folder name encoded for the wire.
    fn wire_name(&self, name: &str) -> Vec<u8> {
        if self.utf8_names() {
            name.as_bytes().to_vec()
        } else {
            crate::mutf7::encode(name).into_bytes()
        }
    }

    // -----------------------------------------------------------------------------------
    // IDLE
    // -----------------------------------------------------------------------------------

    async fn cmd_idle(&mut self, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let text = p.idle.continuation.render(&self.ctx(Values::default()));
        self.continuation(text).await?;
        let start = Instant::now();
        let idle_end = start + Duration::from_secs(p.timeouts.idle_secs);
        // With NOTIFY registered, changes are looked for at least as often as it asks (§4).
        let poll_secs = match (&self.notify, &p.notify) {
            (Some(_), Some(n)) => p.idle.poll_secs.min(n.poll_secs),
            _ => p.idle.poll_secs,
        };
        let poll = Duration::from_secs(poll_secs);
        let mut next_poll = start + poll;
        let mut next_keep = p
            .idle
            .keepalive
            .as_ref()
            .map(|k| start + Duration::from_secs(k.every_secs));
        let elapsed = |s: Instant| u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX);
        loop {
            let mut wake = idle_end.min(next_poll).min(self.deadline);
            if let Some(k) = next_keep {
                wake = wake.min(k);
            }
            let timeout = wake.saturating_duration_since(Instant::now());
            match self
                .stream
                .read_line(p.limits.line_max, timeout, p.syntax.line_ending)
                .await
            {
                Ok(line) => {
                    self.note_line(&line);
                    let done = !line.too_long
                        && sasl::trim_ws(&line.content).eq_ignore_ascii_case(b"DONE");
                    self.event(MailboxEventKind::Idle {
                        duration_ms: elapsed(start),
                        ended_by: if done { "done" } else { "other" }.into(),
                    });
                    if done {
                        return self.send(&p.idle.done_ok, tag, Values::default()).await;
                    }
                    self.anomaly(
                        AnomalyKind::IdleViolation,
                        "line other than DONE during IDLE",
                        Some(&line.content),
                    );
                    return self.send(&p.idle.bad_done, tag, Values::default()).await;
                }
                Err(StreamError::Timeout) if self.stream.lost().is_some() => {
                    self.event(MailboxEventKind::Idle {
                        duration_ms: elapsed(start),
                        ended_by: "closed".into(),
                    });
                    return Err(End(EndReason::ClientClosed));
                }
                Err(StreamError::Timeout) => {
                    let now = Instant::now();
                    if now >= self.deadline || now >= idle_end {
                        self.event(MailboxEventKind::Idle {
                            duration_ms: elapsed(start),
                            ended_by: "timeout".into(),
                        });
                        return Err(self.on_timeout(now >= self.deadline, "idle").await);
                    }
                    if now >= next_poll {
                        self.notify_poll(true).await?;
                        self.resync().await?;
                        self.flush().await?;
                        next_poll = now + poll;
                    }
                    if let (Some(k), Some(ka)) = (next_keep, &p.idle.keepalive)
                        && now >= k
                    {
                        self.send_inner(&ka.reply, "*", Values::default()).await?;
                        self.flush().await?;
                        next_keep = Some(now + Duration::from_secs(ka.every_secs));
                    }
                }
                Err(e) => {
                    self.event(MailboxEventKind::Idle {
                        duration_ms: elapsed(start),
                        ended_by: "closed".into(),
                    });
                    return Err(self.read_err(e, "idle", false).await);
                }
            }
        }
    }
}

impl SaslHost for Session {
    fn exchange<'a>(&'a mut self, data: Option<&'a [u8]>) -> BoxFuture<'a, Step> {
        Box::pin(async move {
            let p = Arc::clone(&self.p);
            let text = match data {
                Some(d) => sasl::encode_b64(d),
                None => p
                    .auth
                    .empty_continuation
                    .render(&self.ctx(Values::default())),
            };
            if let Err(End(r)) = self.continuation(text).await {
                self.pending_end = Some(r);
                return Step::Stop;
            }
            match self
                .read_line_timed(p.limits.auth_line_max, p.timeouts.auth_secs, "authenticate")
                .await
            {
                Err(End(r)) => {
                    self.pending_end = Some(r);
                    Step::Stop
                }
                Ok(l) => {
                    self.note_line(&l);
                    if l.too_long {
                        self.anomaly(
                            AnomalyKind::OverLongLine,
                            format!("SASL response of {} bytes", l.length),
                            Some(&l.content),
                        );
                        return Step::BadBase64;
                    }
                    let c = sasl::trim_ws(&l.content);
                    if c == b"*" {
                        return Step::Cancel;
                    }
                    match sasl::decode_b64(c) {
                        Ok(d) => Step::Data(d),
                        Err(()) => {
                            self.anomaly(
                                AnomalyKind::MalformedSasl,
                                "response is not base64",
                                Some(c),
                            );
                            Step::BadBase64
                        }
                    }
                }
            }
        })
    }

    fn sasl_anomaly(&mut self, kind: AnomalyKind, detail: String, raw: Option<&[u8]>) {
        self.anomaly(kind, detail, raw);
    }

    fn answering(&self) -> bool {
        !self.stream.silent()
    }
}
