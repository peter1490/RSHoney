//! IMAP4rev1 server engine.
//!
//! [`serve_connection`] runs one connection to its end: greeting, command assembly with
//! literals, the not-authenticated / authenticated / selected state machine, STARTTLS, SASL
//! capture, mailbox access through the [`crate::MailStore`], and telemetry. Every byte sent
//! comes from the [`ImapPersona`].

mod acl;
mod entities;
mod fetch;
mod lexer;
mod listmatch;
mod mailbox;
mod metadata;
mod notify;
mod parser;
mod preview;
mod wire;

pub(crate) use notify::event_bit;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, ConnInfo, Env, Io};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::events::{
    AnomalyKind, ClientProfile, EndReason, LineEndingSeen, MailboxEvent, MailboxEventKind,
    Protocol, StartTlsOutcome,
};
use crate::handler::MailboxHandler;
use crate::persona::{
    IdleKeepalive, ImapCheck, ImapPersona, ImapReply, ImapStatus, MailboxEncoding, MechanismKind,
    OversizeNonSync, StartTlsPipelined, ViolationAction,
};
use crate::sasl::{self, SaslHost, SaslOutcome, SaslParams, Step};
use crate::stream::{EXCERPT, EarlyLine, Line, Stream, StreamError};
use crate::template::{RenderContext, Values};
use crate::work::{self, Work};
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
    /// The persona in force: before authentication, `full` with the
    /// `not_authenticated` overrides.
    p: Arc<ImapPersona>,
    full: Arc<ImapPersona>,
    /// When the current command's first line arrived.
    cmd_start: Option<Instant>,
    /// Time spent waiting for the client during the current command.
    waited: Duration,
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
    /// The penalty level the current login attempt started with.
    penalty_level: usize,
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
    /// Messages whose PREVIEW has been worked out, by folder and UID.
    previewed: std::collections::HashSet<(String, u32)>,
    /// Keywords this session named, by folder, which no message need carry.
    named_keywords: Vec<(String, String)>,
    /// QRESYNC is enabled (RFC 7162 §3.2).
    qresync: bool,
    /// The connection was upgraded with STARTTLS.
    used_starttls: bool,
    /// CAPABILITY came before authentication, on a connection not upgraded by STARTTLS by
    /// then: how such a client is told of a successful login differs.
    asked_capability: bool,
    /// UTF8=ACCEPT is enabled (RFC 6855): mailbox names are UTF-8 on the wire.
    utf8_accept: bool,
    /// COMPRESS=DEFLATE is active.
    compressed: bool,
    /// IMAP4rev2 is enabled (RFC 9051): UTF-8 names, ESEARCH, no \Recent.
    rev2: bool,
    /// What the current command may still do, and the turns owed to other sessions.
    work: Work,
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

/// A random number of milliseconds in `0..=max`.
pub(crate) fn jitter(env: &dyn Env, max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    env.fill_random(&mut b);
    u64::from_le_bytes(b) % max.saturating_add(1)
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
        let advertised = |name: &str| {
            [
                &p.capabilities.plain,
                &p.capabilities.tls,
                &p.capabilities.authenticated,
            ]
            .iter()
            .any(|l| l.iter().any(|c| c.eq_ignore_ascii_case(name)))
        };
        let limits = ParseLimits {
            nesting: l.nesting_max,
            ranges: l.sequence_ranges_max,
            search_keys: l.search_keys_max,
            fetch_items: l.fetch_items_max,
            id_fields: l.id_fields_max,
            flags: l.flags_max,
            case_insensitive: p.syntax.verbs_case_insensitive,
            binary: advertised("BINARY"),
            binary_sections: p.fetch.binary_sections,
            preview: advertised("PREVIEW"),
            extra_ignored: p.syntax.extra_arguments_ignored.clone(),
            aliases: p.syntax.verb_aliases.clone(),
            empty_store: p.syntax.empty_store_accepted,
            system_flags_only: p.syntax.system_flags_only,
            enable_bare: p.enable.list_requested,
            notify_empty_set: p.notify.as_ref().is_some_and(|n| n.empty_set_ok),
            initial_any: p.auth.bad_base64_initial.is_some(),
            id: p.syntax.id_arguments,
            open_partials: p.syntax.open_partials,
            empty_select_options: p.syntax.empty_select_options,
            macros_only_alone: p.syntax.fetch_macros_only_alone,
            item_suffix_ignored: p.syntax.fetch_item_suffix_ignored,
            list_patterns: l.list_patterns_max,
            within: advertised("WITHIN"),
            savedate: advertised("SAVEDATE"),
            fuzzy: advertised("SEARCH=FUZZY")
                || advertised("PREVIEW=FUZZY")
                || advertised("SNIPPET=FUZZY"),
            sort_display: advertised("SORT=DISPLAY"),
            replace: advertised("REPLACE"),
            lenient_escapes: p.syntax.lenient_quoted_escapes,
            trailing_space: p.syntax.trailing_space_ignored,
            part_zero: p.syntax.part_zero,
            changed_since_zero: p.syntax.changed_since_zero,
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
        let full = p;
        let p = full
            .not_authenticated_view()
            .map_or_else(|| Arc::clone(&full), Arc::new);
        Self {
            p,
            full,
            cmd_start: None,
            waited: Duration::ZERO,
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
            penalty_level: 0,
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
            used_starttls: false,
            asked_capability: false,
            utf8_accept: false,
            modseq_unannounced: false,
            previewed: std::collections::HashSet::new(),
            named_keywords: Vec::new(),
            compressed: false,
            rev2: false,
            work: Work::default(),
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
            self.begin_work().await;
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
            self.begin_work().await;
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

    /// A command, or a look the server takes of its own, has the whole work budget; every
    /// one costs something, so that pipelined commands give other sessions their turns.
    async fn begin_work(&mut self) {
        self.work.begin(self.p.limits.command_work_max);
        self.work.turn(work::COMMAND).await;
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
            echo_max: self.p.limits.echo_chars_max as usize,
            values,
        }
    }

    fn state_is_not_authenticated(&self) -> bool {
        matches!(self.state, State::NotAuth)
    }

    /// Leaves the login phase: the whole persona applies from here on.
    fn enter_authenticated(&mut self) {
        self.state = State::Auth;
        if self.full.not_authenticated.is_some() {
            self.p = Arc::clone(&self.full);
            self.bad = 0;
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
        let opened_at = sel.highest_modseq;
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let highest = handler
            .mail_store()
            .status(&principal, &folder)
            .await
            .map_or(opened_at, |s| s.highest_modseq);
        let text = c.highest_modseq.render(&self.ctx(Values {
            modseq: Some(highest),
            ..Values::default()
        }));
        self.queue(format!("* {text}\r\n").as_bytes()).await
    }

    /// Whether unsolicited FETCH responses carry the UID: once the client has enabled QRESYNC
    /// (RFC 7162 §3.2.4) and in an IMAP4rev2 session (RFC 9051).
    fn uid_in_updates(&self) -> bool {
        let only_enabled =
            (self.p.condstore.as_ref()).is_some_and(|c| c.uid_only_with_qresync_enabled);
        self.rev2 || self.qresync || !only_enabled && self.condstore && self.has_cap("QRESYNC")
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
        let timing = Some(self.timing_text());
        let (bytes, code) = {
            let v = Values {
                tag: v.tag.or(Some(prefix)),
                command: v.command.or(Some(self.cur.verb.as_str())),
                timing: timing.as_deref(),
                ..v
            };
            let ctx = self.ctx(v);
            let code = (prefix != "*").then(|| r.code_text(&ctx)).flatten();
            (r.render(prefix, &ctx), code)
        };
        if matches!(r.status, ImapStatus::Bad) {
            self.bad = self.bad.saturating_add(1);
        } else if prefix != "*" && self.p.errors.bad_count_resets_on_success {
            self.bad = 0;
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

    /// The time taken by the current command and the part spent waiting for the client,
    /// in the form `{timing}` renders.
    fn timing_text(&self) -> String {
        let millis = |d: Duration| u64::try_from(d.as_micros().div_ceil(1000)).unwrap_or(0);
        let run = millis(self.cmd_start.map_or(Duration::ZERO, |s| s.elapsed())).max(1);
        let wait = millis(self.waited);
        let secs = |ms: u64| format!("{}.{:03}", ms / 1000, ms % 1000);
        if wait == 0 {
            format!("{} + 0.000", secs(run))
        } else {
            format!("{} + {} + {}", secs(run), secs(wait), secs(wait))
        }
    }

    /// Sends a response; closes when the BAD limit is reached.
    async fn send(&mut self, r: &ImapReply, prefix: &str, v: Values<'_>) -> R {
        if self.stream.silent() {
            return Ok(());
        }
        let p = Arc::clone(&self.p);
        // A product may answer the command that reaches the limit with the BYE alone.
        let replaced = self.state_is_not_authenticated()
            && self
                .full
                .not_authenticated
                .as_ref()
                .is_some_and(|n| n.bad_limit_replaces_reply)
            && matches!(r.status, ImapStatus::Bad)
            && p.errors
                .bad_limit
                .is_some_and(|l| self.bad.saturating_add(1) >= l);
        if replaced {
            self.bad = self.bad.saturating_add(1);
            self.stats.errors = self.stats.errors.saturating_add(1);
            if self.cur.tag.as_deref() == Some(prefix) {
                self.cur.status = Some(r.status.as_str().to_owned());
            }
        } else {
            self.send_inner(r, prefix, v).await?;
        }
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

    /// Answers a line past `limits.line_max`. `command`: the command so far, when the line
    /// goes on after a literal of it.
    async fn over_long(&mut self, line: &Line, command: Option<&[u8]>) -> R {
        let p = Arc::clone(&self.p);
        self.anomaly(
            AnomalyKind::OverLongLine,
            format!("line of {} bytes", line.length),
            Some(&line.content),
        );
        let head = command.unwrap_or(&line.content);
        let tag = if p.errors.over_long_line.tagged {
            parser::tag_of(head).map(|t| lossy(&t))
        } else {
            None
        };
        let raw_verb = parser::raw_verb_of(head).unwrap_or_default();
        let mut verb = self.normalise_verb(&raw_verb);
        if verb.eq_ignore_ascii_case("UID")
            && let Some(of) = head.split(|&b| b == b' ').nth(2)
            && of.len() <= 16
        {
            verb = format!("{verb} {}", self.normalise_verb(&lossy(of)));
        }
        self.cur = CurCmd {
            tag: tag.clone(),
            verb,
            ..CurCmd::default()
        };
        let prefix = tag.unwrap_or_else(|| "*".to_owned());
        // Words to the end of what was kept: it is the line which is too long, not one
        // argument of it.
        let kept = &line.content;
        let many_words = kept
            .get(kept.len() / 2..)
            .is_some_and(|half| half.contains(&b' '));
        let over = &p.errors.over_long_line;
        let reply = over.many_words.as_ref().filter(|_| many_words);
        self.send(reply.unwrap_or(&over.reply), &prefix, Values::default())
            .await
    }

    /// Reads one command with its literals.
    async fn read_command(&mut self) -> R<Input> {
        let p = Arc::clone(&self.p);
        let secs = self.command_secs();
        let state = self.state_name();
        let line = self.read_first_line(secs, state).await?;
        self.note_line(&line);
        self.cmd_start = Some(Instant::now());
        self.waited = Duration::ZERO;
        if line.too_long {
            self.over_long(&line, None).await?;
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
        // Read once: a tag may be as long as a line, and a command bring many literals.
        let tag = parser::tag_of(&cmd).map(|t| lossy(&t));
        let tag_s = tag.as_deref().unwrap_or("*").to_owned();
        loop {
            let Some((size, nonsync)) = parser::literal_marker(&cmd) else {
                return Ok(Input::Command {
                    bytes: cmd,
                    literals,
                });
            };
            // The message of an APPEND or REPLACE is its first literal, or its second when
            // the mailbox name is one: later ones are not looked at for it, as each look
            // reads the command so far.
            if literals < 2 {
                if p.append.judged_before_literal
                    && self.authenticated()
                    && let Some(head) = parser::append_head(&cmd, &self.limits)
                    && self.judge_append(head, &cmd, size, nonsync).await?
                {
                    return Ok(Input::Skip);
                }
                if self.authenticated() && self.judge_replace(&cmd, size, nonsync).await? {
                    return Ok(Input::Skip);
                }
                if let Some(start) = parser::parse_append_start(&cmd, &self.limits) {
                    return Ok(Input::Append {
                        start,
                        prefix: cmd,
                        literals,
                    });
                }
            }
            literals = literals.saturating_add(1);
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
            let waiting = Instant::now();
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
            self.waited = self.waited.saturating_add(waiting.elapsed());
            self.note_line(&rest);
            if rest.too_long {
                self.over_long(&rest, Some(&cmd)).await?;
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
                self.enter_authenticated();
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

    fn lex_context<'a>(&self, p: &'a ImapPersona) -> lexer::Context<'a> {
        lexer::Context {
            pre_login: self.state_is_not_authenticated(),
            utf8: self.utf8_accept || self.rev2,
            commands: match self.state {
                State::NotAuth => &p.commands.not_authenticated,
                State::Auth => &p.commands.authenticated,
                State::Selected(_) => &p.commands.selected,
            },
            case_insensitive: p.syntax.verbs_case_insensitive,
        }
    }

    /// Answers a line refused by [`lexer::check`].
    async fn refuse_lexical(&mut self, e: lexer::LexError, tag: &str, bytes: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        self.anomaly(AnomalyKind::SyntaxError, e.reason(), Some(bytes));
        // The literal was asked for before what follows its marker was read.
        if e == (lexer::LexError::LiteralEnd { sync: true }) {
            let text = p.literals.continuation.render(&self.ctx(Values {
                tag: Some(tag),
                ..Values::default()
            }));
            self.continuation(text).await?;
        }
        let r = p
            .errors
            .argument_errors
            .get(e.reason())
            .unwrap_or(&p.errors.syntax_error);
        self.send_argument_error(e.reason(), r, tag, Values::default())
            .await
    }

    /// Sends the reply to an argument error of `reason`, counting it toward the bad-command
    /// limit unless the persona says otherwise.
    async fn send_argument_error(
        &mut self,
        reason: &str,
        r: &ImapReply,
        tag: &str,
        v: Values<'_>,
    ) -> R {
        let uncounted = self.state_is_not_authenticated()
            && self
                .full
                .not_authenticated
                .as_ref()
                .is_some_and(|n| n.uncounted_errors.iter().any(|x| x == reason));
        if uncounted {
            let before = self.bad;
            self.send_inner(r, tag, v).await?;
            self.bad = before;
            return Ok(());
        }
        self.send(r, tag, v).await
    }

    /// The first line of a command under the limits of the state. With
    /// `syntax.streaming_checks` it is returned as soon as it can be refused.
    async fn read_first_line(&mut self, secs: u64, state: &str) -> R<Line> {
        let p = Arc::clone(&self.p);
        let max = p.limits.line_max;
        let pre_login = self.state_is_not_authenticated();
        let sasl = p
            .not_authenticated
            .as_ref()
            .filter(|_| pre_login)
            .and_then(|n| n.sasl_line_max)
            .map_or(max, |n| n.max(max));
        let is_authenticate =
            |line: &[u8]| lexer::split(line).1.eq_ignore_ascii_case(b"AUTHENTICATE");
        let cx = self.lex_context(&p);
        let early = |partial: &[u8]| {
            partial.len() > max.saturating_add(1) && !is_authenticate(partial)
                || lexer::check(partial, &cx).is_some()
        };
        let early: EarlyLine<'_> = &early;
        let early = p.syntax.streaming_checks.then_some(early);
        let mut line = self.read_line_watching(sasl, secs, state, early).await?;
        if !line.too_long && line.length > max && !is_authenticate(&line.content) {
            line.too_long = true;
            line.content.truncate(max);
        }
        Ok(line)
    }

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
        let tag = tag.or_else(|| {
            let mut line = bytes;
            while let Some(rest) = line.strip_suffix(b" ") {
                line = rest;
            }
            let t = lossy(parser::bare_tag(line).filter(|_| p.syntax.bare_tag_is_missing_command)?);
            self.cur.tag = Some(t.clone());
            Some(t)
        });
        let Some(tag) = tag.filter(|t| p.syntax.tag_max.is_none_or(|max| t.len() <= max)) else {
            self.anomaly(
                AnomalyKind::InvalidTag,
                "command without a usable tag",
                Some(bytes),
            );
            return self
                .send(&p.errors.missing_tag, "*", Values::default())
                .await;
        };
        if p.syntax.streaming_checks
            && let Some(e) = lexer::check(bytes, &self.lex_context(&p))
        {
            return self.refuse_lexical(e, &tag, bytes).await;
        }
        if verb.is_empty() {
            self.anomaly(AnomalyKind::SyntaxError, "missing command", Some(bytes));
            let r = p
                .errors
                .argument_errors
                .get("missing_command")
                .unwrap_or(&p.errors.syntax_error);
            return self.send(r, &tag, Values::default()).await;
        }
        // A command under another name is checked and run under the one it stands for.
        let verb = p.syntax.verb_aliases.get(verb).map_or(verb, String::as_str);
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
        if self.authenticated()
            && let Some(r) = p.errors.refused_commands.get(verb)
        {
            return self.send(r, &tag, Values::default()).await;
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
                    // `UID` alone or with a command it does not take is told before the
                    // state is looked at.
                    if verb == "UID" && parser::uid_without_command(bytes, &self.limits) {
                        continue;
                    }
                    if let Some(r) = self.state_error(verb) {
                        let r = r.clone();
                        return self.send(&r, &tag, Values::default()).await;
                    }
                }
                ImapCheck::Arguments => {
                    // The FETCH side of BINARY is part of IMAP4rev2.
                    self.limits.binary |= self.rev2;
                    // What differs before login is in the persona of this phase.
                    self.limits.id = p.syntax.id_arguments;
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
        // What is told about a command after UID names both words.
        if verb == "UID"
            && parsed.is_err()
            && let Some(sub) = parser::uid_command_of(bytes)
        {
            self.cur.verb = format!("UID {sub}");
        }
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
                FailKind::Named { reason, arg } => {
                    if p.select.closes_first
                        && matches!(f.verb.as_deref(), Some("SELECT" | "EXAMINE"))
                        && reason != "missing_paren"
                        && self.state_error(verb).is_none()
                    {
                        self.close_for_select().await?;
                    }
                    let kind = if reason == "unterminated_string" {
                        "unterminated quoted string"
                    } else {
                        reason
                    };
                    self.anomaly(AnomalyKind::SyntaxError, kind, Some(bytes));
                    let exact = format!("{}:{reason}", self.cur.verb);
                    // Without a text of its own, a reason takes that of the wider one.
                    let wider = match reason {
                        "unclosed_section" => Some("invalid_section"),
                        "unclosed_header_list" => Some("unclosed_section"),
                        "invalid_uid_set" => Some("invalid_message_set"),
                        "unknown_rfc822_item" => Some("unknown_fetch_item"),
                        "no_arguments" | "missing_search_parameters" => Some("incomplete"),
                        "missing_search_argument" => Some("missing_search_value"),
                        _ => None,
                    };
                    let r = p
                        .errors
                        .argument_errors
                        .get(&exact)
                        .or_else(|| p.errors.argument_errors.get(reason))
                        .or_else(|| {
                            let wider = wider?;
                            let exact = format!("{}:{wider}", self.cur.verb);
                            p.errors
                                .argument_errors
                                .get(&exact)
                                .or_else(|| p.errors.argument_errors.get(wider))
                        })
                        .unwrap_or(&p.errors.syntax_error);
                    let v = Values {
                        arg: Some(&arg),
                        ..Values::default()
                    };
                    self.send_argument_error(reason, r, &tag, v).await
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
                if matches!(self.state, State::NotAuth) && !self.used_starttls {
                    self.asked_capability = true;
                }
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
            ("APPEND", Args::AppendHead { mailbox, bare }) => {
                self.cmd_append_head(tag, &mailbox, bare).await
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
                    ret,
                },
            ) => {
                if !self.has_cap("SORT") {
                    return self
                        .send(&p.errors.unknown_command, tag, Values::default())
                        .await;
                }
                if ret.is_some() && !self.has_cap("ESORT") {
                    return self
                        .send(&p.errors.syntax_error, tag, Values::default())
                        .await;
                }
                let order = mailbox::Ordering::Sort(criteria, ret);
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
                    "REFS" if self.has_cap("THREAD=REFS") => mailbox::Ordering::Refs,
                    "ORDEREDSUBJECT" if subjects => mailbox::Ordering::OrderedSubject,
                    _ => {
                        let r = p
                            .errors
                            .argument_errors
                            .get("unknown_thread_algorithm")
                            .unwrap_or(&p.errors.syntax_error);
                        return self.send(r, tag, Values::default()).await;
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
        let mut alert: Option<Vec<u8>> = None;
        if pending > 0 {
            let ex = self.stream.excerpt();
            self.anomaly(
                AnomalyKind::StartTlsInjection,
                format!("{pending} bytes pipelined after STARTTLS"),
                Some(&ex),
            );
            match &p.starttls.pipelined_input {
                StartTlsPipelined::FailHandshake { bytes_hex } => {
                    discarded = self.stream.discard_buffer() as u64;
                    alert = Some(hex::decode(bytes_hex).unwrap_or_default());
                }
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
        if let Some(alert) = alert {
            let error = "bytes pipelined before the handshake".to_owned();
            self.event(MailboxEventKind::StartTls(StartTlsOutcome::Failed {
                error: error.clone(),
            }));
            self.queue(&alert).await?;
            self.flush().await?;
            return Err(End(EndReason::TlsFailed { error }));
        }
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
                self.used_starttls = true;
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

    /// Serves the wait of the per-address penalty before an attempt is judged.
    async fn penalty_wait(&mut self) -> R {
        let p = Arc::clone(&self.p);
        let handler = Arc::clone(&self.handler);
        let (Some(cfg), Some(table)) = (&p.auth.penalty, handler.mail_store().login_penalties())
        else {
            return Ok(());
        };
        let (level, wait) = table.lookup(self.conn.peer.ip(), self.env.monotonic(), cfg);
        self.penalty_level = level;
        if !wait.is_zero() {
            self.flush().await?;
            let until = Instant::now() + wait;
            tokio::time::sleep_until(until.min(self.deadline)).await;
        }
        Ok(())
    }

    /// Records the outcome of an attempt in the penalty table.
    fn penalty_record(&mut self, credential: &CapturedCredential, decision: &AuthDecision) {
        let Some(cfg) = &self.p.auth.penalty else {
            return;
        };
        let Some(table) = self.handler.mail_store().login_penalties() else {
            return;
        };
        let ip = self.conn.peer.ip();
        match decision {
            AuthDecision::Accept { .. } => table.succeeded(ip, cfg),
            AuthDecision::Reject => table.failed(
                ip,
                crate::penalty::fingerprint(credential),
                self.penalty_level,
                self.env.monotonic(),
                cfg,
            ),
        }
    }

    /// Records an attempt refused before any credential could be read from it.
    fn penalty_record_refused(&mut self) {
        let Some(cfg) = &self.p.auth.penalty else {
            return;
        };
        let Some(table) = self.handler.mail_store().login_penalties() else {
            return;
        };
        let mut nonce = [0u8; 8];
        self.env.fill_random(&mut nonce);
        let level = self.penalty_level;
        table.failed_anonymous(self.conn.peer.ip(), nonce, level, self.env.monotonic(), cfg);
    }

    /// Whether the persona refuses this attempt without judging the credential.
    fn refused_early(&self, username: &str, authzid: Option<&str>) -> bool {
        let a = &self.p.auth;
        (a.rejected_early.is_some() && username.is_empty())
            || (a.foreign_authzid_refused && authzid.is_some_and(|z| z != username))
            || a.username_chars
                .as_ref()
                .is_some_and(|ok| username.chars().any(|c| !ok.contains(c)))
    }

    /// Sends the answer to an attempt that [`Self::refused_early`] or the SASL layer refused.
    async fn answer_refused(&mut self, tag: &str, v: Values<'_>) -> R {
        let p = Arc::clone(&self.p);
        let r = self.failure_reply(
            p.auth
                .rejected_early
                .as_ref()
                .unwrap_or(&p.auth.authenticate_failed),
        );
        self.send(&r, tag, v).await?;
        self.auth_failed().await
    }

    /// A failure reply with the persona's jitter added to its delay.
    fn failure_reply(&self, r: &ImapReply) -> ImapReply {
        let mut r = r.clone();
        r.delay_ms = r
            .delay_ms
            .saturating_add(jitter(&*self.env, self.p.auth.failure_jitter_ms));
        r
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
                self.enter_authenticated();
                let caps = self.caps_text();
                // What a client which asked before logging in is told instead.
                let asked = p
                    .auth
                    .after_capability_ok
                    .as_ref()
                    .filter(|_| self.asked_capability);
                if p.auth.untagged_capability_on_success || asked.is_some() {
                    self.queue(format!("* CAPABILITY {caps}\r\n").as_bytes())
                        .await?;
                }
                let r = asked.unwrap_or(if mechanism.is_some() {
                    &p.auth.authenticate_ok
                } else {
                    &p.auth.login_ok
                });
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
                let r = self.failure_reply(if mechanism.is_some() {
                    &p.auth.authenticate_failed
                } else {
                    &p.auth.login_failed
                });
                self.send(
                    &r,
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

    /// Answers a login attempt refused because the connection is not protected.
    async fn refuse_cleartext(&mut self, tag: &str, v: Values<'_>) -> R {
        let p = Arc::clone(&self.p);
        if let Some(r) = &p.auth.login_disabled_untagged
            && !self.stream.silent()
        {
            // An alert, not a command error: it does not count towards the BAD limit.
            let bytes = r.render("*", &self.ctx(Values::default()));
            self.queue(&bytes).await?;
        }
        self.send(&p.auth.login_disabled, tag, v).await
    }

    async fn cmd_login(&mut self, tag: &str, user: &[u8], pass: Vec<u8>) -> R {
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
                .refuse_cleartext(
                    tag,
                    Values {
                        user: Some(&username),
                        ..Values::default()
                    },
                )
                .await;
        }
        self.penalty_wait().await?;
        let early = self.refused_early(&username, None);
        let decision = if early {
            AuthDecision::Reject
        } else {
            self.decide(&credential).await
        };
        self.penalty_record(&credential, &decision);
        self.record_credential(credential, None, decision.clone());
        if early {
            let v = Values {
                user: Some(&username),
                ..Values::default()
            };
            return self.answer_refused(tag, v).await;
        }
        self.finish_auth(tag, decision, &username, None).await
    }

    async fn cmd_authenticate(&mut self, tag: &str, mech: String, initial: Option<Vec<u8>>) -> R {
        let p = Arc::clone(&self.p);
        let mv = Values {
            mechanism: Some(&mech),
            ..Values::default()
        };
        let advertised = self.has_cap(&format!("AUTH={mech}"));
        if !advertised
            && self.has_cap("LOGINDISABLED")
            && p.auth.login_disabled_mechanisms.contains(&mech)
        {
            return self.refuse_cleartext(tag, mv).await;
        }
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
                        let r = p.auth.bad_base64_initial.as_ref();
                        let r = r.unwrap_or(&p.auth.bad_base64);
                        return self
                            .send_argument_error("bad_initial_response", r, tag, mv)
                            .await;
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
        self.penalty_wait().await?;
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
                let early = self.refused_early(&username, authzid.as_deref());
                let decision = if early {
                    AuthDecision::Reject
                } else {
                    decision
                };
                self.penalty_record(&credential, &decision);
                self.record_credential(credential, authzid, decision.clone());
                if let Some(r) = self.pending_end.take() {
                    return Err(End(r));
                }
                if early {
                    let v = Values {
                        user: Some(&username),
                        mechanism: Some(&mech),
                        ..Values::default()
                    };
                    return self.answer_refused(tag, v).await;
                }
                self.finish_auth(tag, decision, &username, Some(&mech))
                    .await
            }
            SaslOutcome::Cancelled { username } => {
                self.event(MailboxEventKind::AuthAborted {
                    mechanism: mech.clone(),
                    username,
                });
                let r = &p.auth.cancelled;
                self.send_argument_error("authentication_cancelled", r, tag, mv)
                    .await
            }
            SaslOutcome::BadBase64 => self.send(&p.auth.bad_base64, tag, mv).await,
            SaslOutcome::Failed => {
                if p.auth.rejected_early.is_some() {
                    self.penalty_record_refused();
                }
                self.answer_refused(tag, mv).await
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
        if self.state_is_not_authenticated()
            && self
                .full
                .not_authenticated
                .as_ref()
                .is_some_and(|n| n.enable_ok.is_some())
        {
            self.queue(b"* ENABLED\r\n").await?;
            return self.send(&p.enable.ok, tag, Values::default()).await;
        }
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
        // Some products name everything asked for that they can enable, enabled before or not.
        let listed: Vec<&str> = if p.enable.list_requested {
            requested
                .iter()
                .filter_map(|c| {
                    p.enable
                        .enableable
                        .iter()
                        .find(|e| e.eq_ignore_ascii_case(c))
                })
                .map(String::as_str)
                .collect()
        } else {
            newly.iter().map(String::as_str).collect()
        };
        let mut line = String::from("* ENABLED");
        for c in &listed {
            line.push(' ');
            line.push_str(c);
        }
        line.push_str("\r\n");
        if p.enable.modseq_first {
            self.announce_modseq().await?;
        }
        if !p.enable.list_requested || !listed.is_empty() {
            self.queue(line.as_bytes()).await?;
        }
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
            let known = c.unsupported.as_ref().filter(|u| {
                u.algorithms
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(algorithm))
            });
            return self
                .send(
                    known.map_or(&c.unknown_algorithm, |u| &u.reply),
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

    /// How long after IDLE starts the first keepalive goes out.
    fn first_keepalive(&self, k: &IdleKeepalive) -> Duration {
        let every = k.every_secs.max(1);
        if !k.aligned {
            return Duration::from_secs(every);
        }
        let digest = Sha256::digest(self.conn.peer.ip().to_string().as_bytes());
        let phase = digest
            .iter()
            .take(8)
            .fold(0u64, |a, &b| (a << 8) | u64::from(b));
        let now = self
            .env
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Duration::from_secs(every - now.wrapping_add(phase) % every)
    }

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
            .map(|k| start + self.first_keepalive(k));
        let elapsed = |s: Instant| u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut watch = self.watch_changes();
        // What happened before IDLE began is told at once.
        self.notify_poll(true).await?;
        self.resync().await?;
        self.flush().await?;
        loop {
            let mut wake = idle_end.min(next_poll).min(self.deadline);
            if let Some(k) = next_keep {
                wake = wake.min(k);
            }
            if let Some(at) = watch.due {
                wake = wake.min(at);
            }
            let timeout = wake.saturating_duration_since(Instant::now());
            let read = tokio::select! {
                biased;
                read = self
                    .stream
                    .read_line(p.limits.line_max, timeout, p.syntax.line_ending) => read,
                () = watch.changed() => continue,
            };
            match read {
                Ok(line) => {
                    self.note_line(&line);
                    let word = if p.idle.exact_done {
                        &line.content[..]
                    } else {
                        sasl::trim_ws(&line.content)
                    };
                    let done = !line.too_long && word.eq_ignore_ascii_case(b"DONE");
                    self.event(MailboxEventKind::Idle {
                        duration_ms: elapsed(start),
                        ended_by: if done { "done" } else { "other" }.into(),
                    });
                    self.waited = self.waited.saturating_add(start.elapsed());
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
                    let pushed = watch.take_due(now);
                    if pushed || now >= next_poll {
                        self.begin_work().await;
                        self.notify_poll(true).await?;
                        self.idle_resync().await?;
                        self.flush().await?;
                        if now >= next_poll {
                            next_poll = now + poll;
                        }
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

impl Session {
    /// A watch on the mail store's changes, for a command or a wait which reports them as
    /// they happen.
    fn watch_changes(&self) -> Watch {
        let delay = self.p.idle.push_delay_ms.map(Duration::from_millis);
        let changes = delay.and_then(|_| self.handler.mail_store().changes(&self.principal()));
        Watch {
            changes,
            delay: delay.unwrap_or_default(),
            due: None,
        }
    }

    /// The look at the selected mailbox of a session in IDLE: a product which reports the
    /// new HIGHESTMODSEQ after removals does so here in a line of its own.
    async fn idle_resync(&mut self) -> R {
        // A rename by another session is not noticed here, only a removal.
        if self.selected_is_gone().await && self.selected_was_renamed().await {
            return Ok(());
        }
        let before = self.selected_count();
        let new = self.resync_with(true).await?;
        let removed = self.selected_count() < before.saturating_add(new.len());
        let p = Arc::clone(&self.p);
        if removed
            && self.qresync
            && let Some(c) = &p.condstore
            && c.expunge_ok.is_some()
            && let State::Selected(sel) = &self.state
        {
            let folder = sel.folder.clone();
            let handler = Arc::clone(&self.handler);
            let principal = self.principal();
            if let Ok(status) = handler.mail_store().status(&principal, &folder).await {
                let text = c.highest_modseq.render(&self.ctx(Values {
                    modseq: Some(status.highest_modseq),
                    ..Values::default()
                }));
                self.queue(format!("* {text}\r\n").as_bytes()).await?;
            }
        }
        Ok(())
    }

    fn selected_count(&self) -> usize {
        match &self.state {
            State::Selected(sel) => sel.msgs.len(),
            _ => 0,
        }
    }
}

/// Changes of the mail store as a waiting session hears of them: each is acted on `delay`
/// after it is first heard of, with whatever followed it meanwhile.
pub(crate) struct Watch {
    changes: Option<tokio::sync::watch::Receiver<u64>>,
    delay: Duration,
    /// When the change heard of is to be acted on.
    pub(crate) due: Option<Instant>,
}

impl Watch {
    /// Completes when a change is first heard of, and sets `due`; never otherwise. Safe to
    /// drop unfinished.
    pub(crate) async fn changed(&mut self) {
        match &mut self.changes {
            Some(rx) if self.due.is_none() => {
                if rx.changed().await.is_ok() {
                    self.due = Some(Instant::now() + self.delay);
                } else {
                    self.changes = None;
                }
            }
            _ => std::future::pending().await,
        }
    }

    /// Whether the store tells of changes at all.
    pub(crate) fn watching(&self) -> bool {
        self.changes.is_some()
    }

    pub(crate) fn delay(&self) -> Duration {
        self.delay
    }

    /// Whether the change heard of is now to be acted on. Changes made from here on are
    /// heard of anew.
    pub(crate) fn take_due(&mut self, now: Instant) -> bool {
        if self.due.is_none_or(|at| now < at) {
            return false;
        }
        self.due = None;
        if let Some(rx) = &mut self.changes {
            rx.mark_unchanged();
        }
        true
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
                    // Where blanks are not passed over they make the line no base64.
                    let led = self.p.auth.continuation_untrimmed
                        && matches!(l.content.first(), Some(b' ' | b'\t'));
                    let c = if led { &l.content[..] } else { c };
                    let decoded = if led { Err(()) } else { sasl::decode_b64(c) };
                    match decoded {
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
