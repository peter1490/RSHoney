//! POP3 server engine (RFC 1939, 2449, 2595, 5034).
//!
//! [`serve_connection`] runs one connection: greeting (with the APOP timestamp when the
//! persona offers APOP), AUTHORIZATION (USER/PASS, APOP, AUTH, STLS, CAPA), and TRANSACTION
//! over the principal's INBOX in the [`crate::MailStore`]. Deletions are applied at QUIT.
//! Every byte sent comes from the [`Pop3Persona`].
//!
//! What a client sent and was not served (it left, or the server ended the session) is still
//! recorded, after a [`MailboxEventKind::Unanswered`]: nothing of it is answered or run.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, Io};
use tokio::time::Instant;

use crate::events::{
    AnomalyKind, ClientProfile, EndReason, FlagOp, LineEndingSeen, MailboxEvent, MailboxEventKind,
    Protocol, StartTlsOutcome, uid_ranges,
};
use crate::handler::MailboxHandler;
use crate::persona::{
    FlushPolicy, MechanismKind, Pop3Persona, Pop3Reply, StartTlsPipelined, ViolationAction,
};
use crate::sasl::{self, SaslHost, SaslOutcome, SaslParams, Step};
use crate::store::{MessageMeta, StoreError};
use crate::stream::{EXCERPT, EarlyLine, Line, Stream, StreamError};
use crate::template::{RenderContext, Values};
use crate::work::{self, Work};
use crate::{MailboxSummary, Pop3Error, Pop3Summary};

/// Service name handed to the authentication policy.
const SERVICE: &str = "pop3";
/// The folder POP3 serves.
const MAILDROP: &str = "INBOX";
const PROFILE_CAP: usize = 32;
const ANOMALY_CAP: u32 = 256;
/// Stands for an echoed word while a reply is rendered; no persona text holds it.
const ECHO_MARK: &str = "\u{E000}";
/// Bytes of a message dot-stuffed per write.
const RETR_CHUNK: usize = 32 * 1024;

/// Serves one POP3 connection until it ends.
///
/// The persona is validated first. The connection's TLS state is taken from `conn.tls`
/// (set it for implicit-TLS port 995).
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<Pop3Persona>,
    handler: Arc<dyn MailboxHandler>,
    env: Arc<dyn Env>,
) -> Result<Pop3Summary, Pop3Error> {
    persona.validate()?;
    let session = Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}

struct End(EndReason);
type R<T = ()> = Result<T, End>;

/// The maildrop as fixed at login: message numbers do not change during the session.
struct Maildrop {
    msgs: Vec<MessageMeta>,
    deleted: Vec<bool>,
    uid_validity: u32,
    /// Retrieved messages still to be marked `\Seen` at QUIT (indexes into `msgs`).
    retrieved: Vec<bool>,
}

impl Maildrop {
    fn live(&self) -> impl Iterator<Item = (usize, &MessageMeta)> {
        self.msgs
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.deleted.get(*i).copied().unwrap_or(false))
            .map(|(i, m)| (i + 1, m))
    }

    fn totals(&self) -> (u64, u64) {
        self.live().fold((0u64, 0u64), |(c, s), (_, m)| {
            (c.saturating_add(1), s.saturating_add(m.size))
        })
    }
}

enum State {
    Authorization { user: Option<String> },
    Transaction(Maildrop),
}

#[derive(Default)]
struct Stats {
    commands: u32,
    errors: u32,
    credentials: u32,
    messages_read: u32,
    content_bytes: u64,
}

#[derive(Default)]
struct CurCmd {
    verb: String,
    status: Option<String>,
}

struct Session {
    p: Arc<Pop3Persona>,
    handler: Arc<dyn MailboxHandler>,
    env: Arc<dyn Env>,
    conn: ConnInfo,
    stream: Stream,
    started: Instant,
    deadline: Instant,
    seq: u64,
    state: State,
    principal: Option<String>,
    apop_timestamp: Option<String>,
    errs: u32,
    /// Unknown commands in a row before login (`not_authenticated.bad_limit`).
    unknown_run: u32,
    failures: u32,
    anomalies: u32,
    pipelining_seen: bool,
    /// Turns given to other sessions while commands work through the maildrop.
    work: Work,
    /// The penalty level the current login attempt started with.
    penalty_level: usize,
    profile: ClientProfile,
    stats: Stats,
    cur: CurCmd,
    pending_end: Option<EndReason>,
    /// The last name USER gave, whatever the answer was.
    last_user: Option<String>,
    /// Bytes that take the place of `{arg}` in the next reply.
    echo: Option<Vec<u8>>,
    /// Identity of this session as a maildrop lock holder.
    lock_holder: u64,
    /// The maildrop lock, while this session holds it.
    lock: Option<MaildropLock>,
    /// How the server ended the session, once it has.
    ended: Option<EndReason>,
    /// The `Unanswered` event was emitted.
    announced: bool,
    /// The server ended the session itself: of what follows, only passwords, messages and
    /// the unfinished line are recorded, and the other commands are counted.
    quiet: bool,
    /// Commands counted while quiet.
    unrecorded: u32,
}

/// Lock-holder identities, unique within the process.
static NEXT_LOCK_HOLDER: AtomicU64 = AtomicU64::new(1);

/// A held maildrop lock. It is released even when the session's future is dropped, so a caller
/// that cancels a connection never leaves the maildrop locked.
struct MaildropLock {
    handler: Arc<dyn MailboxHandler>,
    principal: String,
    holder: u64,
    released: bool,
}

impl MaildropLock {
    async fn release(mut self) {
        self.handler
            .mail_store()
            .unlock_maildrop(&self.principal, self.holder)
            .await;
        self.released = true;
    }
}

impl Drop for MaildropLock {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let (handler, principal, holder) = (
            Arc::clone(&self.handler),
            std::mem::take(&mut self.principal),
            self.holder,
        );
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                handler
                    .mail_store()
                    .unlock_maildrop(&principal, holder)
                    .await;
            });
        }
    }
}

/// Keeps the verb (and the mechanism or user name of AUTH and APOP); the rest is a secret.
fn cut_secret(verb: &str, line: &[u8]) -> Vec<u8> {
    let keep_words = match verb {
        "PASS" => 1,
        _ => 2,
    };
    let mut cut = line.len();
    let mut words = 0;
    for (i, &b) in line.iter().enumerate() {
        if b == b' ' {
            words += 1;
            if words == keep_words {
                cut = i;
                break;
            }
        }
    }
    let mut v = line.get(..cut).unwrap_or(&[]).to_vec();
    if cut < line.len() {
        v.extend_from_slice(b" ***");
    }
    v
}

/// `text` with the first `mark` replaced by `word`.
fn splice(text: &[u8], mark: &[u8], word: &[u8]) -> Vec<u8> {
    let Some(at) = text.windows(mark.len()).position(|w| w == mark) else {
        return text.to_vec();
    };
    let mut out = text.get(..at).unwrap_or(&[]).to_vec();
    out.extend_from_slice(word);
    out.extend_from_slice(text.get(at.saturating_add(mark.len())..).unwrap_or(&[]));
    out
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn capped(b: &[u8]) -> Vec<u8> {
    b.get(..b.len().min(EXCERPT)).unwrap_or(&[]).to_vec()
}

/// Appends `data` dot-stuffed (RFC 1939 §3) to `out`; `at_line_start` tracks line starts
/// across chunks.
fn dot_stuff(data: &[u8], at_line_start: &mut bool, out: &mut Vec<u8>) {
    for &b in data {
        if *at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        *at_line_start = b == b'\n';
    }
}

/// The header block and the first `lines` body lines of a message.
fn top_bytes(raw: &[u8], lines: u64) -> &[u8] {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len());
    let mut end = header_end;
    let mut left = lines;
    while left > 0 && end < raw.len() {
        match raw
            .get(end..)
            .and_then(|r| r.iter().position(|&b| b == b'\n'))
        {
            Some(p) => end = end.saturating_add(p + 1),
            None => end = raw.len(),
        }
        left -= 1;
    }
    raw.get(..end).unwrap_or(raw)
}

impl Session {
    fn new(
        io: rsh_base::BoxedIo,
        conn: ConnInfo,
        p: Arc<Pop3Persona>,
        handler: Arc<dyn MailboxHandler>,
        env: Arc<dyn Env>,
    ) -> Self {
        let l = &p.limits.session;
        let started = Instant::now();
        let deadline = started + Duration::from_secs(l.max_secs);
        let mut stream = Stream::new(
            io,
            Arc::clone(&handler),
            l.max_input_bytes,
            Duration::from_secs(l.write_timeout_secs),
            deadline,
        );
        stream.set_close_grace(Duration::from_millis(l.close_grace_ms), l.close_grace_bytes);
        Self {
            p,
            handler,
            env,
            conn,
            stream,
            started,
            deadline,
            seq: 0,
            state: State::Authorization { user: None },
            principal: None,
            apop_timestamp: None,
            errs: 0,
            unknown_run: 0,
            failures: 0,
            anomalies: 0,
            pipelining_seen: false,
            work: Work::default(),
            penalty_level: 0,
            profile: ClientProfile::default(),
            stats: Stats::default(),
            cur: CurCmd::default(),
            pending_end: None,
            last_user: None,
            echo: None,
            lock_holder: NEXT_LOCK_HOLDER.fetch_add(1, Ordering::Relaxed),
            lock: None,
            ended: None,
            announced: false,
            quiet: false,
            unrecorded: 0,
        }
    }

    async fn release_lock(&mut self) {
        if let Some(lock) = self.lock.take() {
            lock.release().await;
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
        self.release_lock().await;
        let reason = self.unserved(reason).await;
        let profile = std::mem::take(&mut self.profile);
        self.event(MailboxEventKind::ClientProfile(profile));
        self.event(MailboxEventKind::SessionEnd(reason.clone()));
        MailboxSummary {
            protocol: Protocol::Pop3,
            end_reason: reason,
            tls: self.conn.tls.clone(),
            authenticated_as: self.principal.clone(),
            commands: self.stats.commands,
            errors: self.stats.errors,
            credentials: self.stats.credentials,
            messages_read: self.stats.messages_read,
            content_bytes: self.stats.content_bytes,
            appended: 0,
            bytes_in: self.stream.bytes_in,
            bytes_out: self.stream.bytes_out,
            peak_buffered: self.stream.peak,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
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
            echo_max: crate::template::ECHO_CHARS,
            values,
        }
    }

    fn tls(&self) -> bool {
        self.conn.tls.is_some()
    }

    fn authenticated(&self) -> bool {
        matches!(self.state, State::Transaction(_))
    }

    fn state_name(&self) -> &'static str {
        if self.authenticated() {
            "transaction"
        } else {
            "authorization"
        }
    }

    /// First words of the CAPA lines of the current state.
    fn capa_has(&self, word: &str) -> bool {
        self.p
            .capabilities
            .for_state(self.tls(), self.authenticated())
            .iter()
            .any(|l| {
                l.source()
                    .split_whitespace()
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case(word))
            })
    }

    /// Mechanisms of the `SASL` CAPA line of the current state.
    fn sasl_advertised(&self) -> Vec<String> {
        self.p
            .capabilities
            .for_state(self.tls(), self.authenticated())
            .iter()
            .find_map(|l| {
                let mut w = l.source().split_whitespace();
                w.next()
                    .filter(|f| f.eq_ignore_ascii_case("SASL"))
                    .map(|_| w.map(str::to_ascii_uppercase).collect())
            })
            .unwrap_or_default()
    }

    fn event(&mut self, kind: MailboxEventKind) {
        self.seq = self.seq.saturating_add(1);
        let ev = MailboxEvent {
            seq: self.seq,
            elapsed_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            protocol: Protocol::Pop3,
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

    async fn queue(&mut self, b: &[u8]) -> R {
        self.stream.queue(b).await.map_err(Self::write_end)
    }

    async fn flush(&mut self) -> R {
        self.stream.flush().await.map_err(Self::write_end)
    }

    /// Sends a status line. `-ERR` lines count towards the error limit when `count` is set.
    async fn reply(&mut self, r: &Pop3Reply, v: Values<'_>, count: bool) -> R {
        if self.stream.silent() {
            return Ok(());
        }
        let bytes = {
            let v = Values {
                command: v.command.or(Some(self.cur.verb.as_str())),
                apop_timestamp: v.apop_timestamp.or(self.apop_timestamp.as_deref()),
                ..v
            };
            match self.echo.take() {
                // The word goes out as it came: rendered as a placeholder, then put in.
                Some(word) => {
                    let marked = Values {
                        arg: Some(ECHO_MARK),
                        ..v
                    };
                    splice(&r.render(&self.ctx(marked)), ECHO_MARK.as_bytes(), &word)
                }
                None => r.render(&self.ctx(v)),
            }
        };
        self.cur.status = Some(if r.ok { "+OK" } else { "-ERR" }.to_owned());
        if !r.ok {
            self.stats.errors = self.stats.errors.saturating_add(1);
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
        if r.ok && self.p.errors.bad_count_resets_on_success {
            self.errs = 0;
        }
        // Before login some products count only unknown commands (see `unknown_reply`).
        let counted = count && !self.counts_unknown_only();
        if !r.ok && counted {
            self.errs = self.errs.saturating_add(1);
            let p = Arc::clone(&self.p);
            if let Some(limit) = p.errors.bad_limit
                && self.errs >= limit
            {
                self.event(MailboxEventKind::ErrorLimitReached { errors: self.errs });
                let b = p
                    .errors
                    .bad_limit_reply
                    .render(&self.ctx(Values::default()));
                self.queue(&b).await?;
                self.flush().await?;
                return Err(End(EndReason::ErrorLimit));
            }
        }
        Ok(())
    }

    /// Before login, only unknown commands in a row count towards the limit.
    fn counts_unknown_only(&self) -> bool {
        matches!(self.state, State::Authorization { .. })
            && self
                .p
                .not_authenticated
                .as_ref()
                .is_some_and(|n| n.bad_limit.is_some())
    }

    /// Answers a command the current state does not know (`r`: the reply in the
    /// authenticated state).
    async fn unknown_reply(&mut self, r: &Pop3Reply, v: Values<'_>) -> R {
        let p = Arc::clone(&self.p);
        let pre = p
            .not_authenticated
            .as_ref()
            .filter(|_| matches!(self.state, State::Authorization { .. }));
        let Some(n) = pre else {
            return self.err(r, v).await;
        };
        let r = n.unknown_command.as_ref().unwrap_or(r);
        self.err(r, v).await?;
        let Some(limit) = n.bad_limit else {
            return Ok(());
        };
        self.unknown_run = self.unknown_run.saturating_add(1);
        if self.unknown_run >= limit {
            self.event(MailboxEventKind::ErrorLimitReached {
                errors: self.unknown_run,
            });
            let reply = n
                .bad_limit_reply
                .as_ref()
                .unwrap_or(&p.errors.bad_limit_reply);
            let b = reply.render(&self.ctx(Values::default()));
            self.queue(&b).await?;
            self.flush().await?;
            return Err(End(EndReason::ErrorLimit));
        }
        Ok(())
    }

    async fn err(&mut self, r: &Pop3Reply, v: Values<'_>) -> R {
        self.reply(r, v, true).await
    }

    async fn ok(&mut self, r: &Pop3Reply, v: Values<'_>) -> R {
        self.reply(r, v, false).await
    }

    // -----------------------------------------------------------------------------------
    // Reading
    // -----------------------------------------------------------------------------------

    fn read_timeout(&self, secs: u64) -> (Duration, bool) {
        let state = Duration::from_secs(secs);
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left <= state {
            (left, true)
        } else {
            (state, false)
        }
    }

    async fn read_err(&mut self, e: StreamError, state: &str, deadline: bool) -> End {
        let p = Arc::clone(&self.p);
        match e {
            StreamError::Timeout => {
                if let Some(r) = &p.timeouts.reply {
                    let b = r.render(&self.ctx(Values::default()));
                    let _ = self.stream.queue(&b).await;
                }
                let _ = self.stream.flush().await;
                // The limit may have come in the middle of a line, after the state timer was
                // chosen.
                End(if deadline || Instant::now() >= self.deadline {
                    EndReason::SessionLimit
                } else {
                    EndReason::Timeout {
                        state: state.to_owned(),
                    }
                })
            }
            StreamError::Shutdown => {
                let b = p.errors.shutdown.render(&self.ctx(Values::default()));
                let _ = self.stream.queue(&b).await;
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

    /// The next command line under the limits of the state, with the reply for one that is
    /// over them.
    async fn read_command_line(&mut self, secs: u64, state: &str) -> R<(Line, Pop3Reply)> {
        let p = Arc::clone(&self.p);
        let pre = p
            .not_authenticated
            .as_ref()
            .filter(|_| !self.authenticated());
        let max = pre.and_then(|n| n.line_max).unwrap_or(p.limits.line_max);
        let sasl = pre
            .and_then(|n| n.sasl_line_max)
            .map_or(max, |n| n.max(max));
        let is_auth = |line: &[u8]| {
            line.get(..5)
                .is_some_and(|v| v.eq_ignore_ascii_case(b"AUTH "))
        };
        let early =
            move |partial: &[u8]| partial.len() > max.saturating_add(1) && !is_auth(partial);
        let (t, dl) = self.read_timeout(secs);
        let mode = p.syntax.line_ending;
        let early: EarlyLine<'_> = &early;
        let early = p.syntax.over_long_at_once.then_some(early);
        let mut line = match self.stream.read_line_early(sasl, t, mode, early).await {
            Ok(l) => l,
            Err(e) => return Err(self.read_err(e, state, dl).await),
        };
        if !line.too_long && line.length > max && !is_auth(&line.content) {
            line.too_long = true;
            line.content.truncate(max);
        }
        let over_long = pre
            .and_then(|n| n.over_long_line.as_ref())
            .unwrap_or(&p.limits.over_long_line)
            .clone();
        Ok((line, over_long))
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

    // -----------------------------------------------------------------------------------
    // Main loop
    // -----------------------------------------------------------------------------------

    async fn serve(&mut self) -> R {
        self.greet().await?;
        loop {
            let p = Arc::clone(&self.p);
            if p.pipelining.flush == FlushPolicy::EachReply {
                self.flush().await?;
            }
            let secs = if self.authenticated() {
                p.timeouts.transaction_secs
            } else {
                p.timeouts.authorization_secs
            };
            let state = self.state_name();
            let (line, over_long) = self.read_command_line(secs, state).await?;
            self.note_line(&line);
            if self.stream.lost().is_some() {
                self.record_unserved(line).await;
                return Err(End(EndReason::ClientClosed));
            }
            if self.stream.buffered() > 0 && !self.pipelining_seen && !self.capa_has("PIPELINING") {
                self.pipelining_seen = true;
                self.anomaly(
                    AnomalyKind::Pipelining,
                    "commands pipelined without PIPELINING",
                    None,
                );
            }
            self.stats.commands = self.stats.commands.saturating_add(1);
            self.cur = CurCmd::default();
            if line.too_long {
                self.anomaly(
                    AnomalyKind::OverLongLine,
                    format!("line of {} bytes", line.length),
                    Some(&line.content),
                );
                self.err(&over_long, Values::default()).await?;
                self.emit_command(&line.content, false);
                continue;
            }
            // A command looks at most at every message of the maildrop once: pipelined
            // commands over a large one give other sessions their turns.
            let messages = match &self.state {
                State::Transaction(m) => m.msgs.len() as u64,
                State::Authorization { .. } => 0,
            };
            self.work
                .turn(work::COMMAND + work::MESSAGE * messages)
                .await;
            let credentials = self.stats.credentials;
            let typed = match line.content.iter().position(|&b| b == 0) {
                Some(nul) if p.syntax.nul_ends_line => line.content.get(..nul).unwrap_or(&[]),
                _ => &line.content,
            };
            let res = self.execute(typed).await;
            // Hidden only when a credential event has it.
            let redact = matches!(self.cur.verb.as_str(), "PASS" | "AUTH" | "APOP")
                && (self.stats.credentials > credentials || self.refused_credential(typed));
            self.emit_command(&line.content, redact);
            res?;
        }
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
        let p = Arc::clone(&self.p);
        let state = self.state_name();
        while let Ok(line) = self
            .read_line_timed(p.limits.line_max, p.timeouts.authorization_secs, state)
            .await
        {
            self.note_line(&line);
            self.record_unserved(line).await;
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

    /// Records one line that is not served: nothing is answered, run or put to the policy.
    async fn record_unserved(&mut self, line: Line) {
        self.unanswered();
        self.stats.commands = self.stats.commands.saturating_add(1);
        self.cur = CurCmd::default();
        if line.too_long {
            self.anomaly(
                AnomalyKind::OverLongLine,
                format!("line of {} bytes", line.length),
                Some(&line.content),
            );
            if self.quiet {
                self.unrecorded = self.unrecorded.saturating_add(1);
                return;
            }
            self.emit_command(&line.content, false);
            return;
        }
        let p = Arc::clone(&self.p);
        let mut words = line.content.splitn(2, |&b| b == b' ');
        let verb_s = lossy(words.next().unwrap_or_default());
        let rest = words.next().unwrap_or_default();
        let verb = if p.syntax.verbs_case_insensitive {
            verb_s.to_ascii_uppercase()
        } else {
            verb_s.clone()
        };
        if !verb.is_empty() {
            self.cur.verb = verb.chars().take(32).collect();
            self.record_profile(&verb, verb_s.bytes().any(|b| b.is_ascii_lowercase()));
        }
        let args: Vec<&[u8]> = rest
            .split(|&b| b == b' ')
            .filter(|a| !a.is_empty())
            .collect();
        let credentials = self.stats.credentials;
        // A login whose client speaks first is read as far as the client went.
        match verb.as_str() {
            "USER" => {
                if let Some(name) = args.first() {
                    self.last_user = Some(lossy(name));
                }
            }
            "APOP" => {
                let _ = self.cmd_apop(&args).await;
            }
            "AUTH" => {
                let speaks_first = args.first().is_some_and(|mech| {
                    p.auth
                        .mechanisms
                        .get(&lossy(mech).to_ascii_uppercase())
                        .is_some_and(sasl::client_speaks_first)
                });
                if speaks_first {
                    let _ = self.cmd_auth(&args).await;
                }
            }
            _ => {}
        }
        let redact = matches!(self.cur.verb.as_str(), "PASS" | "AUTH" | "APOP")
            && (self.stats.credentials > credentials || self.refused_credential(&line.content));
        if self.quiet {
            self.unrecorded = self.unrecorded.saturating_add(1);
            return;
        }
        self.emit_command(&line.content, redact);
    }

    /// An unfinished line is never a command; a password in it is still a credential.
    fn partial_line(&mut self, partial: &[u8]) {
        let verb = partial.split(|&b| b == b' ').next().unwrap_or_default();
        let verb = lossy(verb).to_ascii_uppercase();
        let cur = std::mem::take(&mut self.cur);
        self.cur.verb = verb;
        let credentials = self.stats.credentials;
        let is_login = matches!(self.cur.verb.as_str(), "PASS" | "AUTH");
        let found = is_login && self.refused_credential(partial);
        let raw = if found || self.stats.credentials > credentials {
            cut_secret(&self.cur.verb, partial)
        } else {
            partial.to_vec()
        };
        self.cur = cur;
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

    /// Records the credential of a PASS or AUTH that was refused without reading it (no USER,
    /// mechanism not offered, TLS required); `false` when there is none.
    fn refused_credential(&mut self, line: &[u8]) -> bool {
        let mut words = line.splitn(2, |&b| b == b' ').skip(1);
        let rest = words.next().unwrap_or_default();
        let credential = if self.cur.verb == "PASS" && !rest.is_empty() {
            CapturedCredential {
                mechanism: "pop3-user".into(),
                username: self.last_user.clone(),
                domain: None,
                workstation: None,
                secret: sasl::secret_from_bytes(rest.to_vec()),
            }
        } else if self.cur.verb == "AUTH" {
            let mut args = rest.split(|&b| b == b' ').filter(|a| !a.is_empty());
            let (Some(mech), Some(ir)) = (args.next(), args.next()) else {
                return false;
            };
            let Some(c) = sasl::decode_b64(ir)
                .ok()
                .and_then(|r| sasl::carried_credential(&lossy(mech).to_ascii_uppercase(), &r))
            else {
                return false;
            };
            c
        } else {
            return false;
        };
        self.record_credential(credential, None, AuthDecision::Reject);
        true
    }

    fn emit_command(&mut self, line: &[u8], redact: bool) {
        let cur = std::mem::take(&mut self.cur);
        let raw = if redact {
            capped(&cut_secret(&cur.verb, line))
        } else {
            capped(line)
        };
        self.event(MailboxEventKind::Command {
            tag: None,
            verb: cur.verb,
            raw,
            length: line.len() as u64,
            redacted: redact,
            literals: 0,
            status: cur.status,
            code: None,
        });
    }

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
                if self.stream.buffered() > p.limits.line_max {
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
                                self.err(reply, Values::default()).await?;
                                self.stream.discard_buffer();
                            }
                        }
                    }
                    Err(StreamError::Timeout) => break,
                    Err(e) => return Err(self.read_err(e, "greeting", false).await),
                }
            }
        }
        if let Some(t) = &p.greeting.apop_timestamp {
            let ts = t.render(&self.ctx(Values::default()));
            self.apop_timestamp = Some(crate::template::sanitised(&ts));
        }
        self.ok(&p.greeting.reply, Values::default()).await?;
        if !p.greeting.reply.ok {
            self.flush().await?;
            return Err(End(EndReason::PolicyClose));
        }
        self.flush().await
    }

    fn record_profile(&mut self, verb: &str, lowercase: bool) {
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

    async fn execute(&mut self, line: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        if line.is_empty() {
            let r = p
                .errors
                .empty_line
                .as_ref()
                .unwrap_or(&p.errors.unknown_command);
            return self.unknown_reply(r, Values::default()).await;
        }
        let (verb_raw, rest) = match line.iter().position(|&b| b == b' ') {
            Some(i) => (
                line.get(..i).unwrap_or(&[]),
                line.get(i + 1..).unwrap_or(&[]),
            ),
            None => (line, &[][..]),
        };
        let verb_s = lossy(verb_raw);
        let verb = if p.syntax.verbs_case_insensitive {
            verb_s.to_ascii_uppercase()
        } else {
            verb_s.clone()
        };
        self.cur.verb = verb.chars().take(32).collect();
        self.record_profile(&verb, verb_s.bytes().any(|b| b.is_ascii_lowercase()));
        let c = &p.commands;
        let in_auth = c.authorization.contains(&verb);
        let in_trans = c.transaction.contains(&verb);
        let typed = Values {
            arg: Some(&verb_s),
            ..Values::default()
        };
        if !in_auth
            && !in_trans
            && matches!(self.state, State::Transaction(_))
            && let Some(r) = p.errors.refused_commands.get(&verb)
        {
            return self.err(r, typed).await;
        }
        if !in_auth && !in_trans {
            self.echo = p.syntax.echo_bytes_unchanged.then(|| verb_raw.to_vec());
            return self.unknown_reply(&p.errors.unknown_command, typed).await;
        }
        match (&self.state, in_auth, in_trans) {
            (State::Authorization { .. }, false, _) => {
                self.echo = p.syntax.echo_bytes_unchanged.then(|| verb_raw.to_vec());
                return self.unknown_reply(&p.errors.needs_auth, typed).await;
            }
            (State::Transaction(_), _, false) => {
                self.echo = p.syntax.echo_bytes_unchanged.then(|| verb_raw.to_vec());
                return self.err(&p.errors.already_authenticated, typed).await;
            }
            _ => {}
        }
        self.unknown_run = 0;
        let args: Vec<&[u8]> = rest
            .split(|&b| b == b' ')
            .filter(|a| !a.is_empty())
            .collect();
        // What LIST, UIDL, RETR, TOP and DELE read as their argument.
        let spaces = if p.syntax.arguments_skip_spaces {
            rest.iter().take_while(|&&b| b == b' ').count()
        } else {
            0
        };
        let numbers = rest.get(spaces..).unwrap_or_default();
        match verb.as_str() {
            "CAPA" => self.cmd_capa().await,
            "QUIT" => self.cmd_quit().await,
            "NOOP" => self.ok(&p.replies.noop_ok, Values::default()).await,
            "STLS" => self.cmd_stls().await,
            "USER" => self.cmd_user(rest, &args).await,
            "PASS" => self.cmd_pass(rest).await,
            "APOP" => self.cmd_apop(&args).await,
            "AUTH" if p.syntax.auth_splits_once => {
                let mut parts = rest.splitn(2, |&b| b == b' ');
                let mech = parts.next().unwrap_or_default();
                let split: Vec<&[u8]> = std::iter::once(mech)
                    .filter(|m| !m.is_empty())
                    .chain(parts.next().filter(|i| !i.is_empty() && !mech.is_empty()))
                    .collect();
                self.cmd_auth(&split).await
            }
            "AUTH" => self.cmd_auth(&args).await,
            "STAT" => {
                let (count, size) = match &self.state {
                    State::Transaction(m) => m.totals(),
                    State::Authorization { .. } => (0, 0),
                };
                self.ok(
                    &p.maildrop.stat_ok,
                    Values {
                        count: Some(count),
                        size: Some(size),
                        ..Values::default()
                    },
                )
                .await
            }
            "LIST" | "UIDL" => self.cmd_list(verb == "UIDL", numbers, &args).await,
            "RETR" if p.errors.trailing_noise.is_some() => {
                match self.strict_message(numbers, false).await? {
                    Some((i, _)) => self.cmd_retr(i, None).await,
                    None => Ok(()),
                }
            }
            "RETR" => match self.message_arg(args.first()).await? {
                Some(i) => self.cmd_retr(i, None).await,
                None => Ok(()),
            },
            "TOP" if p.errors.trailing_noise.is_some() => {
                let Some((i, after)) = self.strict_message(numbers, true).await? else {
                    return Ok(());
                };
                match self.strict_size(after).await? {
                    Some(k) if k == u64::MAX && p.errors.size_too_large.is_some() => {
                        self.cmd_retr(i, None).await
                    }
                    Some(k) => self.cmd_retr(i, Some(k)).await,
                    None => Ok(()),
                }
            }
            "TOP" => {
                let Some(n) = args.get(1) else {
                    return self.err(&p.errors.syntax_error, Values::default()).await;
                };
                match lossy(n).parse::<u64>() {
                    Ok(k) => match self.message_arg(args.first()).await? {
                        Some(i) => self.cmd_retr(i, Some(k)).await,
                        None => Ok(()),
                    },
                    Err(_) => {
                        let a = lossy(n);
                        self.err(
                            &p.errors.invalid_number,
                            Values {
                                arg: Some(&a),
                                ..Values::default()
                            },
                        )
                        .await
                    }
                }
            }
            "DELE" if p.errors.trailing_noise.is_some() => {
                match self.strict_message(numbers, false).await? {
                    Some((i, _)) => self.cmd_dele(i).await,
                    None => Ok(()),
                }
            }
            "DELE" => match self.message_arg(args.first()).await? {
                Some(i) => self.cmd_dele(i).await,
                None => Ok(()),
            },
            "RSET" => {
                let (count, size) = match &mut self.state {
                    State::Transaction(m) => {
                        m.deleted.iter_mut().for_each(|d| *d = false);
                        m.retrieved.iter_mut().for_each(|r| *r = false);
                        m.totals()
                    }
                    State::Authorization { .. } => (0, 0),
                };
                self.ok(
                    &p.replies.rset_ok,
                    Values {
                        count: Some(count),
                        size: Some(size),
                        ..Values::default()
                    },
                )
                .await
            }
            _ => self.err(&p.errors.unknown_command, typed).await,
        }
    }

    // -----------------------------------------------------------------------------------
    // AUTHORIZATION
    // -----------------------------------------------------------------------------------

    async fn cmd_capa(&mut self) -> R {
        let p = Arc::clone(&self.p);
        self.ok(&p.replies.capa_ok, Values::default()).await?;
        let mut out = Vec::new();
        {
            let ctx = self.ctx(Values::default());
            for l in p.capabilities.for_state(self.tls(), self.authenticated()) {
                let mut at_start = true;
                dot_stuff(l.render(&ctx).as_bytes(), &mut at_start, &mut out);
                out.extend_from_slice(b"\r\n");
            }
        }
        out.extend_from_slice(b".\r\n");
        self.queue(&out).await
    }

    async fn cmd_quit(&mut self) -> R {
        let p = Arc::clone(&self.p);
        let deleted: Vec<u32> = match &self.state {
            State::Transaction(m) => m
                .msgs
                .iter()
                .zip(&m.deleted)
                .filter(|(_, d)| **d)
                .map(|(m, _)| m.uid)
                .collect(),
            State::Authorization { .. } => {
                self.ok(&p.replies.quit_ok, Values::default()).await?;
                self.flush().await?;
                return Err(End(EndReason::Logout));
            }
        };
        if !deleted.is_empty() {
            let handler = Arc::clone(&self.handler);
            let store = handler.mail_store();
            let principal = self.principal.clone().unwrap_or_default();
            let flagged = store
                .set_flags(
                    &principal,
                    MAILDROP,
                    &deleted,
                    FlagOp::Add,
                    &["\\Deleted".to_owned()],
                    true,
                )
                .await;
            let gone = match flagged {
                Ok(_) => store
                    .expunge(&principal, MAILDROP, Some(&deleted))
                    .await
                    .ok(),
                Err(_) => None,
            };
            // Messages which another session removed first are gone all the same.
            let failed = gone
                .as_ref()
                .is_none_or(|g| g.is_empty() && p.maildrop.expunged.is_none());
            let gone = gone.unwrap_or_default();
            if failed {
                self.release_lock().await;
                self.ok(&p.errors.server_failure, Values::default()).await?;
                self.flush().await?;
                return Err(End(EndReason::Logout));
            }
            if !gone.is_empty() {
                self.event(MailboxEventKind::Expunged {
                    folder: MAILDROP.into(),
                    uids: uid_ranges(&gone, 64),
                });
            }
        }
        let retrieved: Vec<u32> = match &self.state {
            State::Transaction(m) => m
                .msgs
                .iter()
                .zip(m.retrieved.iter().zip(&m.deleted))
                .filter(|(_, (r, d))| **r && !**d)
                .map(|(m, _)| m.uid)
                .collect(),
            State::Authorization { .. } => Vec::new(),
        };
        if !retrieved.is_empty() {
            let handler = Arc::clone(&self.handler);
            let principal = self.principal.clone().unwrap_or_default();
            let _ = handler
                .mail_store()
                .set_flags(
                    &principal,
                    MAILDROP,
                    &retrieved,
                    FlagOp::Add,
                    &["\\Seen".to_owned()],
                    true,
                )
                .await;
        }
        self.release_lock().await;
        let (count, size) = match &self.state {
            State::Transaction(m) => m.totals(),
            State::Authorization { .. } => (0, 0),
        };
        let bye = p
            .replies
            .quit_deleted_ok
            .as_ref()
            .filter(|_| !deleted.is_empty())
            .unwrap_or(&p.replies.quit_update_ok);
        self.ok(
            bye,
            Values {
                count: Some(count),
                size: Some(size),
                ..Values::default()
            },
        )
        .await?;
        self.flush().await?;
        Err(End(EndReason::Logout))
    }

    async fn cmd_stls(&mut self) -> R {
        let p = Arc::clone(&self.p);
        if self.tls() {
            return self.err(&p.stls.already_active, Values::default()).await;
        }
        let handler = Arc::clone(&self.handler);
        let Some(upgrader) = handler.tls_upgrader().filter(|_| self.capa_has("STLS")) else {
            self.event(MailboxEventKind::StartTls(StartTlsOutcome::Refused));
            return self.err(&p.stls.unavailable, Values::default()).await;
        };
        let pending = self.stream.buffered();
        let mut discarded = 0u64;
        let mut carried = 0u64;
        let mut alert: Option<Vec<u8>> = None;
        if pending > 0 {
            let ex = self.stream.excerpt();
            self.anomaly(
                AnomalyKind::StartTlsInjection,
                format!("{pending} bytes pipelined after STLS"),
                Some(&ex),
            );
            match &p.stls.pipelined_input {
                StartTlsPipelined::FailHandshake { bytes_hex } => {
                    discarded = self.stream.discard_buffer() as u64;
                    alert = Some(hex::decode(bytes_hex).unwrap_or_default());
                }
                StartTlsPipelined::Discard => discarded = self.stream.discard_buffer() as u64,
                StartTlsPipelined::Process => carried = pending as u64,
                StartTlsPipelined::Reject { reply } => {
                    self.event(MailboxEventKind::StartTls(StartTlsOutcome::Refused));
                    return self.err(reply, Values::default()).await;
                }
            }
        }
        self.ok(&p.stls.ok, Values::default()).await?;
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
        match tokio::time::timeout(timeout, upgrader.upgrade(io, &self.conn)).await {
            Ok(Ok((io, tls))) => {
                self.stream.set_io(io);
                self.conn.tls = Some(tls.clone());
                // RFC 2595: the client must discard an earlier USER.
                self.state = State::Authorization { user: None };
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

    async fn cmd_user(&mut self, rest: &[u8], args: &[&[u8]]) -> R {
        let p = Arc::clone(&self.p);
        let name = if p.auth.user_takes_rest {
            Some(rest)
        } else {
            args.first().copied()
        };
        let Some(name) = name else {
            return self.err(&p.errors.syntax_error, Values::default()).await;
        };
        let user = lossy(name);
        self.last_user = Some(user.clone());
        if !self.capa_has("USER") {
            return self
                .err(
                    &p.auth.plaintext_disabled,
                    Values {
                        user: Some(&user),
                        ..Values::default()
                    },
                )
                .await;
        }
        self.state = State::Authorization {
            user: Some(user.clone()),
        };
        self.ok(
            &p.auth.user_ok,
            Values {
                user: Some(&user),
                ..Values::default()
            },
        )
        .await
    }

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
                let b = r.render(&self.ctx(Values::default()));
                self.queue(&b).await?;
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
    async fn answer_refused(&mut self, v: Values<'_>, sasl: bool) -> R {
        let p = Arc::clone(&self.p);
        self.state = State::Authorization { user: None };
        let r = self.failure_reply(p.auth.rejected_early.as_ref().unwrap_or(if sasl {
            &p.auth.auth_failed
        } else {
            &p.auth.failed
        }));
        self.reply(&r, v, false).await?;
        self.auth_failed().await
    }

    /// A failure reply with the persona's jitter added to its delay.
    fn failure_reply(&self, r: &Pop3Reply) -> Pop3Reply {
        let mut r = r.clone();
        r.delay_ms = r.delay_ms.saturating_add(crate::imap::jitter(
            &*self.env,
            self.p.auth.failure_jitter_ms,
        ));
        r
    }

    /// Applies a decision: opens the maildrop or sends the failure.
    async fn finish_auth(&mut self, decision: AuthDecision, user: &str, sasl: bool) -> R {
        // Nothing is opened or locked for a client that cannot be told.
        if self.stream.silent() {
            return Ok(());
        }
        let p = Arc::clone(&self.p);
        let v = Values {
            user: Some(user),
            ..Values::default()
        };
        match decision {
            AuthDecision::Accept { principal } => {
                let handler = Arc::clone(&self.handler);
                let store = handler.mail_store();
                if let Some(locked) = &p.maildrop.locked {
                    if !store.lock_maildrop(&principal, self.lock_holder).await {
                        self.anomaly(
                            AnomalyKind::MaildropLocked,
                            format!("maildrop of {principal:?} is held by another session"),
                            None,
                        );
                        self.state = State::Authorization { user: None };
                        return self.err(locked, v).await;
                    }
                    self.lock = Some(MaildropLock {
                        handler: Arc::clone(&self.handler),
                        principal: principal.clone(),
                        holder: self.lock_holder,
                        released: false,
                    });
                }
                let snap = match store.open(&principal, MAILDROP, true).await {
                    Ok(s) => s,
                    Err(_) => {
                        self.release_lock().await;
                        return self.err(&p.errors.server_failure, v).await;
                    }
                };
                let mut msgs = snap.messages;
                msgs.sort_by_key(|m| m.uid);
                let deleted = vec![false; msgs.len()];
                let retrieved = vec![false; msgs.len()];
                let drop = Maildrop {
                    msgs,
                    deleted,
                    retrieved,
                    uid_validity: snap.status.uid_validity,
                };
                let (count, size) = drop.totals();
                self.principal = Some(principal);
                self.state = State::Transaction(drop);
                self.errs = 0;
                self.unknown_run = 0;
                self.ok(
                    &p.auth.ok,
                    Values {
                        user: Some(user),
                        count: Some(count),
                        size: Some(size),
                        ..Values::default()
                    },
                )
                .await
            }
            AuthDecision::Reject => {
                self.state = State::Authorization { user: None };
                let r = self.failure_reply(if sasl {
                    &p.auth.auth_failed
                } else {
                    &p.auth.failed
                });
                self.reply(&r, v, false).await?;
                self.auth_failed().await
            }
        }
    }

    async fn cmd_pass(&mut self, rest: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        let user = match &self.state {
            State::Authorization { user } => user.clone(),
            State::Transaction(_) => None,
        };
        if !self.capa_has("USER") {
            return self
                .err(&p.auth.plaintext_disabled, Values::default())
                .await;
        }
        let Some(user) = user else {
            return self.err(&p.auth.pass_without_user, Values::default()).await;
        };
        let credential = CapturedCredential {
            mechanism: "pop3-user".into(),
            username: Some(user.clone()),
            domain: None,
            workstation: None,
            secret: sasl::secret_from_bytes(rest.to_vec()),
        };
        self.penalty_wait().await?;
        let early = self.refused_early(&user, None);
        let decision = if early {
            AuthDecision::Reject
        } else {
            self.decide(&credential).await
        };
        self.penalty_record(&credential, &decision);
        self.record_credential(credential, None, decision.clone());
        if early {
            let v = Values {
                user: Some(&user),
                ..Values::default()
            };
            return self.answer_refused(v, false).await;
        }
        self.finish_auth(decision, &user, false).await
    }

    async fn cmd_apop(&mut self, args: &[&[u8]]) -> R {
        let p = Arc::clone(&self.p);
        let Some(ts) = self.apop_timestamp.clone() else {
            return self.err(&p.auth.apop_unsupported, Values::default()).await;
        };
        let (Some(name), Some(digest)) = (args.first(), args.get(1)) else {
            return self.err(&p.errors.syntax_error, Values::default()).await;
        };
        let user = lossy(name);
        let digest = lossy(digest).to_ascii_lowercase();
        let credential = CapturedCredential {
            mechanism: "apop".into(),
            username: Some(user.clone()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: "apop".into(),
                challenge: ts.clone().into_bytes(),
                response: digest.clone().into_bytes(),
                // hashcat mode 20, md5($salt.$pass).
                crackable: Some(format!("{digest}:{ts}")),
            },
        };
        self.penalty_wait().await?;
        let mut decision = self.decide(&credential).await;
        if matches!(decision, AuthDecision::Accept { .. }) {
            let verified = self
                .handler
                .auth_policy()
                .known_password(SERVICE, &user, None)
                .is_some_and(|pw| sasl::apop_digest(ts.as_bytes(), pw.as_bytes()) == digest);
            if !verified {
                decision = AuthDecision::Reject;
            }
        }
        self.penalty_record(&credential, &decision);
        self.record_credential(credential, None, decision.clone());
        self.finish_auth(decision, &user, false).await
    }

    async fn cmd_auth(&mut self, args: &[&[u8]]) -> R {
        let p = Arc::clone(&self.p);
        let advertised = self.sasl_advertised();
        let Some(mech) = args.first().map(|m| lossy(m).to_ascii_uppercase()) else {
            let Some(r) = &p.auth.list_mechanisms else {
                return self.err(&p.errors.syntax_error, Values::default()).await;
            };
            self.ok(r, Values::default()).await?;
            let mut out = Vec::new();
            // A `SASL` line, even an empty one, says what is offered.
            let names: Vec<String> = if !self.capa_has("SASL") {
                p.auth.mechanisms.keys().cloned().collect()
            } else {
                advertised
                    .iter()
                    .filter(|a| p.auth.mechanisms.contains_key(*a))
                    .cloned()
                    .collect()
            };
            for n in names {
                out.extend_from_slice(n.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b".\r\n");
            return self.queue(&out).await;
        };
        let mv = Values {
            mechanism: Some(&mech),
            ..Values::default()
        };
        if !advertised.contains(&mech)
            && !self.capa_has("USER")
            && p.auth.plaintext_disabled_mechanisms.contains(&mech)
        {
            return self.err(&p.auth.plaintext_disabled, mv).await;
        }
        let Some(kind) = p
            .auth
            .mechanisms
            .get(&mech)
            .filter(|_| advertised.contains(&mech) || p.auth.accept_unadvertised)
        else {
            return self.err(&p.auth.unsupported, mv).await;
        };
        let initial = match args.get(1) {
            None => None,
            Some(ir) => {
                self.profile.sasl_ir = true;
                match sasl::decode_b64(ir) {
                    Ok(d) => Some(d),
                    Err(()) => {
                        self.anomaly(
                            AnomalyKind::MalformedSasl,
                            "initial response is not base64",
                            Some(ir),
                        );
                        let r = p.auth.bad_base64_initial.as_ref();
                        return self.err(r.unwrap_or(&p.auth.bad_base64), mv).await;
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
        match sasl::run(self, handler, &conn, params).await {
            SaslOutcome::Done {
                credential,
                authzid,
                decision,
            } => {
                let user = credential.username.clone().unwrap_or_default();
                let early = self.refused_early(&user, authzid.as_deref());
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
                        user: Some(&user),
                        mechanism: Some(&mech),
                        ..Values::default()
                    };
                    return self.answer_refused(v, true).await;
                }
                self.finish_auth(decision, &user, true).await
            }
            SaslOutcome::Cancelled { username } => {
                self.event(MailboxEventKind::AuthAborted {
                    mechanism: mech.clone(),
                    username,
                });
                self.err(&p.auth.cancelled, mv).await
            }
            SaslOutcome::BadBase64 => self.err(&p.auth.bad_base64, mv).await,
            SaslOutcome::Failed => {
                if p.auth.rejected_early.is_some() {
                    self.penalty_record_refused();
                }
                self.answer_refused(mv, true).await
            }
            SaslOutcome::Unsupported => self.err(&p.auth.unsupported, mv).await,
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
    // TRANSACTION
    // -----------------------------------------------------------------------------------

    /// Resolves a message-number argument to an index; sends the error otherwise.
    async fn message_arg(&mut self, arg: Option<&&[u8]>) -> R<Option<usize>> {
        let p = Arc::clone(&self.p);
        let Some(a) = arg else {
            self.err(&p.errors.syntax_error, Values::default()).await?;
            return Ok(None);
        };
        let text = lossy(a);
        let Ok(n) = text.parse::<u64>() else {
            self.err(
                &p.errors.invalid_number,
                Values {
                    arg: Some(&text),
                    ..Values::default()
                },
            )
            .await?;
            return Ok(None);
        };
        self.existing_message(n, &text).await
    }

    /// Reads a message number the way `errors.trailing_noise` describes: the digits, then
    /// a space (when `then_space`) or the end. Returns the message and what follows the
    /// spaces behind the number.
    async fn strict_message<'a>(
        &mut self,
        rest: &'a [u8],
        then_space: bool,
    ) -> R<Option<(usize, &'a [u8])>> {
        let p = Arc::clone(&self.p);
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let text = lossy(rest);
        let number = rest
            .get(..digits)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| d.parse::<u64>().ok());
        let after = rest.get(digits..).unwrap_or(&[]);
        if let Some(r) = &p.errors.number_too_large
            && digits > 0
            && number.is_none_or(|n| n > u64::from(u32::MAX))
        {
            let shown = match number {
                Some(_) => lossy(after),
                None => text.clone(),
            };
            let v = Values {
                arg: Some(&shown),
                ..Values::default()
            };
            self.err(r, v).await?;
            return Ok(None);
        }
        let Some(n) = number else {
            let v = Values {
                arg: Some(&text),
                ..Values::default()
            };
            self.err(&p.errors.invalid_number, v).await?;
            return Ok(None);
        };
        let expected = if then_space {
            after.first() == Some(&b' ')
        } else {
            after.is_empty()
        };
        if !expected {
            let shown = lossy(after);
            let r = p
                .errors
                .trailing_noise
                .as_ref()
                .unwrap_or(&p.errors.invalid_number);
            let v = Values {
                arg: Some(&shown),
                arg_keeps_cr: p.errors.noise_keeps_cr,
                ..Values::default()
            };
            self.err(r, v).await?;
            return Ok(None);
        }
        let skip = after.iter().take_while(|&&b| b == b' ').count();
        let Some(i) = self.existing_message(n, &text).await? else {
            return Ok(None);
        };
        Ok(Some((i, after.get(skip..).unwrap_or(&[]))))
    }

    /// The line count of TOP, read like [`Self::strict_message`].
    async fn strict_size(&mut self, rest: &[u8]) -> R<Option<u64>> {
        let p = Arc::clone(&self.p);
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let number = rest
            .get(..digits)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| d.parse::<u64>().ok());
        let (reply, shown) = match number {
            None if digits > 0 && p.errors.size_too_large.is_some() => {
                (&p.errors.size_too_large, lossy(rest))
            }
            None => (&p.errors.invalid_size, lossy(rest)),
            Some(n) if digits == rest.len() => return Ok(Some(n)),
            Some(_) => {
                let r = if p.errors.size_noise.is_some() {
                    &p.errors.size_noise
                } else {
                    &p.errors.trailing_noise
                };
                (r, lossy(rest.get(digits..).unwrap_or(&[])))
            }
        };
        let v = Values {
            arg: Some(&shown),
            arg_keeps_cr: p.errors.noise_keeps_cr,
            ..Values::default()
        };
        self.err(reply.as_ref().unwrap_or(&p.errors.invalid_number), v)
            .await?;
        Ok(None)
    }

    /// The index of message `n`, or the error reply.
    async fn existing_message(&mut self, n: u64, text: &str) -> R<Option<usize>> {
        let p = Arc::clone(&self.p);
        let (exists, deleted) = match &self.state {
            State::Transaction(m) => {
                let idx = usize::try_from(n).ok().and_then(|n| n.checked_sub(1));
                match idx.and_then(|i| m.deleted.get(i).map(|d| (i, *d))) {
                    Some((i, d)) => (Some(i), d),
                    None => (None, false),
                }
            }
            State::Authorization { .. } => (None, false),
        };
        let v = Values {
            msg: Some(n),
            arg: Some(text),
            ..Values::default()
        };
        match exists {
            None => {
                self.err(&p.errors.no_such_message, v).await?;
                Ok(None)
            }
            Some(_) if deleted => {
                self.err(&p.errors.message_deleted, v).await?;
                Ok(None)
            }
            Some(i) => Ok(Some(i)),
        }
    }

    fn uidl_of(&self, m: &MessageMeta, uid_validity: u32) -> String {
        let s = self.p.maildrop.uidl_format.render(&self.ctx(Values {
            uid: Some(m.uid),
            uid_validity: Some(uid_validity),
            guid: Some(&m.guid),
            ..Values::default()
        }));
        // RFC 1939: 1 to 70 characters in 0x21..0x7E.
        s.chars()
            .filter(|c| ('\u{21}'..='\u{7e}').contains(c))
            .take(70)
            .collect()
    }

    async fn cmd_list(&mut self, uidl: bool, rest: &[u8], args: &[&[u8]]) -> R {
        let p = Arc::clone(&self.p);
        let whole = if p.errors.trailing_noise.is_some() {
            rest.is_empty()
        } else {
            args.is_empty()
        };
        if whole {
            let (count, size, lines) = match &self.state {
                State::Transaction(m) => {
                    let (c, s) = m.totals();
                    let mut out = Vec::new();
                    for (n, meta) in m.live() {
                        let v = if uidl {
                            self.uidl_of(meta, m.uid_validity)
                        } else {
                            meta.size.to_string()
                        };
                        out.extend_from_slice(format!("{n} {v}\r\n").as_bytes());
                    }
                    out.extend_from_slice(b".\r\n");
                    (c, s, out)
                }
                State::Authorization { .. } => (0, 0, b".\r\n".to_vec()),
            };
            let r = if uidl {
                &p.maildrop.uidl_all_ok
            } else {
                &p.maildrop.list_all_ok
            };
            self.ok(
                r,
                Values {
                    count: Some(count),
                    size: Some(size),
                    ..Values::default()
                },
            )
            .await?;
            return self.queue(&lines).await;
        }
        let found = if p.errors.trailing_noise.is_some() {
            self.strict_message(rest, false).await?.map(|(i, _)| i)
        } else {
            self.message_arg(args.first()).await?
        };
        let Some(i) = found else {
            return Ok(());
        };
        let (size, uid_s) = match &self.state {
            State::Transaction(m) => match m.msgs.get(i) {
                Some(meta) => (meta.size, self.uidl_of(meta, m.uid_validity)),
                None => return self.err(&p.errors.server_failure, Values::default()).await,
            },
            State::Authorization { .. } => return Ok(()),
        };
        let v = Values {
            msg: Some(i as u64 + 1),
            octets: Some(size),
            uidl: Some(&uid_s),
            ..Values::default()
        };
        let r = if uidl {
            &p.maildrop.uidl_one_ok
        } else {
            &p.maildrop.list_one_ok
        };
        self.ok(r, v).await
    }

    async fn cmd_dele(&mut self, i: usize) -> R {
        let p = Arc::clone(&self.p);
        if let State::Transaction(m) = &mut self.state
            && let Some(d) = m.deleted.get_mut(i)
        {
            *d = true;
        }
        self.ok(
            &p.maildrop.dele_ok,
            Values {
                msg: Some(i as u64 + 1),
                ..Values::default()
            },
        )
        .await
    }

    async fn cmd_retr(&mut self, i: usize, top: Option<u64>) -> R {
        let p = Arc::clone(&self.p);
        let meta = match &self.state {
            State::Transaction(m) => m.msgs.get(i).cloned(),
            State::Authorization { .. } => None,
        };
        let Some(meta) = meta else {
            return self.err(&p.errors.server_failure, Values::default()).await;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal.clone().unwrap_or_default();
        let raw = match store
            .read(&principal, MAILDROP, meta.uid, 0..meta.size)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                let v = Values {
                    msg: Some(i as u64 + 1),
                    ..Values::default()
                };
                let gone = matches!(e, StoreError::NoSuchMessage);
                let r = p.maildrop.expunged.as_ref().filter(|_| gone);
                return self.err(r.unwrap_or(&p.errors.server_failure), v).await;
            }
        };
        let v = Values {
            msg: Some(i as u64 + 1),
            octets: Some(meta.size),
            ..Values::default()
        };
        let r = if top.is_some() {
            &p.maildrop.top_ok
        } else {
            &p.maildrop.retr_ok
        };
        self.ok(r, v).await?;
        if top.is_some() {
            // The end of the header is looked for in all of the message, however little
            // of it is then sent.
            self.work.turn(raw.len() as u64).await;
        }
        let data: &[u8] = match top {
            Some(k) => top_bytes(&raw, k),
            None => &raw,
        };
        let mut at_start = true;
        let mut out = Vec::with_capacity(RETR_CHUNK + RETR_CHUNK / 8);
        for chunk in data.chunks(RETR_CHUNK) {
            self.work.turn(chunk.len() as u64).await;
            out.clear();
            dot_stuff(chunk, &mut at_start, &mut out);
            self.queue(&out).await?;
        }
        if !data.is_empty() && !data.ends_with(b"\n") {
            self.queue(b"\r\n").await?;
        }
        self.queue(b".\r\n").await?;
        let marks = p.maildrop.retr_marks_seen && !meta.has_flag("\\Seen");
        if marks && p.maildrop.seen_at_quit {
            // RETR only, and only once the session ends well.
            if top.is_none()
                && let State::Transaction(m) = &mut self.state
                && let Some(r) = m.retrieved.get_mut(i)
            {
                *r = true;
            }
        } else if marks {
            let _ = store
                .set_flags(
                    &principal,
                    MAILDROP,
                    &[meta.uid],
                    FlagOp::Add,
                    &["\\Seen".to_owned()],
                    true,
                )
                .await;
        }
        let sent = data.len() as u64;
        self.stats.messages_read = self.stats.messages_read.saturating_add(1);
        self.stats.content_bytes = self.stats.content_bytes.saturating_add(sent);
        self.event(MailboxEventKind::MessagesRead {
            folder: MAILDROP.into(),
            uids: uid_ranges(&[meta.uid], 1),
            messages: 1,
            items: vec![match top {
                Some(k) => format!("TOP {k}"),
                None => "RETR".into(),
            }],
            content_bytes: sent,
            full_messages: u32::from(top.is_none()),
        });
        Ok(())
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
            let mut line = Vec::with_capacity(text.len() + 4);
            line.extend_from_slice(b"+ ");
            line.extend_from_slice(text.as_bytes());
            line.extend_from_slice(b"\r\n");
            if let Err(End(r)) = self.queue(&line).await {
                self.pending_end = Some(r);
                return Step::Stop;
            }
            match self
                .read_line_timed(p.limits.auth_line_max, p.timeouts.auth_secs, "auth")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuffing() {
        let mut out = Vec::new();
        let mut s = true;
        dot_stuff(b".a\r\nb\r\n..c\r\n", &mut s, &mut out);
        assert_eq!(out, b"..a\r\nb\r\n...c\r\n");
        let mut out = Vec::new();
        let mut s = true;
        dot_stuff(b"x\r", &mut s, &mut out);
        dot_stuff(b"\n.y", &mut s, &mut out);
        assert_eq!(out, b"x\r\n..y");
    }

    #[test]
    fn top_lines() {
        let m = b"A: 1\r\nB: 2\r\n\r\nl1\r\nl2\r\nl3\r\n";
        assert_eq!(top_bytes(m, 0), b"A: 1\r\nB: 2\r\n\r\n");
        assert_eq!(top_bytes(m, 2), b"A: 1\r\nB: 2\r\n\r\nl1\r\nl2\r\n");
        assert_eq!(top_bytes(m, 99), m);
        assert_eq!(top_bytes(b"no header end", 1), b"no header end");
    }
}
