//! The connection engine: opening negotiation, login script, session with the backend.
//!
//! Two layers, as in a `telnetd` + `login` pair: negotiation, subnegotiation and `AYT` are
//! handled the moment they arrive; data and editing commands are queued (bounded) for the
//! consumer of the current stage, which may be waiting (opening pauses, failure delays,
//! backend backlog).
//!
//! A client that takes nothing more (a failed write, a closed or reset connection) does not
//! end the engine at once: what it had already sent is still read, within
//! `limits.close_grace_ms` and `close_grace_bytes`, and recorded. Nothing is written to it,
//! nothing more is given to the backend, and no timer of the dialogue runs. The same
//! recording takes the input behind a dialogue the server ended itself.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{AuthDecision, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo, Env};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::backend::{BackendContext, BackendExit, BackendInput, BackendIo};
use crate::codec::{Decoder, Token, escape_into, subneg_bytes};
use crate::editor::{Completed, EditorConfig, LineEditor, Stop};
use crate::events::{
    AnomalyKind, BackendExitReason, ClientFingerprint, Direction, EndReason, FP_MAX_ENV,
    FP_MAX_NEGOTIATIONS, FP_MAX_TTYPES, InbandCommand, LineFate, Negotiated, Stage, TelnetEvent,
    TelnetEventKind, TelnetSummary, WindowSize,
};
use crate::handler::TelnetHandler;
use crate::option::{self as o, Answer, OptionTable, QState, Side, TelnetOption, Verb};
use crate::persona::{
    BareCr, BareLf, DisabledSubneg, Echo, EmptyUsername, EofEmpty, EofText, Field, InputMode,
    InterruptAction, OutItem, OutputRules, OverBudget, OverLong, SignalAction, SlcAnswer,
    TelnetPersona, When,
};
use crate::subneg::{self, EnvCommand, EnvKind, SubnegInfo};
use crate::template::{RenderContext, Template};

const MAX_ANOMALY_RAW: usize = 64;
/// `START_TLS` `FOLLOWS`.
const TLS_FOLLOWS: u8 = 1;
/// `CHARSET` sub-commands (RFC 2066).
const CHARSET_REQUEST: u8 = 1;
const CHARSET_ACCEPTED: u8 = 2;
const CHARSET_REJECTED: u8 = 3;
/// `LINEMODE` sub-commands and flags (RFC 1184).
/// `AUTHENTICATION` commands (RFC 2941 §1).
const AUTH_IS: u8 = 0;
const AUTH_REPLY: u8 = 2;
const AUTH_NAME: u8 = 3;
/// Authentication tokens kept per connection.
const AUTH_CAPTURES_MAX: u32 = 8;
const LM_MODE: u8 = 1;
const LM_SLC: u8 = 3;
const LM_MODE_ACK: u8 = 4;
const SLC_ACK: u8 = 0x80;
const SLC_LEVEL: u8 = 0x03;

/// A stream whose first bytes were already read (TLS bytes that came with `FOLLOWS`).
struct Prefixed {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedIo,
}

impl tokio::io::AsyncRead for Prefixed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some(rest) = this.prefix.get(this.pos..)
            && !rest.is_empty()
        {
            let n = rest.len().min(buf.remaining());
            if let Some(chunk) = rest.get(..n) {
                buf.put_slice(chunk);
            }
            this.pos = this.pos.saturating_add(n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Prefixed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Input waiting for the consumer of the current stage.
enum Held {
    /// Data with its read number and arrival time (ms).
    Data(Vec<u8>, u64, u64),
    /// `IP`, `BRK`, `EC`, `EL` or `EOF`.
    Command(u8),
    /// A terminal notification for the backend (session stage only), kept in order with data.
    Notify(BackendInput),
}

impl Held {
    fn len(&self) -> usize {
        match self {
            Self::Data(d, ..) => d.len(),
            Self::Command(_) | Self::Notify(_) => 1,
        }
    }
}

/// A client that takes nothing more. See the module documentation.
struct Gone {
    /// How the connection ends.
    end: EndReason,
    /// Reading stops here, and no policy answer is waited for past it.
    until: Instant,
    /// Bytes that may still be read.
    left: u64,
}

/// Input queued for the backend, and the lines it completes: they are reported when the
/// backend is given it, or as unserved when it never is.
struct Pending {
    input: BackendInput,
    lines: Vec<Completed>,
}

#[derive(Default)]
struct Counters {
    credentials: u32,
    failed: u32,
    lines: u32,
    line_events: u32,
    commands: u32,
    anomalies: u32,
    anomaly_events: u32,
    bytes_in: u64,
    bytes_out: u64,
    backend_out: u64,
    backend_in: u64,
}

/// Bare CR / LF conversion of backend output, across chunk boundaries.
#[derive(Default)]
struct OutConv {
    last_cr: bool,
    held_cr: bool,
}

impl OutConv {
    /// Converts `data`; `binary`: the server's `BINARY` is on and the persona sends binary
    /// output unconverted.
    fn push(&mut self, data: &[u8], rules: &OutputRules, binary: bool, out: &mut Vec<u8>) {
        if binary {
            self.finish(out);
            escape_into(data, out);
            self.last_cr = data.last() == Some(&b'\r');
            return;
        }
        for &b in data {
            if self.held_cr {
                self.held_cr = false;
                if b == b'\n' {
                    out.extend_from_slice(b"\r\n");
                    self.last_cr = false;
                    continue;
                }
                out.extend_from_slice(b"\r\0");
            }
            match b {
                b'\r' if rules.bare_cr == BareCr::CrNul => {
                    self.held_cr = true;
                    continue;
                }
                b'\n' if rules.bare_lf == BareLf::Crlf && !self.last_cr => {
                    out.extend_from_slice(b"\r\n");
                }
                o::IAC => out.extend_from_slice(&[o::IAC, o::IAC]),
                _ => out.push(b),
            }
            self.last_cr = b == b'\r';
        }
        if !rules.hold_cr_across_chunks {
            self.finish(out);
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.held_cr) {
            out.extend_from_slice(b"\r\0");
        }
    }
}

pub(crate) struct Engine<'a> {
    p: &'a TelnetPersona,
    h: &'a dyn TelnetHandler,
    env: &'a dyn Env,
    conn: &'a ConnInfo,
    rd: ReadHalf<BoxedIo>,
    wr: WriteHalf<BoxedIo>,
    rbuf: Vec<u8>,
    out: Vec<u8>,
    start_mono: Duration,
    start: Instant,
    session_deadline: Instant,
    last_input: Instant,
    stage: Stage,
    seq: u64,
    table: OptionTable,
    decoder: Decoder,
    held: VecDeque<Held>,
    held_bytes: usize,
    held_overflow_reported: bool,
    neg_per_option: Vec<u16>,
    loop_reported: Vec<bool>,
    neg_total: u32,
    total_loop_reported: bool,
    negotiated_any: bool,
    binary_reported: bool,
    ttype_sent: u8,
    last_ttype: Option<String>,
    window: Option<(u16, u16)>,
    environ_user: Option<Vec<u8>>,
    fp: ClientFingerprint,
    editor: LineEditor,
    read_seq: u64,
    c: Counters,
    username: Option<Vec<u8>>,
    principal: Option<String>,
    attempts: u32,
    step: usize,
    /// A `USER` arrived through the environment since the last check.
    environ_late: bool,
    /// The client's `START_TLS FOLLOWS` was decoded: the handshake is due.
    tls_requested: bool,
    /// Bytes read after `FOLLOWS` (the start of the TLS handshake).
    tls_prefix: Vec<u8>,
    /// The server sent its own `START_TLS FOLLOWS`.
    tls_server_follows: bool,
    /// The handshake happened.
    tls_done: bool,
    /// Answers sent per `subneg_replies` rule.
    reply_counts: Vec<u32>,
    charset_answers: u32,
    /// The server's own `CHARSET REQUEST` has no answer yet.
    charset_requested: bool,
    linemode_answers: u32,
    /// The user of `AUTHENTICATION NAME`, the tokens captured and the replies sent.
    auth_name: Option<Vec<u8>>,
    auth_captures: u32,
    auth_answers: u32,
    /// The `LINEMODE` mode in use, without `MODE_ACK`.
    linemode_mode: Option<u8>,
    /// Set once the client takes nothing more.
    gone: Option<Gone>,
    /// The read side has ended.
    eof: bool,
    /// Our side was closed because the client closed its own.
    hung_up: bool,
    /// The `Unanswered` event was emitted.
    unanswered: bool,
    /// Passwords reported behind the end of the dialogue.
    unserved_credentials: u32,
    /// Input queued for the backend.
    pending: VecDeque<Pending>,
    /// Options that have sent a subnegotiation.
    sb_seen: [bool; 256],
    /// The first terminal type received, whether the last `SEND` of the cycle is out and
    /// whether the cycle has ended.
    ttype_first: Option<String>,
    ttype_final: bool,
    ttype_done: bool,
    /// A `LINEMODE SLC` answer waiting for its `deferred_slc` item.
    deferred_slc: Option<Vec<u8>>,
    /// The client asked for the end (`close_on_local_enabled`).
    close_requested: bool,
    /// Empty user names entered so far.
    empty_usernames: u32,
    /// When the first prompt was written.
    prompted_at: Option<Instant>,
    /// The read whose signal already had its flush mark.
    /// Where in `out` the echo of the pending line began, and the read it belongs to.
    echo_mark: Option<(u64, usize)>,
    marked_read: Option<u64>,
}

enum LoginNext {
    Continue,
    Done(String),
}

fn io_end(e: &std::io::Error) -> EndReason {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::BrokenPipe | K::ConnectionReset | K::ConnectionAborted | K::UnexpectedEof => {
            EndReason::ClientClosed
        }
        _ => EndReason::IoError {
            message: e.to_string(),
        },
    }
}

/// The first word of a line: leading blanks and control bytes skipped, ended by the next one.
fn first_word(line: &[u8]) -> Vec<u8> {
    line.iter()
        .skip_while(|b| **b <= b' ')
        .take_while(|b| **b > b' ')
        .copied()
        .collect()
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn bounded(b: &[u8]) -> Vec<u8> {
    b.get(..b.len().min(MAX_ANOMALY_RAW))
        .unwrap_or(&[])
        .to_vec()
}

impl<'a> Engine<'a> {
    pub(crate) fn new(
        io: BoxedIo,
        conn: &'a ConnInfo,
        p: &'a TelnetPersona,
        h: &'a dyn TelnetHandler,
        env: &'a dyn Env,
    ) -> Self {
        let (rd, wr) = tokio::io::split(io);
        let now = Instant::now();
        Self {
            p,
            h,
            env,
            conn,
            rd,
            wr,
            rbuf: vec![0u8; p.limits.read_buffer.clamp(512, 65_536)],
            out: Vec::new(),
            start_mono: env.monotonic(),
            start: now,
            session_deadline: now + Duration::from_secs(p.limits.session_secs),
            last_input: now,
            stage: Stage::Opening,
            seq: 0,
            table: OptionTable::default(),
            decoder: Decoder::new(p.limits.subneg_max)
                .with_iac_mode(p.negotiation.subneg_iac)
                .with_framing(p.negotiation.framing.clone()),
            held: VecDeque::new(),
            held_bytes: 0,
            held_overflow_reported: false,
            neg_per_option: vec![0; 256],
            loop_reported: vec![false; 256],
            neg_total: 0,
            total_loop_reported: false,
            negotiated_any: false,
            binary_reported: false,
            ttype_sent: 0,
            last_ttype: None,
            window: None,
            environ_user: None,
            fp: ClientFingerprint::default(),
            editor: LineEditor::default(),
            read_seq: 0,
            c: Counters::default(),
            username: None,
            principal: None,
            attempts: 0,
            step: 0,
            environ_late: false,
            tls_requested: false,
            tls_prefix: Vec::new(),
            tls_server_follows: false,
            tls_done: false,
            reply_counts: vec![0; p.negotiation.subneg_replies.len()],
            charset_answers: 0,
            charset_requested: false,
            linemode_answers: 0,
            auth_name: None,
            auth_captures: 0,
            auth_answers: 0,
            linemode_mode: None,
            gone: None,
            eof: false,
            hung_up: false,
            unanswered: false,
            unserved_credentials: 0,
            pending: VecDeque::new(),
            sb_seen: [false; 256],
            ttype_first: None,
            ttype_final: false,
            ttype_done: false,
            deferred_slc: None,
            close_requested: false,
            empty_usernames: 0,
            prompted_at: None,
            echo_mark: None,
            marked_read: None,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.start_mono);
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    fn emit(&mut self, kind: TelnetEventKind) {
        // Before the first line or password of a client that is gone, say so.
        if matches!(
            kind,
            TelnetEventKind::Line { .. } | TelnetEventKind::Credential { .. }
        ) && let Some(reason) = self.gone.as_ref().map(|g| g.end.clone())
        {
            self.mark_unanswered(reason);
        }
        self.emit_raw(kind);
    }

    /// From here on, nothing the client had sent is served.
    fn mark_unanswered(&mut self, reason: EndReason) {
        if !std::mem::replace(&mut self.unanswered, true) {
            self.emit_raw(TelnetEventKind::Unanswered { reason });
        }
    }

    fn emit_raw(&mut self, kind: TelnetEventKind) {
        let ev = TelnetEvent {
            seq: self.seq,
            elapsed_ms: self.elapsed_ms(),
            kind,
        };
        self.seq = self.seq.saturating_add(1);
        self.h.on_event(self.conn, &ev);
    }

    fn anomaly(&mut self, kind: AnomalyKind, detail: String, raw: &[u8]) {
        self.c.anomalies = self.c.anomalies.saturating_add(1);
        if self.c.anomaly_events < self.p.limits.max_anomaly_events {
            self.c.anomaly_events = self.c.anomaly_events.saturating_add(1);
            self.emit(TelnetEventKind::Anomaly {
                kind,
                detail,
                raw: bounded(raw),
            });
        }
    }

    fn render(&self, t: &Template) -> Vec<u8> {
        let ctx = RenderContext {
            env: self.env,
            conn: self.conn,
            hostname: &self.p.identity.hostname,
            date: self.p.date_format.as_ref(),
            user: self.username.as_deref(),
            principal: self.principal.as_deref(),
            ttype: self.last_ttype.as_deref(),
            window: self.window,
            attempt: self.attempts.saturating_add(1),
        };
        t.render(&ctx)
    }

    fn send_text(&mut self, t: &Template) {
        let b = self.render(t);
        escape_into(&b, &mut self.out);
    }

    fn send_opt_text(&mut self, t: Option<&Template>) {
        if let Some(t) = t {
            self.send_text(t);
        }
    }

    fn send_verb(&mut self, verb: Verb, opt: u8) {
        if self.gone.is_some() {
            return;
        }
        self.out.extend_from_slice(&[o::IAC, verb.byte(), opt]);
        self.emit(TelnetEventKind::Negotiation {
            direction: Direction::Sent,
            verb,
            option: TelnetOption(opt),
            stage: self.stage,
        });
    }

    fn send_items(&mut self, items: &[OutItem]) {
        for it in items {
            match it {
                OutItem::Will(opt) | OutItem::Wont(opt) | OutItem::Do(opt) | OutItem::Dont(opt) => {
                    let (side, enable) = match it {
                        OutItem::Will(_) => (Side::Local, true),
                        OutItem::Wont(_) => (Side::Local, false),
                        OutItem::Do(_) => (Side::Remote, true),
                        _ => (Side::Remote, false),
                    };
                    if let Some(v) = self.table.request(side, opt.0, enable) {
                        self.send_verb(v, opt.0);
                    }
                }
                OutItem::Sb { option, hex } => {
                    if *option == TelnetOption::TTYPE && hex.0 == [1] {
                        self.ttype_sent = self.ttype_sent.saturating_add(1);
                    }
                    if *option == TelnetOption::START_TLS && hex.0 == [TLS_FOLLOWS] {
                        self.tls_server_follows = true;
                    }
                    if *option == TelnetOption::CHARSET && hex.0.first() == Some(&CHARSET_REQUEST) {
                        self.charset_requested = true;
                    }
                    if *option == TelnetOption::LINEMODE
                        && let [LM_MODE, mask] = hex.0.as_slice()
                    {
                        self.linemode_mode = Some(mask & !LM_MODE_ACK);
                    }
                    subneg_bytes(option.0, &hex.0, &mut self.out);
                }
                OutItem::Raw { hex } => self.out.extend_from_slice(&hex.0),
                OutItem::Text(t) => self.send_text(t),
                OutItem::When(w) => {
                    if self.holds(w) {
                        self.send_items(&w.send);
                    }
                }
                OutItem::DeferredSlc => {
                    if let Some(payload) = self.deferred_slc.take() {
                        self.send_subneg(TelnetOption::LINEMODE, payload);
                    }
                }
            }
        }
    }

    /// Writes what is queued. A failed write is not an error here: the client is then gone,
    /// and what it had sent is still recorded.
    /// Whether every option of the condition is in the state it names.
    fn holds(&self, w: &When) -> bool {
        let on = |side, opts: &[TelnetOption], want: bool| {
            opts.iter().all(|x| self.table.enabled(side, x.0) == want)
        };
        on(Side::Local, &w.local, true)
            && on(Side::Local, &w.not_local, false)
            && on(Side::Remote, &w.remote, true)
            && on(Side::Remote, &w.not_remote, false)
    }

    async fn flush(&mut self) {
        if self.gone.is_some() {
            self.out.clear();
        }
        if self.out.is_empty() {
            return;
        }
        let limit = Duration::from_secs(self.p.limits.write_timeout_secs);
        let res = timeout(limit, async {
            self.wr.write_all(&self.out).await?;
            self.wr.flush().await
        })
        .await;
        match res {
            Err(_) => self.lose(EndReason::WriteTimeout),
            Ok(Err(e)) => self.lose(io_end(&e)),
            Ok(Ok(())) => {
                self.c.bytes_out = self.c.bytes_out.saturating_add(self.out.len() as u64);
                self.out.clear();
                self.echo_mark = None;
            }
        }
    }

    // --------------------------------------------------------------------------------------
    // A client that takes nothing more
    // --------------------------------------------------------------------------------------

    /// The client takes nothing more: the connection will end with `end`.
    fn lose(&mut self, end: EndReason) {
        if self.gone.is_some() {
            return;
        }
        let l = &self.p.limits;
        let now = Instant::now();
        self.gone = Some(Gone {
            end,
            until: now
                .checked_add(Duration::from_millis(l.close_grace_ms))
                .unwrap_or(now),
            left: l.close_grace_bytes,
        });
        self.out.clear();
    }

    /// The client closed its side: ours is closed at once, not after what is left is
    /// recorded.
    async fn hang_up(&mut self) {
        if !self.tls_done && !std::mem::replace(&mut self.hung_up, true) {
            let limit = Duration::from_secs(self.p.limits.write_timeout_secs);
            let _ = timeout(limit, self.wr.shutdown()).await;
        }
    }

    /// Takes the result of a read. The end of the stream, and a failed read, are a client
    /// that is gone; what had been read stays to be served or recorded.
    async fn take_input(&mut self, r: std::io::Result<usize>) -> Result<(), EndReason> {
        match self.ingest(r) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.eof = true;
                self.lose(EndReason::ClientClosed);
                self.hang_up().await;
                Ok(())
            }
            Err(EndReason::InputLimit) => Err(EndReason::InputLimit),
            Err(e) => {
                self.eof = true;
                self.lose(e);
                Ok(())
            }
        }
    }

    /// Reads once from a client that is gone: what has arrived, and what arrives before the
    /// grace ends. `false` when nothing more will be read.
    async fn read_rest(&mut self) -> bool {
        let Some(g) = &self.gone else {
            return false;
        };
        let (until, left) = (g.until, g.left);
        if self.eof || left == 0 || Instant::now() >= until {
            return false;
        }
        // Every turn yields, so that a client that always has bytes ready holds nobody up.
        tokio::task::coop::consume_budget().await;
        let want = usize::try_from(left).map_or(self.rbuf.len(), |l| l.min(self.rbuf.len()));
        let h = self.h;
        let Some(space) = self.rbuf.get_mut(..want) else {
            return false;
        };
        let r = tokio::select! {
            biased;
            () = h.shutdown_signal() => None,
            r = tokio::time::timeout_at(until, self.rd.read(space)) => r.ok(),
        };
        let Some(Ok(n)) = r else {
            self.eof = true;
            return false;
        };
        if let Some(g) = self.gone.as_mut() {
            g.left = g.left.saturating_sub(n as u64);
        }
        if !matches!(self.ingest(Ok(n)), Ok(true)) {
            self.eof = true;
            return false;
        }
        true
    }

    // --------------------------------------------------------------------------------------
    // Input: the immediate layer
    // --------------------------------------------------------------------------------------

    /// Processes the result of a read. `Ok(false)`: end of stream.
    fn ingest(&mut self, r: std::io::Result<usize>) -> Result<bool, EndReason> {
        let n = match r {
            Ok(0) => return Ok(false),
            Ok(n) => n.min(self.rbuf.len()),
            Err(e) => return Err(io_end(&e)),
        };
        self.read_seq = self.read_seq.saturating_add(1);
        self.last_input = Instant::now();
        self.c.bytes_in = self.c.bytes_in.saturating_add(n as u64);
        let trailing_nul = self.p.input.drop_trailing_nul_per_read
            && n.checked_sub(1).and_then(|i| self.rbuf.get(i)) == Some(&0);
        let n = if trailing_nul { n.saturating_sub(1) } else { n };
        if self.fp.first_input_ms.is_none() {
            self.fp.first_input_ms = Some(self.elapsed_ms());
        }
        let chunk = std::mem::take(&mut self.rbuf);
        let mut at = 0usize;
        while at < n {
            // Stop after a FOLLOWS: whether TLS starts there depends on the tokens before it,
            // which may have enabled the option in this same read.
            self.decoder.stop_on_tls_follows = !self.tls_done
                && self.p.negotiation.start_tls.is_some()
                && self.h.tls_upgrader().is_some();
            let mut tokens = Vec::new();
            let used = self
                .decoder
                .feed(chunk.get(at..n).unwrap_or_default(), &mut tokens);
            at = at.saturating_add(used.max(1));
            for t in tokens {
                self.on_token(t);
            }
            if self.tls_requested {
                self.tls_prefix = chunk.get(at..n).unwrap_or_default().to_vec();
                break;
            }
        }
        self.rbuf = chunk;
        if trailing_nul {
            self.decoder.abandon_command();
        }
        if self.c.bytes_in > self.p.limits.max_input_bytes {
            self.anomaly(
                AnomalyKind::InputLimit,
                format!("more than {} bytes received", self.p.limits.max_input_bytes),
                &[],
            );
            return Err(EndReason::InputLimit);
        }
        Ok(true)
    }

    fn hold(&mut self, h: Held) {
        let len = h.len();
        if self.held_bytes.saturating_add(len) > self.p.limits.held_input_max {
            if !self.held_overflow_reported {
                self.held_overflow_reported = true;
                self.anomaly(
                    AnomalyKind::InputLimit,
                    "held input full; input dropped".into(),
                    &[],
                );
            }
            return;
        }
        self.held_bytes = self.held_bytes.saturating_add(len);
        self.held.push_back(h);
    }

    fn pop_held(&mut self) -> Option<Held> {
        let h = self.held.pop_front()?;
        self.held_bytes = self.held_bytes.saturating_sub(h.len());
        Some(h)
    }

    fn unpop_held(&mut self, h: Held) {
        self.held_bytes = self.held_bytes.saturating_add(h.len());
        self.held.push_front(h);
    }

    /// Counts one control sequence against the total budget.
    fn control_budget(&mut self) -> bool {
        self.neg_total = self.neg_total.saturating_add(1);
        if self.neg_total > self.p.limits.negotiations_total {
            if !self.total_loop_reported {
                self.total_loop_reported = true;
                self.anomaly(
                    AnomalyKind::NegotiationLoop,
                    format!(
                        "more than {} control sequences; ignoring further ones",
                        self.p.limits.negotiations_total
                    ),
                    &[],
                );
            }
            return false;
        }
        true
    }

    fn on_token(&mut self, t: Token) {
        match t {
            Token::Data(d) => {
                if !self.negotiated_any && self.c.bytes_in > 0 && !d.is_empty() {
                    self.fp.data_before_negotiation = true;
                }
                let ms = self.elapsed_ms();
                self.hold(Held::Data(d, self.read_seq, ms));
            }
            Token::Command(c) => self.on_command(c),
            Token::Negotiate(v, opt) => self.on_negotiate(v, opt),
            Token::Subneg {
                option,
                data,
                dropped,
                malformed,
            } => self.on_subneg(option, data, dropped, malformed),
        }
    }

    fn on_command(&mut self, c: u8) {
        if !self.control_budget() {
            return;
        }
        self.c.commands = self.c.commands.saturating_add(1);
        self.emit(TelnetEventKind::Command {
            command: InbandCommand::from_byte(c),
            stage: self.stage,
        });
        let p = self.p;
        if let Some(t) = p.commands.as_input.iter().find(|t| t.command == c) {
            if self.gone.is_none() {
                self.out.extend_from_slice(&t.send.0);
            }
            if !t.input.0.is_empty() {
                let ms = self.elapsed_ms();
                self.hold(Held::Data(t.input.0.clone(), self.read_seq, ms));
            }
            return;
        }
        match c {
            o::AYT => match &p.commands.ayt_raw {
                Some(raw) => {
                    if self.gone.is_none() {
                        self.out.extend_from_slice(&raw.0);
                    }
                }
                None => self.send_opt_text(p.commands.ayt.as_ref()),
            },
            o::IP | o::BRK | o::EC | o::EL | o::XEOF => self.hold(Held::Command(c)),
            _ => {}
        }
    }

    fn on_negotiate(&mut self, verb: Verb, opt: u8) {
        self.negotiated_any = true;
        if !self.control_budget() {
            return;
        }
        let idx = usize::from(opt);
        let count = self
            .neg_per_option
            .get(idx)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        if let Some(c) = self.neg_per_option.get_mut(idx) {
            *c = count;
        }
        if count > self.p.limits.negotiations_per_option {
            if !self.loop_reported.get(idx).copied().unwrap_or(true) {
                if let Some(r) = self.loop_reported.get_mut(idx) {
                    *r = true;
                }
                self.anomaly(
                    AnomalyKind::NegotiationLoop,
                    format!(
                        "more than {} negotiations for option {}; ignoring",
                        self.p.limits.negotiations_per_option,
                        TelnetOption(opt)
                    ),
                    &[o::IAC, verb.byte(), opt],
                );
            }
            if self.p.negotiation.over_budget == OverBudget::Refuse {
                match verb {
                    Verb::Will => self.send_verb(Verb::Dont, opt),
                    Verb::Do => self.send_verb(Verb::Wont, opt),
                    Verb::Wont | Verb::Dont => {}
                }
            }
            return;
        }
        if self.fp.negotiation.len() < FP_MAX_NEGOTIATIONS {
            self.fp.negotiation.push(Negotiated {
                verb,
                option: TelnetOption(opt),
            });
        }
        self.emit(TelnetEventKind::Negotiation {
            direction: Direction::Received,
            verb,
            option: TelnetOption(opt),
            stage: self.stage,
        });
        let p = self.p;
        let pol = p.policy(opt);
        let answer = match verb {
            Verb::Will | Verb::Wont => pol.remote,
            Verb::Do | Verb::Dont => pol.local,
        };
        let before = match verb {
            Verb::Will | Verb::Wont => self.table.state(Side::Remote, opt),
            Verb::Do | Verb::Dont => self.table.state(Side::Local, opt),
        };
        let enabling = matches!(verb, Verb::Will | Verb::Do);
        if enabling && before == QState::No && matches!(answer, Answer::Always | Answer::Silent) {
            if answer == Answer::Always && !p.negotiation.silent {
                let positive = if verb == Verb::Will {
                    Verb::Do
                } else {
                    Verb::Will
                };
                self.send_verb(positive, opt);
            }
            match verb {
                Verb::Will => self.send_items(&pol.on_remote_enabled),
                _ => self.send_items(&pol.on_local_enabled),
            }
            return;
        }
        let outcome = self.table.receive(verb, opt, answer);
        if outcome.violation {
            self.anomaly(
                AnomalyKind::ProtocolViolation,
                format!("{verb:?} {} while in state {before:?}", TelnetOption(opt)),
                &[o::IAC, verb.byte(), opt],
            );
        }
        if let Some(r) = outcome.reply
            && !p.negotiation.silent
        {
            self.send_verb(r, opt);
        }
        if outcome.changed == Some(true) {
            match verb {
                Verb::Will => self.send_items(&pol.on_remote_enabled),
                Verb::Do => {
                    self.send_items(&pol.on_local_enabled);
                    self.close_requested |= pol.close_on_local_enabled;
                }
                _ => {}
            }
        }
    }

    fn on_subneg(&mut self, option: u8, data: Vec<u8>, dropped: usize, malformed: bool) {
        if !self.control_budget() {
            return;
        }
        let opt = TelnetOption(option);
        let enabled =
            self.table.enabled(Side::Remote, option) || self.table.enabled(Side::Local, option);
        if let Some(seen) = self.sb_seen.get_mut(usize::from(option)) {
            *seen = true;
        }
        let info = subneg::parse(opt, &data);
        if !self.fp.subnegotiated.contains(&opt)
            && self.fp.subnegotiated.len() < FP_MAX_NEGOTIATIONS
        {
            self.fp.subnegotiated.push(opt);
        }
        self.emit(TelnetEventKind::Subnegotiation {
            option: opt,
            raw: data.clone(),
            info: info.clone(),
            dropped,
            malformed,
            enabled,
        });
        if dropped > 0 {
            self.anomaly(
                AnomalyKind::SubnegTooLong,
                format!(
                    "{dropped} bytes beyond {} dropped for {opt}",
                    self.p.limits.subneg_max
                ),
                &data,
            );
        }
        if malformed {
            self.anomaly(
                AnomalyKind::MalformedSubneg,
                format!("{opt} subnegotiation not ended by IAC SE"),
                &data,
            );
        }
        // What a client offers as proof is kept whether or not the option is enabled.
        if opt == TelnetOption::AUTHENTICATION && !malformed {
            self.capture_authentication(&data);
        }
        if !enabled {
            self.anomaly(
                AnomalyKind::UnsolicitedSubneg,
                format!("{opt} subnegotiation for an option not enabled"),
                &data,
            );
            if self.p.negotiation.subneg_when_disabled == DisabledSubneg::RecordOnly {
                return;
            }
        }
        self.answer_subneg(option, &data, malformed);
        match info {
            SubnegInfo::TerminalType { command: 0, name } => {
                if self.fp.terminal_types.len() < FP_MAX_TTYPES {
                    self.fp.terminal_types.push(name.clone());
                }
                let changed = self.last_ttype.as_deref() != Some(name.as_str());
                if self.p.negotiation.ttype_cycle.is_some() {
                    if enabled {
                        self.cycle_ttype(&name);
                    }
                } else if changed && self.ttype_sent < self.p.negotiation.ttype_requests && enabled
                {
                    self.ttype_sent = self.ttype_sent.saturating_add(1);
                    subneg_bytes(option, &[1], &mut self.out);
                }
                if changed && self.stage == Stage::Session {
                    self.hold(Held::Notify(BackendInput::TerminalType(name.clone())));
                }
                self.last_ttype = Some(name);
            }
            SubnegInfo::WindowSize { cols, rows } => {
                self.window = Some((cols, rows));
                self.fp.window = Some(WindowSize { cols, rows });
                if self.stage == Stage::Session {
                    self.hold(Held::Notify(BackendInput::WindowSize { cols, rows }));
                }
            }
            SubnegInfo::TerminalSpeed { command: 0, text } => self.fp.terminal_speed = Some(text),
            SubnegInfo::XDisplay { command: 0, text } => self.fp.x_display = Some(text),
            SubnegInfo::Environment {
                command: EnvCommand::Is | EnvCommand::Info,
                vars,
                ..
            } => {
                for v in vars {
                    if let Some(val) = &v.value {
                        if val.first() == Some(&b'-') {
                            self.anomaly(
                                AnomalyKind::EnvInjection,
                                format!(
                                    "environment value of {:?} starts with '-'",
                                    lossy(&v.name)
                                ),
                                val,
                            );
                        }
                        if v.kind == EnvKind::Var && v.name == b"USER" {
                            self.environ_user = Some(val.clone());
                            self.environ_late = true;
                        }
                    }
                    if self.fp.environment.len() < FP_MAX_ENV {
                        self.fp.environment.push(v);
                    }
                }
            }
            _ => {}
        }
    }

    /// Persona answers to a client subnegotiation: `subneg_replies`, `charset`, `linemode`,
    /// and the `START_TLS` request.
    /// One `TERMINAL-TYPE IS` under `ttype_cycle`.
    fn cycle_ttype(&mut self, name: &str) {
        let p = self.p;
        let Some(cycle) = &p.negotiation.ttype_cycle else {
            return;
        };
        // A name sent before it was asked for neither ends the cycle nor starts it.
        if self.ttype_done || self.ttype_sent == 0 {
            return;
        }
        let known = cycle.known.iter().any(|k| k.eq_ignore_ascii_case(name));
        if self.ttype_final || known || self.ttype_sent >= cycle.max_requests {
            self.ttype_done = true;
            return;
        }
        if self.last_ttype.as_deref() == Some(name) {
            // A repeated name: the client has no more, unless it went round to a later one.
            if self.ttype_first.as_deref() == Some(name) {
                self.ttype_done = true;
                return;
            }
            self.ttype_final = true;
        } else if self.ttype_first.is_none() {
            self.ttype_first = Some(name.to_owned());
        }
        self.ttype_sent = self.ttype_sent.saturating_add(1);
        subneg_bytes(TelnetOption::TTYPE.0, &[1], &mut self.out);
    }

    /// The `SB STATUS IS` payload.
    fn status_report(&self) -> Vec<u8> {
        let mut out = vec![0u8];
        for opt in 0..=u8::MAX {
            if self.table.enabled(Side::Local, opt) {
                out.extend_from_slice(&[Verb::Will.byte(), opt]);
            }
            if self.table.enabled(Side::Remote, opt) {
                out.extend_from_slice(&[Verb::Do.byte(), opt]);
            }
        }
        if let Some(status) = &self.p.negotiation.status {
            for x in &status.suffixes {
                let remote = x
                    .remote
                    .is_none_or(|r| self.table.enabled(Side::Remote, r.0));
                let local = x.local.is_none_or(|l| self.table.enabled(Side::Local, l.0));
                if remote && local {
                    out.extend_from_slice(&x.hex.0);
                }
            }
        }
        out
    }

    fn answer_subneg(&mut self, option: u8, data: &[u8], malformed: bool) {
        let p = self.p;
        for (k, r) in p.negotiation.subneg_replies.iter().enumerate() {
            let fired = self.reply_counts.get(k).copied().unwrap_or(u32::MAX);
            if r.option.0 == option && data.starts_with(&r.prefix.0) && fired < r.max_times {
                if let Some(c) = self.reply_counts.get_mut(k) {
                    *c = c.saturating_add(1);
                }
                self.send_items(&r.reply);
                let answered = self.gone.is_none();
                for it in r.reply.iter().filter(|_| answered) {
                    if let OutItem::Sb { option, hex } = it {
                        self.emit(TelnetEventKind::SubnegAnswered {
                            option: *option,
                            payload: hex.0.clone(),
                        });
                    }
                }
            }
        }
        if malformed {
            return;
        }
        match TelnetOption(option) {
            TelnetOption::AUTHENTICATION => self.answer_authentication(data),
            TelnetOption::CHARSET => self.answer_charset(data),
            TelnetOption::LINEMODE => self.answer_linemode(data),
            TelnetOption::STATUS
                if data == [1]
                    && p.negotiation.status.is_some()
                    && self.table.enabled(Side::Local, TelnetOption::STATUS.0) =>
            {
                let report = self.status_report();
                self.send_subneg(TelnetOption::STATUS, report);
            }
            TelnetOption::START_TLS if data == [TLS_FOLLOWS] && self.tls_allowed() => {
                self.tls_requested = true;
            }
            _ => {}
        }
    }

    fn send_subneg(&mut self, option: TelnetOption, payload: Vec<u8>) {
        if self.gone.is_some() {
            return;
        }
        subneg_bytes(option.0, &payload, &mut self.out);
        self.emit(TelnetEventKind::SubnegAnswered { option, payload });
    }

    /// The user of `AUTHENTICATION NAME` and the token of `IS`, as a credential. Nothing can
    /// verify it, so it is never accepted and the policy is not asked.
    fn capture_authentication(&mut self, data: &[u8]) {
        match data {
            [AUTH_NAME, name @ ..] => {
                let name = name.get(..subneg::MAX_ENV_TEXT).unwrap_or(name);
                self.auth_name = Some(name.to_vec());
            }
            [AUTH_IS, kind, _modifiers, token @ ..] if *kind != 0 && !token.is_empty() => {
                if self.auth_captures >= AUTH_CAPTURES_MAX {
                    return;
                }
                self.auth_captures = self.auth_captures.saturating_add(1);
                let mechanism = subneg::auth_type_name(*kind);
                let credential = CapturedCredential {
                    mechanism: mechanism.clone(),
                    username: self.auth_name.as_deref().map(lossy),
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::ChallengeResponse {
                        scheme: mechanism,
                        challenge: Vec::new(),
                        response: token.to_vec(),
                        crackable: None,
                    },
                };
                self.c.credentials = self.c.credentials.saturating_add(1);
                self.emit(TelnetEventKind::Credential {
                    step: self.step,
                    credential,
                    username_raw: self.auth_name.clone(),
                    decision: AuthDecision::Reject,
                    attempt: self.attempts,
                });
            }
            _ => {}
        }
    }

    /// `SB AUTHENTICATION REPLY <the client's type pair> <persona bytes>`.
    fn answer_authentication(&mut self, data: &[u8]) {
        let p = self.p;
        let Some(rules) = &p.negotiation.authentication else {
            return;
        };
        let [AUTH_IS, kind, modifiers, ..] = data else {
            return;
        };
        if *kind == 0 || self.auth_answers >= rules.max_answers {
            return;
        }
        self.auth_answers = self.auth_answers.saturating_add(1);
        let mut payload = vec![AUTH_REPLY, *kind, *modifiers];
        payload.extend_from_slice(&rules.reply.0);
        self.send_subneg(TelnetOption::AUTHENTICATION, payload);
    }

    /// `CHARSET REQUEST [TTABLE] <sep> <names>`: the first accepted name the client offers.
    fn answer_charset(&mut self, data: &[u8]) {
        let p = self.p;
        let Some(rules) = &p.negotiation.charset else {
            return;
        };
        let Some((&command, mut rest)) = data.split_first() else {
            return;
        };
        if matches!(command, CHARSET_ACCEPTED | CHARSET_REJECTED) {
            self.charset_requested = false;
        }
        if command != CHARSET_REQUEST {
            return;
        }
        if self.charset_answers >= rules.max_answers {
            return;
        }
        self.charset_answers = self.charset_answers.saturating_add(1);
        if let Some(after) = rest.strip_prefix(b"[TTABLE]".as_slice()) {
            // One version byte follows the marker.
            rest = after.get(1..).unwrap_or_default();
        }
        let offered: Vec<&[u8]> = match rest.split_first() {
            Some((&sep, names)) => names
                .split(|b| *b == sep)
                .filter(|n| !n.is_empty())
                .take(64)
                .collect(),
            None => Vec::new(),
        };
        // RFC 2066: of two crossed requests the server refuses the client's.
        let chosen = rules
            .accept
            .iter()
            .filter(|_| !self.charset_requested)
            .find_map(|want| {
                offered
                    .iter()
                    .find(|o| o.eq_ignore_ascii_case(want.as_bytes()))
                    .copied()
            });
        let payload = match chosen {
            Some(name) => {
                let mut v = vec![CHARSET_ACCEPTED];
                v.extend_from_slice(name);
                v
            }
            None => vec![CHARSET_REJECTED],
        };
        self.send_subneg(TelnetOption::CHARSET, payload);
    }

    /// `LINEMODE MODE` and `SLC` answers.
    fn answer_linemode(&mut self, data: &[u8]) {
        let p = self.p;
        let Some(rules) = &p.negotiation.linemode else {
            return;
        };
        if self.linemode_answers >= rules.max_answers {
            return;
        }
        let payload = match data {
            // RFC 1184 §2.2: an acknowledged mode is taken and never answered.
            [LM_MODE, mask, ..] if mask & LM_MODE_ACK != 0 => {
                self.linemode_mode = Some(mask & !LM_MODE_ACK);
                return;
            }
            [LM_MODE, mask, ..] => {
                let Some(allowed) = rules.mode_mask else {
                    return;
                };
                if self.linemode_mode == Some(*mask) {
                    return;
                }
                // The whole mode is agreed with MODE_ACK; a subset is a counter-proposal.
                let subset = mask & allowed;
                if subset == *mask {
                    self.linemode_mode = Some(*mask);
                    vec![LM_MODE, mask | LM_MODE_ACK]
                } else {
                    vec![LM_MODE, subset]
                }
            }
            [LM_SLC, triplets @ ..] => match &rules.slc {
                SlcAnswer::Ignore => return,
                SlcAnswer::Fixed { hex } => {
                    let mut v = vec![LM_SLC];
                    v.extend_from_slice(&hex.0);
                    v
                }
                kind @ (SlcAnswer::Ack | SlcAnswer::AckSupported) => {
                    let supported_only = *kind == SlcAnswer::AckSupported;
                    let mut v = vec![LM_SLC];
                    for t in triplets.chunks_exact(3) {
                        if let [func, modifier, value] = t
                            && modifier & SLC_ACK == 0
                            && !(supported_only && modifier & SLC_LEVEL == 0)
                        {
                            v.extend_from_slice(&[*func, modifier | SLC_ACK, *value]);
                        }
                    }
                    if v.len() == 1 {
                        return;
                    }
                    v
                }
            },
            _ => return,
        };
        self.linemode_answers = self.linemode_answers.saturating_add(1);
        if rules.defer_slc && payload.first() == Some(&LM_SLC) {
            self.deferred_slc = Some(payload);
            return;
        }
        self.send_subneg(TelnetOption::LINEMODE, payload);
    }

    /// Whether a client `START_TLS FOLLOWS` would start the handshake now.
    fn tls_allowed(&self) -> bool {
        let Some(rules) = &self.p.negotiation.start_tls else {
            return false;
        };
        !self.tls_done
            && self.gone.is_none()
            && self.table.enabled(Side::Remote, TelnetOption::START_TLS.0)
            && self.h.tls_upgrader().is_some()
            && (!rules.require_server_follows || self.tls_server_follows)
            && (!rules.only_before_login || self.stage != Stage::Session)
    }

    /// Runs the TLS handshake if the client asked for it in the last read.
    async fn maybe_start_tls(&mut self) -> Result<(), EndReason> {
        if !std::mem::take(&mut self.tls_requested) || self.gone.is_some() {
            return Ok(());
        }
        let p = self.p;
        let (Some(rules), Some(upgrader)) = (&p.negotiation.start_tls, self.h.tls_upgrader())
        else {
            return Ok(());
        };
        self.tls_done = true;
        // Replies produced so far go out in clear, before the handshake.
        self.flush().await;
        if self.gone.is_some() {
            return Ok(());
        }
        let (placeholder, _peer) = tokio::io::duplex(1);
        let (prd, pwr) = tokio::io::split(Box::new(placeholder) as BoxedIo);
        let rd = std::mem::replace(&mut self.rd, prd);
        let wr = std::mem::replace(&mut self.wr, pwr);
        if !rd.is_pair_of(&wr) {
            return Err(EndReason::IoError {
                message: "stream halves do not match".into(),
            });
        }
        let io: BoxedIo = rd.unsplit(wr);
        let prefix = std::mem::take(&mut self.tls_prefix);
        let io: BoxedIo = if prefix.is_empty() {
            io
        } else {
            Box::new(Prefixed {
                prefix,
                pos: 0,
                inner: io,
            })
        };
        let limit = Duration::from_secs(rules.handshake_timeout_secs.max(1));
        let failure = match timeout(limit, upgrader.upgrade(io, self.conn)).await {
            Ok(Ok((tls, summary))) => {
                let (r, w) = tokio::io::split(tls);
                self.rd = r;
                self.wr = w;
                self.emit(TelnetEventKind::StartTls {
                    ok: true,
                    tls: Some(summary),
                    error: None,
                    stage: self.stage,
                });
                if rules.reset_options {
                    self.table = OptionTable::default();
                }
                self.decoder =
                    Decoder::new(p.limits.subneg_max).with_iac_mode(p.negotiation.subneg_iac);
                self.send_items(&rules.after_handshake);
                self.flush().await;
                return Ok(());
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "TLS handshake timed out".to_owned(),
        };
        self.emit(TelnetEventKind::StartTls {
            ok: false,
            tls: None,
            error: Some(failure.clone()),
            stage: self.stage,
        });
        Err(EndReason::IoError { message: failure })
    }

    // --------------------------------------------------------------------------------------
    // Waiting
    // --------------------------------------------------------------------------------------

    /// Once per round of a waiting loop. A client that always has bytes ready keeps the timers
    /// from firing, so the session limit is also checked here.
    async fn within_session(&mut self) -> Result<(), EndReason> {
        tokio::task::coop::consume_budget().await;
        if Instant::now() >= self.session_deadline {
            return Err(EndReason::SessionLimit);
        }
        Ok(())
    }

    /// Waits until `until` (or `quiet` without input), answering negotiation and holding data.
    async fn wait_holding(
        &mut self,
        until: Instant,
        quiet: Option<Duration>,
    ) -> Result<(), EndReason> {
        let h = self.h;
        let mut quiet_at = quiet.map(|q| Instant::now() + q);
        loop {
            // Nothing is waited for from a client that is gone.
            if self.gone.is_some() {
                return Ok(());
            }
            self.within_session().await?;
            if Instant::now() >= until {
                return Ok(());
            }
            let sd = self.session_deadline;
            let qa = quiet_at.unwrap_or(until);
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(until) => return Ok(()),
                _ = sleep_until(qa), if quiet_at.is_some() => return Ok(()),
                r = self.rd.read(&mut self.rbuf) => {
                    self.take_input(r).await?;
                    self.maybe_start_tls().await?;
                    if let Some(q) = quiet {
                        quiet_at = Some(Instant::now() + q);
                    }
                }
            }
            self.flush().await;
        }
    }

    // --------------------------------------------------------------------------------------
    // Opening
    // --------------------------------------------------------------------------------------

    /// Whether the client has answered what `await_negotiation` names.
    fn answered(&self, answers: &[TelnetOption], subnegotiations: &[TelnetOption]) -> bool {
        let settled = |side, opt: u8| {
            !matches!(
                self.table.state(side, opt),
                QState::WantYes | QState::WantNo
            )
        };
        answers
            .iter()
            .all(|x| settled(Side::Local, x.0) && settled(Side::Remote, x.0))
            && subnegotiations.iter().all(|x| {
                if !self.table.enabled(Side::Remote, x.0) {
                    true
                } else if *x == TelnetOption::TTYPE && self.p.negotiation.ttype_cycle.is_some() {
                    self.ttype_done
                } else {
                    self.sb_seen.get(usize::from(x.0)).copied().unwrap_or(true)
                }
            })
    }

    async fn await_negotiation(
        &mut self,
        answers: &[TelnetOption],
        subnegotiations: &[TelnetOption],
        until: Option<Instant>,
    ) -> Result<(), EndReason> {
        let h = self.h;
        loop {
            if self.gone.is_some() || self.close_requested {
                return Ok(());
            }
            self.within_session().await?;
            if self.answered(answers, subnegotiations) {
                return Ok(());
            }
            let sd = self.session_deadline;
            let limit = until.unwrap_or(sd);
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(limit), if until.is_some() => return Ok(()),
                r = self.rd.read(&mut self.rbuf) => {
                    self.take_input(r).await?;
                    self.maybe_start_tls().await?;
                }
            }
            self.flush().await;
        }
    }

    async fn opening(&mut self) -> Result<(), EndReason> {
        let p = self.p;
        for step in &p.negotiation.opening {
            match step {
                crate::persona::OpeningStep::Send(items) => {
                    self.send_items(items);
                    self.flush().await;
                }
                crate::persona::OpeningStep::PauseMs(ms) => {
                    let until = Instant::now() + Duration::from_millis(*ms);
                    self.wait_holding(until, None).await?;
                }
                crate::persona::OpeningStep::AwaitNegotiation {
                    answers,
                    subnegotiations,
                    max_ms,
                } => {
                    let until = max_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
                    self.await_negotiation(answers, subnegotiations, until)
                        .await?;
                }
                crate::persona::OpeningStep::AwaitReplies { quiet_ms, max_ms } => {
                    let until = Instant::now() + Duration::from_millis(*max_ms);
                    self.wait_holding(until, Some(Duration::from_millis(*quiet_ms)))
                        .await?;
                }
            }
        }
        Ok(())
    }

    // --------------------------------------------------------------------------------------
    // Lines
    // --------------------------------------------------------------------------------------

    fn editor_config(&self, raw_mode: bool) -> EditorConfig<'a> {
        let p = self.p;
        let endings: &'a [crate::persona::Terminator] = if self.table.enabled(Side::Remote, 0) {
            p.input
                .binary_line_endings
                .as_deref()
                .unwrap_or(&p.input.line_endings)
        } else {
            &p.input.line_endings
        };
        let step_newline = (self.stage == Stage::Login)
            .then(|| p.login.steps.get(self.step))
            .flatten()
            .and_then(|s| s.newline_without_echo);
        EditorConfig {
            input: &p.input,
            endings,
            line_max: p.limits.line_max,
            over_long: if raw_mode {
                &OverLong::Truncate
            } else {
                &p.limits.over_long
            },
            max_gaps: p.limits.max_keystroke_gaps,
            newline_without_echo: step_newline.unwrap_or(p.input.echo_newline_without_echo),
            binary: self.table.enabled(Side::Remote, 0),
        }
    }

    fn effective_echo(&self, e: Echo) -> Echo {
        if self.p.login.echo_requires_will_echo && !self.table.enabled(Side::Local, 1) {
            Echo::None
        } else {
            e
        }
    }

    /// Echo in the session: `session.echo_requires_will_echo`, else the login rule.
    fn session_echo(&self) -> Echo {
        let s = &self.p.session;
        let requires = s
            .echo_requires_will_echo
            .unwrap_or(self.p.login.echo_requires_will_echo);
        if requires && !self.table.enabled(Side::Local, 1) {
            Echo::None
        } else {
            s.echo
        }
    }

    fn line_event(&mut self, step: Option<usize>, c: &Completed, redacted: bool) {
        self.c.lines = self.c.lines.saturating_add(1);
        if c.binary && !self.binary_reported && !redacted {
            self.binary_reported = true;
            self.anomaly(
                AnomalyKind::BinaryInput,
                "control bytes or invalid UTF-8 in a line".into(),
                &c.edited,
            );
        }
        if c.fate != LineFate::Used {
            self.anomaly(
                AnomalyKind::OverLongLine,
                format!("line longer than {} bytes", self.p.limits.line_max),
                if redacted { &[] } else { &c.raw },
            );
        }
        if self.c.line_events >= self.p.limits.max_line_events {
            return;
        }
        self.c.line_events = self.c.line_events.saturating_add(1);
        self.emit(TelnetEventKind::Line {
            stage: self.stage,
            step,
            raw: if redacted { Vec::new() } else { c.raw.clone() },
            raw_dropped: c.raw_dropped,
            edited: if redacted {
                Vec::new()
            } else {
                c.edited.clone()
            },
            redacted,
            end: c.end,
            fate: c.fate,
            keystrokes: c.keystrokes,
            arrivals: c.arrivals,
            gaps_ms: c.gaps_ms.clone(),
            duration_ms: c.duration_ms,
        });
    }

    async fn over_long_disconnect(&mut self) -> EndReason {
        let p = self.p;
        if let OverLong::Disconnect { text } = &p.limits.over_long {
            self.send_opt_text(text.as_ref());
        }
        self.anomaly(
            AnomalyKind::OverLongLine,
            format!(
                "line longer than {} bytes; disconnecting",
                p.limits.line_max
            ),
            &[],
        );
        self.flush().await;
        EndReason::OverLongLine
    }

    // --------------------------------------------------------------------------------------
    // Login
    // --------------------------------------------------------------------------------------

    /// Shows the prompt of the current step (or fills it from the environment).
    fn enter_step(&mut self) -> Option<String> {
        let p = self.p;
        let steps = &p.login.steps;
        loop {
            let Some(s) = steps.get(self.step) else {
                return self.principal.clone();
            };
            if self.step == 0
                && s.field == Field::Username
                && p.login.username_from_environ
                && (self.attempts == 0 || p.login.environ_user_on_retry)
                && let Some(u) = self.environ_user.clone()
            {
                self.username = Some(u);
                self.step = self.step.saturating_add(1);
                continue;
            }
            self.send_items(&s.before_prompt);
            self.send_prompt(&s.prompt);
            return None;
        }
    }

    fn reprompt(&mut self) {
        let p = self.p;
        if let Some(s) = p.login.steps.get(self.step) {
            self.send_prompt(&s.prompt);
        }
    }

    /// Writes a prompt and tells the editor the column it leaves the cursor at.
    fn send_prompt(&mut self, t: &Template) {
        let b = self.render(t);
        let line = b
            .rsplit(|c| *c == b'\r' || *c == b'\n')
            .next()
            .unwrap_or_default();
        let columns = line
            .iter()
            .filter(|c| **c >= 0x20 && **c != 0x7f && (**c & 0xc0) != 0x80)
            .count();
        self.editor.set_column(u32::try_from(columns).unwrap_or(0));
        escape_into(&b, &mut self.out);
    }

    async fn login_line(&mut self, c: Completed) -> Result<LoginNext, EndReason> {
        let p = self.p;
        let Some(s) = p.login.steps.get(self.step) else {
            return Ok(LoginNext::Done(self.principal.clone().unwrap_or_default()));
        };
        let step = self.step;
        let password = s.field == Field::Password;
        let echo = self.effective_echo(s.echo);
        // A discarded password was never offered to the policy, so it stays readable.
        self.line_event(Some(step), &c, password && c.fate != LineFate::Discarded);
        self.send_items(&s.after_line);
        if s.extra_newline_at.is_some_and(|n| c.edited.len() >= n) {
            self.out.extend_from_slice(&p.input.echo_newline.0);
        }
        if c.fate == LineFate::Discarded {
            if p.login.reprompt_after_discard {
                self.reprompt();
            }
            return Ok(LoginNext::Continue);
        }
        if !password {
            // BusyBox takes the first character unchecked and reads the rest as a C string:
            // a leading NUL is an empty name, a later one ends the connection.
            let mut lead_nul = false;
            let name = if p.login.username_first_word {
                let trimmed = c
                    .edited
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .and_then(|i| c.edited.get(i..))
                    .unwrap_or_default();
                if trimmed.iter().skip(1).any(|b| *b == 0) {
                    return Err(EndReason::Interrupted);
                }
                lead_nul = trimmed.first() == Some(&0);
                if lead_nul {
                    Vec::new()
                } else {
                    first_word(&c.edited)
                }
            } else {
                c.edited
            };
            if name.is_empty() && !lead_nul && p.login.empty_username == EmptyUsername::Reprompt {
                self.empty_usernames = self.empty_usernames.saturating_add(1);
                if p.login
                    .max_empty_usernames
                    .is_some_and(|n| self.empty_usernames >= n)
                {
                    self.flush().await;
                    return Err(EndReason::LoginLimit);
                }
                self.reprompt();
                return Ok(LoginNext::Continue);
            }
            if p.login.username_max.is_some_and(|n| name.len() > n) {
                self.flush().await;
                return Err(EndReason::OverLongLine);
            }
            if let Some(prefix) = &p.login.reject_username_prefix
                && !prefix.is_empty()
                && name.starts_with(prefix.as_bytes())
            {
                self.username = Some(name);
                return self.reject(false).await;
            }
            self.username = Some(name);
            self.step = self.step.saturating_add(1);
            if p.login.discard_typeahead.username {
                self.discard_typeahead(echo);
            }
            return Ok(match self.enter_step() {
                Some(pr) => LoginNext::Done(pr),
                None => LoginNext::Continue,
            });
        }
        let cred = self.credential_of(s.mechanism.as_deref(), c.edited);
        self.flush().await;
        // A policy is never waited for past the recording of a client that takes nothing
        // more; an answer it has at once still counts.
        let policy = self.h.auth_policy().check(self.conn, crate::SERVICE, &cred);
        let decision = match self.gone.as_ref().map(|g| g.until) {
            Some(until) => tokio::time::timeout_at(until, policy)
                .await
                .unwrap_or(AuthDecision::Reject),
            None => policy.await,
        };
        self.c.credentials = self.c.credentials.saturating_add(1);
        self.emit(TelnetEventKind::Credential {
            step,
            credential: cred,
            username_raw: self.username.clone(),
            decision: decision.clone(),
            attempt: self.attempts,
        });
        match decision {
            AuthDecision::Accept { principal } => {
                self.principal = Some(principal);
                self.step = self.step.saturating_add(1);
                Ok(match self.enter_step() {
                    Some(pr) => LoginNext::Done(pr),
                    None => LoginNext::Continue,
                })
            }
            AuthDecision::Reject => self.reject(true).await,
        }
    }

    /// A failed attempt: the delay, the text, and the next attempt or the end.
    async fn reject(&mut self, delayed: bool) -> Result<LoginNext, EndReason> {
        let p = self.p;
        self.c.failed = self.c.failed.saturating_add(1);
        if delayed && p.login.failure_delay_ms > 0 {
            let until = Instant::now() + self.failure_delay();
            self.wait_holding(until, None).await?;
        }
        let last = self.attempts.saturating_add(1) >= p.login.max_attempts;
        match &p.login.final_failure {
            Some(t) if last => self.send_text(t),
            _ => self.send_text(&p.login.failure),
        }
        self.attempts = self.attempts.saturating_add(1);
        self.principal = None;
        self.step = p.login.restart_from;
        if self.attempts >= p.login.max_attempts {
            self.send_opt_text(p.login.at_limit.as_ref());
            self.flush().await;
            if p.login.at_limit_delay_ms > 0 {
                let until = Instant::now() + Duration::from_millis(p.login.at_limit_delay_ms);
                self.wait_holding(until, None).await?;
            }
            return Err(EndReason::LoginLimit);
        }
        if p.login.discard_typeahead.failure {
            self.discard_typeahead(Echo::None);
        }
        Ok(match self.enter_step() {
            Some(pr) => LoginNext::Done(pr),
            None => LoginNext::Continue,
        })
    }

    /// `failure_delay_ms`, varied by `failure_delay_spread_pct`.
    fn failure_delay(&self) -> Duration {
        let base = self.p.login.failure_delay_ms;
        let spread = base.saturating_mul(u64::from(self.p.login.failure_delay_spread_pct)) / 100;
        if spread == 0 {
            return Duration::from_millis(base);
        }
        let mut r = [0u8; 6];
        self.env.fill_random(&mut r);
        // The mean of three draws of 0..=65535 is bell shaped around the middle.
        let sum: u64 = r
            .chunks_exact(2)
            .map(|c| {
                u64::from(u16::from_le_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ]))
            })
            .sum();
        let width = spread.saturating_mul(2);
        let off = width.saturating_mul(sum) / (3 * 65_535);
        Duration::from_millis(base.saturating_sub(spread).saturating_add(off))
    }

    /// Input that was typed ahead and is flushed: echoed as the terminal would have, recorded,
    /// and never used to log in. The script is followed to tell a password from a user name.
    fn discard_typeahead(&mut self, echo: Echo) {
        if self.held.is_empty() {
            return;
        }
        let (step, username, attempts) = (self.step, self.username.clone(), self.attempts);
        let mut cfg = self.editor_config(false);
        if echo == Echo::None {
            cfg.newline_without_echo = false;
        }
        let mut echoed = Vec::new();
        while let Some(item) = self.pop_held() {
            let Held::Data(d, read, ms) = item else {
                continue;
            };
            let mut rest: &[u8] = &d;
            while !rest.is_empty() {
                let (used, stop) = self.editor.feed(rest, read, ms, echo, &cfg, &mut echoed);
                rest = rest.get(used..).unwrap_or(&[]);
                if let Some(Stop::Line(c)) = stop {
                    self.record_discarded(c);
                }
                if used == 0 {
                    break;
                }
            }
        }
        if let Some(c) = self.editor.take_unterminated(&self.p.limits.over_long) {
            self.record_discarded(c);
        }
        self.editor.reset();
        escape_into(&echoed, &mut self.out);
        self.step = step;
        self.username = username;
        self.attempts = attempts;
    }

    fn record_discarded(&mut self, mut c: Completed) {
        let p = self.p;
        let steps = &p.login.steps;
        let Some(s) = steps.get(self.step) else {
            return;
        };
        let step = self.step;
        let password = s.field == Field::Password;
        c.fate = LineFate::Discarded;
        self.c.lines = self.c.lines.saturating_add(1);
        if self.c.line_events < p.limits.max_line_events {
            self.c.line_events = self.c.line_events.saturating_add(1);
            self.emit(TelnetEventKind::Line {
                stage: self.stage,
                step: Some(step),
                raw: if password { Vec::new() } else { c.raw.clone() },
                raw_dropped: c.raw_dropped,
                edited: if password {
                    Vec::new()
                } else {
                    c.edited.clone()
                },
                redacted: password,
                end: c.end,
                fate: c.fate,
                keystrokes: c.keystrokes,
                arrivals: c.arrivals,
                gaps_ms: c.gaps_ms.clone(),
                duration_ms: c.duration_ms,
            });
        }
        if password {
            if self.unserved_credentials < p.limits.unserved_credentials_max {
                self.unserved_credentials = self.unserved_credentials.saturating_add(1);
                let credential = self.credential_of(s.mechanism.as_deref(), c.edited);
                self.c.credentials = self.c.credentials.saturating_add(1);
                self.emit(TelnetEventKind::Credential {
                    step,
                    credential,
                    username_raw: self.username.clone(),
                    decision: AuthDecision::Reject,
                    attempt: self.attempts,
                });
                self.attempts = self.attempts.saturating_add(1);
            }
        } else {
            self.username = Some(c.edited);
        }
        self.step = self.step.saturating_add(1);
        if self.step >= steps.len() {
            self.step = p.login.restart_from.min(steps.len().saturating_sub(1));
        }
    }

    /// Writes the echo of input of read `read`, remembering where the pending line's began.
    fn push_echo(&mut self, read: u64, echoed: &[u8]) {
        if !matches!(self.echo_mark, Some((r, at)) if r == read && at <= self.out.len()) {
            self.echo_mark = Some((read, self.out.len()));
        }
        escape_into(echoed, &mut self.out);
    }

    /// A signal flushes the terminal's output: the echo not yet written is lost.
    fn flush_echo(&mut self, read: u64) {
        let p = self.p;
        if let Some(tty) = &p.input.tty
            && !tty.no_flush
            && let Some((r, at)) = self.echo_mark
            && r == read
        {
            self.out.truncate(at);
            self.echo_mark = None;
        }
    }

    /// The `IAC DM` (or whatever the persona names) of a flushed terminal, once per read.
    fn flush_mark(&mut self, read: u64) {
        let p = self.p;
        if let Some(tty) = &p.input.tty
            && self.marked_read != Some(read)
            && self.gone.is_none()
        {
            self.marked_read = Some(read);
            self.out.extend_from_slice(&tty.flush_mark.0);
        }
    }

    /// The echo of a signal character.
    fn signal_echo(&mut self, byte: u8, echo: Echo) {
        let p = self.p;
        if echo != Echo::None
            && let Some(tty) = &p.input.tty
            && let Some(sig) = tty.signals.iter().find(|x| x.byte == byte)
        {
            escape_into(&sig.echo.0, &mut self.out);
            let columns = sig
                .echo
                .0
                .iter()
                .filter(|b| **b >= 0x20 && **b != 0x7f)
                .count();
            self.editor
                .advance_column(u32::try_from(columns).unwrap_or(0));
        }
    }

    fn current_echo(&self) -> Echo {
        self.p
            .login
            .steps
            .get(self.step)
            .map(|s| self.effective_echo(s.echo))
            .unwrap_or(Echo::None)
    }

    async fn login_signal(&mut self, byte: u8, read: u64) -> Result<LoginNext, EndReason> {
        let p = self.p;
        let echo = self.current_echo();
        self.flush_echo(read);
        self.flush_mark(read);
        self.signal_echo(byte, echo);
        let action = p
            .login
            .steps
            .get(self.step)
            .and_then(|s| s.signals.iter().find(|x| x.byte == byte))
            .map_or(SignalAction::Flush, |x| x.action);
        match action {
            SignalAction::Flush => Ok(LoginNext::Continue),
            SignalAction::Disconnect => {
                self.flush().await;
                Err(EndReason::Interrupted)
            }
            SignalAction::Fail => {
                let cfg = self.editor_config(false);
                let mut nl = Vec::new();
                self.editor.newline(echo, &cfg, &mut nl);
                escape_into(&nl, &mut self.out);
                // The newline is on the wire before the program starts to wait.
                self.flush().await;
                self.reject(true).await
            }
        }
    }

    async fn login_eof(&mut self, empty: bool, after_hold: bool) -> Result<LoginNext, EndReason> {
        let p = self.p;
        let rules = p.login.steps.get(self.step).and_then(|s| s.eof);
        let Some(rules) = rules else {
            return Ok(LoginNext::Continue);
        };
        let echo = self.current_echo();
        let cfg = self.editor_config(false);
        let mut echoed = Vec::new();
        let action = if empty {
            if after_hold {
                Some(rules.after_hold.unwrap_or(rules.empty))
            } else {
                Some(rules.empty)
            }
        } else {
            match rules.with_text {
                EofText::Submit => Some(EofEmpty::Submit),
                EofText::Hold => None,
            }
        };
        match action {
            None => {
                self.editor.hold_eof();
                Ok(LoginNext::Continue)
            }
            Some(EofEmpty::Submit) => {
                let stop = self.editor.end_by_eof(echo, &cfg, &mut echoed);
                escape_into(&echoed, &mut self.out);
                match stop {
                    Stop::Line(c) => self.login_line(c).await,
                    _ => Ok(LoginNext::Continue),
                }
            }
            Some(EofEmpty::FailNow) => {
                self.editor.newline(echo, &cfg, &mut echoed);
                escape_into(&echoed, &mut self.out);
                self.editor.reset();
                self.reject(false).await
            }
            Some(EofEmpty::Disconnect) => {
                self.flush().await;
                Err(EndReason::Interrupted)
            }
        }
    }

    /// The credential a password line makes, with the user name last typed.
    fn credential_of(&self, mechanism: Option<&str>, password: Vec<u8>) -> CapturedCredential {
        let secret = match String::from_utf8(password) {
            Ok(password) => CapturedSecret::Plaintext { password },
            Err(e) => CapturedSecret::PlaintextBytes {
                password: e.into_bytes(),
            },
        };
        CapturedCredential {
            mechanism: mechanism.unwrap_or("password").into(),
            username: self.username.as_deref().map(lossy),
            domain: None,
            workstation: None,
            secret,
        }
    }

    fn login_command(&mut self, c: u8) -> Result<(), EndReason> {
        let p = self.p;
        let echo = p
            .login
            .steps
            .get(self.step)
            .map(|s| self.effective_echo(s.echo))
            .unwrap_or(Echo::None);
        let cfg = self.editor_config(false);
        let action = match c {
            o::BRK => p
                .commands
                .break_at_login
                .unwrap_or(p.commands.interrupt_at_login),
            _ => p.commands.interrupt_at_login,
        };
        match c {
            o::IP | o::BRK => match action {
                InterruptAction::Ignore => {}
                InterruptAction::Restart => {
                    self.editor.reset();
                    self.reprompt();
                }
                InterruptAction::Disconnect => return Err(EndReason::Interrupted),
            },
            o::EC if p.commands.erase_commands => {
                let mut echo_buf = Vec::new();
                self.editor.erase_char(echo, &cfg, &mut echo_buf);
                escape_into(&echo_buf, &mut self.out);
            }
            o::EL if p.commands.erase_commands => {
                let mut echo_buf = Vec::new();
                self.editor.kill_line(echo, &cfg, &mut echo_buf);
                escape_into(&echo_buf, &mut self.out);
            }
            _ => {}
        }
        Ok(())
    }

    async fn login(&mut self) -> Result<String, EndReason> {
        let p = self.p;
        if p.login.steps.is_empty() {
            return Ok(p.login.open_principal.clone());
        }
        if p.login.discard_typeahead.first_prompt {
            let echo = self.current_echo();
            self.discard_typeahead(echo);
        }
        self.send_items(&p.login.before_first_prompt);
        if let Some(pr) = self.enter_step() {
            return Ok(pr);
        }
        self.prompted_at = Some(Instant::now());
        let base = if p.timeouts.login_from_prompt {
            self.prompted_at.unwrap_or(self.start)
        } else {
            self.start
        };
        let login_deadline = p.timeouts.login_secs.map(|s| base + Duration::from_secs(s));
        let idle = Duration::from_secs(p.timeouts.idle_secs);
        let h = self.h;
        loop {
            if std::mem::take(&mut self.environ_late)
                && p.login.username_from_environ
                && p.login.environ_user_late
                && self.step == 0
                && (self.attempts == 0 || p.login.environ_user_on_retry)
                && !self.editor.started()
                && p.login.steps.first().map(|s| s.field) == Some(Field::Username)
                && let Some(u) = self.environ_user.clone()
            {
                self.username = Some(u);
                self.step = 1;
                if let Some(pr) = self.enter_step() {
                    self.flush().await;
                    return Ok(pr);
                }
            }
            while let Some(item) = self.pop_held() {
                match item {
                    Held::Data(d, read, ms) => {
                        let echo = p
                            .login
                            .steps
                            .get(self.step)
                            .map(|s| self.effective_echo(s.echo))
                            .unwrap_or(Echo::None);
                        let cfg = self.editor_config(false);
                        let mut echo_buf = Vec::new();
                        let (used, stop) =
                            self.editor.feed(&d, read, ms, echo, &cfg, &mut echo_buf);
                        self.push_echo(read, &echo_buf);
                        if matches!(stop, Some(Stop::Line(_))) {
                            self.echo_mark = None;
                        }
                        if let Some(rest) = d.get(used..)
                            && !rest.is_empty()
                        {
                            self.unpop_held(Held::Data(rest.to_vec(), read, ms));
                        }
                        let next = match stop {
                            None => LoginNext::Continue,
                            Some(Stop::Overflow) => return Err(self.over_long_disconnect().await),
                            Some(Stop::Line(c)) => self.login_line(c).await?,
                            Some(Stop::Signal(b)) => self.login_signal(b, read).await?,
                            Some(Stop::Eof { empty, after_hold }) => {
                                self.login_eof(empty, after_hold).await?
                            }
                        };
                        if let LoginNext::Done(pr) = next {
                            return Ok(pr);
                        }
                    }
                    Held::Command(c) => self.login_command(c)?,
                    Held::Notify(_) => {}
                }
            }
            self.flush().await;
            if self.close_requested {
                return Err(EndReason::ClientClosed);
            }
            self.within_session().await?;
            if let Some(end) = self.gone.as_ref().map(|g| g.end.clone()) {
                if !self.read_rest().await {
                    return Err(end);
                }
                continue;
            }
            let sd = self.session_deadline;
            let ld = login_deadline.unwrap_or(sd);
            let idle_at = self.last_input + idle;
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(ld), if login_deadline.is_some() => {
                    self.send_opt_text(p.timeouts.login_text.as_ref());
                    self.flush().await;
                    return Err(EndReason::LoginTimeout);
                }
                _ = sleep_until(idle_at) => {
                    self.send_opt_text(p.timeouts.idle_text.as_ref());
                    self.flush().await;
                    return Err(EndReason::IdleTimeout);
                }
                r = self.rd.read(&mut self.rbuf) => {
                    self.take_input(r).await?;
                    self.maybe_start_tls().await?;
                }
            }
        }
    }

    // --------------------------------------------------------------------------------------
    // Session
    // --------------------------------------------------------------------------------------

    /// Moves held input to the backend queue while it has room. A line is reported when the
    /// backend is given it.
    async fn drain_session(&mut self) -> Result<(), EndReason> {
        let p = self.p;
        let raw_mode = p.session.input_mode == InputMode::Raw;
        let cap = p.limits.backend_queue;
        while self.pending.len() < cap {
            let Some(item) = self.pop_held() else { break };
            match item {
                Held::Data(d, read, ms) => {
                    if raw_mode {
                        for chunk in d.chunks(p.limits.backend_chunk.max(1)) {
                            self.c.backend_in =
                                self.c.backend_in.saturating_add(chunk.len() as u64);
                            self.give(BackendInput::Data(Bytes::copy_from_slice(chunk)));
                        }
                        // Telemetry only: lines as typed, no echo.
                        let cfg = self.editor_config(true);
                        let mut rest: &[u8] = &d;
                        let mut sink = Vec::new();
                        let mut lines = Vec::new();
                        while !rest.is_empty() {
                            let (used, stop) =
                                self.editor
                                    .feed(rest, read, ms, Echo::None, &cfg, &mut sink);
                            rest = rest.get(used..).unwrap_or(&[]);
                            if let Some(Stop::Line(c)) = stop {
                                lines.push(c);
                            }
                            if used == 0 {
                                break;
                            }
                        }
                        // Reported with the last chunk: the one that ends them.
                        if let Some(last) = self.pending.back_mut() {
                            last.lines.append(&mut lines);
                        }
                        for c in &lines {
                            self.line_event(None, c, false);
                        }
                        continue;
                    }
                    let echo = self.session_echo();
                    let cfg = self.editor_config(false);
                    let mut echo_buf = Vec::new();
                    let (used, stop) = self.editor.feed(&d, read, ms, echo, &cfg, &mut echo_buf);
                    self.push_echo(read, &echo_buf);
                    if matches!(stop, Some(Stop::Line(_))) {
                        self.echo_mark = None;
                    }
                    if let Some(rest) = d.get(used..)
                        && !rest.is_empty()
                    {
                        self.unpop_held(Held::Data(rest.to_vec(), read, ms));
                    }
                    match stop {
                        None => {}
                        Some(Stop::Overflow) => return Err(self.over_long_disconnect().await),
                        Some(Stop::Signal(b)) => {
                            self.flush_echo(read);
                            self.flush_mark(read);
                            self.signal_echo(b, echo);
                            self.give(BackendInput::Interrupt);
                        }
                        Some(Stop::Eof { empty: true, .. }) => {
                            self.give(BackendInput::EndOfFile);
                        }
                        Some(Stop::Eof { .. }) => self.editor.hold_eof(),
                        Some(Stop::Line(c)) => {
                            if c.fate == LineFate::Discarded {
                                self.line_event(None, &c, false);
                            } else {
                                self.c.backend_in =
                                    self.c.backend_in.saturating_add(c.edited.len() as u64);
                                self.pending.push_back(Pending {
                                    input: BackendInput::Line(Bytes::copy_from_slice(&c.edited)),
                                    lines: vec![c],
                                });
                            }
                        }
                    }
                }
                Held::Notify(n) => self.give(n),
                Held::Command(c) => match c {
                    o::IP => {
                        if !raw_mode {
                            self.editor.reset();
                        }
                        self.give(BackendInput::Interrupt);
                    }
                    o::BRK => self.give(BackendInput::Break),
                    o::XEOF => self.give(BackendInput::EndOfFile),
                    o::EC | o::EL if p.commands.erase_commands && !raw_mode => {
                        let echo = self.session_echo();
                        let cfg = self.editor_config(false);
                        let mut echo_buf = Vec::new();
                        if c == o::EC {
                            self.editor.erase_char(echo, &cfg, &mut echo_buf);
                        } else {
                            self.editor.kill_line(echo, &cfg, &mut echo_buf);
                        }
                        escape_into(&echo_buf, &mut self.out);
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    }

    /// Queues `input` for the backend.
    fn give(&mut self, input: BackendInput) {
        self.pending.push_back(Pending {
            input,
            lines: Vec::new(),
        });
    }

    /// The lines of input the backend no longer takes, reported as typed.
    fn report_pending(&mut self) {
        while let Some(item) = self.pending.pop_front() {
            for c in &item.lines {
                self.line_event(None, c, false);
            }
        }
    }

    /// Whether backend output goes unconverted (server `BINARY` on, persona says so).
    fn binary_output(&self) -> bool {
        self.p.output.binary_unconverted && self.table.enabled(Side::Local, 0)
    }

    async fn session(&mut self, principal: String) -> Result<EndReason, EndReason> {
        let p = self.p;
        self.stage = Stage::Session;
        self.principal = Some(principal.clone());
        self.emit(TelnetEventKind::Login {
            principal: principal.clone(),
            username: self.username.as_deref().map(lossy),
        });
        if !p.login.steps.is_empty() {
            self.send_opt_text(p.login.success.as_ref());
        }
        self.send_opt_text(p.session.motd.as_ref());
        self.flush().await;
        // Nothing is run for a client that is already gone.
        if let Some(g) = &self.gone {
            return Ok(g.end.clone());
        }

        let cap = p.limits.backend_queue.max(1);
        let (in_tx, in_rx) = mpsc::channel::<BackendInput>(cap);
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(cap);
        let ctx = BackendContext {
            conn: self.conn.clone(),
            principal,
            username: self.username.as_deref().map(lossy),
            terminal_type: self.last_ttype.clone(),
            window: self.window,
            environment: self.fp.environment.clone(),
        };
        let mut fut = self.h.backend().run(
            ctx,
            BackendIo {
                input: in_rx,
                output: out_tx,
            },
        );
        let mut out_open = true;
        let mut in_open = true;
        let mut conv = OutConv::default();
        let idle = p.timeouts.session_idle_secs.map(Duration::from_secs);
        let h = self.h;
        while self.gone.is_none() {
            self.drain_session().await?;
            if !in_open {
                self.report_pending();
            }
            self.flush().await;
            if self.gone.is_some() {
                break;
            }
            self.within_session().await?;
            let can_read = self.held.is_empty() && self.pending.len() < cap;
            let has_pending = !self.pending.is_empty();
            let sd = self.session_deadline;
            let idle_at = idle.map(|d| self.last_input + d).unwrap_or(sd);
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(idle_at), if idle.is_some() => {
                    self.send_opt_text(p.timeouts.session_idle_text.as_ref());
                    self.flush().await;
                    return Err(EndReason::SessionIdleTimeout);
                }
                exit = &mut fut => {
                    while let Ok(chunk) = out_rx.try_recv() {
                        self.c.backend_out = self.c.backend_out.saturating_add(chunk.len() as u64);
                        let binary = self.binary_output();
                        conv.push(&chunk, &p.output, binary, &mut self.out);
                    }
                    conv.finish(&mut self.out);
                    let reason = match exit {
                        BackendExit::Closed => BackendExitReason::Closed,
                        BackendExit::Refused => BackendExitReason::Refused,
                        BackendExit::Error(message) => BackendExitReason::Error { message },
                    };
                    self.emit(TelnetEventKind::BackendExit {
                        reason: reason.clone(),
                        bytes_out: self.c.backend_out,
                        bytes_in: self.c.backend_in,
                    });
                    self.send_opt_text(p.session.exit_text.as_ref());
                    self.flush().await;
                    return Ok(EndReason::BackendExit(reason));
                }
                chunk = out_rx.recv(), if out_open => match chunk {
                    Some(chunk) => {
                        self.c.backend_out = self.c.backend_out.saturating_add(chunk.len() as u64);
                        let binary = self.binary_output();
                        conv.push(&chunk, &p.output, binary, &mut self.out);
                    }
                    None => out_open = false,
                },
                permit = in_tx.reserve(), if has_pending && in_open => match permit {
                    Ok(permit) => {
                        if let Some(item) = self.pending.pop_front() {
                            for c in &item.lines {
                                self.line_event(None, c, false);
                            }
                            permit.send(item.input);
                        }
                    }
                    Err(_) => in_open = false,
                },
                r = self.rd.read(&mut self.rbuf), if can_read => {
                    self.take_input(r).await?;
                    self.maybe_start_tls().await?;
                }
            }
        }
        // The client is gone: the terminal is hung up. The backend is given nothing more and
        // a moment to end, in which what the client had sent is still read.
        let Some((end, until)) = self.gone.as_ref().map(|g| (g.end.clone(), g.until)) else {
            return Err(EndReason::ClientClosed);
        };
        let _ = in_tx.try_send(BackendInput::Eof);
        drop(in_tx);
        let now = Instant::now();
        let ends = now
            .checked_add(Duration::from_millis(p.limits.hang_up_ms))
            .map_or(until, |t| t.min(until));
        let mut output = 0u64;
        let exit = {
            let done = async {
                loop {
                    tokio::select! {
                        exit = &mut fut => break exit,
                        chunk = out_rx.recv(), if out_open => match chunk {
                            Some(chunk) => output = output.saturating_add(chunk.len() as u64),
                            None => out_open = false,
                        },
                    }
                }
            };
            tokio::pin!(done);
            let mut reading = true;
            loop {
                tokio::select! {
                    biased;
                    () = h.shutdown_signal() => break None,
                    exit = &mut done => break Some(exit),
                    () = sleep_until(ends) => break None,
                    more = self.read_rest(), if reading => {
                        reading = more;
                        self.record_held(&end);
                    }
                }
            }
        };
        drop(fut);
        self.c.backend_out = self.c.backend_out.saturating_add(output);
        if let Some(exit) = exit {
            let reason = match exit {
                BackendExit::Closed => BackendExitReason::Closed,
                BackendExit::Refused => BackendExitReason::Refused,
                BackendExit::Error(message) => BackendExitReason::Error { message },
            };
            self.emit(TelnetEventKind::BackendExit {
                reason,
                bytes_out: self.c.backend_out,
                bytes_in: self.c.backend_in,
            });
        }
        Err(end)
    }

    // --------------------------------------------------------------------------------------
    // What was received and is not served
    // --------------------------------------------------------------------------------------

    /// Records what was received and not served, however the connection ends: every whole
    /// line, its password as a credential where the login dialogue would have taken one, then
    /// the piece of a line that is left. Nothing is written, run or accepted.
    async fn record_rest(&mut self, end: &EndReason) {
        // Held input is taken before each read, so that it never fills and is never dropped.
        let read_on = !matches!(end, EndReason::InputLimit | EndReason::Shutdown);
        loop {
            self.record_held(end);
            if !(read_on && self.read_rest().await) {
                break;
            }
        }
        let p = self.p;
        if let Some(c) = self.editor.take_unterminated(&p.limits.over_long) {
            let reason = self.reason_for(end);
            self.mark_unanswered(reason);
            // At a password prompt, what was typed of it is a password like a whole line.
            if self.stage == Stage::Session {
                self.line_event(None, &c, false);
            } else {
                self.stage = Stage::Login;
                self.unserved_login_line(c);
            }
        }
    }

    /// Why what is left is not served.
    fn reason_for(&self, end: &EndReason) -> EndReason {
        self.gone
            .as_ref()
            .map_or_else(|| end.clone(), |g| g.end.clone())
    }

    /// Records the lines that are held, and those queued for a backend that never took them.
    fn record_held(&mut self, end: &EndReason) {
        if self.held.is_empty() && self.pending.iter().all(|i| i.lines.is_empty()) {
            return;
        }
        let reason = self.reason_for(end);
        self.mark_unanswered(reason);
        self.report_pending();
        if self.stage == Stage::Opening {
            self.stage = Stage::Login;
        }
        let p = self.p;
        while let Some(item) = self.pop_held() {
            match item {
                Held::Data(d, read, ms) => self.unserved_data(&d, read, ms),
                Held::Command(o::IP) => self.editor.reset(),
                Held::Command(c @ (o::EC | o::EL)) if p.commands.erase_commands => {
                    let cfg = self.editor_config(true);
                    let mut sink = Vec::new();
                    if c == o::EC {
                        self.editor.erase_char(Echo::None, &cfg, &mut sink);
                    } else {
                        self.editor.kill_line(Echo::None, &cfg, &mut sink);
                    }
                }
                Held::Command(_) | Held::Notify(_) => {}
            }
        }
    }

    /// The lines of data nobody serves.
    fn unserved_data(&mut self, data: &[u8], read: u64, ms: u64) {
        // Over-long lines are cut, never a reason to stop recording.
        let cfg = self.editor_config(true);
        let mut rest = data;
        let mut sink = Vec::new();
        while !rest.is_empty() {
            let (used, stop) = self
                .editor
                .feed(rest, read, ms, Echo::None, &cfg, &mut sink);
            rest = rest.get(used..).unwrap_or(&[]);
            if let Some(Stop::Line(c)) = stop {
                if self.stage == Stage::Login {
                    self.unserved_login_line(c);
                } else {
                    self.line_event(None, &c, false);
                }
            }
            if used == 0 {
                break;
            }
        }
    }

    /// A line behind the end of the login dialogue: the script is followed to tell a password
    /// from a user name. A password is reported as rejected, the policy not being asked.
    fn unserved_login_line(&mut self, c: Completed) {
        let p = self.p;
        let steps = &p.login.steps;
        let Some(s) = steps.get(self.step) else {
            self.line_event(None, &c, false);
            return;
        };
        let step = self.step;
        let password = s.field == Field::Password;
        let discarded = c.fate == LineFate::Discarded;
        let report =
            password && !discarded && self.unserved_credentials < p.limits.unserved_credentials_max;
        // No password is left in a line event, reported or past the bound on those reported.
        self.line_event(Some(step), &c, password && !discarded);
        if discarded
            || (!password
                && c.edited.is_empty()
                && p.login.empty_username == EmptyUsername::Reprompt)
        {
            return;
        }
        if report {
            self.unserved_credentials = self.unserved_credentials.saturating_add(1);
            let credential = self.credential_of(s.mechanism.as_deref(), c.edited);
            self.c.credentials = self.c.credentials.saturating_add(1);
            self.emit(TelnetEventKind::Credential {
                step,
                credential,
                username_raw: self.username.clone(),
                decision: AuthDecision::Reject,
                attempt: self.attempts,
            });
            self.attempts = self.attempts.saturating_add(1);
        } else if !password {
            self.username = Some(c.edited);
        }
        self.step = self.step.saturating_add(1);
        if self.step >= steps.len() {
            self.step = p.login.restart_from.min(steps.len().saturating_sub(1));
        }
    }

    // --------------------------------------------------------------------------------------
    // Whole connection
    // --------------------------------------------------------------------------------------

    async fn run_stages(&mut self) -> EndReason {
        if let Err(e) = self.opening().await {
            return e;
        }
        let p = self.p;
        self.send_opt_text(p.banner.as_ref());
        self.stage = Stage::Login;
        let principal = match self.login().await {
            Ok(pr) => pr,
            Err(e) => return e,
        };
        match self.session(principal).await {
            Ok(e) | Err(e) => e,
        }
    }

    pub(crate) async fn run(mut self) -> TelnetSummary {
        self.emit(TelnetEventKind::SessionStart {
            hostname: self.p.identity.hostname.clone(),
        });
        let end = self.run_stages().await;
        self.record_rest(&end).await;
        // A write that failed, or a client that closed, is how the connection ended, whatever
        // stopped the engine afterwards.
        let end = match &self.gone {
            Some(g) if end != EndReason::Shutdown => g.end.clone(),
            _ => end,
        };
        if self.decoder.in_subneg() {
            let (opt, n) = self.decoder.pending_subneg();
            self.anomaly(
                AnomalyKind::UnterminatedSubneg,
                format!(
                    "connection ended inside a {} subnegotiation ({n} bytes)",
                    TelnetOption(opt)
                ),
                &[],
            );
        }
        let p = self.p;
        if self.gone.is_none() {
            self.flush().await;
            let limit = Duration::from_secs(p.limits.write_timeout_secs);
            let _ = timeout(limit, self.wr.shutdown()).await;
        }
        self.emit(TelnetEventKind::SessionEnd {
            reason: end.clone(),
        });
        TelnetSummary {
            end_reason: end,
            fingerprint: std::mem::take(&mut self.fp),
            username: self.username.as_deref().map(lossy),
            principal: self.principal.clone(),
            credentials: self.c.credentials,
            failed_attempts: self.c.failed,
            lines: self.c.lines,
            commands: self.c.commands,
            anomalies: self.c.anomalies,
            bytes_in: self.c.bytes_in,
            bytes_out: self.c.bytes_out,
            backend_bytes_out: self.c.backend_out,
            backend_bytes_in: self.c.backend_in,
            duration_ms: self.elapsed_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_conversion() {
        let rules = OutputRules {
            bare_lf: BareLf::Crlf,
            bare_cr: BareCr::CrNul,
            hold_cr_across_chunks: true,
            binary_unconverted: false,
        };
        let mut c = OutConv::default();
        let mut out = Vec::new();
        c.push(b"a\nb\r\nc\r", &rules, false, &mut out);
        c.push(b"\nd\rx\xff", &rules, false, &mut out);
        c.push(b"e\r", &rules, false, &mut out);
        c.finish(&mut out);
        assert_eq!(out, b"a\r\nb\r\nc\r\nd\r\0x\xff\xffe\r\0");
        let asis = OutputRules {
            bare_lf: BareLf::AsIs,
            bare_cr: BareCr::AsIs,
            hold_cr_across_chunks: true,
            binary_unconverted: false,
        };
        let mut c = OutConv::default();
        let mut out = Vec::new();
        c.push(b"a\nb\r", &asis, false, &mut out);
        assert_eq!(out, b"a\nb\r");
    }
}
