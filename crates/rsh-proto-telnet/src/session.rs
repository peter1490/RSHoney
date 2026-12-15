//! The connection engine: opening negotiation, login script, session with the backend.
//!
//! Two layers, as in a `telnetd` + `login` pair: negotiation, subnegotiation and `AYT` are
//! handled the moment they arrive; data and editing commands are queued (bounded) for the
//! consumer of the current stage, which may be waiting (opening pauses, failure delays,
//! backend backlog).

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
use crate::option::{self as o, OptionTable, Side, TelnetOption, Verb};
use crate::persona::{
    BareCr, BareLf, Echo, EmptyUsername, Field, InputMode, InterruptAction, OutItem, OutputRules,
    OverLong, TelnetPersona,
};
use crate::subneg::{self, EnvCommand, EnvKind, SubnegInfo};
use crate::template::{RenderContext, Template};

const READ_BUF: usize = 4096;
const MAX_ANOMALY_RAW: usize = 64;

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
    fn push(&mut self, data: &[u8], rules: &OutputRules, out: &mut Vec<u8>) {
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
            rbuf: vec![0u8; READ_BUF],
            out: Vec::new(),
            start_mono: env.monotonic(),
            start: now,
            session_deadline: now + Duration::from_secs(p.limits.session_secs),
            last_input: now,
            stage: Stage::Opening,
            seq: 0,
            table: OptionTable::default(),
            decoder: Decoder::new(p.limits.subneg_max),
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
        }
    }

    fn elapsed_ms(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.start_mono);
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    fn emit(&mut self, kind: TelnetEventKind) {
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
                    subneg_bytes(option.0, &hex.0, &mut self.out);
                }
                OutItem::Raw { hex } => self.out.extend_from_slice(&hex.0),
                OutItem::Text(t) => self.send_text(t),
            }
        }
    }

    async fn flush(&mut self) -> Result<(), EndReason> {
        if self.out.is_empty() {
            return Ok(());
        }
        let limit = Duration::from_secs(self.p.limits.write_timeout_secs);
        let res = timeout(limit, async {
            self.wr.write_all(&self.out).await?;
            self.wr.flush().await
        })
        .await;
        match res {
            Err(_) => Err(EndReason::WriteTimeout),
            Ok(Err(e)) => Err(io_end(&e)),
            Ok(Ok(())) => {
                self.c.bytes_out = self.c.bytes_out.saturating_add(self.out.len() as u64);
                self.out.clear();
                Ok(())
            }
        }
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
        if self.fp.first_input_ms.is_none() {
            self.fp.first_input_ms = Some(self.elapsed_ms());
        }
        let mut tokens = Vec::new();
        if let Some(chunk) = self.rbuf.get(..n) {
            self.decoder.feed(chunk, &mut tokens);
        }
        for t in tokens {
            self.on_token(t);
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
        match c {
            o::AYT => {
                let p = self.p;
                self.send_opt_text(p.commands.ayt.as_ref());
            }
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
        let outcome = self.table.receive(verb, opt, answer);
        if outcome.violation {
            self.anomaly(
                AnomalyKind::ProtocolViolation,
                format!("{verb:?} {} while in state {before:?}", TelnetOption(opt)),
                &[o::IAC, verb.byte(), opt],
            );
        }
        if let Some(r) = outcome.reply {
            self.send_verb(r, opt);
        }
        if outcome.changed == Some(true) {
            match verb {
                Verb::Will => self.send_items(&pol.on_remote_enabled),
                Verb::Do => self.send_items(&pol.on_local_enabled),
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
        if !enabled {
            self.anomaly(
                AnomalyKind::UnsolicitedSubneg,
                format!("{opt} subnegotiation for an option not enabled"),
                &data,
            );
        }
        match info {
            SubnegInfo::TerminalType { command: 0, name } => {
                if self.fp.terminal_types.len() < FP_MAX_TTYPES {
                    self.fp.terminal_types.push(name.clone());
                }
                let changed = self.last_ttype.as_deref() != Some(name.as_str());
                if changed && self.ttype_sent < self.p.negotiation.ttype_requests && enabled {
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

    // --------------------------------------------------------------------------------------
    // Waiting
    // --------------------------------------------------------------------------------------

    /// Waits until `until` (or `quiet` without input), answering negotiation and holding data.
    async fn wait_holding(
        &mut self,
        until: Instant,
        quiet: Option<Duration>,
    ) -> Result<(), EndReason> {
        let h = self.h;
        let mut quiet_at = quiet.map(|q| Instant::now() + q);
        loop {
            let sd = self.session_deadline;
            let qa = quiet_at.unwrap_or(until);
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(until) => return Ok(()),
                _ = sleep_until(qa), if quiet_at.is_some() => return Ok(()),
                r = self.rd.read(&mut self.rbuf) => {
                    if !self.ingest(r)? {
                        return Err(EndReason::ClientClosed);
                    }
                    if let Some(q) = quiet {
                        quiet_at = Some(Instant::now() + q);
                    }
                }
            }
            self.flush().await?;
        }
    }

    // --------------------------------------------------------------------------------------
    // Opening
    // --------------------------------------------------------------------------------------

    async fn opening(&mut self) -> Result<(), EndReason> {
        let p = self.p;
        for step in &p.negotiation.opening {
            match step {
                crate::persona::OpeningStep::Send(items) => {
                    self.send_items(items);
                    self.flush().await?;
                }
                crate::persona::OpeningStep::PauseMs(ms) => {
                    let until = Instant::now() + Duration::from_millis(*ms);
                    self.wait_holding(until, None).await?;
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
        EditorConfig {
            input: &p.input,
            line_max: p.limits.line_max,
            over_long: if raw_mode {
                &OverLong::Truncate
            } else {
                &p.limits.over_long
            },
            max_gaps: p.limits.max_keystroke_gaps,
        }
    }

    fn effective_echo(&self, e: Echo) -> Echo {
        if self.p.login.echo_requires_will_echo && !self.table.enabled(Side::Local, 1) {
            Echo::None
        } else {
            e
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
        let _ = self.flush().await;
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
                && self.attempts == 0
                && let Some(u) = self.environ_user.clone()
            {
                self.username = Some(u);
                self.step = self.step.saturating_add(1);
                continue;
            }
            self.send_items(&s.before_prompt);
            self.send_text(&s.prompt);
            return None;
        }
    }

    fn reprompt(&mut self) {
        let p = self.p;
        if let Some(s) = p.login.steps.get(self.step) {
            self.send_text(&s.prompt);
        }
    }

    async fn login_line(&mut self, c: Completed) -> Result<LoginNext, EndReason> {
        let p = self.p;
        let Some(s) = p.login.steps.get(self.step) else {
            return Ok(LoginNext::Done(self.principal.clone().unwrap_or_default()));
        };
        let step = self.step;
        let password = s.field == Field::Password;
        self.line_event(Some(step), &c, password);
        self.send_items(&s.after_line);
        if c.fate == LineFate::Discarded {
            self.reprompt();
            return Ok(LoginNext::Continue);
        }
        if !password {
            if c.edited.is_empty() && p.login.empty_username == EmptyUsername::Reprompt {
                self.reprompt();
                return Ok(LoginNext::Continue);
            }
            self.username = Some(c.edited);
            self.step = self.step.saturating_add(1);
            return Ok(match self.enter_step() {
                Some(pr) => LoginNext::Done(pr),
                None => LoginNext::Continue,
            });
        }
        let secret = match String::from_utf8(c.edited) {
            Ok(password) => CapturedSecret::Plaintext { password },
            Err(e) => CapturedSecret::PlaintextBytes {
                password: e.into_bytes(),
            },
        };
        let cred = CapturedCredential {
            mechanism: s.mechanism.clone().unwrap_or_else(|| "password".into()),
            username: self.username.as_deref().map(lossy),
            domain: None,
            workstation: None,
            secret,
        };
        // Output so far (echo, after_line items) goes out before the policy is consulted.
        self.flush().await?;
        let decision = self
            .h
            .auth_policy()
            .check(self.conn, crate::SERVICE, &cred)
            .await;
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
            AuthDecision::Reject => {
                self.c.failed = self.c.failed.saturating_add(1);
                if p.login.failure_delay_ms > 0 {
                    let until = Instant::now() + Duration::from_millis(p.login.failure_delay_ms);
                    self.wait_holding(until, None).await?;
                }
                self.send_text(&p.login.failure);
                self.attempts = self.attempts.saturating_add(1);
                if self.attempts >= p.login.max_attempts {
                    self.send_opt_text(p.login.at_limit.as_ref());
                    let _ = self.flush().await;
                    return Err(EndReason::LoginLimit);
                }
                self.principal = None;
                self.step = p.login.restart_from;
                Ok(match self.enter_step() {
                    Some(pr) => LoginNext::Done(pr),
                    None => LoginNext::Continue,
                })
            }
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
        match c {
            o::IP | o::BRK => match p.commands.interrupt_at_login {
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
        if let Some(pr) = self.enter_step() {
            return Ok(pr);
        }
        let login_deadline = p
            .timeouts
            .login_secs
            .map(|s| self.start + Duration::from_secs(s));
        let idle = Duration::from_secs(p.timeouts.idle_secs);
        let h = self.h;
        loop {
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
                        escape_into(&echo_buf, &mut self.out);
                        if let Some(rest) = d.get(used..)
                            && !rest.is_empty()
                        {
                            self.unpop_held(Held::Data(rest.to_vec(), read, ms));
                        }
                        match stop {
                            None => {}
                            Some(Stop::Overflow) => return Err(self.over_long_disconnect().await),
                            Some(Stop::Line(c)) => {
                                if let LoginNext::Done(pr) = self.login_line(c).await? {
                                    return Ok(pr);
                                }
                            }
                        }
                    }
                    Held::Command(c) => self.login_command(c)?,
                    Held::Notify(_) => {}
                }
            }
            self.flush().await?;
            let sd = self.session_deadline;
            let ld = login_deadline.unwrap_or(sd);
            let idle_at = self.last_input + idle;
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(ld), if login_deadline.is_some() => {
                    self.send_opt_text(p.timeouts.login_text.as_ref());
                    let _ = self.flush().await;
                    return Err(EndReason::LoginTimeout);
                }
                _ = sleep_until(idle_at) => {
                    self.send_opt_text(p.timeouts.idle_text.as_ref());
                    let _ = self.flush().await;
                    return Err(EndReason::IdleTimeout);
                }
                r = self.rd.read(&mut self.rbuf) => {
                    if !self.ingest(r)? {
                        return Err(EndReason::ClientClosed);
                    }
                }
            }
        }
    }

    // --------------------------------------------------------------------------------------
    // Session
    // --------------------------------------------------------------------------------------

    /// Moves held input to the backend queue while it has room.
    async fn drain_session(
        &mut self,
        pending: &mut VecDeque<BackendInput>,
    ) -> Result<(), EndReason> {
        let p = self.p;
        let raw_mode = p.session.input_mode == InputMode::Raw;
        let cap = p.limits.backend_queue;
        while pending.len() < cap {
            let Some(item) = self.pop_held() else { break };
            match item {
                Held::Data(d, read, ms) => {
                    if raw_mode {
                        for chunk in d.chunks(p.limits.backend_chunk.max(1)) {
                            self.c.backend_in =
                                self.c.backend_in.saturating_add(chunk.len() as u64);
                            pending.push_back(BackendInput::Data(Bytes::copy_from_slice(chunk)));
                        }
                        // Telemetry only: lines as typed, no echo.
                        let cfg = self.editor_config(true);
                        let mut rest: &[u8] = &d;
                        let mut sink = Vec::new();
                        while !rest.is_empty() {
                            let (used, stop) =
                                self.editor
                                    .feed(rest, read, ms, Echo::None, &cfg, &mut sink);
                            rest = rest.get(used..).unwrap_or(&[]);
                            match stop {
                                Some(Stop::Line(c)) => self.line_event(None, &c, false),
                                Some(Stop::Overflow) | None => {}
                            }
                            if used == 0 {
                                break;
                            }
                        }
                        continue;
                    }
                    let echo = self.effective_echo(p.session.echo);
                    let cfg = self.editor_config(false);
                    let mut echo_buf = Vec::new();
                    let (used, stop) = self.editor.feed(&d, read, ms, echo, &cfg, &mut echo_buf);
                    escape_into(&echo_buf, &mut self.out);
                    if let Some(rest) = d.get(used..)
                        && !rest.is_empty()
                    {
                        self.unpop_held(Held::Data(rest.to_vec(), read, ms));
                    }
                    match stop {
                        None => {}
                        Some(Stop::Overflow) => return Err(self.over_long_disconnect().await),
                        Some(Stop::Line(c)) => {
                            self.line_event(None, &c, false);
                            if c.fate != LineFate::Discarded {
                                self.c.backend_in =
                                    self.c.backend_in.saturating_add(c.edited.len() as u64);
                                pending.push_back(BackendInput::Line(Bytes::from(c.edited)));
                            }
                        }
                    }
                }
                Held::Notify(n) => pending.push_back(n),
                Held::Command(c) => match c {
                    o::IP => {
                        if !raw_mode {
                            self.editor.reset();
                        }
                        pending.push_back(BackendInput::Interrupt);
                    }
                    o::BRK => pending.push_back(BackendInput::Break),
                    o::XEOF => pending.push_back(BackendInput::EndOfFile),
                    o::EC | o::EL if p.commands.erase_commands && !raw_mode => {
                        let echo = self.effective_echo(p.session.echo);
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
        self.flush().await?;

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
        let mut pending: VecDeque<BackendInput> = VecDeque::new();
        let mut out_open = true;
        let mut in_open = true;
        let mut conv = OutConv::default();
        let idle = p.timeouts.session_idle_secs.map(Duration::from_secs);
        let h = self.h;
        loop {
            self.drain_session(&mut pending).await?;
            if !in_open {
                pending.clear();
            }
            self.flush().await?;
            let can_read = self.held.is_empty() && pending.len() < cap;
            let has_pending = !pending.is_empty();
            let sd = self.session_deadline;
            let idle_at = idle.map(|d| self.last_input + d).unwrap_or(sd);
            tokio::select! {
                biased;
                _ = h.shutdown_signal() => return Err(EndReason::Shutdown),
                _ = sleep_until(sd) => return Err(EndReason::SessionLimit),
                _ = sleep_until(idle_at), if idle.is_some() => {
                    self.send_opt_text(p.timeouts.session_idle_text.as_ref());
                    let _ = self.flush().await;
                    return Err(EndReason::SessionIdleTimeout);
                }
                exit = &mut fut => {
                    while let Ok(chunk) = out_rx.try_recv() {
                        self.c.backend_out = self.c.backend_out.saturating_add(chunk.len() as u64);
                        conv.push(&chunk, &p.output, &mut self.out);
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
                    self.flush().await?;
                    return Ok(EndReason::BackendExit(reason));
                }
                chunk = out_rx.recv(), if out_open => match chunk {
                    Some(chunk) => {
                        self.c.backend_out = self.c.backend_out.saturating_add(chunk.len() as u64);
                        conv.push(&chunk, &p.output, &mut self.out);
                    }
                    None => out_open = false,
                },
                permit = in_tx.reserve(), if has_pending && in_open => match permit {
                    Ok(permit) => {
                        if let Some(item) = pending.pop_front() {
                            permit.send(item);
                        }
                    }
                    Err(_) => in_open = false,
                },
                r = self.rd.read(&mut self.rbuf), if can_read => {
                    if !self.ingest(r)? {
                        let _ = in_tx.try_send(BackendInput::Eof);
                        return Err(EndReason::ClientClosed);
                    }
                }
            }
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
        if let Some(c) = self.editor.take_unterminated(&p.limits.over_long) {
            let redacted = self.stage == Stage::Login
                && p.login.steps.get(self.step).map(|s| s.field) == Some(Field::Password);
            let step = (self.stage == Stage::Login).then_some(self.step);
            self.line_event(step, &c, redacted);
        }
        if !matches!(end, EndReason::WriteTimeout | EndReason::ClientClosed) {
            let _ = self.flush().await;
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
        };
        let mut c = OutConv::default();
        let mut out = Vec::new();
        c.push(b"a\nb\r\nc\r", &rules, &mut out);
        c.push(b"\nd\rx\xff", &rules, &mut out);
        c.push(b"e\r", &rules, &mut out);
        c.finish(&mut out);
        assert_eq!(out, b"a\r\nb\r\nc\r\nd\r\0x\xff\xffe\r\0");
        let asis = OutputRules {
            bare_lf: BareLf::AsIs,
            bare_cr: BareCr::AsIs,
        };
        let mut c = OutConv::default();
        let mut out = Vec::new();
        c.push(b"a\nb\r", &asis, &mut out);
        assert_eq!(out, b"a\nb\r");
    }
}
