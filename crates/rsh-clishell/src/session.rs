//! A session: the terminal front end wired to an engine over async byte streams.
//!
//! [`ShellSession::run`] takes any reader and writer (an SSH channel, a telnet stream after
//! option negotiation, a test duplex) and plays the decoy's login session: banner, prompt,
//! line editing, command execution with timed output, paging, signals, logout. It never
//! binds or listens, and nothing read is acted on outside the engine's virtual state.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, ConnInfo, Env};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::cli::{CliEngine, CliPersona, CompiledCli};
use crate::cmd::{CmdEngine, CmdPersona, CompiledCmd};
use crate::engine::{FlushResult, InputLine, Interaction, OutputChunk, Response, SessionCtx};
use crate::error::DialectError;
use crate::event::{EndReason, EngineKind, ResponseSource, ShellEvent, SignalKind, TermSize};
use crate::hooks::{Hooks, InputAllowance};
use crate::limits::Limits;
use crate::raw::RawText;
use crate::shell::{CompiledShell, ShellEngine, ShellFs, ShellPersona, StdinKind};
use crate::term::{
    CompletionResult, EditOutcome, LineAssist, LineEditor, Pager, PagerStep, TerminalSpec,
    translate_newlines,
};

/// What every session needs besides its dialect and persona.
#[derive(Clone)]
pub struct SessionParams {
    pub conn: ConnInfo,
    pub env: Arc<dyn Env>,
    pub hooks: Hooks,
    pub limits: Limits,
}

impl std::fmt::Debug for SessionParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionParams")
            .field("session_id", &self.conn.session_id)
            .field("limits", &self.limits)
            .finish()
    }
}

/// How the client attached.
#[derive(Debug, Default)]
pub struct SessionOptions {
    /// `Some(size)` when the client requested a terminal (PTY); `None` for line mode.
    pub pty: Option<TermSize>,
    /// Sleep for the delays carried by responses (turn off only in tests or replays).
    pub skip_delays: bool,
    /// Terminal size changes (SSH `window-change`, telnet NAWS).
    pub window: Option<watch::Receiver<TermSize>>,
}

/// The engine behind a session.
#[derive(Debug)]
pub enum Engine {
    Cli(Box<CliEngine>),
    Shell(Box<ShellEngine>),
    Cmd(Box<CmdEngine>),
}

impl Engine {
    fn kind(&self) -> EngineKind {
        match self {
            Self::Cli(_) => EngineKind::Cli,
            Self::Shell(_) => EngineKind::Shell,
            Self::Cmd(_) => EngineKind::Cmd,
        }
    }

    fn dialect_name(&self) -> String {
        match self {
            Self::Cli(e) => e.dialect_name().to_owned(),
            Self::Shell(e) => e.dialect_name().to_owned(),
            Self::Cmd(e) => e.dialect_name().to_owned(),
        }
    }

    fn prompt(&mut self) -> String {
        match self {
            Self::Cli(e) => e.prompt(),
            Self::Shell(e) => e.prompt(),
            Self::Cmd(e) => e.prompt(),
        }
    }

    fn banner(&mut self) -> Option<String> {
        match self {
            Self::Cli(e) => e.banner(),
            Self::Shell(e) => e.banner(),
            Self::Cmd(e) => e.banner(),
        }
    }

    fn logout_text(&mut self) -> Option<String> {
        match self {
            Self::Cli(e) => e.logout_text(),
            Self::Shell(e) => e.logout_text(),
            Self::Cmd(e) => e.logout_text(),
        }
    }

    fn set_size(&mut self, size: TermSize) {
        match self {
            Self::Cli(e) => e.set_size(size),
            Self::Shell(e) => e.set_size(size),
            Self::Cmd(e) => e.set_size(size),
        }
    }

    fn set_tty(&mut self, tty: bool) {
        match self {
            Self::Shell(e) => e.set_tty(tty),
            Self::Cmd(e) => e.set_tty(tty),
            Self::Cli(_) => {}
        }
    }

    /// The history a line belongs to when the terminal keeps one per mode.
    fn history_scope(&self) -> Option<&str> {
        match self {
            Self::Cli(e) => Some(e.mode()),
            Self::Shell(_) | Self::Cmd(_) => None,
        }
    }

    fn set_interactive(&mut self, on: bool) {
        if let Self::Shell(e) = self {
            e.set_interactive(on);
        }
    }

    /// Only the Unix-like shell reads standard input.
    fn set_stdin(&mut self, kind: StdinKind) {
        if let Self::Shell(e) = self {
            e.set_stdin(kind);
        }
    }

    fn cancel_pending(&mut self) {
        if let Self::Shell(e) = self {
            e.cancel_pending();
        }
    }

    fn flush_pending(&mut self) {
        if let Self::Shell(e) = self {
            e.flush_pending();
        }
    }

    async fn end_of_input(&mut self, io: &mut dyn Interaction) -> Option<Response> {
        match self {
            Self::Shell(e) => e.end_of_input(io).await,
            Self::Cli(_) | Self::Cmd(_) => None,
        }
    }

    fn page_rows(&self) -> Option<u16> {
        match self {
            Self::Cli(e) => e.page_rows(),
            Self::Shell(_) | Self::Cmd(_) => None,
        }
    }

    async fn execute(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        match self {
            Self::Cli(e) => e.execute(raw, io).await,
            Self::Shell(e) => e.execute(raw, io).await,
            Self::Cmd(e) => e.execute(raw, io).await,
        }
    }

    async fn suspend(&mut self, io: &mut dyn Interaction) -> Option<Response> {
        match self {
            Self::Cli(e) => Some(e.suspend(io).await),
            Self::Shell(_) | Self::Cmd(_) => None,
        }
    }
}

impl LineAssist for Engine {
    fn complete(&self, before_cursor: &[u8]) -> CompletionResult {
        match self {
            Self::Cli(e) => e.complete(before_cursor),
            Self::Shell(e) => e.complete(before_cursor),
            Self::Cmd(e) => e.complete(before_cursor),
        }
    }

    fn help(&self, before_cursor: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Cli(e) => e.help(before_cursor),
            Self::Shell(e) => e.help(before_cursor),
            Self::Cmd(e) => e.help(before_cursor),
        }
    }
}

/// What happened in a session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub engine: EngineKind,
    pub dialect: String,
    pub commands: u64,
    pub misses: u64,
    /// A default answer was given to a miss: the session may have looked wrong.
    pub degraded: bool,
    /// A hook answered with generated text.
    pub synthetic: bool,
    pub end_reason: Option<EndReason>,
    /// The CLI configuration model after the actor's changes.
    pub final_config: Option<Json>,
    /// The shell's working directory at the end.
    pub cwd: Option<String>,
}

/// Result of an exec-style command (no terminal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: i32,
    /// The output in order, with the delays the caller should honour between chunks.
    pub chunks: Vec<OutputChunk>,
    pub source: ResponseSource,
}

/// One emulated login session.
#[derive(Debug)]
pub struct ShellSession {
    engine: Engine,
    ctx: Arc<SessionCtx>,
    terminal: TerminalSpec,
    pty: Option<TermSize>,
    skip_delays: bool,
    window: Option<watch::Receiver<TermSize>>,
    departed: Option<watch::Receiver<bool>>,
    size: TermSize,
    commands: u64,
    end: Option<EndReason>,
    started: bool,
}

impl ShellSession {
    /// A session on a network-appliance CLI. `user` is the authenticated principal.
    pub fn cli(
        dialect: Arc<CompiledCli>,
        persona: CliPersona,
        user: &str,
        params: SessionParams,
        options: SessionOptions,
    ) -> Self {
        let ctx = Arc::new(SessionCtx::new(
            params.conn,
            params.env,
            params.hooks,
            params.limits,
            user,
        ));
        let terminal = dialect.dialect.terminal.clone();
        let size = options.pty.unwrap_or(terminal.default_size);
        let engine = Engine::Cli(Box::new(CliEngine::new(
            dialect,
            persona,
            ctx.clone(),
            size,
        )));
        Self::assemble(engine, ctx, terminal, size, options)
    }

    /// A session on a Unix-like shell over `fs`. Fails if the persona's login is not in the
    /// virtual `/etc/passwd`.
    pub fn shell(
        dialect: Arc<CompiledShell>,
        persona: ShellPersona,
        fs: Box<dyn ShellFs>,
        params: SessionParams,
        options: SessionOptions,
    ) -> Result<Self, DialectError> {
        let user = persona.login.clone();
        let ctx = Arc::new(SessionCtx::new(
            params.conn,
            params.env,
            params.hooks,
            params.limits,
            &user,
        ));
        let terminal = dialect.dialect.terminal.clone();
        let size = options.pty.unwrap_or(terminal.default_size);
        let engine = ShellEngine::new(
            dialect,
            persona,
            fs,
            ctx.clone(),
            options.pty.is_some(),
            size,
        )?;
        Ok(Self::assemble(
            Engine::Shell(Box::new(engine)),
            ctx,
            terminal,
            size,
            options,
        ))
    }

    /// A Windows `cmd.exe` session over `fs` (webshells, remote shells). Fails if the
    /// persona's directory is not on a dialect drive or does not exist in `fs`.
    pub fn cmd(
        dialect: Arc<CompiledCmd>,
        persona: CmdPersona,
        fs: Box<dyn ShellFs>,
        params: SessionParams,
        options: SessionOptions,
    ) -> Result<Self, DialectError> {
        let user = persona.user.clone();
        let ctx = Arc::new(SessionCtx::new(
            params.conn,
            params.env,
            params.hooks,
            params.limits,
            &user,
        ));
        let terminal = dialect.dialect.terminal.clone();
        let size = options.pty.unwrap_or(terminal.default_size);
        let engine = CmdEngine::new(
            dialect,
            persona,
            fs,
            ctx.clone(),
            options.pty.is_some(),
            size,
        )?;
        Ok(Self::assemble(
            Engine::Cmd(Box::new(engine)),
            ctx,
            terminal,
            size,
            options,
        ))
    }

    fn assemble(
        engine: Engine,
        ctx: Arc<SessionCtx>,
        terminal: TerminalSpec,
        size: TermSize,
        options: SessionOptions,
    ) -> Self {
        Self {
            engine,
            ctx,
            terminal,
            pty: options.pty,
            skip_delays: options.skip_delays,
            window: options.window,
            departed: None,
            size,
            commands: 0,
            end: None,
            started: false,
        }
    }

    /// Tells the session how it learns that its client has left, when its work is to go on
    /// all the same: from the moment `departed` reads true, nothing is slept and nothing is
    /// written any more. The work goes on until the input already received is used up and
    /// its budgets allow; bounding the time is the caller's.
    pub fn outlive(&mut self, departed: watch::Receiver<bool>) {
        self.departed = Some(departed);
    }

    /// Accounts for the client's input the session holds: what `cat` gathers for a file, a
    /// script read from standard input, lines typed for a command. A tool that only measures
    /// its input, and one that passes it straight to the client, hold nothing. Only the
    /// Unix-like shell reads input.
    pub fn allow_input(&mut self, allowance: Box<dyn InputAllowance>) {
        if let Engine::Shell(e) = &mut self.engine {
            e.allow_input(allowance);
        }
    }

    /// The engine (for inspection after the session).
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Session state shared with the engine.
    pub fn ctx(&self) -> &Arc<SessionCtx> {
        &self.ctx
    }

    /// The shell's filesystem, to persist the actor's changes.
    pub fn into_fs(self) -> Option<Box<dyn ShellFs>> {
        match self.engine {
            Engine::Shell(e) => Some(e.into_fs()),
            Engine::Cmd(e) => Some(e.into_fs()),
            Engine::Cli(_) => None,
        }
    }

    /// What happened so far.
    pub fn summary(&self) -> SessionSummary {
        SessionSummary {
            engine: self.engine.kind(),
            dialect: self.engine.dialect_name(),
            commands: self.commands,
            misses: self.ctx.misses(),
            degraded: self.ctx.degraded(),
            synthetic: self.ctx.synthetic(),
            end_reason: self.end,
            final_config: match &self.engine {
                Engine::Cli(e) => Some(e.config().clone()),
                Engine::Shell(_) | Engine::Cmd(_) => None,
            },
            cwd: match &self.engine {
                Engine::Shell(e) => Some(e.cwd()),
                Engine::Cmd(e) => Some(e.cwd()),
                Engine::Cli(_) => None,
            },
        }
    }

    fn start(&mut self, pty: bool) {
        if self.started {
            return;
        }
        self.started = true;
        self.ctx.emit(ShellEvent::SessionStarted {
            engine: self.engine.kind(),
            dialect: self.engine.dialect_name(),
            pty,
            term: pty.then_some(self.size),
            user: self.ctx.user.clone(),
        });
    }

    fn finish(&mut self, reason: EndReason) -> SessionSummary {
        self.end = Some(reason);
        tracing::debug!(
            session = %self.ctx.conn.session_id,
            ?reason,
            commands = self.commands,
            degraded = self.ctx.degraded(),
            "command-line session ended"
        );
        self.ctx.emit(ShellEvent::SessionEnded {
            reason,
            commands: self.commands,
            degraded: self.ctx.degraded(),
            synthetic: self.ctx.synthetic(),
        });
        self.summary()
    }

    fn report_output(&self, resp: &Response) {
        let seq = self.ctx.seq();
        for (i, c) in resp.chunks.iter().enumerate() {
            if c.bytes.is_empty() {
                continue;
            }
            self.ctx.emit(ShellEvent::Output {
                seq,
                chunk: u32::try_from(i).unwrap_or(u32::MAX),
                delay_ms: c.delay_ms,
                source: resp.source,
                stream: c.stream.name().to_owned(),
                text: RawText::from_bytes(&c.bytes),
            });
        }
    }

    /// Runs one command without a terminal (SSH `exec`, webshell). Delays are returned in
    /// the chunks, not slept.
    pub async fn exec(&mut self, command: &[u8]) -> ExecResult {
        self.start(false);
        self.engine.set_tty(false);
        self.engine.set_interactive(false);
        self.commands += 1;
        self.ctx.next_seq();
        let mut none = crate::engine::NoInteraction;
        let resp = self.engine.execute(command, &mut none).await;
        self.report_output(&resp);
        self.finish(EndReason::ExecComplete);
        ExecResult {
            stdout: resp.stdout(),
            stderr: resp.stderr(),
            exit_status: resp.exit_status,
            chunks: resp.chunks,
            source: resp.source,
        }
    }

    /// Runs one command with its standard input (SSH `exec`), writing its output as it is
    /// produced, delays slept. `input` is read only as commands ask for it, so what is left
    /// in it afterwards was read by nothing. Only the Unix-like shell reads input.
    ///
    /// Without a pseudo-terminal the bytes are taken as they are, and `output` and `errors`
    /// receive the two streams. With one ([`SessionOptions::pty`]), lines go through the
    /// line discipline (echo, `^C`, `^D`), everything is written to `output`, and the end of
    /// `input` is a hang-up: the command reading keeps what it got and nothing after it runs.
    ///
    /// A write that fails ends no work: the command runs to its end and the returned result
    /// holds its whole output. Dropping the future does end it; a caller that wants the
    /// command's effects when the client leaves ends `input`, signals
    /// [`ShellSession::outlive`] and waits.
    pub async fn exec_with_input<R, W, E>(
        &mut self,
        command: &[u8],
        input: R,
        output: W,
        errors: E,
    ) -> ExecResult
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
        E: AsyncWrite + Unpin + Send,
    {
        let pty = self.pty.is_some();
        self.start(pty);
        self.engine.set_tty(pty);
        self.engine.set_interactive(false);
        self.commands += 1;
        self.ctx.next_seq();
        let resp = if pty {
            self.engine.set_stdin(StdinKind::Terminal);
            let mut io = self.term_io(input, output);
            let resp = self.engine.execute(command, &mut io).await;
            self.report_output(&resp);
            io.write_chunks(resp.unflushed()).await;
            let _ = io.output.flush().await;
            self.window = io.window.take();
            resp
        } else {
            self.engine.set_stdin(StdinKind::Stream);
            let mut io = StreamIo {
                input,
                output,
                errors,
                ended: false,
                output_failed: false,
                skip_delays: self.skip_delays,
                max_delay_ms: self.ctx.limits.max_delay_ms,
                departed: self.departed.clone(),
            };
            let resp = self.engine.execute(command, &mut io).await;
            self.report_output(&resp);
            io.write_chunks(resp.unflushed()).await;
            let _ = io.output.flush().await;
            let _ = io.errors.flush().await;
            resp
        };
        self.engine.set_stdin(StdinKind::Closed);
        self.finish(EndReason::ExecComplete);
        ExecResult {
            stdout: resp.stdout(),
            stderr: resp.stderr(),
            exit_status: resp.exit_status,
            chunks: resp.chunks,
            source: resp.source,
        }
    }

    fn term_io<R, W>(&mut self, input: R, output: W) -> TermIo<R, W> {
        let pty = self.pty.is_some();
        let limits = &self.ctx.limits;
        TermIo {
            input,
            output,
            inbuf: VecDeque::new(),
            editor: LineEditor::new(&self.terminal, limits.max_line_bytes, limits.max_history),
            newline: if pty {
                self.terminal.newline.as_bytes().to_vec()
            } else {
                b"\n".to_vec()
            },
            pty,
            skip_delays: self.skip_delays,
            max_delay_ms: limits.max_delay_ms,
            max_line: limits.max_plain_line_bytes,
            cut: 0,
            max_pending: limits.max_pending_input,
            interrupt_keys: self
                .terminal
                .compiled_keymap()
                .into_iter()
                .filter(|(_, a)| *a == crate::term::EditAction::Interrupt)
                .map(|(k, _)| k)
                .filter(|k| !k.is_empty())
                .collect(),
            interrupt_text: self.terminal.texts.interrupt.clone().into_bytes(),
            idle: limits.idle_timeout_secs.map(Duration::from_secs),
            timed_out: false,
            failed: false,
            ended: false,
            window: self.window.take(),
            resized: None,
            departed: self.departed.clone(),
        }
    }

    /// Serves the session over a bidirectional stream.
    pub async fn serve(&mut self, io: impl rsh_base::Io) -> SessionSummary {
        let (r, w) = tokio::io::split(io);
        self.run(r, w).await
    }

    /// Plays the session until logout, end of input, idle timeout or a limit.
    pub async fn run<R, W>(&mut self, input: R, output: W) -> SessionSummary
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let pty = self.pty.is_some();
        self.start(pty);
        self.engine.set_tty(pty);
        self.engine.set_interactive(true);
        let mut io = self.term_io(input, output);
        let reason = self.run_loop(&mut io).await;
        // A command still being typed when the session ends: at end of input the shell
        // reads it as it stands, else it is only reported.
        if reason == EndReason::EndOfInput
            && let Some(resp) = self.engine.end_of_input(&mut io).await
        {
            self.report_output(&resp);
            io.write_response(&resp, None, self.size.cols).await;
        }
        self.engine.flush_pending();
        let _ = io.output.flush().await;
        self.window = io.window.take();
        self.finish(reason)
    }

    fn apply_resize<R, W>(&mut self, io: &mut TermIo<R, W>)
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        if let Some(size) = io.poll_window()
            && size.cols > 0
            && size.rows > 0
        {
            self.size = size;
            self.engine.set_size(size);
            self.ctx.emit(ShellEvent::WindowChanged { size });
        }
    }

    /// Reports what lines read without a terminal lost to the length limit.
    fn report_cut<R, W>(&self, io: &mut TermIo<R, W>) {
        let cut = std::mem::take(&mut io.cut);
        if cut > 0 {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "line_truncated".to_owned(),
                detail: format!("{cut} bytes"),
            });
        }
    }

    async fn run_loop<R, W>(&mut self, io: &mut TermIo<R, W>) -> EndReason
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let max_commands = self.ctx.limits.max_commands_per_session;
        if let Some(b) = self.engine.banner() {
            io.write_text(b.as_bytes()).await;
        }
        // Per-mode histories other than the current one (bounded number of modes).
        let mut hist_store: indexmap::IndexMap<String, std::collections::VecDeque<Vec<u8>>> =
            indexmap::IndexMap::new();
        let mut hist_scope = self.engine.history_scope().unwrap_or_default().to_owned();
        loop {
            if io.failed {
                return EndReason::IoError;
            }
            if self.commands >= max_commands {
                return EndReason::CommandLimit;
            }
            self.apply_resize(io);
            let prompt = self.engine.prompt();
            let show_prompt = io.pty || self.terminal.prompt_without_pty;
            if show_prompt {
                io.write_raw(prompt.as_bytes()).await;
            }
            if io.editor.per_mode_history()
                && let Some(scope) = self.engine.history_scope()
                && scope != hist_scope
            {
                let next = hist_store.shift_remove(scope).unwrap_or_default();
                let prev = io.editor.swap_history(next);
                if hist_store.len() < 64 {
                    hist_store.insert(std::mem::replace(&mut hist_scope, scope.to_owned()), prev);
                } else {
                    hist_scope = scope.to_owned();
                }
            }
            let line = if io.pty {
                io.editor.begin(prompt.as_bytes());
                let requeued = io.editor.take_requeued();
                io.requeue(requeued);
                match io.edit_line(&self.engine).await {
                    Some(o) => o,
                    None => return io.end_reason(),
                }
            } else {
                match io.read_plain_line().await {
                    Some(l) => EditOutcome::Line(l),
                    None => return io.end_reason(),
                }
            };
            match line {
                EditOutcome::Line(l) => {
                    self.commands += 1;
                    self.ctx.next_seq();
                    self.report_cut(io);
                    let resp = self.engine.execute(&l, io).await;
                    // Lines the command itself read.
                    self.report_cut(io);
                    self.report_output(&resp);
                    let page = match (&self.terminal.pager, self.engine.page_rows()) {
                        (Some(spec), Some(rows)) if io.pty && resp.paged => {
                            Some((spec.clone(), rows))
                        }
                        _ => None,
                    };
                    io.write_response(&resp, page, self.size.cols).await;
                    if resp.logout {
                        if let Some(t) = self.engine.logout_text() {
                            io.write_text(t.as_bytes()).await;
                        }
                        return EndReason::Logout;
                    }
                }
                EditOutcome::Interrupt => {
                    self.engine.cancel_pending();
                    self.ctx.emit(ShellEvent::Signal {
                        kind: SignalKind::Interrupt,
                    });
                }
                EditOutcome::Eof => {
                    self.ctx.emit(ShellEvent::Signal {
                        kind: SignalKind::EndOfFile,
                    });
                    // At a continuation prompt it ends the command, not the shell.
                    match self.engine.end_of_input(io).await {
                        Some(resp) => {
                            self.report_output(&resp);
                            io.write_response(&resp, None, self.size.cols).await;
                            if resp.logout {
                                return EndReason::Logout;
                            }
                        }
                        None => return EndReason::Logout,
                    }
                }
                EditOutcome::Suspend => {
                    self.ctx.emit(ShellEvent::Signal {
                        kind: SignalKind::Suspend,
                    });
                    if let Some(resp) = self.engine.suspend(io).await {
                        self.report_output(&resp);
                        io.write_response(&resp, None, self.size.cols).await;
                        if resp.logout {
                            return EndReason::Logout;
                        }
                    }
                }
            }
        }
    }
}

/// Whether the client of a session that goes on without it has left.
fn has_left(departed: &Option<watch::Receiver<bool>>) -> bool {
    departed.as_ref().is_some_and(|d| *d.borrow())
}

/// Resolves when the client leaves; never for a session that does not outlive its client.
async fn departure(departed: &mut Option<watch::Receiver<bool>>) {
    let left = match departed {
        Some(d) => d.wait_for(|gone| *gone).await.is_ok(),
        None => false,
    };
    // A signal dropped without having been given says nothing.
    if !left {
        std::future::pending::<()>().await;
    }
}

/// Sleeps `ms`, or until the client leaves.
async fn pause(departed: &mut Option<watch::Receiver<bool>>, ms: u64) {
    tokio::select! {
        () = tokio::time::sleep(Duration::from_millis(ms)) => {}
        () = departure(departed) => {}
    }
}

/// Terminal I/O state of a running session.
struct TermIo<R, W> {
    input: R,
    output: W,
    inbuf: VecDeque<u8>,
    editor: LineEditor,
    newline: Vec<u8>,
    pty: bool,
    skip_delays: bool,
    max_delay_ms: u64,
    /// Longest line read without a terminal.
    max_line: usize,
    /// Bytes dropped from such lines and not reported yet.
    cut: u64,
    max_pending: usize,
    /// Key sequences bound to the interrupt action.
    interrupt_keys: Vec<Vec<u8>>,
    /// What the terminal shows for the interrupt key.
    interrupt_text: Vec<u8>,
    idle: Option<Duration>,
    timed_out: bool,
    failed: bool,
    /// The input stream is closed.
    ended: bool,
    window: Option<watch::Receiver<TermSize>>,
    resized: Option<TermSize>,
    departed: Option<watch::Receiver<bool>>,
}

impl<R, W> TermIo<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    fn end_reason(&self) -> EndReason {
        if self.failed {
            EndReason::IoError
        } else if self.timed_out {
            EndReason::IdleTimeout
        } else {
            EndReason::EndOfInput
        }
    }

    fn poll_window(&mut self) -> Option<TermSize> {
        if let Some(rx) = &mut self.window
            && rx.has_changed().unwrap_or(false)
        {
            self.resized = Some(*rx.borrow_and_update());
        }
        self.resized.take()
    }

    fn requeue(&mut self, bytes: Vec<u8>) {
        for b in bytes.into_iter().rev() {
            self.inbuf.push_front(b);
        }
    }

    /// Next input byte; `None` at end of input, on error, or after the idle timeout.
    async fn next_byte(&mut self) -> Option<u8> {
        if let Some(b) = self.inbuf.pop_front() {
            return Some(b);
        }
        if self.failed {
            return None;
        }
        let mut buf = [0u8; 1024];
        let read = self.input.read(&mut buf);
        let n = match self.idle {
            Some(d) => match tokio::time::timeout(d, read).await {
                Ok(r) => r,
                Err(_) => {
                    self.timed_out = true;
                    return None;
                }
            },
            None => read.await,
        };
        match n {
            Ok(0) => {
                self.ended = true;
                None
            }
            Ok(n) => {
                self.inbuf.extend(buf.get(..n).unwrap_or_default());
                self.inbuf.pop_front()
            }
            Err(_) => {
                self.failed = true;
                None
            }
        }
    }

    async fn write_raw(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.failed || has_left(&self.departed) {
            return;
        }
        if self.output.write_all(bytes).await.is_err() || self.output.flush().await.is_err() {
            self.failed = true;
        }
    }

    /// Writes engine text (`\n` line ends) translated for the terminal.
    async fn write_text(&mut self, bytes: &[u8]) {
        let t = translate_newlines(bytes, &self.newline);
        self.write_raw(&t).await;
    }

    async fn delay(&mut self, ms: u64) {
        let ms = ms.min(self.max_delay_ms);
        if ms > 0 && !self.skip_delays {
            pause(&mut self.departed, ms).await;
        }
    }

    async fn write_chunks(&mut self, chunks: &[OutputChunk]) {
        for c in chunks {
            self.delay(c.delay_ms).await;
            self.write_text(&c.bytes).await;
        }
    }

    /// Whether type-ahead holds the interrupt key; if so the type-ahead is discarded (as a
    /// terminal flushes its input on an interrupt) and the interrupt is echoed.
    async fn take_interrupt(&mut self) -> bool {
        let buf: Vec<u8> = self.inbuf.iter().copied().collect();
        let hit = self
            .interrupt_keys
            .iter()
            .any(|k| buf.windows(k.len()).any(|w| w == k.as_slice()));
        if hit {
            self.inbuf.clear();
            let t = self.interrupt_text.clone();
            self.write_raw(&t).await;
        }
        hit
    }

    /// Sleeps `ms` while reading type-ahead; true if the interrupt key arrives.
    async fn delay_interruptible(&mut self, ms: u64) -> bool {
        if self.take_interrupt().await {
            return true;
        }
        let ms = ms.min(self.max_delay_ms);
        if ms == 0 || self.skip_delays || self.failed || has_left(&self.departed) {
            return false;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
        let mut eof = false;
        loop {
            if eof {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {}
                    () = departure(&mut self.departed) => {}
                }
                return false;
            }
            let mut buf = [0u8; 256];
            let read = tokio::select! {
                r = tokio::time::timeout_at(deadline, self.input.read(&mut buf)) => r,
                () = departure(&mut self.departed) => return false,
            };
            match read {
                Err(_) => return false,
                Ok(Ok(0)) => {
                    eof = true;
                    self.ended = true;
                }
                Ok(Ok(n)) => {
                    let room = self.max_pending.saturating_sub(self.inbuf.len());
                    self.inbuf
                        .extend(buf.get(..n.min(room)).unwrap_or_default());
                    if self.take_interrupt().await {
                        return true;
                    }
                }
                Ok(Err(_)) => {
                    self.failed = true;
                    return false;
                }
            }
        }
    }

    async fn write_response(
        &mut self,
        resp: &Response,
        page: Option<(crate::term::PagerSpec, u16)>,
        cols: u16,
    ) {
        let Some((spec, rows)) = page else {
            self.write_chunks(resp.unflushed()).await;
            return;
        };
        let total_delay: u64 = resp
            .unflushed()
            .iter()
            .map(|c| c.delay_ms)
            .fold(0, u64::saturating_add);
        self.delay(total_delay).await;
        let text: Vec<u8> = resp
            .unflushed()
            .iter()
            .flat_map(|c| c.bytes.iter().copied())
            .collect();
        let mut pager = Pager::new(&spec, &self.newline, &text, rows, cols);
        let mut out = Vec::new();
        pager.start(&mut out);
        self.write_raw(&out).await;
        while pager.waiting() {
            let Some(b) = self.next_byte().await else {
                return;
            };
            let mut out = Vec::new();
            let step = pager.key(b, &mut out);
            self.write_raw(&out).await;
            if step == PagerStep::Quit {
                return;
            }
        }
    }

    /// Edits one line with the line discipline.
    async fn edit_line(&mut self, assist: &(dyn LineAssist + Sync)) -> Option<EditOutcome> {
        loop {
            let b = self.next_byte().await?;
            let mut echo = Vec::new();
            let r = self.editor.feed(b, assist, &mut echo);
            self.write_raw(&echo).await;
            if let Some(r) = r {
                let rest = self.editor.take_requeued();
                self.requeue(rest);
                return Some(r);
            }
        }
    }

    /// Reads a line in line mode (no echo, no editing): up to `\n`, `\r` stripped.
    async fn read_plain_line(&mut self) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            let Some(b) = self.next_byte().await else {
                return if line.is_empty() { None } else { Some(line) };
            };
            if b == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Some(line);
            }
            if line.len() < self.max_line {
                line.push(b);
            } else {
                self.cut = self.cut.saturating_add(1);
            }
        }
    }
}

/// The streams of an `exec` without a pseudo-terminal.
struct StreamIo<R, W, E> {
    input: R,
    output: W,
    errors: E,
    ended: bool,
    output_failed: bool,
    skip_delays: bool,
    departed: Option<watch::Receiver<bool>>,
    max_delay_ms: u64,
}

/// Most bytes taken from the client's input at a time.
const INPUT_BLOCK: usize = 32 * 1024;

impl<R, W, E> StreamIo<R, W, E>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    E: AsyncWrite + Unpin + Send,
{
    async fn write_chunks(&mut self, chunks: &[OutputChunk]) {
        for c in chunks {
            let ms = c.delay_ms.min(self.max_delay_ms);
            if ms > 0 && !self.skip_delays {
                pause(&mut self.departed, ms).await;
            }
            if c.bytes.is_empty() || self.output_failed || has_left(&self.departed) {
                continue;
            }
            let wrote = match c.stream {
                crate::engine::Stream::Stdout => {
                    self.output.write_all(&c.bytes).await.is_ok()
                        && self.output.flush().await.is_ok()
                }
                crate::engine::Stream::Stderr => {
                    self.errors.write_all(&c.bytes).await.is_ok()
                        && self.errors.flush().await.is_ok()
                }
            };
            self.output_failed = !wrote;
        }
    }
}

impl<R, W, E> Interaction for StreamIo<R, W, E>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    E: AsyncWrite + Unpin + Send,
{
    fn ask<'a>(
        &'a mut self,
        _before: Vec<OutputChunk>,
        _prompt: Vec<u8>,
        _echo: bool,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        // No terminal to ask at.
        Box::pin(async { None })
    }

    fn shows_prompts(&self) -> bool {
        false
    }

    fn flush<'a>(&'a mut self, chunks: &'a [OutputChunk]) -> BoxFuture<'a, FlushResult> {
        Box::pin(async move {
            self.write_chunks(chunks).await;
            FlushResult::Written
        })
    }

    fn read_bytes<'a>(&'a mut self) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            if self.ended {
                return None;
            }
            let mut block = vec![0; INPUT_BLOCK];
            match self.input.read(&mut block).await {
                Ok(n) if n > 0 => {
                    block.truncate(n);
                    Some(block)
                }
                _ => {
                    self.ended = true;
                    None
                }
            }
        })
    }

    fn hung_up(&self) -> bool {
        self.ended
    }
}

impl<R, W> Interaction for TermIo<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    fn hung_up(&self) -> bool {
        self.ended || self.failed
    }

    fn ask<'a>(
        &'a mut self,
        before: Vec<OutputChunk>,
        prompt: Vec<u8>,
        echo: bool,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            self.write_chunks(&before).await;
            self.write_text(&prompt).await;
            if !self.pty {
                return self.read_plain_line().await;
            }
            if echo {
                self.editor.begin(&prompt);
            } else {
                self.editor.begin_secret(&prompt);
            }
            match self.edit_line(&crate::term::NoAssist).await? {
                EditOutcome::Line(l) => Some(l),
                _ => None,
            }
        })
    }

    fn flush<'a>(&'a mut self, chunks: &'a [OutputChunk]) -> BoxFuture<'a, FlushResult> {
        Box::pin(async move {
            for c in chunks {
                if self.delay_interruptible(c.delay_ms).await {
                    return FlushResult::Interrupted;
                }
                self.write_text(&c.bytes).await;
            }
            if self.take_interrupt().await {
                return FlushResult::Interrupted;
            }
            FlushResult::Written
        })
    }

    fn read_input<'a>(&'a mut self, prompt: Vec<u8>, echo: bool) -> BoxFuture<'a, InputLine> {
        Box::pin(async move {
            self.write_text(&prompt).await;
            if !self.pty {
                return match self.read_plain_line().await {
                    Some(l) => InputLine::Line(l),
                    None => InputLine::Eof,
                };
            }
            self.editor.begin_input(&prompt, echo);
            match self.edit_line(&crate::term::NoAssist).await {
                Some(EditOutcome::Line(l)) => InputLine::Line(l),
                Some(EditOutcome::Interrupt) => InputLine::Interrupt,
                Some(EditOutcome::Eof | EditOutcome::Suspend) | None => InputLine::Eof,
            }
        })
    }
}
