//! The `telnet` service: the rsh-proto-telnet engine attached to the farm node.
//!
//! The engine plays the persona's option negotiation, banner and login dialogue and decides
//! credentials against the persona's honey accounts; after login its session backend runs
//! the same command line, per-actor filesystem and telemetry as the `ssh` service (shared
//! from `services::ssh`). The descriptor is `telnet/<profile name>`, in the format of
//! `services::ssh::descriptor` (without host keys). See `services/ssh/README.md`.
//!
//! What a client had sent when it stopped taking anything, and what stands behind the end of
//! the dialogue, is recorded and not served (the engine says so with its `unanswered` event):
//! login lines and passwords as `line` and `credential` events, session lines as `command`
//! events, each with `answered: false`; a command also says `executed: false`. So do the lines
//! the command line was given and had not run when the session ended (the ones typed behind a
//! command still running when the client hung up, say).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, TlsUpgrader, Transport};
use rsh_clishell::event::{ShellEvent, TermSize};
use rsh_core::event::{
    CommandDetail, CommandExecution, CredentialAttempt, LineCommand, LineDetail, Payload, Process,
};
use rsh_proto_telnet::{
    BackendContext, BackendExit, BackendInput, BackendIo, EndReason, InputMode, SessionBackend,
    Stage, TelnetEvent, TelnetEventKind, TelnetHandler, TelnetPersona,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::ssh::descriptor::{CaptureSpec, KIND_TELNET_PERSONA};
use super::ssh::shell::{CommandLine, ConnRuntime, RunEnd, on_own_task};
use super::ssh::telemetry::{Note, Pump, PumpConfig, Telemetry};
use super::ssh::{account_warnings, load_descriptor};
use crate::events::Emitter;
use crate::services::{BoxedIo, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::redact::cut_bytes;
use crate::shared::tls::{ServiceTls, StartTls};

/// Descriptor kind of the service descriptor (`telnet/<profile name>`).
pub const KIND: &str = "telnet";
/// Buffer between the engine's channels and the command line's byte streams.
const PIPE_BYTES: usize = 64 * 1024;
/// Telemetry notes on their way to the pump.
const FORWARDED: usize = 16;
/// Longest text copied into an event field.
const MAX_FIELD: usize = 4096;
/// Most words of an unserved command listed as its arguments.
const MAX_WORDS: usize = 256;

struct TelnetService;

impl Service for TelnetService {
    fn name(&self) -> &'static str {
        "telnet"
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["telnet"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(TelnetInstance::build(ctx)?))
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(TelnetService)
}

/// One built `telnet` surface.
pub struct TelnetInstance {
    profile: String,
    persona: Arc<TelnetPersona>,
    cmd: Arc<CommandLine>,
    auth: Arc<HoneyAuth>,
    capture: CaptureSpec,
    grace: Duration,
    /// The TLS `START_TLS` upgrades to (the surface's `tls` block, else the descriptor's).
    tls: Option<Arc<ServiceTls>>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for TelnetInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelnetInstance")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl TelnetInstance {
    /// Builds the instance: descriptor, engine persona, command line.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let desc = load_descriptor(KIND, ctx)?;
        let text = ctx
            .catalog
            .descriptor(KIND_TELNET_PERSONA, &desc.persona)
            .map_err(|e| format!("telnet persona: {e}"))?;
        let persona: TelnetPersona = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("telnet persona {}: {e}", desc.persona))?;
        persona
            .validate()
            .map_err(|e| format!("telnet persona {}: {e}", desc.persona))?;
        let mut warnings = account_warnings("telnet", ctx);
        if !desc.host_keys.is_empty() {
            warnings.push("host_keys are ignored by the telnet service".into());
        }
        let cmd = CommandLine::build(&desc, ctx)?;
        if persona.session.input_mode == InputMode::Line && !cmd.prompts_without_pty() {
            warnings.push(
                "line input mode with a dialect that shows no prompt without a terminal: \
                 the client sees no prompt"
                    .into(),
            );
        }
        warnings.extend(cmd.warnings().iter().cloned());
        if !desc.forwarding.is_persona_only() {
            warnings.push("forwarding is ignored by the telnet service".into());
        }
        let tls = crate::shared::tls::resolve_tls(ctx, desc.tls.as_ref(), &mut warnings)?;
        match (&persona.negotiation.start_tls, &tls) {
            (Some(_), None) => warnings.push(
                "the persona negotiates START_TLS but neither the surface nor the descriptor \
                 names tls: its subnegotiations are recorded only"
                    .into(),
            ),
            (None, Some(_)) => {
                warnings.push("the persona never negotiates START_TLS: tls is unused".into());
            }
            _ => {}
        }
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            cmd: Arc::new(cmd),
            auth: Arc::new(ctx.auth.clone()),
            capture: desc.capture.clone(),
            grace: Duration::from_millis(desc.cancel_grace_ms),
            tls,
            warnings,
        })
    }

    async fn run(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (telemetry, rx) = Telemetry::new(self.capture.queue, self.capture.max_queued_bytes);
        let pump = Pump::new(
            ctx.clone(),
            PumpConfig {
                protocol: "telnet",
                auth: self.auth.clone(),
                server_version: None,
                capture: self.capture.clone(),
                honeytokens: self.cmd.honeytoken_paths(),
                tokens: self.cmd.tokens(),
            },
        );
        let rt = Arc::new(ConnRuntime::new(
            self.cmd.clone(),
            telemetry.clone(),
            ctx.conn.clone(),
            ctx.env.clone(),
            ctx.cancel.clone(),
            ctx.actor.as_deref(),
        ));
        let shutdown = CancellationToken::new();
        let typed = Arc::new(Mutex::new(Typed::default()));
        let (to_pump, forwarded) = mpsc::channel(FORWARDED);
        let forward = forward(rx, to_pump, typed.clone(), ctx.emitter.clone());
        let handler = Arc::new(Handler {
            typed,
            auth: self.auth.clone(),
            backend: Backend {
                rt: rt.clone(),
                mode: self.persona.session.input_mode,
            },
            telemetry: telemetry.clone(),
            emitter: ctx.emitter.clone(),
            unanswered: AtomicBool::new(false),
            shutdown: shutdown.clone(),
            tls: self
                .tls
                .as_ref()
                .filter(|_| self.persona.negotiation.start_tls.is_some())
                .map(|t| StartTls::new(t.clone(), ctx.clone(), Arc::new(telemetry.clone()))),
        });
        let driver = async {
            let mut engine = Box::pin(rsh_proto_telnet::serve_connection(
                io,
                ctx.conn.clone(),
                self.persona.clone(),
                handler,
                ctx.env.clone(),
            ));
            let (end, summary) = tokio::select! {
                // First, because the command line may already have ended on the same token.
                biased;
                () = ctx.cancel.cancelled() => {
                    // The command line stops on the same token; the engine is asked to end
                    // (also at the login prompt) and given the grace period to do so.
                    shutdown.cancel();
                    let summary = match tokio::time::timeout(self.grace, &mut engine).await {
                        Ok(Ok(s)) => Some(s),
                        _ => None,
                    };
                    ("cancelled".to_owned(), summary)
                }
                r = &mut engine => match r {
                    Ok(s) => (close_reason(&s.end_reason).to_owned(), Some(s)),
                    Err(e) => {
                        tracing::debug!(error = %e, "telnet session failed");
                        ("error".to_owned(), None)
                    }
                },
            };
            drop(engine);
            if let Some(s) = summary {
                rt.telemetry().send(Note::TelnetSummary(Box::new(s)));
            }
            rt.finish().await;
            rt.telemetry().close().await;
            end
        };
        let (end, (), ()) = tokio::join!(
            Box::pin(driver),
            forward,
            Box::pin(pump.run(forwarded, telemetry))
        );
        SessionEnd::reason(end)
    }
}

fn close_reason(end: &EndReason) -> &'static str {
    match end {
        EndReason::ClientClosed => "client_closed",
        EndReason::LoginLimit => "login_limit",
        EndReason::LoginTimeout => "login_timeout",
        EndReason::IdleTimeout => "idle_timeout",
        EndReason::SessionIdleTimeout => "session_idle_timeout",
        EndReason::SessionLimit => "session_limit",
        EndReason::InputLimit => "input_limit",
        EndReason::OverLongLine => "over_long_line",
        EndReason::Interrupted => "interrupted",
        EndReason::BackendExit(_) => "backend_exit",
        EndReason::WriteTimeout => "write_timeout",
        EndReason::Shutdown => "shutdown",
        EndReason::IoError { .. } => "io_error",
    }
}

impl ServiceInstance for TelnetInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.run(io, ctx))
    }
}

/// The session lines the command line was given and has not run, oldest first.
#[derive(Default)]
struct Typed {
    lines: VecDeque<Vec<u8>>,
}

impl Typed {
    /// The command line ran `text`: that line, and those before it (read by a command, or
    /// erased), are no longer waiting.
    fn ran(&mut self, text: &str) {
        for ran in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
            let found = self
                .lines
                .iter()
                .position(|l| String::from_utf8_lossy(l).trim() == ran);
            if let Some(i) = found {
                self.lines.drain(..=i);
            }
        }
    }
}

/// Passes the session's telemetry to the pump, noting what the command line runs. At the end,
/// what it was given and never ran is reported as not executed.
async fn forward(
    mut rx: mpsc::Receiver<Note>,
    to_pump: mpsc::Sender<Note>,
    typed: Arc<Mutex<Typed>>,
    emitter: Arc<Emitter>,
) {
    let seen = |note: &Note| {
        if let Note::Shell { record, .. } = note
            && let ShellEvent::CommandLine { raw, .. } = &record.event
        {
            typed.lock().ran(&raw.text);
        }
    };
    while let Some(note) = rx.recv().await {
        if !matches!(note, Note::Close) {
            seen(&note);
            if to_pump.send(note).await.is_err() {
                return;
            }
            continue;
        }
        while let Ok(late) = rx.try_recv() {
            seen(&late);
            if !matches!(late, Note::Close) && to_pump.send(late).await.is_err() {
                return;
            }
        }
        let left = std::mem::take(&mut typed.lock().lines);
        for event in left.iter().filter_map(|l| not_run(&emitter, l)) {
            if to_pump.send(Note::Event(Box::new(event))).await.is_err() {
                return;
            }
        }
        let _ = to_pump.send(Note::Close).await;
        return;
    }
}

/// The `command` event of a session line that was not run. `None` for an empty one, which
/// asks for nothing.
fn not_run(emitter: &Emitter, line: &[u8]) -> Option<rsh_core::event::Event> {
    let text = String::from_utf8_lossy(line);
    let words: Vec<String> = text
        .split_whitespace()
        .take(MAX_WORDS)
        .map(|w| cut_bytes(w, MAX_FIELD))
        .collect();
    words.first()?;
    let mut detail = CommandDetail {
        interface: Some("shell".into()),
        ..CommandDetail::default()
    };
    detail.extra.insert("channel".into(), json!(0));
    detail.extra.insert("answered".into(), json!(false));
    detail.extra.insert("executed".into(), json!(false));
    let process = Process {
        command_line: Some(cut_bytes(&text, MAX_FIELD)),
        name: words.first().cloned(),
        args: Some(words),
        ..Process::default()
    };
    Some(
        emitter.transaction_event(Payload::Command(CommandExecution {
            process,
            detail: Some(detail),
        })),
    )
}

struct Handler {
    typed: Arc<Mutex<Typed>>,
    auth: Arc<HoneyAuth>,
    backend: Backend,
    telemetry: Telemetry,
    emitter: Arc<Emitter>,
    /// The engine said that what follows is not served.
    unanswered: AtomicBool,
    shutdown: CancellationToken,
    /// `START_TLS` through the farm's TLS persona, with handshake capture.
    tls: Option<StartTls>,
}

impl TelnetHandler for Handler {
    fn on_event(&self, _conn: &ConnInfo, event: &TelnetEvent) {
        if matches!(event.kind, TelnetEventKind::Unanswered { .. }) {
            self.unanswered.store(true, Ordering::Relaxed);
            return;
        }
        if self.unanswered.load(Ordering::Relaxed)
            && let Some(event) = self.unserved(&event.kind)
        {
            self.telemetry.send(Note::Event(Box::new(event)));
            return;
        }
        // A session line is about to be given to the command line.
        if let TelnetEventKind::Line {
            stage: Stage::Session,
            edited,
            redacted: false,
            ..
        } = &event.kind
            && !String::from_utf8_lossy(edited).trim().is_empty()
        {
            self.typed.lock().lines.push_back(edited.clone());
        }
        // Credentials, login-dialogue lines and anomalies become events; session lines are
        // reported by the command line, negotiation by the summary's fingerprint.
        let keep = matches!(
            &event.kind,
            TelnetEventKind::Credential { .. }
                | TelnetEventKind::Anomaly { .. }
                | TelnetEventKind::Line {
                    stage: Stage::Login,
                    ..
                }
        );
        if keep {
            self.telemetry.send(Note::Telnet(Box::new(event.clone())));
        }
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn backend(&self) -> &dyn SessionBackend {
        &self.backend
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }

    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_ref().map(|t| t as &dyn TlsUpgrader)
    }
}

impl Handler {
    /// The event of something the client sent that is recorded and not served. The command
    /// line never saw it, so it is built here; `None` for what needs no mark.
    fn unserved(&self, kind: &TelnetEventKind) -> Option<rsh_core::event::Event> {
        match kind {
            TelnetEventKind::Credential {
                step,
                credential,
                username_raw,
                decision: _,
                attempt,
            } => {
                // A login that was not served was not judged either.
                let mut c = CredentialAttempt::from_captured("telnet", credential, None);
                c.credential.honey_account = Some(self.auth.is_honey_credential(credential));
                let extra = &mut c.credential.extra;
                extra.insert("step".into(), json!(step));
                extra.insert("attempt".into(), json!(attempt));
                if let Some(raw) = username_raw {
                    extra.insert("username_hex".into(), json!(hex::encode(raw)));
                }
                extra.insert("answered".into(), json!(false));
                Some(self.emitter.event(Payload::Credential(c)))
            }
            TelnetEventKind::Line {
                stage: Stage::Login,
                step,
                edited,
                redacted: false,
                end,
                fate,
                ..
            } => {
                let text = cut_bytes(&String::from_utf8_lossy(edited), MAX_FIELD);
                let mut line = LineDetail {
                    protocol: Some("telnet".into()),
                    verb: Some("login".into()),
                    argument: Some(text.clone()),
                    raw: Some(text),
                    state: Some("login".into()),
                    ..LineDetail::default()
                };
                line.extra.insert("step".into(), json!(step));
                line.extra.insert("end".into(), json!(end));
                line.extra.insert("fate".into(), json!(fate));
                line.extra.insert("answered".into(), json!(false));
                Some(
                    self.emitter
                        .event(Payload::Line(LineCommand { line, email: None })),
                )
            }
            TelnetEventKind::Line {
                stage: Stage::Session,
                edited,
                ..
            } => not_run(&self.emitter, edited),
            _ => None,
        }
    }
}

struct Backend {
    rt: Arc<ConnRuntime>,
    mode: InputMode,
}

fn account(principal: &str, username: Option<&str>) -> String {
    let p = principal.rsplit('\\').next().unwrap_or(principal);
    if p.is_empty() {
        username.unwrap_or_default().to_owned()
    } else {
        p.to_owned()
    }
}

impl SessionBackend for Backend {
    fn run(&self, ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit> {
        let rt = self.rt.clone();
        let mode = self.mode;
        Box::pin(async move {
            let user = account(&ctx.principal, ctx.username.as_deref());
            let size = ctx
                .window
                .map(|(cols, rows)| TermSize { cols, rows })
                .unwrap_or(TermSize { cols: 80, rows: 24 });
            // Raw mode: the command line edits and echoes as on a terminal. Line mode: the
            // engine edits and echoes, the command line gets whole lines.
            let pty = (mode == InputMode::Raw).then_some(size);
            let (wtx, wrx) = watch::channel(size);
            let window = pty.map(|_| wrx);
            let BackendIo { mut input, output } = io;
            let (ours, theirs) = tokio::io::duplex(PIPE_BYTES);
            let (mut ours_r, mut ours_w) = tokio::io::split(ours);
            let (theirs_r, theirs_w) = tokio::io::split(theirs);
            let feed = async move {
                while let Some(i) = input.recv().await {
                    let bytes: Option<Bytes> = match i {
                        BackendInput::Data(b) => Some(b),
                        BackendInput::Line(b) => {
                            let mut v = Vec::with_capacity(b.len().saturating_add(1));
                            v.extend_from_slice(&b);
                            v.push(b'\n');
                            Some(Bytes::from(v))
                        }
                        BackendInput::WindowSize { cols, rows } => {
                            let _ = wtx.send(TermSize { cols, rows });
                            None
                        }
                        BackendInput::Interrupt => Some(Bytes::from_static(b"\x03")),
                        BackendInput::EndOfFile => Some(Bytes::from_static(b"\x04")),
                        BackendInput::Eof => break,
                        BackendInput::TerminalType(_) | BackendInput::Break => None,
                    };
                    if let Some(b) = bytes
                        && ours_w.write_all(&b).await.is_err()
                    {
                        break;
                    }
                }
                let _ = ours_w.shutdown().await;
                std::future::pending::<()>().await;
            };
            let drain = async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match ours_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk = Bytes::copy_from_slice(buf.get(..n).unwrap_or_default());
                            if output.send(chunk).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            };
            let task_rt = rt.clone();
            let command_line = on_own_task(async move {
                task_rt
                    .interactive(0, &user, pty, window, theirs_r, theirs_w)
                    .await
            });
            let session = async {
                tokio::select! {
                    end = command_line => end.and_then(|r| r),
                    () = feed => Ok(RunEnd::Done(None)),
                }
            };
            let (end, ()) = tokio::join!(session, drain);
            match end {
                Ok(_) => BackendExit::Closed,
                Err(e) => {
                    rt.telemetry().send(Note::Anomaly {
                        protocol: "service",
                        code: "command_line_unavailable".into(),
                        detail: e.clone(),
                    });
                    BackendExit::Error(e)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_map_to_account_names() {
        assert_eq!(account("admin", Some("ADMIN")), "admin");
        assert_eq!(account("", Some("root")), "root");
        assert_eq!(account("", None), "");
    }

    #[test]
    fn close_reasons_are_snake_case() {
        assert_eq!(close_reason(&EndReason::ClientClosed), "client_closed");
        assert_eq!(close_reason(&EndReason::Shutdown), "shutdown");
    }
}
