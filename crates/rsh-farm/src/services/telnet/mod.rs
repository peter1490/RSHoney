//! The `telnet` service: the rsh-proto-telnet engine attached to the farm node.
//!
//! The engine plays the persona's option negotiation, banner and login dialogue and decides
//! credentials against the persona's honey accounts; after login its session backend runs
//! the same command line, per-actor filesystem and telemetry as the `ssh` service (shared
//! from `services::ssh`). The descriptor is `telnet/<profile name>`, in the format of
//! `services::ssh::descriptor` (without host keys). See `services/ssh/README.md`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, TlsUpgrader, Transport};
use rsh_clishell::event::TermSize;
use rsh_proto_telnet::{
    BackendContext, BackendExit, BackendInput, BackendIo, EndReason, InputMode, SessionBackend,
    Stage, TelnetEvent, TelnetEventKind, TelnetHandler, TelnetPersona,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::ssh::descriptor::{CaptureSpec, KIND_TELNET_PERSONA};
use super::ssh::shell::{CommandLine, ConnRuntime, RunEnd, on_own_task};
use super::ssh::telemetry::{Note, Pump, PumpConfig, Telemetry};
use super::ssh::{account_warnings, load_descriptor};
use crate::services::{BoxedIo, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;
use crate::shared::tls::{ServiceTls, StartTls};

/// Descriptor kind of the service descriptor (`telnet/<profile name>`).
pub const KIND: &str = "telnet";
/// Buffer between the engine's channels and the command line's byte streams.
const PIPE_BYTES: usize = 64 * 1024;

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
        let handler = Arc::new(Handler {
            auth: self.auth.clone(),
            backend: Backend {
                rt: rt.clone(),
                mode: self.persona.session.input_mode,
            },
            telemetry: telemetry.clone(),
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
        let (end, ()) = tokio::join!(Box::pin(driver), Box::pin(pump.run(rx, telemetry)));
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

struct Handler {
    auth: Arc<HoneyAuth>,
    backend: Backend,
    telemetry: Telemetry,
    shutdown: CancellationToken,
    /// `START_TLS` through the farm's TLS persona, with handshake capture.
    tls: Option<StartTls>,
}

impl TelnetHandler for Handler {
    fn on_event(&self, _conn: &ConnInfo, event: &TelnetEvent) {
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
