//! The `ssh` service: the rsh-proto-ssh engine attached to the farm node.
//!
//! A decoy surface with protocol `ssh` serves full sessions: the persona's identification
//! and key exchange, password and keyboard-interactive login against the persona's honey
//! accounts, then shell, exec and (refused) subsystem channels run by the command line of
//! [`shell`] over the actor's filesystem of [`actorfs`]. Everything the service loads is
//! named by its descriptor (`ssh/<profile name>`, see [`descriptor`]); host keys are
//! generated once per decoy and kept in the node's state directory ([`hostkeys`]).
//! Telemetry goes through [`telemetry`]. The `telnet` service shares the command line,
//! filesystem and telemetry modules from here. See `README.md` in this directory.

pub(crate) mod actorfs;
pub(crate) mod departed;
pub(crate) mod descriptor;
pub(crate) mod files;
pub(crate) mod forward;
pub(crate) mod hostkeys;
pub(crate) mod input;
pub(crate) mod refused;
pub(crate) mod shell;
pub(crate) mod telemetry;
pub(crate) mod twin;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, Transport};
use rsh_clishell::event::TermSize;
use rsh_proto_ssh::backend::{
    BackendRefusal, ExitStatus, SessionBackend, SessionIo, SessionKind, SessionRequest,
    SessionSignal,
};
use rsh_proto_ssh::{
    DataStream, EndReason, FileEvent, FileSink, ForwardPolicy, HostKeySet, SshEvent, SshFileSystem,
    SshHandler, SshPersona,
};
use tokio::sync::watch;

use self::departed::Departed;
use self::descriptor::{CaptureSpec, KIND_SSH_PERSONA, ServiceDescriptor};
use self::files::ActorFiles;
use self::forward::Forwarding;
use self::input::{ExecInputs, Holding, Recorded, TypedInputs};
use self::refused::RefusedData;
use self::shell::{CommandLine, ConnRuntime, RunEnd};
use self::telemetry::{Note, Pump, PumpConfig, Telemetry};
use self::twin::{Outcome, TwinConn, TwinShell};
use crate::services::{BoxedIo, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Descriptor kind of the service descriptor (`ssh/<profile name>`).
pub const KIND: &str = "ssh";

struct SshService;

impl Service for SshService {
    fn name(&self) -> &'static str {
        "ssh"
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["ssh"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(SshInstance::build(ctx)?))
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(SshService)
}

/// Loads the service descriptor of `kind` for the surface's profile.
pub(crate) fn load_descriptor(
    kind: &str,
    ctx: &DecoyContext<'_>,
) -> Result<ServiceDescriptor, String> {
    let name = ctx.binding.profile.name();
    let text = ctx
        .catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind} service descriptor {kind}/{name}: {e}"))?;
    ServiceDescriptor::from_yaml(&text)
        .map_err(|e| format!("{kind} service descriptor {kind}/{name}: {e}"))
}

/// Warnings shared by both services.
pub(crate) fn account_warnings(service: &str, ctx: &DecoyContext<'_>) -> Vec<String> {
    let persona = &ctx.persona.persona;
    let mut out = Vec::new();
    let accounts: Vec<_> = persona.accounts_for(service).collect();
    if accounts.is_empty() {
        out.push(format!(
            "no persona account accepts `{service}`: every login is refused"
        ));
    } else if !accounts.iter().any(|a| a.honey) {
        out.push(format!(
            "no honey account accepts `{service}`: logins succeed but are not flagged honey"
        ));
    }
    out
}

/// One built `ssh` surface.
pub struct SshInstance {
    profile: String,
    persona: Arc<SshPersona>,
    keys: Arc<HostKeySet>,
    cmd: Arc<CommandLine>,
    auth: Arc<HoneyAuth>,
    capture: CaptureSpec,
    grace: Duration,
    /// How long a command line may go on once its client has left.
    gone_within: Duration,
    forwarding: Option<Arc<Forwarding>>,
    /// Sessions on the decoy's twin (`twin_shell`).
    twin_shell: Option<Arc<TwinShell>>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for SshInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshInstance")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl SshInstance {
    /// Builds the instance: descriptor, engine persona, host keys, command line.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let desc = load_descriptor(KIND, ctx)?;
        let text = ctx
            .catalog
            .descriptor(KIND_SSH_PERSONA, &desc.persona)
            .map_err(|e| format!("ssh persona: {e}"))?;
        let persona: SshPersona = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("ssh persona {}: {e}", desc.persona))?;
        let decoy = ctx.decoy.id.to_string();
        let keys = hostkeys::load(
            &desc.host_keys,
            &decoy,
            ctx.catalog,
            ctx.shared.env.as_ref(),
        )?;
        rsh_proto_ssh::check_configuration(&persona, &keys)
            .map_err(|e| format!("ssh persona {}: {e}", desc.persona))?;
        let mut warnings = account_warnings("ssh", ctx);
        let offered = &persona.kexinit.server_host_key_algorithms;
        for k in keys.keys() {
            let t = k.key_type();
            if !offered
                .iter()
                .any(|a| keys.for_algorithm(a).is_some_and(|x| x.key_type() == t))
            {
                warnings.push(format!(
                    "host key {t} is not used by any algorithm the persona offers"
                ));
            }
        }
        let mut cmd = CommandLine::build(&desc, ctx)?;
        warnings.extend(cmd.warnings().iter().cloned());
        cmd.set_account_umasks(persona.account_umasks.clone());
        if (persona.sftp.is_some() || persona.scp.is_some()) && !cmd.has_filesystem() {
            warnings.push(
                "the persona serves SFTP or SCP but the command line has no filesystem: \
                 those requests go to the command line and are refused"
                    .into(),
            );
        }
        if desc.tls.is_some() {
            warnings.push("tls is ignored by the ssh service".into());
        }
        let keep = desc
            .twin_shell
            .as_ref()
            .map_or(Duration::ZERO, |t| Duration::from_secs(t.keep_secs));
        let forwarding = Forwarding::build(&desc.forwarding, keep, ctx, &mut warnings);
        let twin_shell = desc
            .twin_shell
            .as_ref()
            .map(|spec| TwinShell::build(spec, &persona, ctx, &mut warnings))
            .transpose()?;
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            keys: Arc::new(keys),
            cmd: Arc::new(cmd),
            auth: Arc::new(ctx.auth.clone()),
            capture: desc.capture.clone(),
            grace: Duration::from_millis(desc.cancel_grace_ms),
            gone_within: Duration::from_millis(desc.client_gone_ms),
            forwarding,
            twin_shell,
            warnings,
        })
    }

    async fn run(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        let (telemetry, rx) = Telemetry::new(self.capture.queue, self.capture.max_queued_bytes);
        let pump = Pump::new(
            ctx.clone(),
            PumpConfig {
                protocol: "ssh",
                auth: self.auth.clone(),
                server_version: Some(self.persona.identification.version.clone()),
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
        let files = if self.persona.sftp.is_some() || self.persona.scp.is_some() {
            ActorFiles::new(rt.clone()).map(Arc::new)
        } else {
            None
        };
        let refused = Arc::new(RefusedData::new(self.capture.max_forward_bytes));
        let inputs = Arc::new(ExecInputs::new(self.capture.max_file_bytes));
        let typed = Arc::new(TypedInputs::default());
        let left = Arc::new(Departed::default());
        let twin = self.twin_shell.as_ref().map(|t| {
            t.for_connection(
                ctx.clone(),
                telemetry.clone(),
                self.capture.max_output_bytes,
            )
        });
        let handler = Arc::new(Handler {
            refused: refused.clone(),
            inputs: inputs.clone(),
            typed: typed.clone(),
            keys: self.keys.clone(),
            auth: self.auth.clone(),
            backend: Backend {
                rt: rt.clone(),
                inputs: inputs.clone(),
                typed: typed.clone(),
                left: left.clone(),
                gone_within: self.gone_within,
                twin: twin.clone(),
            },
            telemetry: telemetry.clone(),
            files,
            forward: self.forwarding.as_ref().map(|f| {
                let slot = twin.as_ref().map(|t| t.slot());
                f.for_connection(ctx.clone(), slot) as Arc<dyn ForwardPolicy>
            }),
        });
        let driver = async {
            let mut engine = Box::pin(rsh_proto_ssh::serve_connection(
                io,
                ctx.conn.clone(),
                self.persona.clone(),
                handler,
                ctx.env.clone(),
            ));
            let end = tokio::select! {
                // What stops the session is looked at before the engine: nothing more is
                // said once it has come.
                biased;
                () = ctx.cancel.cancelled() => {
                    // Let running command lines stop and their channels close, then drop
                    // the connection.
                    let active = rt.active();
                    let _ = tokio::time::timeout(self.grace, async {
                        tokio::select! {
                            _ = &mut engine => {}
                            () = active.idle() => {}
                        }
                    })
                    .await;
                    "cancelled".to_owned()
                }
                // The twin the client is on is gone: the connection goes as that of a
                // machine that went away does, with nothing said.
                () = taken_back(twin.as_deref()) => {
                    if ctx.cancel.is_cancelled() {
                        "cancelled".to_owned()
                    } else {
                        "twin_gone".to_owned()
                    }
                }
                r = &mut engine => match r {
                    // Cancelled, and the client answered the closing channels before the
                    // cancellation was seen here.
                    _ if ctx.cancel.is_cancelled() => "cancelled".to_owned(),
                    Ok(summary) => close_reason(summary.end.as_ref()),
                    Err(e) => {
                        tracing::debug!(error = %e, "ssh session failed");
                        "error".to_owned()
                    }
                },
            };
            drop(engine);
            // Those whose client left still work: what they do belongs to the connection.
            left.finish(self.gone_within.saturating_add(self.grace))
                .await;
            inputs.report(&refused, rt.telemetry()).await;
            typed.report(rt.telemetry()).await;
            refused.report(rt.telemetry()).await;
            rt.finish().await;
            if let Some(twin) = &twin {
                twin.finish().await;
            }
            rt.telemetry().close().await;
            end
        };
        let (end, ()) = tokio::join!(Box::pin(driver), Box::pin(pump.run(rx, telemetry)));
        SessionEnd::reason(end)
    }
}

/// Resolves when the twin that answers the connection is taken back.
async fn taken_back(twin: Option<&TwinConn>) {
    match twin {
        Some(twin) => twin.taken_back().await,
        None => std::future::pending().await,
    }
}

fn close_reason(end: Option<&EndReason>) -> String {
    match end {
        Some(EndReason::ClientDisconnect { .. }) => "client_disconnect",
        Some(EndReason::ClientClosed) => "client_closed",
        Some(EndReason::ServerDisconnect { .. }) => "server_disconnect",
        Some(EndReason::ServerClosed { .. }) => "server_closed",
        Some(EndReason::Io { .. }) => "io_error",
        None => "closed",
    }
    .to_owned()
}

impl ServiceInstance for SshInstance {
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

/// The engine's view of the farm for one connection.
struct Handler {
    keys: Arc<HostKeySet>,
    auth: Arc<HoneyAuth>,
    backend: Backend,
    telemetry: Telemetry,
    /// SFTP and SCP over the actor's world (personas that serve them, shell engine only).
    files: Option<Arc<ActorFiles>>,
    /// The descriptor's forwarding decisions.
    forward: Option<Arc<dyn ForwardPolicy>>,
    /// What the client sent and no program was given.
    refused: Arc<RefusedData>,
    /// What the client sent to the standard input of commands.
    inputs: Arc<ExecInputs>,
    /// What the client typed on `shell` channels.
    typed: Arc<TypedInputs>,
}

impl SshHandler for Handler {
    fn host_keys(&self) -> &HostKeySet {
        &self.keys
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn backend(&self) -> &dyn SessionBackend {
        &self.backend
    }

    fn event(&self, _conn: &ConnInfo, event: SshEvent) {
        if let Some(twin) = &self.backend.twin {
            match &event {
                SshEvent::Auth(attempt) if attempt.accepted => twin.accepted(attempt),
                SshEvent::ChannelOpen {
                    server_channel: Some(channel),
                    ..
                } => twin.retire_channel(*channel),
                SshEvent::ChannelData {
                    channel,
                    stream,
                    data,
                    ..
                } => twin.data(*channel, *stream, data),
                _ => {}
            }
        }
        // Nothing else records what no program was given, or what a command read of its
        // standard input; the rest of the channel data is in the command events. Window
        // changes and key-exchange completion carry nothing the events need.
        match &event {
            SshEvent::ChannelOpen {
                server_channel: Some(channel),
                ..
            } => {
                self.inputs.retire(*channel);
                self.typed.retire(*channel);
            }
            SshEvent::ChannelData {
                channel,
                stream: DataStream::Stdin,
                data,
                refused,
            } => {
                let input = self.inputs.add(*channel, data, *refused);
                if !*refused {
                    self.typed.add(*channel, data);
                }
                if !input && *refused {
                    self.refused.add(*channel, data);
                }
            }
            _ => {}
        }
        if matches!(
            event,
            SshEvent::ChannelData { .. }
                | SshEvent::WindowChange { .. }
                | SshEvent::KexComplete { .. }
        ) {
            return;
        }
        self.telemetry.send(Note::Ssh(Box::new(event)));
    }

    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        match self.backend.twin_files() {
            Some(files) => Some(files),
            None => self.files.clone().map(|f| f as Arc<dyn SshFileSystem>),
        }
    }

    fn file_sink(&self) -> Option<Arc<dyn FileSink>> {
        match self.backend.twin_files() {
            Some(files) => Some(files),
            None => self.files.clone().map(|f| f as Arc<dyn FileSink>),
        }
    }

    fn file_event(&self, _conn: &ConnInfo, event: FileEvent) {
        self.telemetry.send(Note::SshFile(Box::new(event)));
    }

    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        self.forward.clone()
    }
}

/// Runs the channels of one connection.
struct Backend {
    rt: Arc<ConnRuntime>,
    inputs: Arc<ExecInputs>,
    typed: Arc<TypedInputs>,
    /// The command lines that go on after their channel.
    left: Arc<Departed>,
    gone_within: Duration,
    /// Set when the descriptor hands sessions to the decoy's twin.
    twin: Option<Arc<TwinConn>>,
}

impl Backend {
    /// The twin's files, once the connection's sessions are on one.
    fn twin_files(&self) -> Option<Arc<twin::files::TwinFs>> {
        match self.twin.as_ref()?.outcome()? {
            Outcome::Twin(attached) => Some(attached.files.clone()),
            Outcome::Emulator | Outcome::Refused => None,
        }
    }
}

fn clamp16(v: u32) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}

/// The account name of a principal (`DOMAIN\user` → `user`).
pub(crate) fn account(principal: &str, username: &str) -> String {
    let p = principal.rsplit('\\').next().unwrap_or(principal);
    if p.is_empty() {
        username.to_owned()
    } else {
        p.to_owned()
    }
}

fn exit_status(end: Result<RunEnd, String>, rt: &ConnRuntime) -> ExitStatus {
    match end {
        Ok(RunEnd::Done(code)) => ExitStatus::Code {
            code: u32::try_from(code.unwrap_or(0).clamp(0, 255)).unwrap_or(0),
        },
        Ok(RunEnd::Cancelled) => ExitStatus::None,
        Err(e) => {
            rt.telemetry().send(Note::Anomaly {
                protocol: "service",
                code: "command_line_unavailable".into(),
                detail: e,
            });
            ExitStatus::Code { code: 1 }
        }
    }
}

impl SessionBackend for Backend {
    fn admit(&self, request: &SessionRequest) -> Option<BoxFuture<'static, bool>> {
        let twin = self.twin.clone()?;
        let channel = request.channel;
        match twin.outcome() {
            Some(Outcome::Twin(_)) => {
                twin.record_channel(channel);
                None
            }
            Some(Outcome::Emulator) => None,
            Some(Outcome::Refused) => Some(Box::pin(async { false })),
            // The first session of the connection: who answers is decided before it is.
            None => Some(Box::pin(async move {
                match twin.decide().await {
                    Outcome::Twin(_) => {
                        twin.record_channel(channel);
                        true
                    }
                    Outcome::Emulator => true,
                    Outcome::Refused => false,
                }
            })),
        }
    }

    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let rt = self.rt.clone();
        let user = account(&request.principal, &request.username);
        let channel = request.channel;
        if let Some(twin) = &self.twin
            && let Some(Outcome::Twin(attached)) = twin.outcome()
        {
            // What a command reads of its input is kept as the emulator keeps it; what is
            // typed into a shell is part of the shell's own record.
            let input = match &request.kind {
                SessionKind::Exec { .. } => Some(self.inputs.open(channel, &io.uploads)),
                SessionKind::Shell => None,
                SessionKind::Subsystem { name } => {
                    return Err(BackendRefusal(format!("subsystem {name:?} is not served")));
                }
            };
            return Ok(twin.run(attached.clone(), request, io, input, rt.active().enter()));
        }
        match request.kind {
            SessionKind::Subsystem { name } => {
                Err(BackendRefusal(format!("subsystem {name:?} is not served")))
            }
            SessionKind::Exec { command } => {
                // Before the engine hands the channel any data.
                let input = self.inputs.open(channel, &io.uploads);
                let left = self.left.clone();
                // A terminal's command is hung up with its client; another goes on.
                let within = request.pty.is_none().then_some(self.gone_within);
                Ok(Box::pin(async move {
                    let task_rt = rt.clone();
                    let line = |gone| async move {
                        let SessionIo {
                            stdin,
                            mut stdout,
                            mut stderr,
                            uploads,
                            ..
                        } = io;
                        let pty = request.pty.as_ref().map(|p| TermSize {
                            cols: clamp16(p.cols),
                            rows: clamp16(p.rows),
                        });
                        let stdin = Recorded::new(stdin, input);
                        task_rt
                            .exec(
                                channel,
                                &user,
                                &command,
                                pty,
                                gone,
                                Holding::new(&uploads),
                                stdin,
                                &mut stdout,
                                &mut stderr,
                            )
                            .await
                    };
                    exit_status(left.run(within, line).await, &rt)
                }))
            }
            SessionKind::Shell => {
                // Before the engine hands the channel any data.
                let typing = self.typed.open(channel);
                let left = self.left.clone();
                let within = request.pty.is_none().then_some(self.gone_within);
                Ok(Box::pin(async move {
                    let task_rt = rt.clone();
                    let line = |gone| async move {
                        let pty = request.pty.as_ref().map(|p| TermSize {
                            cols: clamp16(p.cols),
                            rows: clamp16(p.rows),
                        });
                        let SessionIo {
                            stdin,
                            stdout,
                            mut signals,
                            uploads,
                            ..
                        } = io;
                        let (wtx, wrx) =
                            watch::channel(pty.unwrap_or(TermSize { cols: 80, rows: 24 }));
                        let window = pty.map(|_| wrx);
                        let follow = async move {
                            while let Some(s) = signals.recv().await {
                                if let SessionSignal::WindowChange { cols, rows, .. } = s {
                                    let _ = wtx.send(TermSize {
                                        cols: clamp16(cols),
                                        rows: clamp16(rows),
                                    });
                                }
                            }
                            std::future::pending::<()>().await;
                        };
                        let end = tokio::select! {
                            end = task_rt.interactive_outliving(channel, &user, pty, window, gone, Some(Holding::new(&uploads)), Some(typing.took), stdin, stdout) => end,
                            () = follow => Ok(RunEnd::Done(None)),
                        };
                        if matches!(end, Ok(RunEnd::Done(_))) {
                            typing.done.store(true, Ordering::Release);
                        }
                        end
                    };
                    exit_status(left.run(within, line).await, &rt)
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_map_to_account_names() {
        assert_eq!(account("admin", "Admin"), "admin");
        assert_eq!(account("CORP\\admin", "admin"), "admin");
        assert_eq!(account("", "root"), "root");
    }

    #[test]
    fn close_reasons() {
        assert_eq!(close_reason(None), "closed");
        assert_eq!(
            close_reason(Some(&EndReason::ClientClosed)),
            "client_closed"
        );
    }
}
