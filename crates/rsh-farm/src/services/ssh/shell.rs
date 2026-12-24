//! The command line behind both shell services: an rsh-clishell session (Unix-like shell
//! or Windows `cmd.exe` over the actor's filesystem, or a network-OS CLI over the actor's
//! configuration model) wired to the farm's credentials, honeytokens and telemetry.
//!
//! [`CommandLine`] is built once per decoy version from the service descriptor;
//! [`ConnRuntime`] is one connection's state (the actor's filesystem copy, the CLI
//! configuration, the telemetry queue, the running sessions); [`ConnRuntime::interactive`]
//! and [`ConnRuntime::exec`] run one channel.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use rsh_base::{ConnInfo, Env};
use rsh_clishell::cli::{CliDialect, CliPersona, CompiledCli};
use rsh_clishell::cmd::{CmdDialect, CmdPersona, CompiledCmd};
use rsh_clishell::event::TermSize;
use rsh_clishell::hooks::{DenyFetch, FetchOutcome, HoneytokenHook, NoHoneytokens, SecretRequest};
use rsh_clishell::shell::{CompiledShell, ShellDialect, ShellPersona};
use rsh_clishell::{
    EventRecord, Hooks, Limits, SessionOptions, SessionParams, ShellEvent, ShellObserver,
    ShellSession,
};
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_vfs::{BlobStore, Manifest};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OnceCell, watch};
use tokio_util::sync::CancellationToken;

use super::actorfs::{SharedFs, Workspace, World};
use super::departed::Gone;
use super::descriptor::{
    CaptureSpec, EngineChoice, FilesystemSpec, KIND_CLI_CONFIG, KIND_CLI_DIALECT, KIND_CMD_DIALECT,
    KIND_SHELL_DIALECT, KIND_SHELL_FS, KIND_VFS_MANIFEST, ServiceDescriptor, parse_octal,
};
use super::input::Holding;
use super::telemetry::{HoneytokenPaths, Note, Telemetry, TokenCtx};
use crate::catalog::world::files;
use crate::catalog::world::{Collection, DecoyWorld};
use crate::services::DecoyContext;
use crate::shared::auth::HoneyAuth;
use crate::shared::state::MAX_VALUE_BYTES;

/// State-store profile the per-actor CLI configurations are kept under.
const CLI_STATE_PROFILE: &str = "rsh-farm/cli";
/// Largest world file kept whole in a filesystem's blob cache.
const MAX_WORLD_BLOB_CACHE: u64 = 32 << 20;

enum Prepared {
    Shell {
        dialect: Arc<CompiledShell>,
        umask: u32,
        cwd: Option<String>,
        logins: BTreeMap<String, String>,
        fallback: Option<String>,
    },
    Cli {
        dialect: Arc<CompiledCli>,
        name: String,
        config: Value,
        persist: bool,
    },
    Cmd {
        dialect: Arc<CompiledCmd>,
        /// Starting directory, Windows form.
        cwd: String,
        logins: BTreeMap<String, String>,
        uid: u32,
        gid: u32,
    },
}

/// The command line of one service instance.
pub struct CommandLine {
    engine: Prepared,
    /// By account, in place of the shell engine's umask.
    account_umasks: BTreeMap<String, u32>,
    facts: Value,
    limits: Limits,
    download: FetchOutcome,
    auth: Arc<HoneyAuth>,
    world: Option<Arc<World>>,
    tokens: Option<TokenCtx>,
    state: Arc<dyn StateStore>,
    decoy: String,
    capture: CaptureSpec,
    warnings: Vec<String>,
}

impl std::fmt::Debug for CommandLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandLine")
            .field("decoy", &self.decoy)
            .finish_non_exhaustive()
    }
}

/// Merges `src` into `dst`, `src` winning on conflicts.
fn merge(dst: &mut Value, src: &Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                match d.get_mut(k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        d.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (d, s) => *d = s.clone(),
    }
}

/// What a filesystem is built from: its manifest, its section and the store of the files
/// without text.
type WorldTree = (Manifest, FilesystemSpec, Option<Arc<dyn BlobStore>>);

/// The manifest of a filesystem with what the decoy's world adds to it, the filesystem
/// section to build it with and the store of the files without text.
fn world_tree(
    ctx: &DecoyContext<'_>,
    fs: &FilesystemSpec,
    manifest: &str,
    warnings: &mut Vec<String>,
) -> Result<WorldTree, String> {
    let mut manifest = Manifest::from_yaml(manifest).map_err(|e| format!("manifest: {e}"))?;
    let mut fs = fs.clone();
    let Some(world) = fs.world.clone() else {
        return Ok((manifest, fs, None));
    };
    let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)?;
    let merged = files::merge(
        &view,
        &world,
        &[
            Collection::FileTrees,
            Collection::Shells,
            Collection::LogStreams,
        ],
        &mut manifest,
        None,
    )
    .map_err(|e| format!("filesystem.world: {e}"))?;
    // A session works on a copy of the whole tree: a cut file would contradict what the
    // other services show.
    if merged.bytes > fs.load.max_bytes || merged.entries > fs.load.max_nodes {
        return Err(format!(
            "filesystem.world adds {} bytes in {} entries, more than filesystem.load holds \
             ({} bytes, {} objects): take fewer roots, lower world.max_file_bytes or raise the \
             load limits",
            merged.bytes, merged.entries, fs.load.max_bytes, fs.load.max_nodes
        ));
    }
    fs.config.limits.blob_cache_bytes = fs
        .config
        .limits
        .blob_cache_bytes
        .max(merged.largest.min(MAX_WORLD_BLOB_CACHE));
    warnings.extend(merged.warnings);
    Ok((manifest, fs, Some(merged.blobs)))
}

impl CommandLine {
    /// Loads the dialect, the filesystem or configuration model, and the settings the
    /// descriptor names.
    pub fn build(desc: &ServiceDescriptor, ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let spec = &desc.command_line;
        let limits = spec.limits.clone().unwrap_or_default();
        let decoy = ctx.decoy.id.to_string();
        let mut warnings = Vec::new();

        // Facts: the persona's runtime tree (without its accounts: secrets reach the command
        // line only through the filesystem or honeytokens), `hostname` from the persona,
        // then the descriptor's facts.
        let mut facts = ctx.facts.clone();
        if let Value::Object(m) = &mut facts {
            m.remove("accounts");
            if !m.contains_key("hostname")
                && let Some(h) = m
                    .get("host")
                    .and_then(|h| h.get("hostname"))
                    .and_then(Value::as_str)
            {
                let h = h.to_owned();
                m.insert("hostname".into(), Value::String(h));
            }
        }
        if !spec.facts.is_null() {
            merge(&mut facts, &spec.facts);
        }

        let world = match &desc.filesystem {
            Some(fs) => {
                let manifest = ctx
                    .catalog
                    .descriptor(KIND_VFS_MANIFEST, &fs.manifest)
                    .map_err(|e| format!("filesystem manifest: {e}"))?;
                let special = match &fs.special {
                    Some(name) => Some(
                        ctx.catalog
                            .descriptor(KIND_SHELL_FS, name)
                            .map_err(|e| format!("special files: {e}"))?,
                    ),
                    None => None,
                };
                let (manifest, fs, blobs) = world_tree(ctx, fs, &manifest, &mut warnings)?;
                Some(Arc::new(World::build(
                    &fs,
                    manifest,
                    blobs,
                    special.as_deref(),
                    &decoy,
                    ctx.shared.state.clone(),
                    ctx.shared.env.clone(),
                )?))
            }
            None => None,
        };
        if let Some(fs) = &desc.filesystem
            && let Some(w) = crate::shared::overlay::actor_quota_warning("filesystem", &fs.config)
        {
            warnings.push(w);
        }

        let engine = match spec.engine {
            EngineChoice::Shell => {
                let text = ctx
                    .catalog
                    .descriptor(KIND_SHELL_DIALECT, &spec.dialect)
                    .map_err(|e| format!("shell dialect: {e}"))?;
                let dialect = ShellDialect::from_yaml(&text)
                    .map_err(|e| format!("shell dialect {}: {e}", spec.dialect))?
                    .compile(limits.template_fuel)
                    .map_err(|e| format!("shell dialect {}: {e}", spec.dialect))?;
                if world.is_none() {
                    return Err("the shell engine needs a `filesystem` section".into());
                }
                let umask = match &spec.umask {
                    Some(u) => parse_octal(u).ok_or_else(|| format!("umask {u:?} is not octal"))?,
                    None => return Err("the shell engine needs `command_line.umask`".into()),
                };
                if spec.config.is_some() || spec.persist_config {
                    warnings.push("command_line.config is ignored by the shell engine".into());
                }
                if spec.uid.is_some() || spec.gid.is_some() {
                    warnings.push(
                        "command_line uid and gid are ignored by the shell engine (owners come \
                         from the login)"
                            .into(),
                    );
                }
                Prepared::Shell {
                    dialect,
                    umask,
                    cwd: spec.cwd.clone(),
                    logins: spec.logins.clone(),
                    fallback: spec.fallback_login.clone(),
                }
            }
            EngineChoice::Cli => {
                let text = ctx
                    .catalog
                    .descriptor(KIND_CLI_DIALECT, &spec.dialect)
                    .map_err(|e| format!("cli dialect: {e}"))?;
                let dialect = CliDialect::from_yaml(&text)
                    .map_err(|e| format!("cli dialect {}: {e}", spec.dialect))?
                    .compile(limits.template_fuel)
                    .map_err(|e| format!("cli dialect {}: {e}", spec.dialect))?;
                let config = match &spec.config {
                    Some(name) => {
                        let text = ctx
                            .catalog
                            .descriptor(KIND_CLI_CONFIG, name)
                            .map_err(|e| format!("cli configuration: {e}"))?;
                        serde_yaml_ng::from_str::<Value>(&text)
                            .map_err(|e| format!("cli configuration {name}: {e}"))?
                    }
                    None => {
                        warnings.push("the cli engine runs without a configuration model".into());
                        Value::Object(serde_json::Map::new())
                    }
                };
                if world.is_some() {
                    warnings.push("the filesystem section is not used by the cli engine".into());
                }
                if spec.umask.is_some()
                    || !spec.logins.is_empty()
                    || spec.fallback_login.is_some()
                    || spec.uid.is_some()
                    || spec.gid.is_some()
                {
                    warnings.push("shell-only command_line settings are ignored by the cli".into());
                }
                Prepared::Cli {
                    dialect,
                    name: spec.dialect.clone(),
                    config,
                    persist: spec.persist_config,
                }
            }
            EngineChoice::Cmd => {
                // No built-in dialect: the descriptor names one, and a missing or invalid one
                // stops the service here.
                let text = ctx
                    .catalog
                    .descriptor(KIND_CMD_DIALECT, &spec.dialect)
                    .map_err(|e| format!("cmd dialect: {e}"))?;
                let dialect = CmdDialect::from_yaml(&text)
                    .map_err(|e| format!("cmd dialect {}: {e}", spec.dialect))?
                    .compile(limits.template_fuel)
                    .map_err(|e| format!("cmd dialect {}: {e}", spec.dialect))?;
                if world.is_none() {
                    return Err("the cmd engine needs a `filesystem` section".into());
                }
                let Some(cwd) = spec.cwd.clone() else {
                    return Err(
                        "the cmd engine needs `command_line.cwd` (Windows form, `C:\\...`)".into(),
                    );
                };
                let drive = cwd
                    .chars()
                    .next()
                    .filter(|_| cwd.chars().nth(1) == Some(':'))
                    .map(|c| c.to_ascii_uppercase());
                if !drive.is_some_and(|d| dialect.drives.iter().any(|(l, _)| *l == d)) {
                    return Err(format!(
                        "command_line.cwd {cwd:?} is not on a drive of cmd dialect {}",
                        spec.dialect
                    ));
                }
                if spec.umask.is_some() || spec.fallback_login.is_some() {
                    warnings.push("umask and fallback_login are ignored by the cmd engine".into());
                }
                if spec.config.is_some() || spec.persist_config {
                    warnings.push("command_line.config is ignored by the cmd engine".into());
                }
                Prepared::Cmd {
                    dialect,
                    cwd,
                    logins: spec.logins.clone(),
                    uid: spec.uid.unwrap_or(0),
                    gid: spec.gid.unwrap_or(0),
                }
            }
        };

        let tokens = (!spec.honeytokens.is_empty()).then(|| TokenCtx {
            source: ctx.shared.honeytokens.clone(),
            decoy: decoy.clone(),
            profile: ctx.binding.profile.to_string(),
            kinds: Arc::new(spec.honeytokens.clone()),
        });
        if matches!(spec.download_outcome, FetchOutcome::Fetched { .. }) {
            warnings.push(
                "download_outcome `fetched` answers every download with the same body".into(),
            );
        }
        Ok(Self {
            engine,
            account_umasks: BTreeMap::new(),
            facts,
            limits,
            download: spec.download_outcome.clone(),
            auth: Arc::new(ctx.auth.clone()),
            world,
            tokens,
            state: ctx.shared.state.clone(),
            decoy,
            capture: desc.capture.clone(),
            warnings,
        })
    }

    /// Problems that do not prevent serving.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Honeytoken files of the filesystem.
    pub fn honeytoken_paths(&self) -> Arc<HoneytokenPaths> {
        self.world
            .as_ref()
            .map(|w| w.honeytokens())
            .unwrap_or_default()
    }

    /// Template honeytokens.
    pub fn tokens(&self) -> Option<TokenCtx> {
        self.tokens.clone()
    }

    /// Whether the command line works on the per-actor filesystem the POSIX way (the
    /// `shell` engine): only then are SFTP and SCP served over it. The `cmd` engine works on
    /// the world too, but through drive letters SFTP and SCP would not show.
    pub fn has_filesystem(&self) -> bool {
        matches!(self.engine, Prepared::Shell { .. }) && self.world.is_some()
    }

    /// Most bytes of file content the connection's copy of the world holds (0 without a
    /// filesystem).
    pub fn max_file_bytes(&self) -> u64 {
        self.world.as_ref().map(|w| w.max_bytes()).unwrap_or(0)
    }

    /// The umasks the protocol persona states by account: a session that runs as one of
    /// them has it in place of the descriptor's, in the shell and the file transfers.
    pub fn set_account_umasks(&mut self, masks: BTreeMap<String, u32>) {
        self.account_umasks = masks;
    }

    /// The file-creation mask of a shell engine's session that runs as `login`.
    pub fn umask_of(&self, login: &str) -> Option<u32> {
        match &self.engine {
            Prepared::Shell { umask, .. } => {
                Some(self.account_umasks.get(login).copied().unwrap_or(*umask))
            }
            Prepared::Cli { .. } | Prepared::Cmd { .. } => None,
        }
    }

    /// The virtual logins a typed user name maps to, in the order the shell tries them
    /// (`logins`, then the name itself, then `fallback_login`).
    pub fn login_candidates(&self, username: &str) -> Vec<String> {
        match &self.engine {
            Prepared::Shell {
                logins, fallback, ..
            } => {
                let login = logins
                    .get(username)
                    .cloned()
                    .unwrap_or_else(|| username.to_owned());
                let mut out = vec![login];
                if let Some(f) = fallback
                    && !out.contains(f)
                {
                    out.push(f.clone());
                }
                out
            }
            Prepared::Cmd { logins, .. } => vec![
                logins
                    .get(username)
                    .cloned()
                    .unwrap_or_else(|| username.to_owned()),
            ],
            Prepared::Cli { .. } => Vec::new(),
        }
    }

    /// Whether the dialect shows a prompt to a client without a terminal (line-mode Telnet).
    pub fn prompts_without_pty(&self) -> bool {
        match &self.engine {
            Prepared::Shell { dialect, .. } => dialect.dialect.terminal.prompt_without_pty,
            Prepared::Cli { dialect, .. } => dialect.dialect.terminal.prompt_without_pty,
            Prepared::Cmd { dialect, .. } => dialect.dialect.terminal.prompt_without_pty,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hooks
// ---------------------------------------------------------------------------------------------

struct TokenHook(TokenCtx);

impl HoneytokenHook for TokenHook {
    fn secret(&self, req: &SecretRequest<'_>) -> Option<String> {
        let r = self.0.token(req.placement)?;
        self.0.source.value(&r)
    }
}

/// Forwards command-line events to the telemetry queue; captures a written file's content
/// before its event so the file event can reference the stored body.
struct CaptureObserver {
    channel: u32,
    telemetry: Telemetry,
    fs: Option<SharedFs>,
    max_file: usize,
}

impl ShellObserver for CaptureObserver {
    fn on_event(&self, record: &EventRecord) {
        if let (ShellEvent::FileWritten { path, .. }, Some(fs)) = (&record.event, &self.fs)
            && let Some((data, truncated)) = fs.content(path, self.max_file)
        {
            self.telemetry.send_written(path.clone(), data, truncated);
        }
        self.telemetry.send(Note::Shell {
            channel: self.channel,
            record: Box::new(record.clone()),
        });
    }
}

// ---------------------------------------------------------------------------------------------
// One connection
// ---------------------------------------------------------------------------------------------

/// Count of running command-line sessions, to let a cancelled connection save its state.
#[derive(Debug, Default)]
pub struct Active {
    n: AtomicUsize,
    idle: Notify,
}

/// Decrements [`Active`] on drop.
pub struct ActiveGuard(Arc<Active>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.n.fetch_sub(1, Ordering::AcqRel);
        self.0.idle.notify_waiters();
    }
}

impl Active {
    /// Registers a running session.
    pub fn enter(self: &Arc<Self>) -> ActiveGuard {
        self.n.fetch_add(1, Ordering::AcqRel);
        ActiveGuard(self.clone())
    }

    /// Resolves when no session runs.
    pub async fn idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.n.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// How a channel's command line ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// The session ended by itself (logout, end of input, limit); exit code when known.
    Done(Option<i32>),
    /// The connection was cancelled.
    Cancelled,
}

/// One connection's command-line state.
pub struct ConnRuntime {
    cmd: Arc<CommandLine>,
    workspace: Option<Workspace>,
    telemetry: Telemetry,
    conn: ConnInfo,
    env: Arc<dyn Env>,
    cancel: CancellationToken,
    actor: String,
    active: Arc<Active>,
    cli_config: OnceCell<Value>,
    final_config: Mutex<Option<Value>>,
}

impl std::fmt::Debug for ConnRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnRuntime")
            .field("session", &self.conn.session_id)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

/// The actor key of a session: the attributed actor, or the session itself.
pub fn actor_key(actor: Option<&str>, session: &str) -> String {
    match actor {
        Some(a) if !a.is_empty() => a.to_owned(),
        _ => format!("session:{session}"),
    }
}

impl ConnRuntime {
    /// The state of one connection.
    pub fn new(
        cmd: Arc<CommandLine>,
        telemetry: Telemetry,
        conn: ConnInfo,
        env: Arc<dyn Env>,
        cancel: CancellationToken,
        actor: Option<&str>,
    ) -> Self {
        let actor = actor_key(actor, &conn.session_id);
        let workspace = cmd
            .world
            .as_ref()
            .map(|w| Workspace::new(w.clone(), &actor, &conn.session_id));
        Self {
            cmd,
            workspace,
            telemetry,
            conn,
            env,
            cancel,
            actor,
            active: Arc::new(Active::default()),
            cli_config: OnceCell::new(),
            final_config: Mutex::new(None),
        }
    }

    /// The running-session counter.
    pub fn active(&self) -> Arc<Active> {
        self.active.clone()
    }

    /// The telemetry queue.
    pub fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    /// The command line of the instance.
    pub fn command_line(&self) -> &CommandLine {
        &self.cmd
    }

    /// Time and randomness.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.env
    }

    /// The connection's copy of the actor's world, loading it on first use (`None` without a
    /// filesystem). The SFTP and SCP file system works on the same copy as the channels'
    /// command lines, saved by [`ConnRuntime::finish`].
    pub async fn files(&self) -> Option<Result<SharedFs, String>> {
        let ws = self.workspace.as_ref()?;
        Some(ws.fs().await)
    }

    /// The copy when it is already loaded.
    pub fn loaded_files(&self) -> Option<SharedFs> {
        self.workspace.as_ref().and_then(Workspace::loaded)
    }

    fn cli_key(&self, name: &str) -> StateKey {
        StateKey {
            decoy: self.cmd.decoy.clone(),
            profile: CLI_STATE_PROFILE.to_owned(),
            scope: ScopeKey::Actor(self.actor.clone()),
            name: format!("config/{name}"),
        }
    }

    async fn cli_config(&self, name: &str, base: &Value, persist: bool) -> Value {
        self.cli_config
            .get_or_init(|| async {
                if persist
                    && let Ok(Some(v)) = self.cmd.state.get(&self.cli_key(name)).await
                    && v.is_object()
                {
                    return v;
                }
                base.clone()
            })
            .await
            .clone()
    }

    fn hooks(&self, channel: u32, fs: Option<SharedFs>) -> Hooks {
        Hooks {
            fetch: Arc::new(DenyFetch(self.cmd.download.clone())),
            honeytokens: match &self.cmd.tokens {
                Some(t) => Arc::new(TokenHook(t.clone())),
                None => Arc::new(NoHoneytokens),
            },
            auth: self.cmd.auth.clone(),
            observer: Arc::new(CaptureObserver {
                channel,
                telemetry: self.telemetry.clone(),
                fs,
                max_file: self.cmd.capture.max_file_bytes,
            }),
            ..Hooks::default()
        }
    }

    /// Opens a command-line session for `username` on `channel`.
    async fn open(
        &self,
        channel: u32,
        username: &str,
        pty: Option<TermSize>,
        window: Option<watch::Receiver<TermSize>>,
    ) -> Result<ShellSession, String> {
        let options = || SessionOptions {
            pty,
            skip_delays: false,
            window: window.clone(),
        };
        match &self.cmd.engine {
            Prepared::Shell {
                dialect,
                umask,
                cwd,
                logins,
                fallback,
            } => {
                let ws = self
                    .workspace
                    .as_ref()
                    .ok_or_else(|| "no filesystem".to_owned())?;
                let fs = ws.fs().await?;
                let report = ws.load_report();
                if report.skipped > 0 && channel_is_first(channel) {
                    self.telemetry.send(Note::Anomaly {
                        protocol: "service",
                        code: "world_partly_loaded".into(),
                        detail: format!(
                            "{} entries left out of the session's copy: {}",
                            report.skipped,
                            report.first_error.unwrap_or_default()
                        ),
                    });
                }
                let login = logins
                    .get(username)
                    .cloned()
                    .unwrap_or_else(|| username.to_owned());
                let mut candidates = vec![login];
                if let Some(f) = fallback
                    && !candidates.contains(f)
                {
                    candidates.push(f.clone());
                }
                let mut last = String::from("no login");
                for login in candidates {
                    let umask = self
                        .cmd
                        .account_umasks
                        .get(&login)
                        .copied()
                        .unwrap_or(*umask);
                    let persona = ShellPersona {
                        facts: self.cmd.facts.clone(),
                        login,
                        cwd: cwd.clone(),
                        umask,
                        pid: None,
                    };
                    let params = SessionParams {
                        conn: self.conn.clone(),
                        env: self.env.clone(),
                        hooks: self.hooks(channel, Some(fs.clone())),
                        limits: self.cmd.limits.clone(),
                    };
                    match ShellSession::shell(
                        dialect.clone(),
                        persona,
                        Box::new(fs.clone()),
                        params,
                        options(),
                    ) {
                        Ok(s) => return Ok(s),
                        Err(e) => last = e.to_string(),
                    }
                }
                Err(last)
            }
            Prepared::Cli {
                dialect,
                name,
                config,
                persist,
            } => {
                let config = self.cli_config(name, config, *persist).await;
                let persona = CliPersona {
                    facts: self.cmd.facts.clone(),
                    config,
                };
                let params = SessionParams {
                    conn: self.conn.clone(),
                    env: self.env.clone(),
                    hooks: self.hooks(channel, None),
                    limits: self.cmd.limits.clone(),
                };
                Ok(ShellSession::cli(
                    dialect.clone(),
                    persona,
                    username,
                    params,
                    options(),
                ))
            }
            Prepared::Cmd {
                dialect,
                cwd,
                logins,
                uid,
                gid,
            } => {
                let ws = self
                    .workspace
                    .as_ref()
                    .ok_or_else(|| "no filesystem".to_owned())?;
                let fs = ws.fs().await?;
                let report = ws.load_report();
                if report.skipped > 0 && channel_is_first(channel) {
                    self.telemetry.send(Note::Anomaly {
                        protocol: "service",
                        code: "world_partly_loaded".into(),
                        detail: format!(
                            "{} entries left out of the session's copy: {}",
                            report.skipped,
                            report.first_error.unwrap_or_default()
                        ),
                    });
                }
                let persona = CmdPersona {
                    facts: self.cmd.facts.clone(),
                    user: logins
                        .get(username)
                        .cloned()
                        .unwrap_or_else(|| username.to_owned()),
                    cwd: cwd.clone(),
                    uid: *uid,
                    gid: *gid,
                };
                let params = SessionParams {
                    conn: self.conn.clone(),
                    env: self.env.clone(),
                    hooks: self.hooks(channel, Some(fs.clone())),
                    limits: self.cmd.limits.clone(),
                };
                ShellSession::cmd(dialect.clone(), persona, Box::new(fs), params, options())
                    .map_err(|e| e.to_string())
            }
        }
    }

    fn keep_config(&self, session: &ShellSession) {
        if let Some(c) = session.summary().final_config {
            *self.final_config.lock() = Some(c);
        }
    }

    /// A command line cut because it went on too long after its client had left.
    fn overstayed(&self, channel: u32) -> RunEnd {
        self.telemetry.send(Note::Anomaly {
            protocol: "service",
            code: "command_outlived_its_client".into(),
            detail: format!(
                "channel {channel}: still running when the time it has without its client \
                 was up"
            ),
        });
        RunEnd::Cancelled
    }

    /// Runs an interactive session over `input` and `output` until it ends or the
    /// connection is cancelled.
    pub async fn interactive<R, W>(
        &self,
        channel: u32,
        username: &str,
        pty: Option<TermSize>,
        window: Option<watch::Receiver<TermSize>>,
        input: R,
        output: W,
    ) -> Result<RunEnd, String>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        self.interactive_outliving(channel, username, pty, window, None, None, input, output)
            .await
    }

    /// [`ConnRuntime::interactive`] for a session that, with `gone`, outlives its client: it
    /// is told when that has left and ends once it has read what the client sent. What it
    /// holds of that is accounted in `held`.
    #[allow(clippy::too_many_arguments)]
    pub async fn interactive_outliving<R, W>(
        &self,
        channel: u32,
        username: &str,
        pty: Option<TermSize>,
        window: Option<watch::Receiver<TermSize>>,
        gone: Option<Gone>,
        held: Option<Holding>,
        input: R,
        output: W,
    ) -> Result<RunEnd, String>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        if self.cancel.is_cancelled() {
            return Ok(RunEnd::Cancelled);
        }
        let _guard = self.active.enter();
        // The command line's futures are large: keep them on the heap.
        let mut session = Box::pin(self.open(channel, username, pty, window)).await?;
        if let Some(gone) = &gone {
            session.outlive(gone.left.clone());
        }
        if let Some(held) = held {
            session.allow_input(Box::new(held));
        }
        let end = tokio::select! {
            _ = Box::pin(session.run(input, output)) => RunEnd::Done(None),
            () = self.cancel.cancelled() => RunEnd::Cancelled,
            () = Gone::overstayed(gone) => self.overstayed(channel),
        };
        self.keep_config(&session);
        self.telemetry.send(Note::Flush {
            channel,
            exit_code: None,
        });
        Ok(end)
    }

    /// Runs one command with `input` as its standard input, writing its output (with the
    /// dialect's delays) to `stdout` and `stderr`. With `pty` (`ssh -t host command`) the
    /// input goes through the terminal and both streams go to `stdout`, the terminal, with
    /// the dialect's line endings. With `gone` (no terminal) the command outlives its
    /// client.
    #[allow(clippy::too_many_arguments)]
    pub async fn exec<R, W1, W2>(
        &self,
        channel: u32,
        username: &str,
        command: &[u8],
        pty: Option<TermSize>,
        gone: Option<Gone>,
        held: Holding,
        input: R,
        stdout: &mut W1,
        stderr: &mut W2,
    ) -> Result<RunEnd, String>
    where
        R: AsyncRead + Unpin + Send,
        W1: AsyncWrite + Unpin + Send,
        W2: AsyncWrite + Unpin + Send,
    {
        if self.cancel.is_cancelled() {
            return Ok(RunEnd::Cancelled);
        }
        let _guard = self.active.enter();
        let mut session = Box::pin(self.open(channel, username, pty, None)).await?;
        if let Some(gone) = &gone {
            session.outlive(gone.left.clone());
        }
        session.allow_input(Box::new(held));
        let end = tokio::select! {
            r = Box::pin(session.exec_with_input(command, input, stdout, stderr)) => {
                RunEnd::Done(Some(r.exit_status))
            }
            () = self.cancel.cancelled() => RunEnd::Cancelled,
            () = Gone::overstayed(gone) => self.overstayed(channel),
        };
        self.keep_config(&session);
        self.telemetry.send(Note::Flush {
            channel,
            exit_code: match end {
                RunEnd::Done(c) => c.map(i64::from),
                RunEnd::Cancelled => None,
            },
        });
        Ok(end)
    }

    /// Saves the actor's filesystem and configuration changes. Call once, after every
    /// channel has ended.
    pub async fn finish(&self) {
        if let Some(ws) = &self.workspace
            && let Some(report) = Box::pin(ws.persist()).await
            && report.skipped > 0
        {
            self.telemetry.send(Note::Anomaly {
                protocol: "service",
                code: "world_partly_saved".into(),
                detail: format!(
                    "{} changes not saved: {}",
                    report.skipped,
                    report.first_error.unwrap_or_default()
                ),
            });
        }
        let config = self.final_config.lock().take();
        if let (Prepared::Cli { name, persist, .. }, Some(config)) = (&self.cmd.engine, config)
            && *persist
        {
            let size = serde_json::to_vec(&config)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if size > MAX_VALUE_BYTES {
                self.telemetry.send(Note::Anomaly {
                    protocol: "service",
                    code: "cli_config_not_saved".into(),
                    detail: format!("configuration of {size} bytes exceeds the state bound"),
                });
            } else if let Err(e) = self.cmd.state.put(&self.cli_key(name), config, None).await {
                self.telemetry.send(Note::Anomaly {
                    protocol: "service",
                    code: "cli_config_not_saved".into(),
                    detail: e.to_string(),
                });
            }
        }
    }
}

/// Runs `fut` on its own task and waits for it; the task is aborted when the returned future
/// is dropped (the channel or connection went away).
///
/// The command line runs at the bottom of a long chain of futures (session pipeline,
/// protocol engine, channel, command line, templates); a task of its own starts that part of
/// the work on a fresh stack.
pub async fn on_own_task<T: Send + 'static>(
    fut: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    struct Abort(tokio::task::AbortHandle);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let handle = tokio::spawn(fut);
    let _abort = Abort(handle.abort_handle());
    handle.await.map_err(|e| {
        if e.is_panic() {
            "the command line panicked".to_owned()
        } else {
            "the command line was aborted".to_owned()
        }
    })
}

/// Load anomalies are reported once per connection: on the first channel (SSH channel
/// numbers start at 0; Telnet uses 0).
fn channel_is_first(channel: u32) -> bool {
    channel == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_merge_with_the_descriptor_winning() {
        let mut a = serde_json::json!({"a": 1, "b": {"c": 2, "d": 3}});
        merge(&mut a, &serde_json::json!({"b": {"c": 9}, "e": 5}));
        assert_eq!(
            a,
            serde_json::json!({"a": 1, "b": {"c": 9, "d": 3}, "e": 5})
        );
    }

    #[test]
    fn actor_keys_fall_back_to_the_session() {
        assert_eq!(actor_key(Some("act_1"), "s"), "act_1");
        assert_eq!(actor_key(None, "s1"), "session:s1");
        assert_eq!(actor_key(Some(""), "s1"), "session:s1");
    }

    #[tokio::test]
    async fn idle_resolves_when_sessions_end() {
        let a = Arc::new(Active::default());
        a.idle().await;
        let g = a.enter();
        let waiter = {
            let a = a.clone();
            async move { a.idle().await }
        };
        drop(g);
        waiter.await;
    }
}
