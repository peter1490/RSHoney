//! Extension points implemented by the caller (the farm, a twin relay, the honeytoken
//! service, the fetch-proxy policy). Every hook has a safe default.

use std::sync::Arc;

use rsh_base::{AuthPolicy, BoxFuture, RejectAll};
use serde::{Deserialize, Serialize};

use crate::event::{CollectingObserver, EngineKind, MissReason, NullObserver, ShellObserver};
use crate::raw::RawText;

// ---------------------------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------------------------

/// How much of the client's input a session may hold at once, when the caller accounts for
/// it, in a budget it shares between sessions for instance
/// ([`crate::ShellSession::allow_input`]). Without one, the session's own limits are the only
/// bound.
pub trait InputAllowance: std::fmt::Debug + Send + Sync {
    /// `more` bytes of input are about to be held. `false`: they must not be, and the command
    /// line ends as killed.
    fn hold(&mut self, more: usize) -> bool;
    /// What was held so far has been let go of (the command line it was for is over).
    fn release(&mut self);
}

// ---------------------------------------------------------------------------------------------
// Misses
// ---------------------------------------------------------------------------------------------

/// Everything known about a command line that has no captured or implemented answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissContext {
    pub decoy_id: String,
    pub session_id: String,
    pub engine: EngineKind,
    pub dialect: String,
    /// Mode (CLI) or working directory (shell).
    pub context: String,
    /// Principal the session runs as.
    pub user: String,
    /// The whole command line as typed.
    pub line: RawText,
    /// The command that missed, as words (for a shell pipeline, just the failing stage).
    pub words: Vec<String>,
    /// Input piped into the command, if any (bounded by the session limits).
    pub stdin: Option<RawText>,
    pub reason: MissReason,
    /// What the default answer would be (the dialect's own error text).
    pub default_text: String,
}

/// A miss hook's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissResponse {
    /// Answer with [`MissContext::default_text`] and mark the session degraded.
    UseDefault,
    /// Answer with `text`. `synthetic` must be set when the text was generated (language
    /// model) rather than obtained from a real system; the session is then marked synthetic.
    Text {
        text: Vec<u8>,
        exit_status: i32,
        synthetic: bool,
    },
}

/// Called for every miss.
pub trait MissHook: Send + Sync {
    fn on_miss<'a>(&'a self, ctx: &'a MissContext) -> BoxFuture<'a, MissResponse>;
}

/// Always answers with the dialect's default text.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultMissHook;

impl MissHook for DefaultMissHook {
    fn on_miss<'a>(&'a self, _ctx: &'a MissContext) -> BoxFuture<'a, MissResponse> {
        Box::pin(async { MissResponse::UseDefault })
    }
}

// ---------------------------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------------------------

/// A download command the attacker ran. Captured whatever the policy decides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequest {
    pub decoy_id: String,
    pub session_id: String,
    /// `wget`, `curl`, `tftp`…
    pub tool: String,
    /// Full argument vector as typed (after expansion).
    pub argv: Vec<String>,
    /// URL, or `tftp://host[:port]/file` for TFTP.
    pub url: String,
    /// `GET`, `POST`, `HEAD`, or the TFTP direction (`get`/`put`).
    pub method: String,
    /// Working directory in the virtual filesystem.
    pub cwd: String,
    /// What the command sends: a `tftp put` file, `curl -d`/`-T`, `wget --post-*`
    /// (read from the virtual filesystem, cut at `max_fetch_bytes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Vec<u8>>,
}

/// What the policy let the attacker see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum FetchOutcome {
    /// The object was retrieved (by the fetch proxy, from a cache, or synthesised by policy).
    Fetched {
        status: u16,
        content_type: Option<String>,
        body: Vec<u8>,
    },
    /// The server answered with an error status.
    HttpError {
        status: u16,
        reason: String,
    },
    ResolveFailed,
    ConnectionRefused,
    TimedOut,
    /// The tool does not support this scheme or option combination.
    Unsupported,
}

impl FetchOutcome {
    /// Short name used in events and template contexts.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Fetched { .. } => "fetched",
            Self::HttpError { .. } => "http_error",
            Self::ResolveFailed => "resolve_failed",
            Self::ConnectionRefused => "connection_refused",
            Self::TimedOut => "timed_out",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Decides whether anything is fetched for a download command.
pub trait FetchHook: Send + Sync {
    fn fetch<'a>(&'a self, req: &'a FetchRequest) -> BoxFuture<'a, FetchOutcome>;
}

/// Fetches nothing and returns a fixed outcome.
#[derive(Clone, Debug)]
pub struct DenyFetch(pub FetchOutcome);

impl Default for DenyFetch {
    fn default() -> Self {
        Self(FetchOutcome::ConnectionRefused)
    }
}

impl FetchHook for DenyFetch {
    fn fetch<'a>(&'a self, _req: &'a FetchRequest) -> BoxFuture<'a, FetchOutcome> {
        let o = self.0.clone();
        Box::pin(async move { o })
    }
}

// ---------------------------------------------------------------------------------------------
// Execution of dropped files
// ---------------------------------------------------------------------------------------------

/// What kind of file the attacker tried to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecKind {
    /// A script; `interpreter` is the `#!` line's program, if any.
    Script { interpreter: Option<String> },
    /// An ELF binary; `machine` is the ELF `e_machine` value.
    Elf { machine: u16, class64: bool },
    /// Anything else.
    Other,
}

/// An attempt to execute a file in the virtual filesystem.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub decoy_id: String,
    pub session_id: String,
    pub path: String,
    pub argv: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub kind: ExecKind,
    pub cwd: String,
    pub user: String,
}

/// How the attempt is answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecOutcome {
    /// Use the dialect's configured outcome for this kind of file.
    Default,
    /// Interpret a script with the emulator itself (ignored for non-scripts).
    Interpret,
    /// Answer with this output.
    Output {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_status: i32,
        synthetic: bool,
    },
}

/// Decides what "running" a dropped file looks like. The file is never run on the host.
pub trait ExecHook: Send + Sync {
    fn on_exec<'a>(&'a self, req: &'a ExecRequest) -> BoxFuture<'a, ExecOutcome>;
}

/// Always defers to the dialect.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultExecHook;

impl ExecHook for DefaultExecHook {
    fn on_exec<'a>(&'a self, _req: &'a ExecRequest) -> BoxFuture<'a, ExecOutcome> {
        Box::pin(async { ExecOutcome::Default })
    }
}

// ---------------------------------------------------------------------------------------------
// Honeytokens
// ---------------------------------------------------------------------------------------------

/// A template asking for a traceable secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretRequest<'a> {
    /// Placement name chosen by the dialect author, for example `admin-password-hash`.
    pub placement: &'a str,
    pub decoy_id: &'a str,
    pub session_id: &'a str,
}

/// Mints or looks up honeytokens. Called synchronously during template rendering, so
/// implementations should pre-mint or cache; values must be stable per decoy and placement.
pub trait HoneytokenHook: Send + Sync {
    fn secret(&self, req: &SecretRequest<'_>) -> Option<String>;
}

/// Provides no tokens (templates fall back to their default argument).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHoneytokens;

impl HoneytokenHook for NoHoneytokens {
    fn secret(&self, _req: &SecretRequest<'_>) -> Option<String> {
        None
    }
}

/// Fixed placement → value table (tests, static personas).
#[derive(Clone, Debug, Default)]
pub struct StaticHoneytokens(pub std::collections::BTreeMap<String, String>);

impl HoneytokenHook for StaticHoneytokens {
    fn secret(&self, req: &SecretRequest<'_>) -> Option<String> {
        self.0.get(req.placement).cloned()
    }
}

// ---------------------------------------------------------------------------------------------
// Bundle
// ---------------------------------------------------------------------------------------------

/// All hooks of a session.
#[derive(Clone)]
pub struct Hooks {
    pub miss: Arc<dyn MissHook>,
    pub fetch: Arc<dyn FetchHook>,
    pub exec: Arc<dyn ExecHook>,
    pub honeytokens: Arc<dyn HoneytokenHook>,
    /// Decides secrets typed at in-session prompts (`enable`, `sudo`…).
    pub auth: Arc<dyn AuthPolicy>,
    pub observer: Arc<dyn ShellObserver>,
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hooks { .. }")
    }
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            miss: Arc::new(DefaultMissHook),
            fetch: Arc::new(DenyFetch::default()),
            exec: Arc::new(DefaultExecHook),
            honeytokens: Arc::new(NoHoneytokens),
            auth: Arc::new(RejectAll),
            observer: Arc::new(NullObserver),
        }
    }
}

impl Hooks {
    /// Defaults plus a collecting observer (tests).
    pub fn collecting() -> (Self, Arc<CollectingObserver>) {
        let obs = Arc::new(CollectingObserver::default());
        let hooks = Self {
            observer: obs.clone(),
            ..Self::default()
        };
        (hooks, obs)
    }
}
