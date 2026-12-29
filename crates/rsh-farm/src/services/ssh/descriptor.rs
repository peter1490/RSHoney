//! The service descriptor shared by the `ssh` and `telnet` services.
//!
//! A service descriptor is the small YAML document the catalogue returns for
//! `descriptor(<service>, <profile name>)`. It names every other document the service loads
//! (engine persona, command-line dialect, CLI configuration, filesystem manifest, supplied
//! host keys) and carries the settings that are not part of those documents. Nothing an
//! attacker can observe is a constant in the services: it is here or in a named document
//! (rule R1).
//!
//! ```yaml
//! # UNVERIFIED example — see tests/fixtures/svc-shell/illustrative-*.yaml
//! persona: illustrative-modern          # ssh-persona/<name> or telnet-persona/<name>
//! host_keys:                            # ssh only: one key per key type the persona offers
//!   - { type: ssh-ed25519 }             # generated once per decoy, kept under the state dir
//!   - { type: ecdsa-sha2-nistp256 }
//!   - { type: ssh-rsa, bits: 3072 }
//!   - { type: ssh-ed25519, openssh: k } # or supplied: ssh-hostkey/<k> (OpenSSH private key)
//! command_line:
//!   engine: shell                       # shell (Unix-like, over the filesystem), cli or cmd
//!   dialect: illustrative-busybox       # shell-dialect/<name>, cli-dialect/<name> or
//!                                       # cmd-dialect/<name>
//!   download_outcome: { outcome: connection_refused }
//!   umask: "0022"                       # shell
//!   logins: { admin: root }             # shell, cmd: user name typed -> virtual login
//!   fallback_login: root                # shell: when the user is not in /etc/passwd
//!   cwd: 'C:\Users\admin'               # shell: start directory; cmd: required, Windows form
//!   uid: 1000                           # cmd: owner of files the session creates (0)
//!   gid: 1000                           # cmd: group of those files (0)
//!   facts: { kernel: "4.9.0" }          # merged over the persona's runtime facts
//!   config: name                        # cli: cli-config/<name> (YAML or JSON tree)
//! filesystem:                           # shell, cmd: the per-actor world
//!   manifest: illustrative-host         # vfs-manifest/<name>
//!   config: { fs_id: host-root, world_mode: private, quota: {...}, ... }   # rsh_vfs::VfsConfig
//!   load: { max_nodes: 4096, max_bytes: 16777216 }
//! capture: { max_file_bytes: 16777216, max_session_bytes: 67108864 }
//! cancel_grace_ms: 2000
//! client_gone_ms: 30000
//! ```
//!
//! The `cmd` engine (Windows `cmd.exe`) has no dialect of its own: the descriptor names one
//! (`cmd-dialect/<name>`, a file the catalogue maps), and a missing or invalid dialect stops
//! the service at start-up. Its drives are directories of the (unix-flavour) world the
//! dialect maps them to (`C:` → `/c`, for example).

use std::collections::BTreeMap;

use rsh_clishell::hooks::FetchOutcome;
use serde::Deserialize;
use serde_json::Value;

/// Descriptor kind of an SSH engine persona.
pub const KIND_SSH_PERSONA: &str = "ssh-persona";
/// Descriptor kind of a Telnet engine persona.
pub const KIND_TELNET_PERSONA: &str = "telnet-persona";
/// Descriptor kind of a supplied SSH host key (unencrypted OpenSSH private key).
pub const KIND_SSH_HOSTKEY: &str = "ssh-hostkey";
/// Descriptor kind of a Unix-like shell dialect.
pub const KIND_SHELL_DIALECT: &str = "shell-dialect";
/// Descriptor kind of a network-OS CLI dialect.
pub const KIND_CLI_DIALECT: &str = "cli-dialect";
/// Descriptor kind of a CLI configuration model.
pub const KIND_CLI_CONFIG: &str = "cli-config";
/// Descriptor kind of a Windows `cmd.exe` dialect (rsh-clishell `CmdDialect`).
pub const KIND_CMD_DIALECT: &str = "cmd-dialect";
/// Descriptor kind of an rsh-vfs manifest.
pub const KIND_VFS_MANIFEST: &str = "vfs-manifest";
/// Descriptor kind of a special-file tree (rsh-clishell `FsSpec`: device nodes, FIFOs).
pub const KIND_SHELL_FS: &str = "shell-fs";

/// The service descriptor.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDescriptor {
    /// Name of the engine persona (`ssh-persona/<name>` or `telnet-persona/<name>`).
    pub persona: String,
    /// SSH host keys, one per key type (SSH only).
    #[serde(default)]
    pub host_keys: Vec<HostKeySpec>,
    /// What runs after login.
    pub command_line: CommandLineSpec,
    /// The per-actor filesystem (required by the `shell` engine).
    #[serde(default)]
    pub filesystem: Option<FilesystemSpec>,
    /// Telemetry and capture bounds.
    #[serde(default)]
    pub capture: CaptureSpec,
    /// How long a cancelled session may take to save the actor's changes before the
    /// connection is dropped.
    #[serde(default = "default_grace")]
    pub cancel_grace_ms: u64,
    /// SSH: how long a command line without a terminal may go on once its client has left
    /// (the reference finishes it). Delays are not slept in that time.
    #[serde(default = "default_client_gone")]
    pub client_gone_ms: u64,
    /// SSH: how `direct-tcpip` channels and `tcpip-forward` requests are decided. Absent:
    /// the persona decides everything (no policy is handed to the engine).
    #[serde(default)]
    pub forwarding: ForwardingSpec,
    /// SSH: hands the sessions of an accepted honey login to the decoy's twin. Absent: the
    /// command line of this descriptor serves every session.
    #[serde(default)]
    pub twin_shell: Option<TwinShellSpec>,
    /// Telnet: the TLS persona and certificate `START_TLS` upgrades to (the surface's `tls`
    /// block wins). Absent: `START_TLS` subnegotiations are recorded only, as the persona's
    /// `negotiation.start_tls` allows.
    #[serde(default)]
    pub tls: Option<crate::shared::tls::TlsRef>,
}

/// What a connection of an actor the emulator answered before gets (`twin_shell`).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AfterEmulator {
    /// The emulator: who met it keeps it for a while.
    #[default]
    Emulator,
    /// A twin, when one can be had.
    Twin,
}

/// What answers a session that gets no twin.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TwinFallback {
    /// The command line of this descriptor.
    #[default]
    Emulator,
    /// Nothing: session channels are refused.
    Refuse,
}

/// Sessions on the decoy's twin (`twin_shell`).
///
/// ```yaml
/// # UNVERIFIED example
/// twin_shell:
///   service: ssh                      # the twin kind's service that speaks SSH
///   fallback: emulator                # emulator | refuse: when no twin can be had
///   fallback_after_twin: refuse       # the same, for an actor already given a twin here
///   host_keys: [twin-ed25519]         # ssh-hostkey/<name>: the keys the twin may present
///   connect_timeout_ms: 5000
///   login_timeout_ms: 10000
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TwinShellSpec {
    /// The service of the twin's kind that speaks SSH.
    pub service: String,
    /// What answers when no twin can be had.
    #[serde(default)]
    pub fallback: TwinFallback,
    /// The same for an actor this decoy gave a twin before, who would meet another machine.
    #[serde(default = "refuse")]
    pub fallback_after_twin: TwinFallback,
    /// What an actor the emulator answered gets afterwards: the emulator again, or a twin like
    /// anybody.
    #[serde(default)]
    pub fallback_after_emulator: AfterEmulator,
    /// How long after the emulator last answered an actor that holds. Zero: not at all.
    #[serde(default = "default_emulator_memory")]
    pub emulator_memory_secs: u64,
    /// How long an actor's twin is kept after its last connection, for its next one; within
    /// the pool's session and idle limits. Zero: it goes with the last connection.
    #[serde(default = "default_keep")]
    pub keep_secs: u64,
    /// Names of `ssh-hostkey` documents (public key lines): the keys the twin may present.
    /// Empty: whatever it presents is recorded and not checked.
    #[serde(default)]
    pub host_keys: Vec<String>,
    /// Time to connect to the twin's SSH service.
    #[serde(default = "default_twin_connect")]
    pub connect_timeout_ms: u64,
    /// Time to log in to it.
    #[serde(default = "default_twin_login")]
    pub login_timeout_ms: u64,
    /// The identification line and algorithms the twin is greeted with. Absent: those of a
    /// captured OpenSSH client.
    #[serde(default)]
    pub client: Option<crate::services::ssh::twin::ClientProfile>,
    /// Bounds.
    #[serde(default)]
    pub limits: TwinShellLimits,
}

/// Bounds of the sessions on a twin.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TwinShellLimits {
    /// Time the pool may take to give a twin.
    pub acquire_timeout_ms: u64,
    /// Time one request on the twin may take: opening a channel, one file operation.
    pub request_timeout_ms: u64,
    /// How long a terminal is quiet before the command it answered is reported, when the
    /// shell does not say that it reads the next.
    pub line_quiet_ms: u64,
    /// Longest command line reported; also what is kept of what was typed for it.
    pub max_line_bytes: usize,
    /// Most command lines reported for one channel.
    pub max_commands: usize,
    /// Most lines reported for one channel that were entered on the alternate screen.
    pub max_alternate_lines: usize,
    /// Most bytes of what was typed on one shell channel that are kept: the last ones.
    pub max_typed_bytes: usize,
    /// Work reading one terminal's command lines may take at once, in screen cells and bytes
    /// touched; also what the reader starts with. Past what its bytes earn it stops.
    pub reader_work: u64,
    /// What each byte typed or drawn earns it.
    pub reader_work_per_byte: u64,
    /// Largest SFTP packet taken from the twin.
    pub sftp_max_packet_bytes: usize,
    /// Most names of one directory of the twin.
    pub sftp_max_names: usize,
    /// Most bytes held for one directory's listing: the names, their `ls -l` lines and the
    /// entries.
    pub sftp_max_listing_bytes: usize,
    /// Time uploads have to be completed on the twin when the connection ends.
    pub flush_timeout_ms: u64,
}

impl Default for TwinShellLimits {
    fn default() -> Self {
        Self {
            acquire_timeout_ms: 30_000,
            request_timeout_ms: 10_000,
            line_quiet_ms: 3_000,
            max_line_bytes: 8 * 1024,
            max_commands: 4_096,
            max_alternate_lines: 512,
            max_typed_bytes: 1024 * 1024,
            reader_work: 8 * 1024 * 1024,
            reader_work_per_byte: 512,
            sftp_max_packet_bytes: 256 * 1024,
            sftp_max_names: 20_000,
            sftp_max_listing_bytes: 8 * 1024 * 1024,
            flush_timeout_ms: 5_000,
        }
    }
}

fn refuse() -> TwinFallback {
    TwinFallback::Refuse
}

fn default_emulator_memory() -> u64 {
    3600
}

fn default_keep() -> u64 {
    900
}

fn default_twin_connect() -> u64 {
    5_000
}

fn default_twin_login() -> u64 {
    10_000
}

/// SSH forwarding decisions (`forwarding`).
///
/// ```yaml
/// # UNVERIFIED example
/// forwarding:
///   direct_tcpip:
///     rules:                                  # first match wins
///       - { ports: [3306], action: { twin: { service: mysql } } }   # the decoy's twin
///       - { hosts: ["169.254.*"], action: { refuse: { code: 1, description: "..." } } }
///       - { ports: [25], action: discard }    # confirm, capture, never answer
///     otherwise: persona                      # persona | discard | close | refuse | twin
///     twin_connect_timeout_ms: 5000
///   tcpip_forward: refuse                     # persona | refuse
/// ```
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardingSpec {
    /// `direct-tcpip` channels (`ssh -L`, `ssh -W`).
    pub direct_tcpip: DirectTcpipSpec,
    /// `tcpip-forward` requests (`ssh -R`).
    pub tcpip_forward: RemoteForwardAction,
}

impl ForwardingSpec {
    /// Whether every decision is the persona's (today's behaviour).
    pub fn is_persona_only(&self) -> bool {
        self.direct_tcpip.rules.is_empty()
            && self.direct_tcpip.otherwise == ForwardAction::Persona
            && self.tcpip_forward == RemoteForwardAction::Persona
    }

    /// Whether a `direct-tcpip` decision may hand the channel to the twin.
    pub fn uses_twin(&self) -> bool {
        let twin = |a: &ForwardAction| matches!(a, ForwardAction::Twin { .. });
        twin(&self.direct_tcpip.otherwise)
            || self.direct_tcpip.rules.iter().any(|r| twin(&r.action))
    }
}

/// `direct-tcpip` rules.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DirectTcpipSpec {
    /// Rules, first match wins.
    pub rules: Vec<ForwardRule>,
    /// What applies when no rule matches.
    pub otherwise: ForwardAction,
    /// How long connecting to the twin's service may take (the persona's
    /// `limits.forward_decision_ms` bounds the whole decision too).
    pub twin_connect_timeout_ms: u64,
}

impl Default for DirectTcpipSpec {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            otherwise: ForwardAction::Persona,
            twin_connect_timeout_ms: 5_000,
        }
    }
}

/// One `direct-tcpip` rule.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForwardRule {
    /// Target host patterns (`*`, `?`; case-insensitive). Empty: any host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Target ports. Empty: any port.
    #[serde(default)]
    pub ports: Vec<u32>,
    /// What to do.
    pub action: ForwardAction,
}

/// The answer to a `direct-tcpip` request. Never a connection to the requested target.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ForwardAction {
    /// The persona's `connection.direct_tcpip`.
    #[default]
    Persona,
    /// Refuse with this reason code and text (RFC 4254 §5.1).
    Refuse {
        /// Reason code.
        code: u32,
        /// Description.
        description: String,
    },
    /// Confirm the channel, capture what the client sends, never answer.
    Discard,
    /// Confirm the channel, then close it.
    Close,
    /// Relay the channel to `service` on the decoy's twin (its lease endpoint) when the
    /// actor qualifies and a twin is free; `fallback` otherwise.
    Twin {
        /// Service name of the twin's lease.
        service: String,
        /// What applies when the twin is not used.
        #[serde(default)]
        fallback: Box<ForwardAction>,
    },
}

/// The answer to a `tcpip-forward` request.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RemoteForwardAction {
    /// The persona's `connection.tcpip_forward`.
    #[default]
    Persona,
    /// Refuse the request.
    Refuse,
}

fn default_grace() -> u64 {
    2_000
}

fn default_client_gone() -> u64 {
    30_000
}

impl ServiceDescriptor {
    /// Parses a descriptor document.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        serde_yaml_ng::from_str(text).map_err(|e| e.to_string())
    }
}

/// One SSH host key.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostKeySpec {
    /// Key type: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`,
    /// `ecdsa-sha2-nistp521` or `ssh-rsa`.
    #[serde(rename = "type")]
    pub key_type: String,
    /// RSA modulus size in bits (required for a generated `ssh-rsa` key).
    #[serde(default)]
    pub bits: Option<usize>,
    /// A supplied key: `ssh-hostkey/<name>` in the catalogue. Absent: generated once per
    /// decoy and kept.
    #[serde(default)]
    pub openssh: Option<String>,
}

/// Which command-line engine runs after login.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineChoice {
    /// The Unix-like shell over the per-actor filesystem.
    Shell,
    /// The network-OS CLI over a per-actor configuration model.
    Cli,
    /// Windows `cmd.exe` over the per-actor filesystem (drives are directories of the
    /// world). There is no built-in dialect: `dialect` names `cmd-dialect/<name>`.
    Cmd,
}

/// The command line behind the login.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandLineSpec {
    /// Engine.
    pub engine: EngineChoice,
    /// Dialect name (`shell-dialect/<name>`, `cli-dialect/<name>` or `cmd-dialect/<name>`,
    /// as the engine says).
    pub dialect: String,
    /// What a download command (`wget`, `curl`, `tftp`…) shows: nothing is ever fetched by
    /// this service.
    pub download_outcome: FetchOutcome,
    /// Facts merged over the persona's runtime fact tree (dialect templates read them).
    #[serde(default)]
    pub facts: Value,
    /// Session limits (rsh-clishell `Limits`; its defaults when absent).
    #[serde(default)]
    pub limits: Option<rsh_clishell::Limits>,
    /// Shell: file-creation mask, octal (`"0022"`). The SSH persona's `account_umasks` take
    /// its place for the accounts they name.
    #[serde(default)]
    pub umask: Option<String>,
    /// Shell: starting directory (the login's home when absent). Cmd: starting directory,
    /// Windows form (`C:\Users\admin`), required.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Shell: user name typed at login → virtual login in `/etc/passwd`. Cmd: user name
    /// typed → account the session runs as (the typed name when absent).
    #[serde(default)]
    pub logins: BTreeMap<String, String>,
    /// Cmd: numeric owner of the files the session creates in the world (0 when absent).
    #[serde(default)]
    pub uid: Option<u32>,
    /// Cmd: numeric group of the files the session creates in the world (0 when absent).
    #[serde(default)]
    pub gid: Option<u32>,
    /// Shell: virtual login used when the typed user name is not in `/etc/passwd`.
    #[serde(default)]
    pub fallback_login: Option<String>,
    /// CLI: the configuration model (`cli-config/<name>`, YAML or JSON).
    #[serde(default)]
    pub config: Option<String>,
    /// CLI: keep each actor's configuration changes across sessions.
    #[serde(default)]
    pub persist_config: bool,
    /// Honeytokens the dialect's templates ask for: placement → declared kind. The value is
    /// derived by the node's honeytoken key; placements not listed get the template's
    /// default.
    #[serde(default)]
    pub honeytokens: BTreeMap<String, String>,
}

/// The per-actor filesystem.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemSpec {
    /// The base tree (`vfs-manifest/<name>`, YAML or JSON).
    pub manifest: String,
    /// What the tree takes from the persona's world: files, homes, histories, logs and
    /// account lines. The manifest's own entries keep priority.
    #[serde(default)]
    pub world: Option<crate::catalog::world::files::WorldFiles>,
    /// Special files rsh-vfs does not model (`shell-fs/<name>`: device nodes, FIFOs), laid
    /// under the manifest's tree and never saved.
    #[serde(default)]
    pub special: Option<String>,
    /// rsh-vfs configuration (identifier, world mode, quotas, expiry, new entries, limits).
    /// Services of one decoy that name the same `fs_id` and manifest share the actor's world.
    pub config: rsh_vfs::VfsConfig,
    /// Content providers the manifest names: provider name → template (`{{world}}`,
    /// `{{actor}}`, `{{path}}`).
    #[serde(default)]
    pub providers: BTreeMap<String, String>,
    /// Bounds of the session's copy of the actor's world.
    pub load: LoadLimits,
    /// How long a saved world is kept in the node's state store (none: no expiry).
    #[serde(default)]
    pub keep_secs: Option<u64>,
}

/// Bounds of the copy of an actor's world a session works on.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoadLimits {
    /// Most filesystem objects.
    pub max_nodes: u64,
    /// Most bytes of file content.
    pub max_bytes: u64,
    /// Largest saved world (encoded snapshot) kept in the state store.
    #[serde(default = "default_snapshot")]
    pub max_snapshot_bytes: u64,
}

fn default_snapshot() -> u64 {
    32 * 1024 * 1024
}

/// Telemetry and capture bounds (not visible to the attacker).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureSpec {
    /// Largest file body stored.
    pub max_file_bytes: usize,
    /// Body bytes stored per session (files, command output, forwarded data).
    pub max_session_bytes: u64,
    /// Command output kept per command.
    pub max_output_bytes: usize,
    /// Store each command's output as an object.
    pub store_command_output: bool,
    /// Data kept per SSH forwarding channel.
    pub max_forward_bytes: usize,
    /// Telemetry queue length (items beyond it are dropped and counted).
    pub queue: usize,
    /// File content waiting in the telemetry queue (beyond it, captures are dropped and
    /// counted), and, apart from it, content waiting to be stored.
    pub max_queued_bytes: u64,
    /// Objects waiting to be stored, or being stored. Past it, or past
    /// [`Self::max_queued_bytes`], an object is not stored and its event says so.
    pub max_queued_objects: usize,
    /// Longest one object is waited for, and all of those queued when the session ends.
    pub store_timeout_ms: u64,
    /// SFTP and SCP requests reported as command events per session (beyond it, they are
    /// counted and reported once).
    pub max_file_operations: u64,
}

impl Default for CaptureSpec {
    fn default() -> Self {
        Self {
            max_file_bytes: 16 * 1024 * 1024,
            max_session_bytes: 64 * 1024 * 1024,
            max_output_bytes: 64 * 1024,
            store_command_output: true,
            max_forward_bytes: 64 * 1024,
            queue: 4096,
            max_queued_bytes: 32 * 1024 * 1024,
            max_queued_objects: 256,
            store_timeout_ms: 5_000,
            max_file_operations: 4096,
        }
    }
}

/// Parses an octal mode string (`"0022"`, `"0o022"`).
pub fn parse_octal(s: &str) -> Option<u32> {
    let digits = s.trim().strip_prefix("0o").unwrap_or(s.trim());
    u32::from_str_radix(digits, 8).ok().filter(|m| *m <= 0o7777)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_descriptor_parses_and_unknown_fields_are_refused() {
        let y = r#"
persona: p
command_line:
  engine: cli
  dialect: d
  download_outcome: { outcome: timed_out }
"#;
        let d = ServiceDescriptor::from_yaml(y).expect("parse");
        assert_eq!(d.command_line.engine, EngineChoice::Cli);
        assert_eq!(d.command_line.download_outcome, FetchOutcome::TimedOut);
        assert_eq!(d.capture, CaptureSpec::default());
        assert!(ServiceDescriptor::from_yaml(&format!("{y}bogus: 1\n")).is_err());
    }

    #[test]
    fn octal_modes() {
        assert_eq!(parse_octal("0022"), Some(0o022));
        assert_eq!(parse_octal("0o077"), Some(0o077));
        assert_eq!(parse_octal("9"), None);
        assert_eq!(parse_octal("77777"), None);
    }
}
