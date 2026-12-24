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
    /// Telnet: the TLS persona and certificate `START_TLS` upgrades to (the surface's `tls`
    /// block wins). Absent: `START_TLS` subnegotiations are recorded only, as the persona's
    /// `negotiation.start_tls` allows.
    #[serde(default)]
    pub tls: Option<crate::shared::tls::TlsRef>,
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
    /// counted).
    pub max_queued_bytes: u64,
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
