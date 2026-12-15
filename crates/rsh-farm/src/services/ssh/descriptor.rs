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
//!   engine: shell                       # shell (Unix-like, over the filesystem) or cli
//!   dialect: illustrative-busybox       # shell-dialect/<name> or cli-dialect/<name>
//!   download_outcome: { outcome: connection_refused }
//!   umask: "0022"                       # shell
//!   logins: { admin: root }             # shell: user name typed -> virtual login
//!   fallback_login: root                # shell: when the user is not in /etc/passwd
//!   facts: { kernel: "4.9.0" }          # merged over the persona's runtime facts
//!   config: name                        # cli: cli-config/<name> (YAML or JSON tree)
//! filesystem:                           # shell: the per-actor world
//!   manifest: illustrative-host         # vfs-manifest/<name>
//!   config: { fs_id: host-root, world_mode: private, quota: {...}, ... }   # rsh_vfs::VfsConfig
//!   load: { max_nodes: 4096, max_bytes: 16777216 }
//! capture: { max_file_bytes: 16777216, max_session_bytes: 67108864 }
//! cancel_grace_ms: 2000
//! ```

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
}

fn default_grace() -> u64 {
    2_000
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
}

/// The command line behind the login.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandLineSpec {
    /// Engine.
    pub engine: EngineChoice,
    /// Dialect name (`shell-dialect/<name>` or `cli-dialect/<name>`).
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
    /// Shell: file-creation mask, octal (`"0022"`).
    #[serde(default)]
    pub umask: Option<String>,
    /// Shell: starting directory (the login's home when absent).
    #[serde(default)]
    pub cwd: Option<String>,
    /// Shell: user name typed at login → virtual login in `/etc/passwd`.
    #[serde(default)]
    pub logins: BTreeMap<String, String>,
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
