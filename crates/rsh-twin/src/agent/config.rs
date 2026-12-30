//! `/etc/rsh/twin-agent.yaml`: what the agent listens on, the driver it runs and the twins it
//! may make.
//!
//! ```yaml
//! socket: { path: /run/rsh-twin-agent/agent.sock, group: 65533, mode: "0660", allow_uids: [65533] }
//! driver: { kind: firecracker, config: { … FirecrackerDriverConfig, with slots and jailer … } }
//! kinds_files: [/var/lib/rsh-twin/debian/kind.yaml]   # lists as in twins.pool.kinds
//! abandon_after_secs: 120                              # default
//! # limits: { max_frame_bytes, max_connections, max_requests, request_timeout_ms, max_twins }
//! # timeouts: { prepare_ms, start_ms, ready_ms, ready_poll_ms, health_ms, pause_ms, destroy_ms }
//! ```
//!
//! Every mapping refuses an unknown key. A configuration that does not validate is not run.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

use super::protocol::{DEFAULT_MAX_FRAME, FRAME_LIMITS};
use crate::driver::firecracker::FirecrackerDriverConfig;
use crate::error::TwinError;
use crate::id::is_safe_abs_path;
use crate::pool::{DriverTimeouts, KindConfig};
use crate::spec::{BackendSpec, TwinSpec};

/// Largest configuration or kinds file read.
const MAX_FILE: u64 = 1024 * 1024;
/// Longest path a Unix socket address holds on every platform we run on.
const MAX_SOCKET_PATH: usize = 103;

fn d_mode() -> u32 {
    0o660
}
fn d_abandon() -> u64 {
    120
}

/// Who may talk to the agent.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketConfig {
    /// The socket.
    pub path: PathBuf,
    /// Its group. Without one, the agent's own.
    #[serde(default)]
    pub group: Option<u32>,
    /// Its mode, in octal (`"0660"`). Nothing for others.
    #[serde(default = "d_mode", deserialize_with = "octal")]
    pub mode: u32,
    /// The user ids that may connect, checked on every connection (`SO_PEERCRED`). Root is
    /// refused unless listed.
    pub allow_uids: Vec<u32>,
}

fn octal<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let text = String::deserialize(d)?;
    u32::from_str_radix(&text, 8)
        .map_err(|_| serde::de::Error::custom(format!("{text:?} is not an octal mode")))
}

/// Bounds on what callers may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerLimits {
    /// Largest frame read or written.
    pub max_frame_bytes: usize,
    /// Connections open at once, watches included.
    pub max_connections: usize,
    /// Operations on the driver at once (destroys are not counted).
    pub max_requests: usize,
    /// Time to send a request, to take its reply, and to wait for a turn.
    pub request_timeout_ms: u64,
    /// Twins the agent holds at once. Default: one per slot (or tap).
    pub max_twins: Option<usize>,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME,
            max_connections: 256,
            max_requests: 32,
            request_timeout_ms: 10_000,
            max_twins: None,
        }
    }
}

impl ServerLimits {
    fn validate(&self) -> Result<(), TwinError> {
        if !FRAME_LIMITS.contains(&self.max_frame_bytes) {
            return Err(TwinError::config(format!(
                "limits.max_frame_bytes must be within {FRAME_LIMITS:?}"
            )));
        }
        if !(1..=65_536).contains(&self.max_connections)
            || !(1..=4_096).contains(&self.max_requests)
            || self.request_timeout_ms == 0
            || self.max_twins == Some(0)
        {
            return Err(TwinError::config(
                "limits: max_connections 1..=65536, max_requests 1..=4096, request_timeout_ms \
                 and max_twins at least 1",
            ));
        }
        Ok(())
    }
}

/// The driver the agent runs.
#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "kind",
    content = "config",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DriverSection {
    Firecracker(FirecrackerDriverConfig),
}

/// The configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub socket: SocketConfig,
    pub driver: DriverSection,
    /// YAML lists of `twins.pool.kinds` entries (the image build writes one). Their `spec` is
    /// what a `prepare` must equal; the rest is the farm's business.
    pub kinds_files: Vec<PathBuf>,
    /// Without a request for this long, every twin is destroyed.
    #[serde(default = "d_abandon")]
    pub abandon_after_secs: u64,
    #[serde(default)]
    pub limits: ServerLimits,
    /// Bounds on the driver's operations.
    #[serde(default)]
    pub timeouts: DriverTimeouts,
}

/// What a [`Server`](crate::agent::Server) is run with.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub socket: SocketConfig,
    pub abandon_after: Duration,
    pub limits: ServerLimits,
    pub timeouts: DriverTimeouts,
    /// Twins held at once.
    pub max_twins: usize,
}

impl ServerOptions {
    /// Options with the default limits and timeouts.
    pub fn new(socket: SocketConfig, abandon_after: Duration, max_twins: usize) -> Self {
        Self {
            socket,
            abandon_after,
            limits: ServerLimits::default(),
            timeouts: DriverTimeouts::default(),
            max_twins,
        }
    }

    /// Checks every value.
    pub fn validate(&self) -> Result<(), TwinError> {
        let s = &self.socket;
        let path = s.path.to_str().unwrap_or_default();
        if !is_safe_abs_path(path) || path.len() > MAX_SOCKET_PATH {
            return Err(TwinError::config(format!(
                "socket.path must be an absolute path of at most {MAX_SOCKET_PATH} bytes"
            )));
        }
        if s.mode > 0o777 || s.mode & 0o007 != 0 {
            return Err(TwinError::config(
                "socket.mode must be octal, with nothing for others",
            ));
        }
        if s.allow_uids.is_empty() || s.allow_uids.len() > 64 {
            return Err(TwinError::config("socket.allow_uids: 1 to 64 user ids"));
        }
        if self.abandon_after.is_zero() {
            return Err(TwinError::config("abandon_after_secs must be at least 1"));
        }
        if self.max_twins == 0 {
            return Err(TwinError::config("max_twins must be at least 1"));
        }
        let t = &self.timeouts;
        if [
            t.prepare_ms,
            t.start_ms,
            t.health_ms,
            t.pause_ms,
            t.destroy_ms,
        ]
        .contains(&0)
        {
            return Err(TwinError::config("timeouts must be positive"));
        }
        self.limits.validate()
    }
}

/// A configuration read, with its kinds files, and validated.
#[derive(Clone, Debug)]
pub struct LoadedConfig {
    pub options: ServerOptions,
    pub driver: FirecrackerDriverConfig,
    /// One spec per kind.
    pub kinds: Vec<TwinSpec>,
    /// The slots' addresses.
    pub slots: Vec<IpAddr>,
}

fn read_bounded(path: &Path) -> Result<String, TwinError> {
    use std::io::Read as _;
    let fail =
        |e: std::io::Error| TwinError::config(format!("cannot read {}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(fail)?;
    if !file.metadata().map_err(fail)?.is_file() {
        return Err(TwinError::config(format!(
            "{} is not a file",
            path.display()
        )));
    }
    let mut text = String::new();
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(fail)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(TwinError::config(format!(
            "{} is over {MAX_FILE} bytes",
            path.display()
        )));
    }
    Ok(text)
}

impl AgentConfig {
    /// Parses the file's text.
    pub fn parse(text: &str) -> Result<Self, TwinError> {
        serde_yaml_ng::from_str(text).map_err(|e| TwinError::config(e.to_string()))
    }

    /// Reads `path` and the kinds files it names, and validates everything. Nothing is made.
    pub fn load(path: &Path) -> Result<LoadedConfig, TwinError> {
        Self::parse(&read_bounded(path)?)
            .map_err(|e| TwinError::config(format!("{}: {e}", path.display())))?
            .resolve()
    }

    /// Reads the kinds files and validates everything.
    pub fn resolve(&self) -> Result<LoadedConfig, TwinError> {
        let DriverSection::Firecracker(driver) = &self.driver;
        driver.validate()?;
        if self.kinds_files.is_empty() || self.kinds_files.len() > 64 {
            return Err(TwinError::config("kinds_files: 1 to 64 files"));
        }
        let mut kinds: Vec<TwinSpec> = Vec::new();
        let mut names = BTreeSet::new();
        for file in &self.kinds_files {
            if !file.to_str().is_some_and(is_safe_abs_path) {
                return Err(TwinError::config("kinds_files: absolute paths"));
            }
            let at =
                |why: String| TwinError::config(format!("kinds file {}: {why}", file.display()));
            let entries: Vec<KindConfig> =
                serde_yaml_ng::from_str(&read_bounded(file)?).map_err(|e| at(e.to_string()))?;
            for entry in entries {
                let spec = entry.spec;
                spec.validate().map_err(|e| at(e.to_string()))?;
                if !matches!(spec.backend, BackendSpec::Firecracker(_)) {
                    return Err(at(format!("kind {} is not a firecracker kind", spec.kind)));
                }
                if !names.insert(spec.kind.clone()) {
                    return Err(at(format!("kind {} is given twice", spec.kind)));
                }
                kinds.push(spec);
            }
        }
        if kinds.is_empty() {
            return Err(TwinError::config("the kinds files list no kind"));
        }
        let slots: Vec<IpAddr> = driver.slots.iter().map(|s| s.address.into()).collect();
        let options = ServerOptions {
            socket: self.socket.clone(),
            abandon_after: Duration::from_secs(self.abandon_after_secs),
            limits: self.limits,
            timeouts: self.timeouts,
            max_twins: self
                .limits
                .max_twins
                .unwrap_or_else(|| slots.len().max(driver.tap_devices.len()).max(1)),
        };
        options.validate()?;
        Ok(LoadedConfig {
            options,
            driver: driver.clone(),
            kinds,
            slots,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of the contract, with the kinds file given.
    fn text(kinds: &Path) -> String {
        format!(
            "socket: {{ path: /run/rsh-twin-agent/agent.sock, group: 65533, mode: \"0660\", \
             allow_uids: [65533] }}
driver:
  kind: firecracker
  config:
    firecracker_binary: /usr/local/bin/firecracker
    runtime_dir: /run/rsh-twin
    enable_pci: true
    slots:
      - {{ netns: /run/netns/rshtw0, tap: tap0, address: 10.99.0.2 }}
      - {{ netns: /run/netns/rshtw1, tap: tap0, address: 10.99.1.2 }}
    jailer: {{ chroot_base_dir: /srv/rsh-jail, uid: 65010, gid: 65010 }}
kinds_files: [{}]
abandon_after_secs: 120
",
            kinds.display()
        )
    }

    /// As twins/debian/build.sh writes it.
    const KIND: &str = "# written by the build
- warm: 1
  max_twins: 2
  session_time_limit_ms: 1800000
  session_idle_limit_ms: 600000
  spec:
    kind: debian-jump-01
    services:
    - {name: ssh, port: 22}
    limits: {cpu_millis: 2000, memory_mib: 1024, disk_mib: 8192, bandwidth_kbit: 20000, max_pids: 128}
    network:
      subnet: 10.20.4.0/24
      twin_address: 10.20.4.12
      gateway: 10.20.4.1
      dns_servers: [10.20.0.10]
    backend:
      driver: firecracker
      source: {from: boot, kernel_path: /k, initrd_path: /i, rootfs_path: /r, rootfs: private_copy, network_setup: guest, base_boot_args: 'root=/dev/vda1 ro'}
";

    fn with_files(
        change: impl FnOnce(String) -> String,
        kind: &str,
    ) -> Result<LoadedConfig, TwinError> {
        let dir = tempfile::tempdir().expect("dir");
        let kinds = dir.path().join("kind.yaml");
        std::fs::write(&kinds, kind).expect("kind");
        let config = dir.path().join("twin-agent.yaml");
        std::fs::write(&config, change(text(&kinds))).expect("config");
        AgentConfig::load(&config)
    }

    #[test]
    fn the_contracts_example_is_read() {
        let c = with_files(|t| t, KIND).expect("valid");
        assert_eq!(c.options.socket.mode, 0o660);
        assert_eq!(c.options.socket.group, Some(65533));
        assert_eq!(c.options.socket.allow_uids, [65533]);
        assert_eq!(c.options.abandon_after, Duration::from_secs(120));
        assert_eq!(c.options.max_twins, 2);
        assert_eq!(c.slots.len(), 2);
        assert_eq!(c.kinds.len(), 1);
        assert_eq!(c.kinds[0].kind.as_str(), "debian-jump-01");
        let defaults = with_files(
            |t| t.replace("abandon_after_secs: 120\n", "limits: { max_twins: 1 }\n"),
            KIND,
        )
        .expect("defaults");
        assert_eq!(defaults.options.abandon_after, Duration::from_secs(120));
        assert_eq!(defaults.options.max_twins, 1);
    }

    #[test]
    fn what_does_not_validate_is_refused() {
        for (from, to, why) in [
            ("allow_uids: [65533]", "allow_uids: []", "allow_uids"),
            ("mode: \"0660\"", "mode: \"0666\"", "others"),
            ("mode: \"0660\"", "mode: \"rw\"", "octal"),
            ("path: /run/", "path: run/", "socket.path"),
            ("kind: firecracker", "kind: memory", "memory"),
            (
                "abandon_after_secs: 120",
                "abandon_after_secs: 0",
                "abandon",
            ),
            ("abandon_after_secs: 120", "abandoned: 1", "abandoned"),
            (
                "allow_uids: [65533]",
                "allow_uids: [65533], world: true",
                "world",
            ),
            (
                "abandon_after_secs: 120",
                "limits: { max_frame_bytes: 10 }",
                "max_frame_bytes",
            ),
            (
                "    enable_pci: true",
                "    enable_pci: true\n    extra: 1",
                "extra",
            ),
        ] {
            let e = with_files(|t| t.replace(from, to), KIND)
                .expect_err(why)
                .to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
        for (kind, why) in [
            ("[]".to_owned(), "no kind"),
            (format!("{KIND}{}", KIND.replace("# written by the build\n", "")), "given twice"),
            (KIND.replace("warm: 1", "warm: 1\n  extra: 2"), "extra"),
            (
                KIND.replace(
                    "driver: firecracker\n      source: {from: boot, kernel_path: /k, initrd_path: /i, rootfs_path: /r, rootfs: private_copy, network_setup: guest, base_boot_args: 'root=/dev/vda1 ro'}",
                    "driver: docker\n      image: alpine:latest",
                ),
                "not a firecracker kind",
            ),
        ] {
            let e = with_files(|t| t, &kind).expect_err(why).to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
        let e = with_files(
            |t| t.replace("kinds_files: [", "kinds_files: [/nowhere/k.yaml, "),
            KIND,
        )
        .expect_err("missing")
        .to_string();
        assert!(e.contains("cannot read"), "{e}");
    }
}
