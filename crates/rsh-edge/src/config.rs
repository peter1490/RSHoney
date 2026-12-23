//! Sensor configuration: serde types, file loading, validation.
//!
//! The file holds where the key is, which addresses are decoys, which farm nodes to tunnel
//! to, and limits. It holds no profile, persona or data (docs/02 §9: a sensor holds a tunnel
//! key and nothing else). YAML or JSON, chosen by file extension.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::decoy::{DecoySet, reserved_reason};
use crate::keys::PublicKey;
use crate::limit::{CaptureCaps, ReplyCaps};
use crate::path::PathConfig;

/// Largest configuration file read.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// One farm node the sensor tunnels to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmNode {
    /// Stable name: part of the source-to-node hash, so renaming a node remaps its sources.
    pub name: String,
    /// UDP endpoint of the node's hub.
    pub endpoint: SocketAddr,
    /// The hub's WireGuard public key.
    pub public_key: PublicKey,
    /// Optional pre-shared key file (adds a symmetric layer to the handshake).
    #[serde(default)]
    pub preshared_key_file: Option<PathBuf>,
}

/// Tunnel settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TunnelConfig {
    /// Persistent keepalive towards each node (seconds; 0 disables).
    pub persistent_keepalive_secs: u16,
    /// A node is considered down after this long without an authenticated datagram.
    pub dead_after_secs: u32,
    /// Reconnection back-off bounds.
    pub retry_min_ms: u32,
    pub retry_max_ms: u32,
    /// Local address to bind the tunnel socket to (default: any, ephemeral port).
    pub bind: Option<SocketAddr>,
    /// Packets kept per node while its tunnel is (re)connecting. Drop-oldest on overflow.
    pub pending_queue_packets: usize,
    /// Longest a packet may wait in the pending queue before being dropped as stale.
    pub pending_max_age_ms: u32,
    /// Socket send buffer for the tunnel socket (bytes, 0 = kernel default). Drop-newest
    /// when full.
    pub send_buffer_bytes: u32,
    /// Socket receive buffer (bytes, 0 = kernel default).
    pub recv_buffer_bytes: u32,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            persistent_keepalive_secs: 10,
            dead_after_secs: 35,
            retry_min_ms: 1_000,
            retry_max_ms: 30_000,
            bind: None,
            pending_queue_packets: 64,
            pending_max_age_ms: 1_000,
            send_buffer_bytes: 0,
            recv_buffer_bytes: 0,
        }
    }
}

/// Capture and injection settings (Linux runtime).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// Interface that receives decoy traffic and sends replies.
    pub interface: String,
    /// Minimum link-layer payload (Ethernet: 46). Excess bytes on frames this short are
    /// link padding and are removed; on longer frames they are attacker data and are kept.
    pub link_min_payload: u16,
    /// Install the nftables netdev-ingress drop so the kernel never processes decoy
    /// packets. Turning this off is for diagnostics only.
    pub kernel_drop: bool,
    /// Refuse to start when IP forwarding is enabled on the capture interface (it would
    /// forward decoy packets if the drop table were ever missing).
    pub require_forwarding_disabled: bool,
    /// AF_PACKET receive buffer (bytes, 0 = kernel default). Drop-newest when full; the
    /// kernel counts those drops and the sensor reports them.
    pub recv_buffer_bytes: u32,
    /// Largest inner packet accepted from the capture path (0 = the path requirement).
    pub max_packet: u16,
    /// Attach a classic BPF filter to the capture socket so the kernel copies only decoy
    /// packets, ARP and IPv6 neighbour discovery to the sensor (see `bpf`). Off by default.
    pub socket_filter: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: "eth0".to_owned(),
            link_min_payload: 46,
            kernel_drop: true,
            require_forwarding_disabled: true,
            recv_buffer_bytes: 4 << 20,
            max_packet: 0,
            socket_filter: false,
        }
    }
}

/// Answering address resolution for on-link decoy addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimConfig {
    /// Addresses to claim. Each must be a decoy address (single address, not a prefix).
    pub addresses: Vec<IpAddr>,
    /// Probes sent before claiming (RFC 5227 / duplicate address detection).
    #[serde(default = "default_probe_count")]
    pub probe_count: u8,
    /// Interval between probes.
    #[serde(default = "default_probe_interval")]
    pub probe_interval_ms: u32,
    /// Wait after the last probe before declaring the address free.
    #[serde(default = "default_probe_wait")]
    pub probe_wait_ms: u32,
    /// Announce the claim (gratuitous ARP / unsolicited neighbour advertisement).
    #[serde(default = "default_true")]
    pub announce: bool,
}

fn default_probe_count() -> u8 {
    3
}
fn default_probe_interval() -> u32 {
    1000
}
fn default_probe_wait() -> u32 {
    2000
}
fn default_true() -> bool {
    true
}

/// Heartbeat settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HeartbeatConfig {
    pub interval_secs: u32,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self { interval_secs: 10 }
    }
}

/// Pull of the signed desired-state document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// HTTPS URL of the document (`…/api/v1/nodes/desired-state`).
    pub url: String,
    /// The signing keys trusted: key id → Ed25519 public key, 64 hexadecimal characters
    /// (`rsh-api --print-signing-key` prints both).
    pub trusted_keys: std::collections::BTreeMap<String, String>,
    /// File holding this sensor's node credential (`rshn_…`), read at every pull.
    pub token_file: PathBuf,
    /// Where the last accepted document is kept across restarts (with its generation in
    /// `<state_file>.generation`). Required.
    #[serde(default)]
    pub state_file: Option<PathBuf>,
    /// Refuse a document issued longer ago than this (0: no limit). The control plane issues
    /// a document only when something changes, so a limit suits only one that republishes.
    #[serde(default)]
    pub max_age_secs: u64,
    /// How far ahead of this sensor's clock a document may be dated (the clock error that is
    /// tolerated).
    #[serde(default = "default_clock_skew")]
    pub max_clock_skew_secs: u64,
    /// PEM file of CA certificates to trust instead of the built-in web roots.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_pull_interval")]
    pub interval_secs: u32,
    #[serde(default = "default_pull_timeout")]
    pub timeout_secs: u32,
    #[serde(default = "default_max_doc")]
    pub max_document_bytes: u32,
    /// After applying a document, at least one node must be up within this time or the
    /// previous configuration is restored.
    #[serde(default = "default_grace")]
    pub apply_grace_secs: u32,
    /// HTTPS URL of the signed kill list. Unset: `url` with its last segment replaced by
    /// `kill-switches`.
    #[serde(default)]
    pub kill_url: Option<String>,
    /// Where the kill list applied is kept. Unset: `<state_file>.kill-switches`.
    #[serde(default)]
    pub kill_state_file: Option<PathBuf>,
    #[serde(default = "default_kill_interval")]
    pub kill_interval_secs: u32,
    /// The sensor captures nothing once the newest kill list it heard is older than this
    /// (10..=86400). Until then an outage of the control plane does not take decoys down.
    #[serde(default = "default_kill_max_age")]
    pub kill_max_age_secs: u64,
    /// A log warning and a heartbeat problem once the newest list heard is older than this.
    #[serde(default = "default_kill_warn")]
    pub kill_warn_secs: u64,
    /// Only a list signed within this may release a switch.
    #[serde(default = "default_kill_current")]
    pub kill_current_secs: u64,
}

impl ControlConfig {
    /// The URL the kill list is pulled from.
    pub fn kill_url(&self) -> String {
        if let Some(url) = &self.kill_url {
            return url.clone();
        }
        let base = self.url.split(['?', '#']).next().unwrap_or_default();
        let authority = base.find("://").map_or(0, |i| i.saturating_add(3));
        let end = base
            .rfind('/')
            .filter(|at| *at >= authority)
            .unwrap_or(base.len());
        format!("{}/kill-switches", base.get(..end).unwrap_or(base))
    }

    /// Longest a pull of the kill list may take: `timeout_secs`, but never so long that a
    /// slow answer keeps a kill out for more than 60 s.
    pub(crate) fn kill_timeout_secs(&self) -> u32 {
        self.timeout_secs.min(MAX_KILL_TIMEOUT_SECS)
    }

    /// The file the applied kill list is kept in.
    pub fn kill_state_path(&self) -> Option<PathBuf> {
        self.kill_state_file.clone().or_else(|| {
            self.state_file.as_ref().map(|p| {
                let mut name = p.as_os_str().to_owned();
                name.push(".kill-switches");
                PathBuf::from(name)
            })
        })
    }
}

fn default_pull_interval() -> u32 {
    300
}
fn default_pull_timeout() -> u32 {
    20
}
/// The control plane signs a kill list of up to 8 MiB of JSON; in its envelope that text is
/// escaped, which at most doubles it.
fn default_max_doc() -> u32 {
    16 * 1024 * 1024 + 64 * 1024
}
fn default_clock_skew() -> u64 {
    3600
}
fn default_grace() -> u32 {
    60
}
const MAX_KILL_INTERVAL_SECS: u32 = 30;
/// The next pull starts after the interval, or when the last one ends if that is later. So a
/// kill engaged just after an answer was made is here at most max(interval, timeout) + timeout
/// later: 55 s.
const MAX_KILL_TIMEOUT_SECS: u32 = 25;
fn default_kill_interval() -> u32 {
    15
}
fn default_kill_max_age() -> u64 {
    86_400
}
fn default_kill_warn() -> u64 {
    300
}
fn default_kill_current() -> u64 {
    300
}

/// Privilege settings (Linux runtime).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PrivilegeConfig {
    /// User and group to switch to after setup (when started as root).
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl Default for PrivilegeConfig {
    fn default() -> Self {
        Self {
            uid: Some(65532),
            gid: Some(65532),
        }
    }
}

/// Everything a sensor reads at start-up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorConfig {
    /// Name used in logs and events (the hub identifies the sensor by its key, not this).
    pub sensor_id: String,
    /// File holding the sensor's WireGuard private key (mode 0600 or stricter).
    pub private_key_file: PathBuf,
    /// Decoy addresses and prefixes.
    pub decoys: Vec<IpNet>,
    /// Farm nodes; sources are spread over them by rendezvous hashing.
    pub farm_nodes: Vec<FarmNode>,
    /// Seed of the source-to-node hash; must be equal on every sensor of a fleet.
    #[serde(default)]
    pub selection_seed: u64,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub path: PathConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub claim: Option<ClaimConfig>,
    #[serde(default)]
    pub capture_caps: CaptureCaps,
    #[serde(default)]
    pub reply_caps: ReplyCaps,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub control: Option<ControlConfig>,
    #[serde(default)]
    pub privileges: PrivilegeConfig,
    /// Most decoy entries accepted.
    #[serde(default = "default_max_decoys")]
    pub max_decoys: usize,
}

fn default_max_decoys() -> usize {
    1024
}

/// Errors loading or validating a configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("configuration file {path} is larger than {MAX_CONFIG_BYTES} bytes")]
    TooLarge { path: String },
    #[error("configuration file {path}: {message}")]
    Parse { path: String, message: String },
    #[error("invalid configuration: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

impl SensorConfig {
    /// Reads and validates a YAML (`.yaml`, `.yml`) or JSON file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let shown = path.display().to_string();
        let meta = std::fs::metadata(path).map_err(|source| ConfigError::Io {
            path: shown.clone(),
            source,
        })?;
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge { path: shown });
        }
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: shown.clone(),
            source,
        })?;
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let cfg: SensorConfig = if is_json {
            serde_json::from_str(&text).map_err(|e| ConfigError::Parse {
                path: shown.clone(),
                message: e.to_string(),
            })?
        } else {
            serde_yaml_ng::from_str(&text).map_err(|e| ConfigError::Parse {
                path: shown.clone(),
                message: e.to_string(),
            })?
        };
        cfg.validate().map_err(ConfigError::Invalid)?;
        Ok(cfg)
    }

    /// Effective largest inner packet accepted from the capture path.
    pub fn max_inner(&self) -> usize {
        if self.capture.max_packet == 0 {
            usize::from(self.path.required_inner_mtu)
        } else {
            usize::from(self.capture.max_packet)
        }
    }

    /// Farm node addresses (captured packets from them are refused; replies to them too).
    pub fn farm_addresses(&self) -> HashSet<IpAddr> {
        self.farm_nodes.iter().map(|n| n.endpoint.ip()).collect()
    }

    /// Every rule a configuration must satisfy; all violations are reported at once.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        self.validate_with(false)
    }

    /// [`validate`](Self::validate), for a configuration derived from a control document,
    /// which may withdraw every decoy.
    pub(crate) fn validate_with(&self, may_capture_nothing: bool) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.sensor_id.is_empty() || self.sensor_id.len() > 128 {
            errs.push("sensor_id must be 1–128 characters".to_owned());
        }
        let decoys = match DecoySet::new(&self.decoys, self.max_decoys) {
            Err(crate::decoy::DecoyError::Empty) if may_capture_nothing => {
                Some(DecoySet::default())
            }
            Ok(d) => Some(d),
            Err(e) => {
                errs.push(format!("decoys: {e}"));
                None
            }
        };
        if self.farm_nodes.is_empty() {
            errs.push("farm_nodes: at least one node is required".to_owned());
        }
        if self.farm_nodes.len() > 256 {
            errs.push("farm_nodes: at most 256 nodes".to_owned());
        }
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        for n in &self.farm_nodes {
            if n.name.is_empty() || n.name.len() > 64 {
                errs.push(format!(
                    "farm node name {:?} must be 1–64 characters",
                    n.name
                ));
            }
            if !names.insert(n.name.clone()) {
                errs.push(format!("farm node name {:?} is used twice", n.name));
            }
            if !keys.insert(n.public_key) {
                errs.push(format!("farm node {:?}: public key used twice", n.name));
            }
            if n.endpoint.port() == 0 {
                errs.push(format!("farm node {:?}: endpoint port 0", n.name));
            }
            let ip = n.endpoint.ip();
            if ip.is_unspecified() || ip.is_multicast() {
                errs.push(format!(
                    "farm node {:?}: endpoint must be a unicast address",
                    n.name
                ));
            }
            if let Some(d) = &decoys
                && d.contains(ip)
            {
                errs.push(format!(
                    "farm node {:?}: endpoint is a decoy address",
                    n.name
                ));
            }
        }
        if let Some(claim) = &self.claim {
            if claim.addresses.is_empty() {
                errs.push("claim.addresses is empty".to_owned());
            }
            if claim.probe_count == 0 {
                errs.push(
                    "claim.probe_count must be at least 1 (claiming without a probe is refused)"
                        .to_owned(),
                );
            }
            for a in &claim.addresses {
                let single = IpNet::from(*a);
                if !self.decoys.iter().any(|d| d.trunc().contains(a)) {
                    errs.push(format!("claim address {a} is not a decoy address"));
                }
                if reserved_reason(&single).is_some() {
                    errs.push(format!("claim address {a} is reserved"));
                }
            }
        }
        if self.path.required_inner_mtu < 1280 {
            errs.push("path.required_inner_mtu must be at least 1280".to_owned());
        }
        if self.path.reprobe_interval_s != 0
            && !crate::path::REPROBE_INTERVAL_RANGE.contains(&self.path.reprobe_interval_s)
        {
            errs.push("path.reprobe_interval_s must be 0 or 60..=604800".to_owned());
        }
        if self.path.probe_attempts == 0 {
            errs.push("path.probe_attempts must be at least 1".to_owned());
        }
        if self.capture.interface.is_empty() || self.capture.interface.len() > 15 {
            errs.push("capture.interface must be 1–15 characters".to_owned());
        }
        if self.capture.max_packet != 0 && self.capture.max_packet < 1280 {
            errs.push("capture.max_packet must be 0 or at least 1280".to_owned());
        }
        let c = &self.capture_caps;
        if c.per_source_pps == 0
            || c.global_pps == 0
            || c.per_source_burst == 0
            || c.global_burst == 0
        {
            errs.push("capture_caps rates and bursts must be non-zero".to_owned());
        }
        if c.source_table_size == 0 || c.source_table_size > 10_000_000 {
            errs.push("capture_caps.source_table_size must be 1–10 000 000".to_owned());
        }
        if c.ipv4_source_prefix > 32 || c.ipv6_source_prefix > 128 {
            errs.push("capture_caps source prefixes out of range".to_owned());
        }
        let r = &self.reply_caps;
        if r.pps == 0 || r.burst == 0 || r.bytes_per_sec == 0 {
            errs.push("reply_caps must be non-zero".to_owned());
        }
        if u64::from(self.path.required_inner_mtu) > r.byte_burst {
            errs.push("reply_caps.byte_burst must hold at least one full-size packet".to_owned());
        }
        let t = &self.tunnel;
        if t.retry_min_ms == 0 || t.retry_max_ms < t.retry_min_ms {
            errs.push("tunnel retry bounds invalid".to_owned());
        }
        if t.dead_after_secs < 5 {
            errs.push("tunnel.dead_after_secs must be at least 5".to_owned());
        }
        if t.pending_queue_packets > 100_000 {
            errs.push("tunnel.pending_queue_packets at most 100 000".to_owned());
        }
        if self.heartbeat.interval_secs == 0 {
            errs.push("heartbeat.interval_secs must be non-zero".to_owned());
        }
        if u64::from(self.heartbeat.interval_secs) * 2 >= u64::from(t.dead_after_secs) {
            errs.push(
                "tunnel.dead_after_secs must exceed twice heartbeat.interval_secs (heartbeats \
                 are acknowledged and keep the tunnel alive)"
                    .to_owned(),
            );
        }
        if let Some(ctl) = &self.control {
            if !ctl.url.starts_with("https://") {
                errs.push("control.url must be https://".to_owned());
            }
            if ctl.trusted_keys.is_empty() {
                errs.push("control.trusted_keys needs at least one key".to_owned());
            }
            if let Err(e) = crate::control::trusted_keys(&ctl.trusted_keys) {
                errs.push(format!("control.trusted_keys: {e}"));
            }
            if ctl.interval_secs < 10 || ctl.timeout_secs == 0 || ctl.max_document_bytes == 0 {
                errs.push("control timing or size limits invalid".to_owned());
            }
            if ctl.state_file.is_none() {
                errs.push(
                    "control.state_file is required: without it a restart forgets what was \
                     withdrawn"
                        .to_owned(),
                );
            }
            if !ctl.kill_url().starts_with("https://") {
                errs.push("control.kill_url must be https://".to_owned());
            }
            // A kill applies within 60 s while the control plane answers.
            if !(1..=MAX_KILL_INTERVAL_SECS).contains(&ctl.kill_interval_secs) {
                errs.push(format!(
                    "control.kill_interval_secs must be 1..={MAX_KILL_INTERVAL_SECS}"
                ));
            }
            if !(10..=86_400).contains(&ctl.kill_max_age_secs)
                || u64::from(ctl.kill_interval_secs).saturating_mul(2) > ctl.kill_max_age_secs
            {
                errs.push(
                    "control.kill_max_age_secs must be 10..=86400 and at least twice \
                     kill_interval_secs"
                        .to_owned(),
                );
            }
            if ctl.kill_warn_secs == 0
                || ctl.kill_current_secs < u64::from(ctl.kill_interval_secs).saturating_mul(2)
            {
                errs.push(
                    "control.kill_warn_secs must not be 0, and kill_current_secs must be at \
                     least twice kill_interval_secs"
                        .to_owned(),
                );
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(hub_key: PublicKey) -> SensorConfig {
        SensorConfig {
            sensor_id: "edge-test-1".to_owned(),
            private_key_file: PathBuf::from("/run/secrets/sensor.key"),
            decoys: vec![
                "198.51.100.20/32".parse().expect("net"),
                "2001:db8::20/128".parse().expect("net"),
            ],
            farm_nodes: vec![FarmNode {
                name: "farm-a".to_owned(),
                endpoint: "192.0.2.10:51820".parse().expect("addr"),
                public_key: hub_key,
                preshared_key_file: None,
            }],
            selection_seed: 0,
            tunnel: TunnelConfig::default(),
            path: PathConfig::default(),
            capture: CaptureConfig::default(),
            claim: None,
            capture_caps: CaptureCaps::default(),
            reply_caps: ReplyCaps::default(),
            heartbeat: HeartbeatConfig::default(),
            control: None,
            privileges: PrivilegeConfig::default(),
            max_decoys: 1024,
        }
    }

    #[test]
    fn sample_is_valid_and_round_trips_yaml() {
        let cfg = sample(PublicKey([9u8; 32]));
        cfg.validate().expect("valid");
        let yaml = serde_yaml_ng::to_string(&cfg).expect("serialises");
        let back: SensorConfig = serde_yaml_ng::from_str(&yaml).expect("parses");
        assert_eq!(back, cfg);
    }

    #[test]
    fn validation_reports_every_problem() {
        let mut cfg = sample(PublicKey([9u8; 32]));
        cfg.decoys.push("192.0.2.10/32".parse().expect("net"));
        cfg.claim = Some(ClaimConfig {
            addresses: vec!["203.0.113.1".parse().expect("ip")],
            probe_count: 0,
            probe_interval_ms: 1,
            probe_wait_ms: 1,
            announce: true,
        });
        cfg.path.required_inner_mtu = 1000;
        cfg.heartbeat.interval_secs = 30;
        let errs = cfg.validate().unwrap_err();
        let all = errs.join("\n");
        assert!(all.contains("endpoint is a decoy"), "{all}");
        assert!(all.contains("not a decoy address"), "{all}");
        assert!(all.contains("probe_count"), "{all}");
        assert!(all.contains("1280"), "{all}");
        assert!(all.contains("dead_after_secs"), "{all}");
    }

    #[test]
    fn unknown_fields_are_refused() {
        let yaml = "sensor_id: x\nprivate_key_file: /k\ndecoys: []\nfarm_nodes: []\nsurprise: 1\n";
        assert!(serde_yaml_ng::from_str::<SensorConfig>(yaml).is_err());
    }

    #[test]
    fn load_from_file() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("sensor.yaml");
        let cfg = sample(PublicKey([3u8; 32]));
        std::fs::write(&path, serde_yaml_ng::to_string(&cfg).expect("yaml")).expect("write");
        assert_eq!(SensorConfig::load(&path).expect("loads"), cfg);
        let jpath = dir.path().join("sensor.json");
        std::fs::write(&jpath, serde_json::to_string(&cfg).expect("json")).expect("write");
        assert_eq!(SensorConfig::load(&jpath).expect("loads"), cfg);
    }
}
