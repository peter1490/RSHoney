//! Node configuration: one YAML file plus `RSH_*` environment overrides.
//!
//! The configuration holds what is local to the node: where its trusted keys, descriptors,
//! spool and recordings live, its limits and its outbound endpoints. What the node serves
//! comes only from the signed desired state (the node never accepts pushed configuration).
//!
//! Every struct is `deny_unknown_fields`; durations are explicit-unit integers.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use rsh_bus::jetstream::{NatsAuth, NatsConfig, Secret};
use rsh_bus::spool::{SpoolConfig, SpoolingConfig};
use rsh_recorder::RecorderConfig;
use serde::{Deserialize, Serialize};

use crate::error::FarmError;

/// Largest configuration file accepted.
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// The whole node configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Identity and local state.
    pub node: NodeSection,
    /// Where the signed desired state comes from.
    #[serde(default)]
    pub desired_state: DesiredStateConfig,
    /// Where personas, bundles and descriptors are found.
    #[serde(default)]
    pub catalog: CatalogConfig,
    /// How connections reach the node.
    #[serde(default)]
    pub frontend: FrontendConfig,
    /// Connection budgets and session limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// The event bus.
    #[serde(default)]
    pub bus: BusSection,
    /// Session recording.
    #[serde(default)]
    pub recorder: RecorderSection,
    /// Per-actor state.
    #[serde(default)]
    pub state: StateSection,
    /// Twin pool, qualification and relay limits.
    #[serde(default)]
    pub twins: Option<TwinsSection>,
    /// Fake internet for twins.
    #[serde(default)]
    pub fakenet: Option<FakeNetSection>,
    /// Bounds of the record of what twins do on the network.
    #[serde(default)]
    pub outbound: crate::outbound::OutboundLimits,
    /// Kill switches.
    #[serde(default)]
    pub safety: SafetySection,
    /// Metrics, health and readiness.
    #[serde(default)]
    pub ops: OpsSection,
    /// HTTP service settings.
    #[serde(default)]
    pub http: HttpSection,
    /// Honeytoken values planted by vuln packs.
    #[serde(default)]
    pub honeytokens: HoneytokensSection,
}

/// Node identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// Node name: matches a `farm_nodes[].name` of the desired state and labels events.
    pub name: String,
    /// Directory for node state: last good desired state, generated certificates.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// Which decoys of the desired state this node serves.
    #[serde(default)]
    pub assignment: Assignment,
}

/// Which decoys a node serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assignment {
    /// Every exposed decoy, unless a decoy's `rsh.farm-node` label names another node.
    #[default]
    All,
    /// Only decoys whose `rsh.farm-node` label names this node.
    Labelled,
}

/// The label that pins a decoy to a farm node.
pub use rsh_core::fleet::catalogue::FARM_NODE_LABEL;

/// Where the desired state comes from.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredStateConfig {
    /// A local signed document (`SignedDocument` JSON).
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// The control-plane URL (HTTPS only), polled every `poll_interval_ms`.
    #[serde(default)]
    pub url: Option<String>,
    /// CA certificates (PEM) for the control plane. Default: the Mozilla root set.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// File holding this node's token for the control plane (required with `url`): sent as
    /// `Authorization: Bearer <token>` on every pull, re-read at each pull so that it can be
    /// rotated in place. Never logged, never in an event or in `--check` output.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Interval between pulls or file re-reads.
    #[serde(default = "d_poll")]
    pub poll_interval_ms: u64,
    /// Timeout of one pull.
    #[serde(default = "d_pull_timeout")]
    pub timeout_ms: u64,
    /// Largest document accepted.
    #[serde(default = "d_max_doc")]
    pub max_document_bytes: u64,
    /// Pinned signing keys: key id → hex Ed25519 public key.
    #[serde(default)]
    pub trusted_keys: BTreeMap<String, String>,
}

impl Default for DesiredStateConfig {
    fn default() -> Self {
        Self {
            file: None,
            url: None,
            ca_file: None,
            token_file: None,
            poll_interval_ms: d_poll(),
            timeout_ms: d_pull_timeout(),
            max_document_bytes: d_max_doc(),
            trusted_keys: BTreeMap::new(),
        }
    }
}

fn d_poll() -> u64 {
    30_000
}
fn d_pull_timeout() -> u64 {
    10_000
}
fn d_max_doc() -> u64 {
    16 * 1024 * 1024
}

/// A bundle location, optionally pinned to a manifest digest.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BundleLocation {
    /// A directory.
    Path(PathBuf),
    /// A directory and the expected SHA-256 of its `manifest.yaml`.
    Pinned {
        /// Bundle directory.
        path: PathBuf,
        /// Expected manifest digest (hex).
        sha256: String,
    },
}

impl BundleLocation {
    /// The directory.
    pub fn path(&self) -> &Path {
        match self {
            Self::Path(p) | Self::Pinned { path: p, .. } => p,
        }
    }

    /// The pinned digest, if any.
    pub fn pin(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Pinned { sha256, .. } => Some(sha256),
        }
    }
}

/// Local catalogue of documents the desired state refers to by name.
///
/// Each kind is looked up first in its explicit map, then as `<dir>/<name>.yaml` (bundles:
/// `<dir>/<name>@<version>/`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    /// Persona documents by persona id (`prs_…`).
    #[serde(default)]
    pub personas: BTreeMap<String, PathBuf>,
    /// Directory of `<persona id>.yaml`.
    #[serde(default)]
    pub personas_dir: Option<PathBuf>,
    /// Profile bundles by `name@version`.
    #[serde(default)]
    pub bundles: BTreeMap<String, BundleLocation>,
    /// Directory of `<name>@<version>/` bundles.
    #[serde(default)]
    pub bundles_dir: Option<PathBuf>,
    /// Keys allowed to sign bundles: key id → hex Ed25519 public key.
    #[serde(default)]
    pub bundle_keys: BTreeMap<String, String>,
    /// Refuse bundles without a verified signature.
    #[serde(default = "yes")]
    pub require_bundle_signature: bool,
    /// Refuse bundles whose fidelity gate did not pass.
    #[serde(default)]
    pub require_gate_pass: bool,
    /// TLS personas (rsh-tls `TlsPersona` YAML) by name.
    #[serde(default)]
    pub tls_personas: BTreeMap<String, PathBuf>,
    /// Directory of `<name>.yaml` TLS personas.
    #[serde(default)]
    pub tls_personas_dir: Option<PathBuf>,
    /// Certificate chain templates (rsh-tls `ChainTemplate` YAML) or PEM files by name.
    #[serde(default)]
    pub certificates: BTreeMap<String, PathBuf>,
    /// Directory of `<name>.yaml` chain templates or `<name>.pem` chains with key.
    #[serde(default)]
    pub certificates_dir: Option<PathBuf>,
    /// HTTP/2 personas (rsh-http2 `H2Persona` YAML) by name.
    #[serde(default)]
    pub h2_personas: BTreeMap<String, PathBuf>,
    /// Directory of `<name>.yaml` HTTP/2 personas.
    #[serde(default)]
    pub h2_personas_dir: Option<PathBuf>,
    /// HTTP/2 persona per profile name, when the bundle does not name one.
    #[serde(default)]
    pub h2_by_profile: BTreeMap<String, String>,
    /// NTLM personas (rsh-proto-ntlm `NtlmPersona` YAML) by name.
    #[serde(default)]
    pub ntlm_personas: BTreeMap<String, PathBuf>,
    /// NTLM persona per profile name (enables NTLM/Negotiate on HTTP/1).
    #[serde(default)]
    pub ntlm_by_profile: BTreeMap<String, String>,
    /// Service descriptors by kind, then name: documents a service parses itself (engine
    /// personas, directory contents, mailbox seeds, MIB trees…). See `SERVICES.md`.
    #[serde(default)]
    pub descriptors: BTreeMap<String, BTreeMap<String, PathBuf>>,
    /// Directory of `<kind>/<name>.<ext>` service descriptors.
    #[serde(default)]
    pub descriptors_dir: Option<PathBuf>,
    /// What the control plane delivers (the signed node catalogue). Used when
    /// `desired_state.url` and `node.state_dir` are set.
    #[serde(default)]
    pub delivery: DeliveryConfig,
}

/// Limits on what is pulled from the control plane beside the desired state: the personas and
/// profile releases the signed node catalogue names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DeliveryConfig {
    /// Pull the node catalogue and its content.
    pub enabled: bool,
    /// Largest single object (a persona, or one file of a release).
    pub max_file_bytes: u64,
    /// Largest release, all its files together.
    pub max_release_bytes: u64,
    /// Most files in a release.
    pub max_files: usize,
    /// Largest generated world.
    pub max_world_bytes: u64,
    /// Most bytes of delivered content kept under `node.state_dir`.
    pub max_store_bytes: u64,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: 16 * 1024 * 1024,
            max_release_bytes: 64 * 1024 * 1024,
            max_files: 2000,
            max_world_bytes: 64 * 1024 * 1024,
            max_store_bytes: 512 * 1024 * 1024,
        }
    }
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            personas: BTreeMap::new(),
            personas_dir: None,
            bundles: BTreeMap::new(),
            bundles_dir: None,
            bundle_keys: BTreeMap::new(),
            require_bundle_signature: true,
            require_gate_pass: false,
            tls_personas: BTreeMap::new(),
            tls_personas_dir: None,
            certificates: BTreeMap::new(),
            certificates_dir: None,
            h2_personas: BTreeMap::new(),
            h2_personas_dir: None,
            h2_by_profile: BTreeMap::new(),
            ntlm_personas: BTreeMap::new(),
            ntlm_by_profile: BTreeMap::new(),
            descriptors: BTreeMap::new(),
            descriptors_dir: None,
            delivery: DeliveryConfig::default(),
        }
    }
}

fn yes() -> bool {
    true
}

/// How connections reach the node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontendConfig {
    /// Frontend kind: `socket` (kernel sockets) or `tunnel` (sensors forward packets to the
    /// node's hub; see `frontend::tunnel`).
    #[serde(default)]
    pub kind: FrontendKind,
    /// Decoy address → local address to bind instead (for example `0.0.0.0` behind a
    /// tunnel, or `127.0.0.1` in tests). Unmapped decoy addresses are bound as-is.
    #[serde(default)]
    pub bind_map: BTreeMap<IpAddr, IpAddr>,
    /// Bind port 0 instead of the decoy port (tests only: the real port is reported).
    #[serde(default)]
    pub ephemeral_ports: bool,
    /// Accepted connections waiting for the node, per frontend.
    #[serde(default = "d_accept_queue")]
    pub accept_queue: usize,
    /// Largest datagram read.
    #[serde(default = "d_max_datagram")]
    pub max_datagram_bytes: usize,
    /// Datagrams waiting for the node, per frontend (a queue of their own, separate from
    /// `accept_queue`); beyond, dropped and counted.
    #[serde(default = "d_datagram_queue")]
    pub datagram_queue: usize,
    /// Data listeners sessions open on decoy addresses (FTP passive mode): port range and
    /// bounds (see `frontend::data`).
    #[serde(default)]
    pub data_listeners: crate::frontend::data::DataListenerConfig,
    /// The tunnel hub and its userspace stacks (required with `kind: tunnel`).
    #[serde(default)]
    pub tunnel: Option<crate::frontend::tunnel::TunnelConfig>,
}

impl Default for FrontendConfig {
    fn default() -> Self {
        Self {
            kind: FrontendKind::Socket,
            bind_map: BTreeMap::new(),
            ephemeral_ports: false,
            accept_queue: d_accept_queue(),
            max_datagram_bytes: d_max_datagram(),
            datagram_queue: d_datagram_queue(),
            data_listeners: Default::default(),
            tunnel: None,
        }
    }
}

fn d_datagram_queue() -> usize {
    1024
}

fn d_accept_queue() -> usize {
    128
}
fn d_max_datagram() -> usize {
    65_535
}

/// Frontend kinds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrontendKind {
    /// Kernel sockets.
    #[default]
    Socket,
    /// Packets forwarded by sensors through WireGuard tunnels, terminated by a userspace
    /// stack (`frontend.tunnel`).
    Tunnel,
}

/// Budgets and session limits.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Concurrent sessions on the node (the desired state's `max_sessions` caps it further).
    #[serde(default = "d_max_conn")]
    pub max_sessions: usize,
    /// Concurrent sessions from one source address.
    #[serde(default = "d_per_source")]
    pub max_sessions_per_source: usize,
    /// Concurrent sessions on one decoy.
    #[serde(default = "d_per_decoy")]
    pub max_sessions_per_decoy: usize,
    /// Longest session.
    #[serde(default = "d_session_ms")]
    pub max_session_ms: u64,
    /// Time given to sessions to end on shutdown or decoy removal before they are aborted.
    #[serde(default = "d_drain_ms")]
    pub drain_deadline_ms: u64,
    /// Over-budget connections: close them (`close`) or reset them (`reset`).
    #[serde(default)]
    pub over_budget: OverBudget,
    /// Datagrams handled concurrently, all surfaces together. Datagrams have their own
    /// budget: they never take a stream session slot, and streams never take theirs.
    #[serde(default = "d_datagrams")]
    pub max_datagrams_in_flight: usize,
    /// Concurrent stream sessions on one surface (decoy address and port), so that a flood of
    /// connections that never finish on one surface leaves room for the decoy's others.
    #[serde(default = "d_per_surface")]
    pub max_sessions_per_surface: usize,
    /// The datagram path: per-surface and per-source budgets, service timers, the reflection
    /// and amplification guard, and the aggregation of the node's own datagram events.
    #[serde(default)]
    pub datagram: DatagramLimits,
    /// Events reporting sessions and datagrams refused by a budget: rate-limited per source.
    #[serde(default)]
    pub refusal_events: RefusalEventLimits,
}

/// How refusals by a budget are reported (`rshoney.anomaly`, code `budget_refused`). Every
/// refusal is counted in the metrics; events are limited to the first refusal of a source in
/// a window plus one summary of that window, and by a node-wide token bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RefusalEventLimits {
    /// Window length in milliseconds, counted from a source's first refusal.
    pub window_ms: u64,
    /// Sources with an open window; beyond, refusals are only counted.
    pub max_sources: usize,
    /// Events at once (token bucket burst), all sources together.
    pub burst: u32,
    /// Sustained events per second, all sources together.
    pub per_sec: u32,
}

impl Default for RefusalEventLimits {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_sources: 4_096,
            burst: 20,
            per_sec: 5,
        }
    }
}

impl RefusalEventLimits {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms == 0 || self.max_sources == 0 {
            return Err("limits.refusal_events: window_ms and max_sources must be positive".into());
        }
        Ok(())
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_sessions: d_max_conn(),
            max_sessions_per_source: d_per_source(),
            max_sessions_per_decoy: d_per_decoy(),
            max_session_ms: d_session_ms(),
            drain_deadline_ms: d_drain_ms(),
            over_budget: OverBudget::Reset,
            max_datagrams_in_flight: d_datagrams(),
            max_sessions_per_surface: d_per_surface(),
            datagram: DatagramLimits::default(),
            refusal_events: RefusalEventLimits::default(),
        }
    }
}

fn d_max_conn() -> usize {
    2048
}
fn d_per_source() -> usize {
    64
}
fn d_per_decoy() -> usize {
    512
}
fn d_session_ms() -> u64 {
    30 * 60 * 1000
}
fn d_drain_ms() -> u64 {
    10_000
}
fn d_datagrams() -> usize {
    256
}
fn d_per_surface() -> usize {
    256
}

/// The datagram path (`limits.datagram`). Host protection bounds, not persona.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DatagramLimits {
    /// Datagrams handled at once on one surface (decoy address and port).
    pub max_in_flight_per_surface: usize,
    /// Datagrams handled at once from one source address.
    pub max_in_flight_per_source: usize,
    /// Interval, in milliseconds, at which the node calls the timer hook
    /// (`ServiceInstance::tick`) of instances that ask for it.
    pub tick_interval_ms: u64,
    /// Longest one instance's tick may run, in milliseconds; a slower tick is abandoned and
    /// counted.
    pub tick_timeout_ms: u64,
    /// Datagrams one instance may send per tick; beyond, dropped and counted.
    pub max_sends_per_tick: usize,
    /// How long, in milliseconds, after its last datagram to an instance a peer may still
    /// be sent unsolicited datagrams by that instance (and is remembered by the
    /// amplification guard).
    pub peer_window_ms: u64,
    /// Source addresses the guard remembers; the one admitted longest ago is forgotten first.
    pub max_peers: usize,
    /// (decoy address, peer address and port) pairs remembered per source address.
    pub max_pairs_per_peer: usize,
    /// Bytes sent to a source address, replies and timer sends together, stay within
    /// `amplification_allowance_bytes + amplification_ratio × bytes received from it` while
    /// it is remembered. Sends over the line are dropped and counted.
    pub amplification_ratio: f64,
    /// See `amplification_ratio`.
    pub amplification_allowance_bytes: u64,
    /// The node's own per-datagram `connection` events.
    pub events: DatagramEventLimits,
}

impl Default for DatagramLimits {
    fn default() -> Self {
        Self {
            max_in_flight_per_surface: 128,
            max_in_flight_per_source: 16,
            tick_interval_ms: 100,
            tick_timeout_ms: 1_000,
            max_sends_per_tick: 256,
            peer_window_ms: 120_000,
            max_peers: 16_384,
            max_pairs_per_peer: 8,
            amplification_ratio: 12.0,
            amplification_allowance_bytes: 4_096,
            events: DatagramEventLimits::default(),
        }
    }
}

impl DatagramLimits {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_in_flight_per_surface == 0
            || self.max_in_flight_per_source == 0
            || self.tick_interval_ms == 0
            || self.tick_timeout_ms == 0
            || self.peer_window_ms == 0
            || self.max_peers == 0
            || self.max_pairs_per_peer == 0
        {
            return Err("limits.datagram: in-flight caps, tick interval and timeout, peer window, max_peers and max_pairs_per_peer must be positive".into());
        }
        if !self.amplification_ratio.is_finite() || self.amplification_ratio < 0.0 {
            return Err("limits.datagram.amplification_ratio must be a finite number >= 0".into());
        }
        self.events.validate()
    }
}

/// Aggregation of the node's own datagram events (`limits.datagram.events`): each datagram
/// used to be a session with an open and a close event of its own. Within a window, a
/// source's first `full_per_source` datagrams still are (while the global budget allows);
/// later ones join one aggregate session per source and surface, recorded together and
/// closed by one summary; and when the budget is spent, one overflow session per surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DatagramEventLimits {
    /// Window length in milliseconds, counted from a source's first datagram on a surface.
    pub window_ms: u64,
    /// Datagrams per source, surface and window that get a session and events of their own.
    pub full_per_source: u32,
    /// Sources with an open window; the oldest window is closed early to make room.
    pub max_sources: usize,
    /// Sessions opened at once (token bucket burst), all sources together.
    pub burst: u32,
    /// Sustained sessions per second, all sources together.
    pub per_sec: u32,
}

impl Default for DatagramEventLimits {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            full_per_source: 16,
            max_sources: 1_024,
            burst: 200,
            per_sec: 50,
        }
    }
}

impl DatagramEventLimits {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms == 0 || self.max_sources == 0 || self.burst == 0 {
            return Err(
                "limits.datagram.events: window_ms, max_sources and burst must be positive".into(),
            );
        }
        Ok(())
    }
}

/// What happens to a connection over budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverBudget {
    /// Close it (FIN).
    Close,
    /// Reset it (RST).
    #[default]
    Reset,
}

/// The event bus.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusSection {
    /// Backend.
    #[serde(default)]
    pub kind: BusKind,
    /// NATS connection (kind `nats`). The credential must be publish-only on `rsh.farm.>`.
    #[serde(default)]
    pub nats: Option<NatsConfig>,
    /// Store-and-forward settings. `spooling.spool.dir` defaults to `<state_dir>/spool`.
    #[serde(default)]
    pub spooling: Option<SpoolingConfig>,
    /// Subject prefix; the dataset suffix is appended (`rsh.farm.http`).
    #[serde(default = "d_prefix")]
    pub subject_prefix: String,
    /// Replace clear secrets by `[redacted]` before publishing (default: publish them, the
    /// ingest workers seal them; docs/06 D7).
    #[serde(default)]
    pub redact_secrets: bool,
}

impl Default for BusSection {
    fn default() -> Self {
        Self {
            kind: BusKind::Memory,
            nats: None,
            spooling: None,
            subject_prefix: d_prefix(),
            redact_secrets: false,
        }
    }
}

fn d_prefix() -> String {
    "rsh.farm".to_owned()
}

/// Bus backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusKind {
    /// In-process bus (development and tests; events are kept in memory).
    #[default]
    Memory,
    /// NATS JetStream.
    Nats,
}

/// Session recording.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecorderSection {
    /// Where captures, bodies and manifests are stored.
    #[serde(default)]
    pub sink: RecorderSink,
    /// Limits and synthesis settings (the failure policy is forced to
    /// `continue_unrecorded`: the node itself fails closed for twins). Among them:
    /// `spill.threshold_bytes` (write captures to the sink while a session runs once it holds
    /// this many bytes; 0, the default, writes them at finish) and `body_finish_wait_ms` (how
    /// long a finishing session waits for bodies still being written before its manifest is
    /// sealed; 0, the default, does not wait).
    #[serde(default)]
    pub config: RecorderConfig,
    /// Where the heads of the decoys' manifest chains are checkpointed (rsh-recorder's
    /// `FileCheckpointStore`), so that a restart continues each chain instead of starting it
    /// again, and a manifest stored just before a crash is found again. Default:
    /// `<node.state_dir>/recorder-chain.json` when the node has a state directory. Used only
    /// with a durable sink (`dir`, `s3`, or an embedding's sink with its object source); the
    /// memory sink keeps no chain across restarts.
    #[serde(default)]
    pub checkpoint_file: Option<PathBuf>,
    /// File holding the hex seed of the manifest signing key. Default: a key generated at
    /// start (and logged by public key).
    #[serde(default)]
    pub signing_key_file: Option<PathBuf>,
    /// Key identifier written into manifests.
    #[serde(default = "d_key_id")]
    pub key_id: String,
}

fn d_key_id() -> String {
    "farm-manifest".to_owned()
}

/// Recording storage.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecorderSink {
    /// In memory (development and tests).
    #[default]
    Memory,
    /// A local directory (content-addressed), shipped to the object store by the host.
    Dir {
        /// Root directory.
        path: PathBuf,
        /// fsync every object.
        #[serde(default)]
        fsync: bool,
    },
    /// An S3-compatible object store, behind a bounded local spool
    /// ([`crate::objects::SpoolingObjectSink`]).
    S3(Box<crate::objects::S3SinkConfig>),
}

/// Per-actor state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSection {
    /// Backend.
    #[serde(default)]
    pub kind: StateKind,
    /// Most entries kept by the memory backend.
    #[serde(default = "d_state_entries")]
    pub max_entries: usize,
    /// Bus key-value bucket (kind `bus_kv`).
    #[serde(default)]
    pub bucket: Option<String>,
    /// How the actor of a session is identified.
    #[serde(default)]
    pub actor_key: ActorKey,
}

impl Default for StateSection {
    fn default() -> Self {
        Self {
            kind: StateKind::Memory,
            max_entries: d_state_entries(),
            bucket: None,
            actor_key: ActorKey::SourceAddress,
        }
    }
}

fn d_state_entries() -> usize {
    100_000
}

/// State backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateKind {
    /// In process.
    #[default]
    Memory,
    /// The bus key-value store (shared between nodes).
    BusKv,
}

/// Actor identification before attribution exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKey {
    /// One actor per source address.
    #[default]
    SourceAddress,
    /// One actor per /24 (IPv4) or /64 (IPv6).
    SourcePrefix,
    /// No actor state (each session stands alone).
    None,
}

/// Twin pool, qualification and relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinsSection {
    /// Driver.
    pub driver: TwinDriverConfig,
    /// Pool configuration (kinds, warm counts, limits).
    pub pool: rsh_twin::PoolConfig,
    /// How long what an actor showed on a decoy (a honey login, a command) is remembered
    /// for its next connection, after its last change, in the state store: at least 1
    /// second.
    #[serde(default = "d_actor_memory")]
    pub actor_memory_secs: u64,
    /// Desired-state pool name → twin kind (default: the same name).
    #[serde(default)]
    pub kind_by_pool: BTreeMap<String, String>,
    /// What each kind runs, where its spec does not say it (`kind` → identity). A desired
    /// pool whose `hypervisor`, `image`, `image_sha256`, `profile` or `dressed` the node's
    /// kind cannot honour gives no twin (`twin::pool_conflicts`).
    #[serde(default)]
    pub identities: BTreeMap<String, KindIdentity>,
    /// Node rules evaluated before the decoy's policy (deny rules go here).
    #[serde(default)]
    pub node_rules: Vec<rsh_twin::Rule>,
    /// Actors (by actor key) and source addresses on the watch list.
    #[serde(default)]
    pub watchlist: Vec<String>,
    /// Limits of one request/response exchange with a twin.
    #[serde(default = "d_exchange")]
    pub exchange: rsh_twin::ExchangeLimits,
    /// Earlier requests of the session replayed to a new twin for coherence.
    #[serde(default = "d_replay")]
    pub replay_max_requests: usize,
    /// Byte budget of the replay.
    #[serde(default = "d_replay_bytes")]
    pub replay_max_bytes: usize,
    /// Interval of pool maintenance and probe rounds.
    #[serde(default = "d_maintain")]
    pub maintain_interval_ms: u64,
    /// Let the pool resume by itself after a containment failure clears (default: an
    /// operator must unfreeze it).
    #[serde(default)]
    pub auto_rearm: bool,
    /// Stream hand-over beyond HTTP: protocols relayed to a twin byte for byte (see
    /// `handover`).
    #[serde(default)]
    pub stream: Option<crate::handover::StreamHandoverConfig>,
}

/// What a twin kind runs, as far as its spec does not say it. The node states it; the desired
/// state's pool must agree with it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KindIdentity {
    /// Image reference of a virtual-machine kind, as the pool names it (a container kind's
    /// is in its spec).
    pub image: Option<String>,
    /// SHA-256 of that image (virtual-machine kinds). Declared, not measured.
    pub image_sha256: Option<rsh_core::Sha256Digest>,
    /// The profile the twin is built to look like.
    pub profile: Option<rsh_core::ProfileRef>,
    /// Whether the twin is an appliance look-alike rather than the real software.
    pub dressed: bool,
    /// For a container kind used where the desired state wants a virtual machine
    /// (development only): the monitor it stands in for. Without it such a pool is refused.
    pub stands_in_for: Option<rsh_core::fleet::Hypervisor>,
}

fn d_exchange() -> rsh_twin::ExchangeLimits {
    rsh_twin::ExchangeLimits {
        max_request_bytes: 1024 * 1024,
        max_response_bytes: 8 * 1024 * 1024,
        connect_timeout_ms: 5_000,
        write_timeout_ms: 10_000,
        first_byte_timeout_ms: 30_000,
        quiet_ms: 2_000,
        total_timeout_ms: 60_000,
        chunk_size: 16 * 1024,
        half_close_after_request: false,
    }
}
fn d_replay() -> usize {
    16
}
fn d_replay_bytes() -> usize {
    256 * 1024
}
fn d_maintain() -> u64 {
    5_000
}

/// Twin drivers.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
// Boxing the Docker variant's field would change this public enum's field type.
#[allow(clippy::large_enum_variant)]
pub enum TwinDriverConfig {
    /// In memory: every twin service resolves to a fixed address (development and tests).
    Memory {
        /// Service name → address.
        #[serde(default)]
        targets: BTreeMap<String, SocketAddr>,
    },
    /// Docker (internal networks and a loopback forwarder per twin).
    Docker {
        /// Driver settings.
        config: rsh_twin::driver::docker::DockerDriverConfig,
    },
    /// Firecracker virtual machines on this host, each in a network slot of its own (Linux
    /// with KVM; `deploy/twinhost` makes the slots).
    Firecracker {
        /// Driver settings.
        config: rsh_twin::driver::firecracker::FirecrackerDriverConfig,
    },
    /// The twin agent of this host (`rsh-twin-agent`), which runs the Firecracker driver as
    /// root for a farm with no privilege. The farm starts without it and uses twins once it
    /// answers.
    Agent {
        /// Where it is.
        config: rsh_twin::driver::agent::AgentDriverConfig,
    },
}

/// Fake internet for twins.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeNetSection {
    /// rsh-fakenet configuration.
    pub config: rsh_fakenet::FakeNetConfig,
    /// Timeout of the containment probe (a TCP connect to a fake-internet listener).
    #[serde(default = "d_probe_timeout")]
    pub probe_timeout_ms: u64,
}

fn d_probe_timeout() -> u64 {
    2_000
}

/// Kill switches.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySection {
    /// While this file exists the node serves nothing.
    #[serde(default)]
    pub kill_file: Option<PathBuf>,
    /// Directory where a file named after a decoy id stops that decoy.
    #[serde(default)]
    pub decoy_kill_dir: Option<PathBuf>,
    /// Interval of the kill-file check.
    #[serde(default)]
    pub check_interval_ms: Option<u64>,
    /// Where the control plane's signed kill list is polled. With `desired_state.url` it is
    /// polled even when this is absent, from `kill-switches` beside that URL.
    #[serde(default)]
    pub kill_list: Option<KillListSection>,
}

/// Default interval of the kill-list poll.
pub const DEFAULT_KILL_POLL_MS: u64 = 5_000;
/// Longest interval: with [`MAX_KILL_TIMEOUT_MS`] a switch arrives within FR-51's 60 s.
pub const MAX_KILL_POLL_MS: u64 = 30_000;
/// Default time allowed for one kill-list fetch.
pub const DEFAULT_KILL_TIMEOUT_MS: u64 = 10_000;
/// Longest time allowed for one kill-list fetch.
pub const MAX_KILL_TIMEOUT_MS: u64 = 20_000;
/// Default age up to which a list from the control plane is current: it may release switches,
/// and an older one is reported stale.
pub const DEFAULT_KILL_MAX_AGE_MS: u64 = 300_000;
/// Default (and longest) time without a current list after which a node stops everything.
pub const DEFAULT_KILL_DARK_AFTER_MS: u64 = 86_400_000;
/// Default error of this node's clock that is tolerated.
pub const DEFAULT_KILL_CLOCK_SKEW_MS: u64 = 3_600_000;

/// The signed kill list. It is verified with `desired_state.trusted_keys`, fetched with
/// `desired_state.token_file` and `ca_file`, and independent of the desired state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillListSection {
    /// HTTPS URL (default: `kill-switches` beside `desired_state.url`).
    #[serde(default)]
    pub url: Option<String>,
    /// A local file holding the signed list, instead of a URL.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Interval of the poll (100 to 30 000; default 5 000).
    #[serde(default)]
    pub poll_interval_ms: Option<u64>,
    /// Time allowed for one fetch (100 to 20 000; default 10 000).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// A list signed longer ago releases nothing and is reported stale (default 300 000 for a
    /// URL; a file is not checked unless set).
    #[serde(default)]
    pub max_age_ms: Option<u64>,
    /// With `max_age_ms` in force: the node stops everything once the newest list it heard was
    /// signed longer ago than this, and until it has heard one (1 000 to 86 400 000, default
    /// 86 400 000).
    #[serde(default)]
    pub dark_after_ms: Option<u64>,
    /// How far this node's clock may be wrong: a list signed further ahead of it releases
    /// nothing and does not count as heard (at most 86 400 000, default 3 600 000).
    #[serde(default)]
    pub max_clock_skew_ms: Option<u64>,
}

impl KillListSection {
    /// The plan of this section for `url` (else its file).
    pub(crate) fn plan(&self, url: Option<String>) -> KillListPlan {
        let max_age_ms = self
            .max_age_ms
            .or_else(|| url.is_some().then_some(DEFAULT_KILL_MAX_AGE_MS));
        KillListPlan {
            url,
            file: self.file.clone(),
            poll_interval_ms: self.poll_interval_ms.unwrap_or(DEFAULT_KILL_POLL_MS),
            timeout_ms: self.timeout_ms.unwrap_or(DEFAULT_KILL_TIMEOUT_MS),
            max_age_ms,
            dark_after_ms: max_age_ms
                .map(|_| self.dark_after_ms.unwrap_or(DEFAULT_KILL_DARK_AFTER_MS)),
            max_clock_skew_ms: self.max_clock_skew_ms.unwrap_or(DEFAULT_KILL_CLOCK_SKEW_MS),
        }
    }
}

/// The URL of the kill list beside the desired state's URL.
pub fn kill_list_url(desired: &str) -> Option<String> {
    let desired = desired.split(['?', '#']).next().unwrap_or(desired);
    let rest = desired.strip_prefix("https://")?;
    let base = rest.rsplit_once('/').map_or(rest, |(base, _)| base);
    Some(format!("https://{base}/kill-switches"))
}

/// Where the kill list comes from and how it is polled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillListPlan {
    /// The URL, or `None` for [`Self::file`].
    pub url: Option<String>,
    /// The file, or `None` for [`Self::url`].
    pub file: Option<PathBuf>,
    /// Poll interval, milliseconds.
    pub poll_interval_ms: u64,
    /// Fetch timeout, milliseconds.
    pub timeout_ms: u64,
    /// Age up to which a list is current, milliseconds.
    pub max_age_ms: Option<u64>,
    /// Age of the newest list heard at which everything is stopped, milliseconds.
    pub dark_after_ms: Option<u64>,
    /// Tolerated clock error, milliseconds.
    pub max_clock_skew_ms: u64,
}

/// Ops listener.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsSection {
    /// Address of the metrics, health and readiness listener (loopback by default).
    #[serde(default = "d_ops")]
    pub listen: Option<SocketAddr>,
    /// Allow a non-loopback ops address.
    #[serde(default)]
    pub allow_non_loopback: bool,
}

impl Default for OpsSection {
    fn default() -> Self {
        Self {
            listen: d_ops(),
            allow_non_loopback: false,
        }
    }
}

fn d_ops() -> Option<SocketAddr> {
    Some(SocketAddr::from(([127, 0, 0, 1], 9101)))
}

/// HTTP service settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    /// Connection policy when the bundle has none in rsh-http format.
    #[serde(default)]
    pub default_conn_policy: Option<rsh_http::ConnPolicy>,
    /// Store request bodies of at least this many bytes through the recorder (0: all
    /// non-empty bodies).
    #[serde(default)]
    pub store_bodies_from: usize,
    /// Enable WASM handlers (rsh-script).
    #[serde(default = "yes")]
    pub handlers: bool,
    /// Credential mechanisms of profile extractors that take the verdict of the session's
    /// NTLM/Negotiate exchange instead of the honey accounts' (for example `[ntlm]`, with an
    /// extractor `{ mechanism: ntlm, username: { header: authorization } }`). Empty (the
    /// default): the profile never sees NTLM verdicts.
    #[serde(default)]
    pub ntlm_verdict_mechanisms: Vec<String>,
    /// Bounds of the session and actor variables of WASM handlers (the ABI's state snapshot
    /// and mutations), which the profile runtime keeps in the node's state store.
    #[serde(default)]
    pub handler_state: HandlerStateSection,
}

/// Bounds of the WASM handlers' state (`http.handler_state`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerStateSection {
    /// Keep the variables handlers set (off: every call sees an empty snapshot and
    /// mutations are dropped).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Most variables per scope (session, actor); further new variables are dropped.
    #[serde(default = "d_handler_vars")]
    pub max_vars: usize,
    /// Longest variable name, bytes.
    #[serde(default = "d_handler_key")]
    pub max_key_bytes: usize,
    /// Largest text or bytes value, bytes; a longer one is dropped.
    #[serde(default = "d_handler_value")]
    pub max_value_bytes: usize,
    /// How long a session's variables live after their last change, at least 1 second.
    #[serde(default = "d_handler_session_ttl")]
    pub session_ttl_secs: u64,
    /// The same for an actor's variables.
    #[serde(default = "d_handler_actor_ttl")]
    pub actor_ttl_secs: u64,
}

impl Default for HandlerStateSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_vars: d_handler_vars(),
            max_key_bytes: d_handler_key(),
            max_value_bytes: d_handler_value(),
            session_ttl_secs: d_handler_session_ttl(),
            actor_ttl_secs: d_handler_actor_ttl(),
        }
    }
}

fn d_actor_memory() -> u64 {
    90 * 24 * 3600
}
fn d_handler_vars() -> usize {
    64
}
fn d_handler_key() -> usize {
    128
}
fn d_handler_value() -> usize {
    4096
}
fn d_handler_session_ttl() -> u64 {
    24 * 3600
}
fn d_handler_actor_ttl() -> u64 {
    30 * 24 * 3600
}

/// Honeytoken values the profile runtime plants (seeded files, leaked secrets).
///
/// A token resolves to its fixed value when one is configured (`<pack>/<token>` first, then
/// `<token>`); else, with `keyring_file` and `kinds_file`, to a value minted by
/// rsh-honeytoken when its kind maps to a descriptor (`tokens`, `kinds`, or the declared kind
/// itself): one placement per decoy, profile, pack and token, kept in `node.state_dir`, so
/// the value is stable and the pipeline's scanner recognises it anywhere with the platform
/// keyring alone; else to a value derived from the honeytoken key, the decoy, the profile,
/// the pack and the token: stable across restarts and distinct per decoy. Nodes that must
/// plant the same derived values (and hash them alike in events) share one key file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokensSection {
    /// Fixed values, keyed `<pack>/<token>` or `<token>`.
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    /// Key file (32 raw bytes or 64 hex digits). Without one, a key is generated in
    /// `node.state_dir` (`honeytoken.key`); without a state directory derived values are off
    /// and tokens without a fixed value make their route miss.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Hexadecimal digits in a derived value (8 to 64).
    #[serde(default = "d_token_hex")]
    pub derived_hex_digits: usize,
    /// The platform's rsh-honeytoken keyring (YAML list of key entries, secrets in hex), the
    /// file the pipeline's scanner reads. With `kinds_file`, tokens whose kind maps to a
    /// descriptor are minted by rsh-honeytoken (self-describing, recognised fleet-wide)
    /// instead of derived locally.
    #[serde(default)]
    pub keyring_file: Option<PathBuf>,
    /// The rsh-honeytoken kind descriptors (YAML list), the file the pipeline reads.
    #[serde(default)]
    pub kinds_file: Option<PathBuf>,
    /// Declared kind (as profiles, packs and services name it) → kind descriptor id. A
    /// declared kind that is itself a descriptor id needs no entry.
    #[serde(default)]
    pub kinds: BTreeMap<String, String>,
    /// Token (`<pack>/<token>` or `<token>`) → kind descriptor id; wins over `kinds`.
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
    /// Authentication-bit floor of the minter (it selects layouts: must equal the
    /// pipeline's).
    #[serde(default = "d_min_tag_bits")]
    pub min_tag_bits: u32,
    /// Most placements kept (one per planted token; persisted in `node.state_dir`).
    #[serde(default = "d_max_placements")]
    pub max_placements: usize,
}

fn d_token_hex() -> usize {
    32
}
fn d_min_tag_bits() -> u32 {
    20
}
fn d_max_placements() -> usize {
    65_536
}

impl Default for HoneytokensSection {
    fn default() -> Self {
        Self {
            values: BTreeMap::new(),
            key_file: None,
            derived_hex_digits: d_token_hex(),
            keyring_file: None,
            kinds_file: None,
            kinds: BTreeMap::new(),
            tokens: BTreeMap::new(),
            min_tag_bits: d_min_tag_bits(),
            max_placements: d_max_placements(),
        }
    }
}

impl NodeConfig {
    /// A minimal configuration for `name` (memory bus, memory recorder, no listeners until a
    /// desired state arrives).
    pub fn minimal(name: &str) -> Self {
        Self {
            node: NodeSection {
                name: name.to_owned(),
                state_dir: None,
                assignment: Assignment::All,
            },
            desired_state: DesiredStateConfig::default(),
            catalog: CatalogConfig::default(),
            frontend: FrontendConfig::default(),
            limits: LimitsConfig::default(),
            bus: BusSection::default(),
            recorder: RecorderSection::default(),
            state: StateSection::default(),
            twins: None,
            fakenet: None,
            outbound: crate::outbound::OutboundLimits::default(),
            safety: SafetySection::default(),
            ops: OpsSection::default(),
            http: HttpSection {
                handlers: true,
                ..HttpSection::default()
            },
            honeytokens: HoneytokensSection::default(),
        }
    }

    /// Parses YAML.
    pub fn from_yaml_str(text: &str) -> Result<Self, FarmError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(FarmError::Config(format!(
                "configuration larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        serde_yaml_ng::from_str(text).map_err(|e| FarmError::Config(e.to_string()))
    }

    /// Reads and parses a file.
    pub fn load(path: &Path) -> Result<Self, FarmError> {
        let text = std::fs::read_to_string(path).map_err(|e| FarmError::io(path, e))?;
        Self::from_yaml_str(&text)
    }

    /// Applies `RSH_*` overrides from `vars` (pass `std::env::vars()`); returns the names
    /// applied and warnings for variables the node does not support.
    pub fn apply_env<I>(&mut self, vars: I) -> Result<Vec<String>, FarmError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut notes = Vec::new();
        let mut nats_user = None;
        let mut nats_password = false;
        for (k, v) in vars {
            let applied = match k.as_str() {
                "RSH_NODE_NAME" => {
                    self.node.name = v;
                    true
                }
                "RSH_STATE_DIR" => {
                    self.node.state_dir = Some(PathBuf::from(v));
                    true
                }
                "RSH_DESIRED_STATE_FILE" => {
                    self.desired_state.file = Some(PathBuf::from(v));
                    true
                }
                "RSH_DESIRED_STATE_URL" => {
                    self.desired_state.url = Some(v);
                    true
                }
                "RSH_DESIRED_STATE_CA_FILE" => {
                    self.desired_state.ca_file = Some(PathBuf::from(v));
                    true
                }
                "RSH_DESIRED_STATE_TOKEN_FILE" => {
                    self.desired_state.token_file = Some(PathBuf::from(v));
                    true
                }
                "RSH_METRICS_LISTEN" => {
                    let addr: SocketAddr = v
                        .parse()
                        .map_err(|_| FarmError::Config("RSH_METRICS_LISTEN: bad address".into()))?;
                    self.ops.listen = Some(addr);
                    true
                }
                "RSH_NATS_URL" => {
                    self.bus.kind = BusKind::Nats;
                    let mut nats = self.bus.nats.take().unwrap_or_else(|| NatsConfig::new(&v));
                    nats.servers = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                    self.bus.nats = Some(nats);
                    true
                }
                "RSH_NATS_USER" => {
                    nats_user = Some(v);
                    true
                }
                "RSH_NATS_PASSWORD" => {
                    // The value is not copied: the bus reads the variable when it connects.
                    nats_password = true;
                    true
                }
                "RSH_S3_ENDPOINT" | "RSH_S3_REGION" => match &mut self.recorder.sink {
                    RecorderSink::S3(s3) => {
                        if k == "RSH_S3_ENDPOINT" {
                            s3.endpoint.clone_from(&v);
                        } else {
                            s3.region.clone_from(&v);
                        }
                        true
                    }
                    _ => {
                        notes.push(format!(
                            "{k} is set but recorder.sink is not s3; recordings go to recorder.sink"
                        ));
                        false
                    }
                },
                "RSH_S3_ACCESS_KEY_ID" | "RSH_S3_SECRET_ACCESS_KEY" => {
                    if !matches!(self.recorder.sink, RecorderSink::S3(_)) {
                        notes.push(format!(
                            "{k} is set but recorder.sink is not s3; recordings go to recorder.sink"
                        ));
                    }
                    // Read at start by the s3 sink when no credential file is configured.
                    false
                }
                _ => false,
            };
            if applied {
                notes.push(format!("{k} applied"));
            }
        }
        if let Some(user) = nats_user {
            let nats = self
                .bus
                .nats
                .get_or_insert_with(|| NatsConfig::new("nats://127.0.0.1:4222"));
            nats.auth = NatsAuth::UserPassword {
                user,
                password: Secret::Env("RSH_NATS_PASSWORD".to_owned()),
            };
        } else if nats_password {
            notes.push("RSH_NATS_PASSWORD set without RSH_NATS_USER: ignored".to_owned());
        }
        Ok(notes)
    }

    /// The kill list to poll, if any.
    pub fn kill_list_plan(&self) -> Option<KillListPlan> {
        let section = self.safety.kill_list.clone().unwrap_or_default();
        let url = match (&section.url, &section.file) {
            (Some(url), _) => Some(url.clone()),
            (None, Some(_)) => None,
            (None, None) => self.desired_state.url.as_deref().and_then(kill_list_url),
        };
        (url.is_some() || section.file.is_some()).then(|| section.plan(url))
    }

    /// Checks values that serde cannot.
    pub fn validate(&self) -> Result<(), FarmError> {
        let bad = |m: String| Err(FarmError::Config(m));
        if self.node.name.is_empty()
            || self.node.name.len() > 64
            || !self
                .node
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return bad("node.name must be 1-64 characters [A-Za-z0-9._-]".into());
        }
        if !(8..=64).contains(&self.honeytokens.derived_hex_digits) {
            return bad("honeytokens.derived_hex_digits must be 8-64".into());
        }
        if let Err(e) = self.outbound.validate() {
            return bad(e);
        }
        let state = &self.http.handler_state;
        if state.session_ttl_secs == 0 || state.actor_ttl_secs == 0 {
            return bad(
                "http.handler_state.session_ttl_secs and actor_ttl_secs must be at least 1".into(),
            );
        }
        if self.desired_state.file.is_none() && self.desired_state.url.is_none() {
            return bad("desired_state: set `file` or `url`".into());
        }
        if let Some(url) = &self.desired_state.url
            && !url.starts_with("https://")
        {
            return bad("desired_state.url must be https://".into());
        }
        if self.desired_state.url.is_some() && self.desired_state.token_file.is_none() {
            return bad(
                "desired_state.url needs desired_state.token_file (this node's control-plane token)"
                    .into(),
            );
        }
        if self.desired_state.trusted_keys.is_empty() {
            return bad("desired_state.trusted_keys: at least one pinned key is required".into());
        }
        if self.desired_state.poll_interval_ms == 0 || self.desired_state.timeout_ms == 0 {
            return bad("desired_state intervals must be positive".into());
        }
        if let Some(k) = &self.safety.kill_list {
            if k.url.is_some() && k.file.is_some() {
                return bad("safety.kill_list: set `url` or `file`, not both".into());
            }
            if let Some(url) = &k.url {
                if !url.starts_with("https://") {
                    return bad("safety.kill_list.url must be https://".into());
                }
                if self.desired_state.token_file.is_none() {
                    return bad("safety.kill_list.url needs desired_state.token_file".into());
                }
            }
            let interval = k.poll_interval_ms.unwrap_or(DEFAULT_KILL_POLL_MS);
            let timeout = k.timeout_ms.unwrap_or(DEFAULT_KILL_TIMEOUT_MS);
            if !(100..=MAX_KILL_POLL_MS).contains(&interval)
                || !(100..=MAX_KILL_TIMEOUT_MS).contains(&timeout)
                || k.max_age_ms == Some(0)
            {
                return bad(format!(
                    "safety.kill_list: poll_interval_ms 100..={MAX_KILL_POLL_MS}, timeout_ms \
                     100..={MAX_KILL_TIMEOUT_MS}, max_age_ms above 0"
                ));
            }
            let dark = k.dark_after_ms.unwrap_or(DEFAULT_KILL_DARK_AFTER_MS);
            if !(1_000..=DEFAULT_KILL_DARK_AFTER_MS).contains(&dark)
                || dark < interval.saturating_mul(2)
                || k.max_clock_skew_ms
                    .is_some_and(|s| s > DEFAULT_KILL_DARK_AFTER_MS)
            {
                return bad(format!(
                    "safety.kill_list: dark_after_ms 1000..={DEFAULT_KILL_DARK_AFTER_MS} and at \
                     least twice poll_interval_ms, max_clock_skew_ms at most \
                     {DEFAULT_KILL_DARK_AFTER_MS}"
                ));
            }
        }
        let l = &self.limits;
        if l.max_sessions == 0
            || l.max_sessions_per_source == 0
            || l.max_sessions_per_decoy == 0
            || l.max_session_ms == 0
            || l.max_datagrams_in_flight == 0
            || l.max_sessions_per_surface == 0
        {
            return bad("limits must be positive".into());
        }
        l.datagram.validate().map_err(FarmError::Config)?;
        l.refusal_events.validate().map_err(FarmError::Config)?;
        if let RecorderSink::S3(s3) = &self.recorder.sink {
            s3.validate().map_err(FarmError::Config)?;
        }
        if self.frontend.accept_queue == 0
            || self.frontend.max_datagram_bytes == 0
            || self.frontend.datagram_queue == 0
        {
            return bad("frontend queue sizes must be positive".into());
        }
        self.frontend
            .data_listeners
            .validate()
            .map_err(FarmError::Config)?;
        match (&self.frontend.kind, &self.frontend.tunnel) {
            (FrontendKind::Tunnel, None) => {
                return bad("frontend.kind is tunnel but frontend.tunnel is missing".into());
            }
            (_, Some(t)) => t.validate().map_err(FarmError::Config)?,
            (FrontendKind::Socket, None) => {}
        }
        if self.bus.kind == BusKind::Nats && self.bus.nats.is_none() {
            return bad("bus.kind is nats but bus.nats is missing".into());
        }
        if self.bus.subject_prefix.is_empty()
            || self.bus.subject_prefix.split('.').any(str::is_empty)
            || self
                .bus
                .subject_prefix
                .bytes()
                .any(|b| b == b'*' || b == b'>' || b.is_ascii_whitespace())
        {
            return bad("bus.subject_prefix must be a literal subject".into());
        }
        if self.bus.kind == BusKind::Nats
            && self.bus.spooling.is_none()
            && self.node.state_dir.is_none()
        {
            return bad(
                "bus: the nats backend needs bus.spooling or node.state_dir for the spool".into(),
            );
        }
        if let Some(addr) = self.ops.listen
            && !addr.ip().is_loopback()
            && !self.ops.allow_non_loopback
        {
            return bad("ops.listen must be loopback (set ops.allow_non_loopback)".into());
        }
        if self.state.kind == StateKind::BusKv && self.state.bucket.is_none() {
            return bad("state.kind bus_kv needs state.bucket".into());
        }
        if let Some(t) = &self.twins {
            t.pool
                .validate()
                .map_err(|e| FarmError::Config(format!("twins.pool: {e}")))?;
            if t.actor_memory_secs == 0 {
                return bad("twins.actor_memory_secs must be at least 1".into());
            }
            for kind in t.identities.keys() {
                if !t.pool.kinds.iter().any(|k| k.spec.kind.as_str() == kind) {
                    return bad(format!(
                        "twins.identities.{kind}: no such kind in twins.pool.kinds"
                    ));
                }
            }
            t.exchange
                .validate()
                .map_err(|e| FarmError::Config(format!("twins.exchange: {e}")))?;
            if t.maintain_interval_ms == 0 {
                return bad("twins.maintain_interval_ms must be positive".into());
            }
            if let Some(stream) = &t.stream {
                stream.validate().map_err(FarmError::Config)?;
            }
            if self.fakenet.is_none() && !t.pool.allow_without_probes {
                // The recorder probe alone is accepted; the fake internet is optional.
            }
        }
        if let Some(policy) = &self.http.default_conn_policy {
            policy
                .validate()
                .map_err(|e| FarmError::Config(format!("http.default_conn_policy: {e}")))?;
        }
        Ok(())
    }

    /// The spooling configuration, with the spool under the state directory by default.
    pub fn spooling(&self) -> Option<SpoolingConfig> {
        if let Some(s) = &self.bus.spooling {
            return Some(s.clone());
        }
        let dir = self.node.state_dir.as_ref()?.join("spool");
        Some(SpoolingConfig::new(
            self.producer_id(),
            SpoolConfig::new(dir),
        ))
    }

    /// The producer identity of this node on the bus (`Rsh-Producer-Id`): `bus.spooling`'s
    /// `producer_id` when set, otherwise `node.name` with every character outside
    /// `[A-Za-z0-9_-]` replaced by `_` (a bus name cannot hold a dot).
    pub fn producer_id(&self) -> String {
        if let Some(s) = &self.bus.spooling {
            return s.producer_id.clone();
        }
        self.node
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> NodeConfig {
        let mut c = NodeConfig::minimal("farm-01");
        c.desired_state.file = Some(PathBuf::from("/nonexistent"));
        c.desired_state
            .trusted_keys
            .insert("k".into(), "00".repeat(32));
        c
    }

    #[test]
    fn producer_id_is_a_valid_bus_name() {
        let mut c = base();
        c.node.name = "farm.lab-01".into();
        assert!(c.validate().is_ok());
        assert_eq!(c.producer_id(), "farm_lab-01");
        assert_eq!(
            c.spooling().map(|s| s.producer_id),
            None,
            "no state dir, no default spool"
        );
        c.node.state_dir = Some(PathBuf::from("/tmp/x"));
        assert_eq!(
            c.spooling().map(|s| s.producer_id),
            Some("farm_lab-01".to_owned())
        );
    }

    #[test]
    fn minimal_validates_once_a_source_and_key_are_set() {
        assert!(NodeConfig::minimal("farm-01").validate().is_err());
        assert!(base().validate().is_ok());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let y = "node: { name: farm-01, colour: blue }\n";
        assert!(NodeConfig::from_yaml_str(y).is_err());
    }

    #[test]
    fn ops_listener_is_loopback_by_default() {
        let mut c = base();
        c.ops.listen = Some("0.0.0.0:9101".parse().expect("addr"));
        assert!(c.validate().is_err());
        c.ops.allow_non_loopback = true;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn env_overrides_apply_and_never_copy_the_password() {
        let mut c = base();
        let notes = c
            .apply_env(vec![
                ("RSH_NODE_NAME".into(), "farm-02".into()),
                ("RSH_NATS_URL".into(), "nats://bus:4222".into()),
                ("RSH_NATS_USER".into(), "rsh-farm".into()),
                ("RSH_NATS_PASSWORD".into(), "s3cret".into()),
                ("RSH_S3_ENDPOINT".into(), "http://minio:9000".into()),
            ])
            .expect("env");
        assert_eq!(c.node.name, "farm-02");
        assert_eq!(c.bus.kind, BusKind::Nats);
        let nats = c.bus.nats.as_ref().expect("nats");
        assert_eq!(nats.servers, vec!["nats://bus:4222".to_owned()]);
        assert!(!format!("{nats:?}").contains("s3cret"));
        assert!(notes.iter().any(|n| n.contains("RSH_S3_ENDPOINT")));
    }

    #[test]
    fn http_url_is_refused() {
        let mut c = base();
        c.desired_state.url = Some("http://control/desired".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn a_control_plane_url_needs_a_token_file() {
        let mut c = base();
        c.desired_state.url = Some("https://control/desired".into());
        let e = c
            .validate()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(e.contains("token_file"), "{e}");
        let notes = c
            .apply_env([(
                "RSH_DESIRED_STATE_TOKEN_FILE".to_owned(),
                "/run/secrets/node-token".to_owned(),
            )])
            .unwrap_or_default();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("RSH_DESIRED_STATE_TOKEN_FILE")),
            "{notes:?}"
        );
        assert!(c.validate().is_ok());
    }
}
