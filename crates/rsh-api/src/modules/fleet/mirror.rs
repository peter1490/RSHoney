//! JSON Schema mirrors of the `rsh-core` fleet types, which are serialisable but do not derive
//! `JsonSchema`. Each mirror has exactly the fields and serde attributes of its original; a test
//! validates serialised originals against these schemas so the two cannot drift silently.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsh_core::fleet::{ApprovalScope, EgressMode, Hypervisor, LifecycleState, NodeState};
use rsh_core::vocab::{AttackStage, ExposureClass};
use rsh_core::{DecoyId, PersonaId, ProfileRef, SensorId, Sha256Digest, Timestamp};
use schemars::JsonSchema;

/// Transport of a surface.
#[derive(JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// TLS on a surface.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "SurfaceTls")]
pub struct SurfaceTls {
    /// TLS persona name.
    pub tls_persona: String,
    /// Certificate name in the world.
    pub certificate: String,
}

/// A listening surface of a profile on a decoy.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Surface")]
pub struct Surface {
    /// Port.
    pub port: u16,
    /// Transport (default `tcp`).
    #[serde(default)]
    pub transport: Option<Transport>,
    /// Protocol engine.
    pub protocol: String,
    /// TLS.
    #[serde(default)]
    pub tls: Option<SurfaceTls>,
}

/// A profile bound to a decoy.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ProfileBinding")]
pub struct ProfileBinding {
    /// Profile `name@version`.
    pub profile: ProfileRef,
    /// Surfaces.
    pub surfaces: Vec<Surface>,
    /// Enabled vulnerability packs.
    #[serde(default)]
    pub vuln_packs: Vec<String>,
}

/// When a session is promoted to a high-interaction twin.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "TwinQualificationPolicy")]
pub struct TwinQualificationPolicy {
    /// Enabled.
    pub enabled: bool,
    /// Twin pool.
    #[serde(default)]
    pub pool: Option<String>,
    /// Minimum attack stage.
    #[serde(default)]
    pub min_stage: Option<AttackStage>,
    /// Promote on honey-credential use.
    #[serde(default)]
    pub on_honey_credential: bool,
    /// Promote watched actors.
    #[serde(default)]
    pub on_watched_actor: bool,
    /// Concurrent twins.
    pub max_concurrent: u32,
    /// Longest twin session, seconds.
    pub max_session_seconds: u64,
}

/// Fetch-proxy limits.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FetchProxyPolicy")]
pub struct FetchProxyPolicy {
    /// Largest fetch.
    pub max_bytes: u64,
    /// Fetches per session.
    pub max_fetches_per_session: u32,
    /// Allowed schemes.
    pub schemes: Vec<String>,
}

/// A time-boxed controlled callback.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ControlledCallback")]
pub struct ControlledCallback {
    /// Destination `address:port`.
    pub destination: String,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Byte budget.
    pub max_bytes: u64,
}

/// Egress policy of a decoy.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "EgressPolicy")]
pub struct EgressPolicy {
    /// Mode.
    pub mode: EgressMode,
    /// Fetch proxy.
    #[serde(default)]
    pub fetch_proxy: Option<FetchProxyPolicy>,
    /// Controlled callback.
    #[serde(default)]
    pub controlled_callback: Option<ControlledCallback>,
}

/// A recorded approval on a decoy.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "DecoyApproval")]
pub struct Approval {
    /// Approver.
    pub approver: String,
    /// Scope.
    pub scope: ApprovalScope,
    /// When.
    pub at: Timestamp,
    /// Comment.
    #[serde(default)]
    pub comment: Option<String>,
}

/// A decoy.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Decoy")]
pub struct Decoy {
    /// Identifier.
    pub id: DecoyId,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Persona.
    pub persona: PersonaId,
    /// Profiles.
    pub profiles: Vec<ProfileBinding>,
    /// Addresses.
    pub addresses: Vec<IpAddr>,
    /// Sensor group exposing it.
    pub sensor_group: String,
    /// Exposure class.
    pub exposure: ExposureClass,
    /// Twin qualification policy.
    #[serde(default)]
    pub twin_policy: Option<TwinQualificationPolicy>,
    /// Egress policy.
    #[serde(default)]
    pub egress: Option<EgressPolicy>,
    /// Lifecycle state.
    pub lifecycle: LifecycleState,
    /// Recorded approvals.
    #[serde(default)]
    pub approvals: Vec<Approval>,
    /// Labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// A sensor.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Sensor")]
pub struct Sensor {
    /// Identifier.
    pub id: SensorId,
    /// Name.
    pub name: String,
    /// Group.
    pub group: String,
    /// Provider.
    #[serde(default)]
    pub provider: Option<String>,
    /// Region.
    #[serde(default)]
    pub region: Option<String>,
    /// Addresses it owns.
    pub addresses: Vec<IpAddr>,
    /// Tunnel public key.
    pub tunnel_public_key: String,
    /// State.
    pub state: NodeState,
    /// Set while a kill switch covers the sensor: its authorisation is withdrawn. Derived
    /// from the switches; a write that sets it is refused.
    #[serde(default)]
    pub killed: bool,
}

/// A twin-farm node.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FarmNode")]
pub struct FarmNode {
    /// Name.
    pub name: String,
    /// Region.
    #[serde(default)]
    pub region: Option<String>,
    /// Concurrent sessions.
    pub max_sessions: u32,
    /// State.
    pub state: NodeState,
    /// Labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Resource limits of a twin.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "TwinLimits")]
pub struct TwinLimits {
    /// vCPUs.
    pub vcpus: u32,
    /// Memory, MiB.
    pub memory_mib: u32,
    /// Disk, MiB.
    pub disk_mib: u32,
    /// Bandwidth, kbit/s.
    pub bandwidth_kbps: u32,
}

/// A twin pool.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "TwinPoolSpec")]
pub struct TwinPoolSpec {
    /// Name.
    pub name: String,
    /// Dressed with a persona.
    #[serde(default)]
    pub dressed: bool,
    /// Hypervisor.
    pub hypervisor: Hypervisor,
    /// Image.
    pub image: String,
    /// Image digest.
    pub image_sha256: Sha256Digest,
    /// Profile.
    #[serde(default)]
    pub profile: Option<ProfileRef>,
    /// Warm VMs.
    pub min_warm: u32,
    /// Largest size.
    pub max_size: u32,
    /// Idle timeout, seconds.
    pub idle_timeout_seconds: u64,
    /// Longest session, seconds.
    pub max_session_seconds: u64,
    /// Limits.
    pub limits: TwinLimits,
}

/// The desired state of the fleet.
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "DesiredState")]
pub struct DesiredState {
    /// Generation.
    pub generation: u64,
    /// Issue time.
    pub issued_at: Timestamp,
    /// Decoys.
    #[serde(default)]
    pub decoys: Vec<Decoy>,
    /// Sensors.
    #[serde(default)]
    pub sensors: Vec<Sensor>,
    /// Farm nodes.
    #[serde(default)]
    pub farm_nodes: Vec<FarmNode>,
    /// Twin pools.
    #[serde(default)]
    pub twin_pools: Vec<TwinPoolSpec>,
    /// Set while a kill switch stops every twin. Replica traffic goes on.
    #[serde(default)]
    pub twins_disabled: bool,
    /// The organisation's own public ranges that count as internal, as `address/prefix`.
    #[serde(default)]
    pub internal_ranges: Vec<String>,
}

/// A signed document (`rshoney.desired-state.v1`, `rshoney.kill-switches.v1`).
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "SignedDocument")]
pub struct SignedDocument {
    /// Document kind (part of the signed message).
    pub kind: String,
    /// Signing key identifier.
    pub key_id: String,
    /// The JSON payload, as signed.
    pub payload: String,
    /// Hex Ed25519 signature.
    pub signature: String,
}
