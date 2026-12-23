//! Desired state of the fleet (docs/02 §2.9, §9; docs/05 §2.9): decoys, sensors, farm nodes and
//! twin pools, as one declarative document that the control plane signs and nodes verify before
//! converging on it.
//!
//! [`DesiredState::validate`] checks references and safety rules (an internet-facing decoy
//! needs two approvers, loosened egress needs two approvers, a controlled callback needs an
//! expiry, addresses are owned by a sensor of the decoy's group…). [`signing`] signs and
//! verifies the serialised document with Ed25519. [`kill`] is the second signed document: the
//! kill switches that are engaged, which nodes apply whatever the desired state says.
//! [`catalogue`] is the third: the personas, profile releases and worlds the state refers to,
//! named by content hash.

pub mod catalogue;
pub mod kill;
pub mod signing;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::Not;

use ipnet::IpNet;
use rsh_base::Transport;
use serde::{Deserialize, Serialize};

use crate::ids::{DecoyId, PersonaId, SensorId};
use crate::macros::closed_enum;
use crate::profile_ref::ProfileRef;
use crate::timestamp::Timestamp;
use crate::vocab::{AttackStage, ExposureClass};

/// TLS on a surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceTls {
    /// TLS persona (handshake behaviour) name.
    pub tls_persona: String,
    /// Certificate id in the decoy's persona.
    pub certificate: String,
}

/// One listening surface of a profile on a decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Surface {
    /// Port.
    pub port: u16,
    /// Transport.
    #[serde(default = "tcp")]
    pub transport: Transport,
    /// Protocol served (`http`, `https`, `ssh`, `smb`, `ike`…).
    pub protocol: String,
    /// TLS, when the surface is TLS from the first byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<SurfaceTls>,
}

fn tcp() -> Transport {
    Transport::Tcp
}

/// A profile version bound to a decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBinding {
    /// Profile at a pinned version.
    pub profile: ProfileRef,
    /// Surfaces it serves.
    pub surfaces: Vec<Surface>,
    /// Vulnerability packs enabled.
    #[serde(default)]
    pub vuln_packs: Vec<String>,
}

/// Which sessions may get a twin (docs/02 §2.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinQualificationPolicy {
    /// Twins allowed at all for this decoy.
    pub enabled: bool,
    /// Pool to draw from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Qualifies when an exploit reaches at least this stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_stage: Option<AttackStage>,
    /// Qualifies on a honey-credential login.
    #[serde(default)]
    pub on_honey_credential: bool,
    /// Qualifies when the actor is on a watch list.
    #[serde(default)]
    pub on_watched_actor: bool,
    /// Concurrent twin sessions for this decoy.
    pub max_concurrent: u32,
    /// Longest twin session, seconds.
    pub max_session_seconds: u64,
}

impl Default for TwinQualificationPolicy {
    /// Disabled.
    fn default() -> Self {
        Self {
            enabled: false,
            pool: None,
            min_stage: None,
            on_honey_credential: false,
            on_watched_actor: false,
            max_concurrent: 0,
            max_session_seconds: 0,
        }
    }
}

closed_enum! {
    /// What happens to traffic a twin sends out (docs/07 §2.2).
    pub enum EgressMode {
        /// Dropped and recorded.
        DenyAll => "deny_all",
        /// Answered by the fake internet.
        FakeInternet => "fake_internet",
    }
}

/// Fetch-proxy policy: second-stage downloads on a twin's behalf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchProxyPolicy {
    /// Largest download, bytes.
    pub max_bytes: u64,
    /// Downloads per session.
    pub max_fetches_per_session: u32,
    /// Allowed URL schemes.
    pub schemes: Vec<String>,
}

/// A time-boxed exception that lets one reverse connection reach the attacker (docs/07 §2.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledCallback {
    /// The single destination allowed.
    pub destination: SocketAddr,
    /// When the exception ends.
    pub expires_at: Timestamp,
    /// Byte budget.
    pub max_bytes: u64,
}

/// Egress policy of a decoy's twins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    /// Default handling.
    pub mode: EgressMode,
    /// Fetch proxy, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_proxy: Option<FetchProxyPolicy>,
    /// Controlled callback, if approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_callback: Option<ControlledCallback>,
}

impl Default for EgressPolicy {
    /// Deny everything.
    fn default() -> Self {
        Self {
            mode: EgressMode::DenyAll,
            fetch_proxy: None,
            controlled_callback: None,
        }
    }
}

closed_enum! {
    /// Lifecycle of a decoy.
    pub enum LifecycleState {
        /// Being defined.
        Draft => "draft",
        /// Waiting for approvals.
        PendingApproval => "pending_approval",
        /// Approved, not yet deployed.
        Approved => "approved",
        /// Being deployed.
        Deploying => "deploying",
        /// Serving traffic.
        Active => "active",
        /// Temporarily withdrawn.
        Paused => "paused",
        /// Identified as a honeypot by someone outside.
        Burned => "burned",
        /// Moving to a new address and persona.
        Rotating => "rotating",
        /// Being withdrawn.
        Retiring => "retiring",
        /// Withdrawn.
        Retired => "retired",
    }
}

impl LifecycleState {
    /// True when the decoy's addresses are (or are about to be) announced.
    pub fn is_exposed(self) -> bool {
        matches!(
            self,
            LifecycleState::Deploying
                | LifecycleState::Active
                | LifecycleState::Burned
                | LifecycleState::Rotating
        )
    }
}

closed_enum! {
    /// What an approval covers.
    pub enum ApprovalScope {
        /// Deployment.
        Deploy => "deploy",
        /// Internet exposure.
        Exposure => "exposure",
        /// Egress policy (controlled callback, fetch proxy).
        Egress => "egress",
        /// Twin qualification policy.
        TwinPolicy => "twin_policy",
    }
}

/// One approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Who approved (directory identity).
    pub approver: String,
    /// What was approved.
    pub scope: ApprovalScope,
    /// When.
    pub at: Timestamp,
    /// Comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// A decoy: a persona plus profiles, reachable on addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decoy {
    /// Identifier.
    pub id: DecoyId,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Persona.
    pub persona: PersonaId,
    /// Profiles bound to it.
    pub profiles: Vec<ProfileBinding>,
    /// Addresses.
    pub addresses: Vec<IpAddr>,
    /// Sensor group that owns the addresses.
    pub sensor_group: String,
    /// Exposure class.
    pub exposure: ExposureClass,
    /// Twin qualification.
    #[serde(default)]
    pub twin_policy: TwinQualificationPolicy,
    /// Egress.
    #[serde(default)]
    pub egress: EgressPolicy,
    /// Lifecycle state.
    pub lifecycle: LifecycleState,
    /// Approvals collected.
    #[serde(default)]
    pub approvals: Vec<Approval>,
    /// Free labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Whether `address` can only be reached from inside: a private (RFC 1918), unique local
/// (RFC 4193), loopback, link-local or documentation (RFC 5737, 3849, 9637) address, or one of
/// `internal`, the organisation's own ranges. An IPv4-mapped address is the IPv4 address it
/// names. Everything else counts as reachable from the Internet, shared address space (RFC
/// 6598) included: who else is on it is not known.
pub fn is_internal_address(address: IpAddr, internal: &[IpNet]) -> bool {
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    };
    let special = match address {
        IpAddr::V4(a) => {
            a.is_private() || a.is_loopback() || a.is_link_local() || a.is_documentation()
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || in_prefix(a, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32)
                || in_prefix(a, Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20)
        }
    };
    special || internal.iter().any(|n| n.contains(&address))
}

/// Whether `a` starts with the first `bits` bits of `prefix`.
fn in_prefix(a: Ipv6Addr, prefix: Ipv6Addr, bits: u32) -> bool {
    let mask = u128::MAX
        .checked_shl(128u32.saturating_sub(bits))
        .unwrap_or(0);
    u128::from(a) & mask == u128::from(prefix) & mask
}

impl Decoy {
    /// The first address that can be reached from the Internet ([`is_internal_address`]).
    pub fn public_address(&self, internal: &[IpNet]) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|a| !is_internal_address(*a, internal))
    }

    /// Whether the decoy counts as Internet-facing: its class says so, or one of its
    /// addresses is not internal, whatever the class says.
    pub fn is_internet_facing(&self, internal: &[IpNet]) -> bool {
        self.exposure.is_internet_facing() || self.public_address(internal).is_some()
    }

    /// Distinct approvers for `scope`.
    pub fn approvers(&self, scope: ApprovalScope) -> BTreeSet<&str> {
        self.approvals
            .iter()
            .filter(|a| a.scope == scope)
            .map(|a| a.approver.as_str())
            .collect()
    }
}

closed_enum! {
    /// State of a sensor or farm node.
    pub enum NodeState {
        /// Being provisioned.
        Provisioning => "provisioning",
        /// Serving.
        Active => "active",
        /// Draining before maintenance or retirement.
        Draining => "draining",
        /// Unreachable or stopped.
        Down => "down",
        /// Retired.
        Retired => "retired",
    }
}

/// An edge sensor (docs/02 §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sensor {
    /// Identifier.
    pub id: SensorId,
    /// Name.
    pub name: String,
    /// Group (decoys reference groups, not sensors).
    pub group: String,
    /// Hosting provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Addresses it owns.
    pub addresses: Vec<IpAddr>,
    /// WireGuard public key (base64).
    pub tunnel_public_key: String,
    /// State.
    pub state: NodeState,
    /// A kill switch covers it: it loses its authorisation and its live sessions end. This is
    /// not `state`: a sensor that is merely unreachable is `down` and keeps both.
    #[serde(default, skip_serializing_if = "Not::not")]
    pub killed: bool,
}

/// A farm node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmNode {
    /// Name (unique).
    pub name: String,
    /// Region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Session capacity.
    pub max_sessions: u32,
    /// State.
    pub state: NodeState,
    /// Free labels.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

closed_enum! {
    /// Virtual-machine monitor of a twin pool.
    pub enum Hypervisor {
        /// Firecracker micro-VMs (Linux twins).
        Firecracker => "firecracker",
        /// QEMU/KVM (Windows, vendor images).
        Qemu => "qemu",
    }
}

/// Resource limits of one twin VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinLimits {
    /// Virtual CPUs.
    pub vcpus: u32,
    /// Memory, MiB.
    pub memory_mib: u32,
    /// Disk, MiB.
    pub disk_mib: u32,
    /// Bandwidth, kbit/s.
    pub bandwidth_kbps: u32,
}

/// A pool of warm twin VMs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwinPoolSpec {
    /// Pool name (unique).
    pub name: String,
    /// Dressed twin (appliance look-alike) rather than the real software.
    #[serde(default)]
    pub dressed: bool,
    /// Monitor.
    pub hypervisor: Hypervisor,
    /// Image reference.
    pub image: String,
    /// SHA-256 of the image.
    pub image_sha256: crate::digest::Sha256Digest,
    /// Profile the pool backs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileRef>,
    /// VMs kept warm.
    pub min_warm: u32,
    /// Most VMs at once.
    pub max_size: u32,
    /// Idle timeout before revert, seconds.
    pub idle_timeout_seconds: u64,
    /// Longest session, seconds.
    pub max_session_seconds: u64,
    /// Per-VM limits.
    pub limits: TwinLimits,
}

/// The whole desired state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    /// Monotonic generation; nodes refuse a document older than the one they run.
    pub generation: u64,
    /// When it was issued.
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
    /// The twin farm is switched off: no session gets a twin and running twins are frozen,
    /// while the replica keeps serving (docs/07 §2.4).
    #[serde(default, skip_serializing_if = "Not::not")]
    pub twins_disabled: bool,
    /// The organisation's own public ranges that count as internal
    /// ([`is_internal_address`]). Changed only by two persons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub internal_ranges: Vec<IpNet>,
    /// The farm node this document is for, in the signed bytes: a node refuses another's.
    /// Absent in the documents of sensors and of older control planes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

closed_enum! {
    /// What [`DesiredState::validate`] found.
    pub enum FleetIssueCode {
        /// Two objects share an identifier or name.
        Duplicate => "duplicate",
        /// An address is claimed by two decoys or two sensors.
        AddressConflict => "address_conflict",
        /// A decoy address is not owned by a sensor of its group.
        AddressNotOwned => "address_not_owned",
        /// A decoy references a sensor group with no sensor.
        UnknownSensorGroup => "unknown_sensor_group",
        /// A twin policy references an unknown pool.
        UnknownTwinPool => "unknown_twin_pool",
        /// A decoy has no profile, a profile no surface, or a decoy no address.
        Empty => "empty",
        /// Two surfaces of one decoy listen on the same port and transport.
        SurfaceConflict => "surface_conflict",
        /// An internet-facing decoy is exposed without two distinct exposure approvers.
        ExposureNotApproved => "exposure_not_approved",
        /// A controlled callback lacks two distinct egress approvers.
        CallbackNotApproved => "callback_not_approved",
        /// A fetch proxy or a fake internet lacks two distinct egress approvers.
        EgressNotApproved => "egress_not_approved",
        /// A controlled callback is configured on an internal decoy.
        CallbackOnInternalDecoy => "callback_on_internal_decoy",
        /// A controlled callback has expired.
        CallbackExpired => "callback_expired",
        /// An enabled twin policy has zero concurrency or session time.
        TwinPolicyInert => "twin_policy_inert",
        /// A twin pool's warm size exceeds its maximum.
        PoolSizeInverted => "pool_size_inverted",
    }
}

/// One problem in a desired-state document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FleetIssue {
    /// What.
    pub code: FleetIssueCode,
    /// Dotted path.
    pub path: String,
    /// Explanation.
    pub message: String,
}

impl DesiredState {
    /// Checks references and safety rules as of `now`. An empty result means deployable.
    pub fn validate(&self, now: Timestamp) -> Vec<FleetIssue> {
        use FleetIssueCode as C;
        let mut out = Vec::new();
        let mut push = |code, path: String, message: String| {
            out.push(FleetIssue {
                code,
                path,
                message,
            });
        };

        let mut sensor_ids = BTreeSet::new();
        let mut sensor_addresses: BTreeMap<IpAddr, (&str, usize)> = BTreeMap::new();
        for (i, s) in self.sensors.iter().enumerate() {
            if !sensor_ids.insert(s.id) {
                push(
                    C::Duplicate,
                    format!("sensors.{i}.id"),
                    format!("sensor {} listed twice", s.id),
                );
            }
            for ip in &s.addresses {
                if let Some((_, first)) = sensor_addresses.insert(*ip, (s.group.as_str(), i)) {
                    push(
                        C::AddressConflict,
                        format!("sensors.{i}.addresses"),
                        format!("{ip} is also owned by sensors.{first}"),
                    );
                }
            }
        }
        let groups: BTreeSet<&str> = self.sensors.iter().map(|s| s.group.as_str()).collect();

        let mut names = BTreeSet::new();
        for (i, n) in self.farm_nodes.iter().enumerate() {
            if !names.insert(n.name.as_str()) {
                push(
                    C::Duplicate,
                    format!("farm_nodes.{i}.name"),
                    format!("farm node `{}` listed twice", n.name),
                );
            }
        }

        let mut pools = BTreeSet::new();
        for (i, p) in self.twin_pools.iter().enumerate() {
            if !pools.insert(p.name.as_str()) {
                push(
                    C::Duplicate,
                    format!("twin_pools.{i}.name"),
                    format!("pool `{}` listed twice", p.name),
                );
            }
            if p.min_warm > p.max_size {
                push(
                    C::PoolSizeInverted,
                    format!("twin_pools.{i}.min_warm"),
                    format!("{} warm VMs but at most {}", p.min_warm, p.max_size),
                );
            }
        }

        let mut decoy_ids = BTreeSet::new();
        let mut decoy_addresses: BTreeMap<IpAddr, usize> = BTreeMap::new();
        for (i, d) in self.decoys.iter().enumerate() {
            let path = format!("decoys.{i}");
            if !decoy_ids.insert(d.id) {
                push(
                    C::Duplicate,
                    format!("{path}.id"),
                    format!("decoy {} listed twice", d.id),
                );
            }
            if d.addresses.is_empty() {
                push(C::Empty, format!("{path}.addresses"), "no address".into());
            }
            if d.profiles.is_empty() {
                push(C::Empty, format!("{path}.profiles"), "no profile".into());
            }
            if !groups.contains(d.sensor_group.as_str()) {
                push(
                    C::UnknownSensorGroup,
                    format!("{path}.sensor_group"),
                    format!("no sensor in group `{}`", d.sensor_group),
                );
            }
            for ip in &d.addresses {
                if let Some(first) = decoy_addresses.insert(*ip, i) {
                    push(
                        C::AddressConflict,
                        format!("{path}.addresses"),
                        format!("{ip} is also used by decoys.{first}"),
                    );
                }
                match sensor_addresses.get(ip) {
                    Some((group, _)) if *group == d.sensor_group => {}
                    _ => push(
                        C::AddressNotOwned,
                        format!("{path}.addresses"),
                        format!(
                            "{ip} is not owned by a sensor of group `{}`",
                            d.sensor_group
                        ),
                    ),
                }
            }
            let mut listeners = BTreeSet::new();
            for (j, b) in d.profiles.iter().enumerate() {
                if b.surfaces.is_empty() {
                    push(
                        C::Empty,
                        format!("{path}.profiles.{j}.surfaces"),
                        format!("{} has no surface", b.profile),
                    );
                }
                for (k, s) in b.surfaces.iter().enumerate() {
                    let transport = match s.transport {
                        Transport::Tcp => "tcp",
                        Transport::Udp => "udp",
                    };
                    if !listeners.insert((s.port, transport)) {
                        push(
                            C::SurfaceConflict,
                            format!("{path}.profiles.{j}.surfaces.{k}"),
                            format!("{transport}/{} is served twice", s.port),
                        );
                    }
                }
            }
            if d.is_internet_facing(&self.internal_ranges)
                && d.lifecycle.is_exposed()
                && d.approvers(ApprovalScope::Exposure).len() < 2
            {
                let why = match d.public_address(&self.internal_ranges) {
                    Some(a) if !d.exposure.is_internet_facing() => format!(
                        "{a} is not in a private or internal range, so the decoy is \
                         internet-facing whatever its class says: it needs two distinct \
                         exposure approvers"
                    ),
                    _ => format!("{} decoy needs two distinct exposure approvers", d.exposure),
                };
                push(C::ExposureNotApproved, format!("{path}.approvals"), why);
            }
            let loosened = if d.egress.fetch_proxy.is_some() {
                Some("fetch_proxy")
            } else if d.egress.mode == EgressMode::FakeInternet {
                Some("mode")
            } else {
                None
            };
            if let Some(field) = loosened
                && d.approvers(ApprovalScope::Egress).len() < 2
            {
                push(
                    C::EgressNotApproved,
                    format!("{path}.egress.{field}"),
                    "egress other than deny-all needs two distinct egress approvers".into(),
                );
            }
            if let Some(cb) = &d.egress.controlled_callback {
                if d.approvers(ApprovalScope::Egress).len() < 2 {
                    push(
                        C::CallbackNotApproved,
                        format!("{path}.egress.controlled_callback"),
                        "controlled callback needs two distinct egress approvers".into(),
                    );
                }
                if matches!(d.exposure, ExposureClass::Internal) {
                    push(
                        C::CallbackOnInternalDecoy,
                        format!("{path}.egress.controlled_callback"),
                        "internal decoys never call out".into(),
                    );
                }
                if cb.expires_at <= now {
                    push(
                        C::CallbackExpired,
                        format!("{path}.egress.controlled_callback.expires_at"),
                        format!("expired {}", cb.expires_at),
                    );
                }
            }
            let tp = &d.twin_policy;
            if tp.enabled {
                match &tp.pool {
                    Some(pool) if !pools.contains(pool.as_str()) => push(
                        C::UnknownTwinPool,
                        format!("{path}.twin_policy.pool"),
                        format!("no pool `{pool}`"),
                    ),
                    Some(_) => {}
                    None => push(
                        C::UnknownTwinPool,
                        format!("{path}.twin_policy.pool"),
                        "twins enabled without a pool".into(),
                    ),
                }
                if tp.max_concurrent == 0 || tp.max_session_seconds == 0 {
                    push(
                        C::TwinPolicyInert,
                        format!("{path}.twin_policy"),
                        "enabled with zero concurrency or zero session time".into(),
                    );
                }
            }
        }
        out
    }
}
