//! `rsh-twin` — disposable sandboxes ("twins") running real software, and the relay that
//! sends qualified attacker sessions to them.
//!
//! Twins are assumed compromised at all times. This crate is a containment boundary: its
//! defaults are deny and its failure mode is closed.
//!
//! * [`driver`] — the [`TwinDriver`] trait and its implementations: Docker (development and
//!   Linux containers), Firecracker (Linux micro-VMs, snapshot restore), QEMU/KVM (Windows and
//!   vendor images, QMP snapshot load and revert), the client of the twin agent, and an
//!   in-memory driver for tests.
//! * [`agent`] — the twin agent: the root process that runs the driver for a farm with no
//!   privilege (program `rsh-twin-agent`).
//! * [`pool`] — [`TwinPool`]: warm twins per kind, session pinning, per-session time and idle
//!   limits, destroy-and-replace after every session, health monitoring, capacity limits,
//!   metrics, per-actor and per-source quotas ([`quota`]), concurrent bounded replenishment,
//!   and the fail-closed freeze driven by [`ContainmentProbe`]s.
//! * [`policy`] — [`QualificationPolicy`]: which sessions get a twin. Default deny.
//! * [`relay`] — stream mode (bidirectional copy with a tap) and exchange mode (one request,
//!   its response and timing) between the attacker and a twin service.
//! * [`events`] — typed telemetry: lifecycle, decisions, relay summaries, limit hits, health
//!   failures.
//!
//! Nothing attacker-supplied ever reaches a driver command line: identifiers are generated
//! from [`rsh_base::Env`] randomness and every descriptor string is validated against an
//! allow-list before use.
#![forbid(unsafe_code)]

pub mod agent;
pub mod driver;
pub mod error;
pub mod events;
pub mod id;
pub mod policy;
pub mod pool;
pub mod probe;
pub mod quota;
pub mod relay;
mod sizes;
pub mod spec;
pub mod udp_relay;

pub use driver::{
    DriverCapabilities, EnforcedLimits, MemoryDriver, ServiceEndpoint, TwinDriver, TwinHealth,
    TwinNetworkIdentity,
};
pub use error::{RelayError, TwinError};
pub use events::{
    DestroyReason, HealthSubject, LimitKind, NullObserver, RecordingObserver, RefusalReason,
    TwinEvent, TwinEventRecord, TwinObserver,
};
pub use id::{TwinId, TwinKind};
pub use policy::{
    Condition, Decision, ExploitStage, Qualification, QualificationPolicy, Rule, SessionFacts,
};
pub use pool::{
    ActivityHandle, DriverTimeouts, KindConfig, KindMetrics, KindSize, MaintenanceReport,
    OrphanSweepReport, PoolConfig, PoolCounters, PoolMetrics, PoolMode, ResizeReport, TwinLease,
    TwinPool,
};
pub use probe::{ContainmentProbe, ProbeStatus, StaticProbe};
pub use quota::{QuotaConfig, Requester};
pub use relay::{
    Direction, ExchangeLimits, ExchangeOutcome, NullTap, RecordingTap, RelayContext, RelayEnd,
    RelayLimits, RelayMode, RelaySummary, RelayTap, ResponseBoundary, TapChunk, exchange,
    exchange_with_lease, relay_stream, relay_to_lease,
};
pub use spec::{BackendSpec, Ipv4Cidr, NetworkAttachment, ResourceLimits, ServicePort, TwinSpec};
