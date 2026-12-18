//! `rsh-core` — the shared vocabulary of RSHoney's integration crates (farm, workers, store,
//! API, world builder).
//!
//! Protocol engines do **not** depend on this crate: each engine has its own event enum, and the
//! farm maps those onto the model here. The modules:
//!
//! * [`ids`] — typed, prefixed, time-sortable identifiers (`dcy_…`, `ses_…`).
//! * [`event`] — the event model of docs/06 §2: one ECS-shaped [`event::Event`] envelope, typed
//!   per-dataset [`event::Payload`]s, validation, and the flat column projection.
//! * [`schema`] — the JSON Schema of the event, generated from the types.
//! * [`persona`] — the persona fact sheet, its YAML loader, the fact tree and the consistency
//!   checker (fidelity layer L9).
//! * [`fleet`] — the desired state of decoys, sensors, farm nodes and twin pools, signed with
//!   Ed25519.
//! * [`ports`] — object-safe async traits shared by integration crates, with in-memory doubles.
//! * [`ocsf`] — export of events as OCSF objects, driven by the mapping table.
//! * [`vocab`] — severity (docs/05 §6), source classes (docs/06 §4.4) and the other closed
//!   vocabularies.
//!
//! Time and randomness come only from [`rsh_base::Env`].
#![forbid(unsafe_code)]

pub(crate) mod macros;

pub mod digest;
pub mod event;
pub mod fleet;
pub mod ids;
pub mod ocsf;
pub mod persona;
pub mod ports;
pub mod profile_ref;
pub mod schema;
pub mod timestamp;
pub mod vocab;

pub use digest::Sha256Digest;
pub use event::{Dataset, Event, Payload};
pub use ids::{
    ActorId, AlertId, AnyId, ArtifactId, CampaignId, CaseId, DecoyId, HoneytokenId, Id, IdError,
    IdGenerator, PersonaId, SensorId, SessionId, TransactionId,
};
pub use profile_ref::ProfileRef;
pub use timestamp::Timestamp;
pub use vocab::{AttackStage, ExposureClass, Fidelity, ResponseSource, Severity, SourceClass};

/// A string that is not one of a closed vocabulary's values.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("`{value}` is not a valid {type_name}")]
pub struct UnknownVariant {
    /// Name of the vocabulary type.
    pub type_name: &'static str,
    /// The offending value (truncated to 64 characters).
    pub value: String,
}
