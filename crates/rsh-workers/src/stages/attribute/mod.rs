//! Attribution (docs/06 §4) — vulnerability, exploit stage, technique and tool,
//! source class beyond local evidence, actor. To be attached by the attribution crate's owner.
//!
//! Will consume: the parsed event (`item.event`), canonical forms (`annotations.normalised`),
//! fingerprints, the source annotation, the session annotation; state per lane (partitioned by
//! session) for multi-event patterns, checkpointed through `snapshot`/`restore`.
//! Will emit: writes `rshoney.attribution.*` and `rshoney.actor.*` into the event (so the
//! session summary picks them up), `DerivedRecord::Finding` for detections.
//!
//! Built with the feature `stage-attribute`, this directory is the attached stage (`attached`);
//! without it, a pass-through placeholder (`pending`). See `STAGES.md` §1.

#[cfg(feature = "stage-attribute")]
mod attached;
#[cfg(not(feature = "stage-attribute"))]
mod pending;

#[cfg(feature = "stage-attribute")]
pub use attached::{SPEC, registration};
#[cfg(not(feature = "stage-attribute"))]
pub use pending::{SPEC, registration};
