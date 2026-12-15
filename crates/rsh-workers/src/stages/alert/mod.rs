//! Alert rules (docs/06 §7). To be attached by the alerting crate's owner.
//!
//! Will consume: the event with its attribution, findings already on the item
//! (`item.derived`), token trips (`annotations.token_trips`), credential annotations, session
//! records on carriers; rule windows checkpointed per lane.
//! Will emit: `DerivedRecord::Alert` (published for the live feed).
//!
//! Built with the feature `stage-alert`, this directory is the attached stage (`attached`);
//! without it, a pass-through placeholder (`pending`). See `STAGES.md` §1.

#[cfg(feature = "stage-alert")]
mod attached;
#[cfg(not(feature = "stage-alert"))]
mod pending;

#[cfg(feature = "stage-alert")]
pub use attached::{SPEC, registration};
#[cfg(not(feature = "stage-alert"))]
pub use pending::{SPEC, registration};
