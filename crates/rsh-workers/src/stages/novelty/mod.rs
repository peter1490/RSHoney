//! Novelty scoring (docs/06 §5). To be attached by the novelty crate's owner.
//!
//! Will consume: the event, canonical forms, fingerprints, attribution written by `attribute`;
//! per-lane baselines checkpointed through `snapshot`/`restore` (or kept in its own store).
//! Will emit: `rshoney.novelty` on the event (the session summary keeps the maximum) and
//! `DerivedRecord::Finding` for novel material.
//!
//! Built with the feature `stage-novelty`, this directory is the attached stage (`attached`);
//! without it, a pass-through placeholder (`pending`). See `STAGES.md` §1.

#[cfg(feature = "stage-novelty")]
mod attached;
#[cfg(not(feature = "stage-novelty"))]
mod pending;

#[cfg(feature = "stage-novelty")]
pub use attached::{SPEC, registration};
#[cfg(not(feature = "stage-novelty"))]
pub use pending::{SPEC, registration};
