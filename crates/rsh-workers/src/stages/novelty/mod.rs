//! Placeholder: novelty scoring (docs/06 §5). To be attached by the novelty crate's owner.
//!
//! Will consume: the event, canonical forms, fingerprints, attribution written by `attribute`;
//! per-lane baselines checkpointed through `snapshot`/`restore` (or kept in its own store).
//! Will emit: `rshoney.novelty` on the event (the session summary keeps the maximum) and
//! `DerivedRecord::Finding` for novel material.

use std::time::Duration;

use crate::item::caps;
use crate::partition::Partition;
use crate::stage::{FailurePolicy, StageRegistration, StageSpec, placeholder};

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: "novelty",
    description: "novelty scoring (placeholder: passes items through)",
    needs: &[caps::EVENT, caps::NORMALISED],
    produces: &[],
    after: &["attribute"],
    before: &["sessionise"],
    partition: Partition::Any,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: true,
};

/// Registration.
pub fn registration() -> StageRegistration {
    placeholder(SPEC)
}
