//! Placeholder: alert rules (docs/06 §7). To be attached by the alerting crate's owner.
//!
//! Will consume: the event with its attribution, findings already on the item
//! (`item.derived`), token trips (`annotations.token_trips`), credential annotations, session
//! records on carriers; rule windows checkpointed per lane.
//! Will emit: `DerivedRecord::Alert` (published for the live feed).

use std::time::Duration;

use crate::item::caps;
use crate::partition::Partition;
use crate::stage::{FailurePolicy, StageRegistration, StageSpec, placeholder};

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: "alert",
    description: "alert rules (placeholder: passes items through)",
    needs: &[caps::EVENT],
    produces: &[],
    after: &["cluster"],
    before: &[],
    partition: Partition::Any,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: true,
    placeholder: true,
};

/// Registration.
pub fn registration() -> StageRegistration {
    placeholder(SPEC)
}
