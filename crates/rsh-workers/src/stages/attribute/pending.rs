//! The `attribute` placeholder: declares the stage's place in the plan and passes items through.
//! Compiled when the feature `stage-attribute` is off.

use std::time::Duration;

use crate::item::caps;
use crate::partition::Partition;
use crate::stage::{FailurePolicy, StageRegistration, StageSpec, placeholder};

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: "attribute",
    description: "attribution (placeholder: passes items through)",
    needs: &[caps::EVENT, caps::NORMALISED],
    produces: &[],
    after: &["enrich", "credentials"],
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
