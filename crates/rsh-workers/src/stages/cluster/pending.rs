//! The `cluster` placeholder: declares the stage's place in the plan and passes items through.
//! Compiled when the feature `stage-cluster` is off.

use std::time::Duration;

use crate::item::caps;
use crate::partition::Partition;
use crate::stage::{FailurePolicy, StageRegistration, StageSpec, placeholder};

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: "cluster",
    description: "clustering and links (placeholder: passes items through)",
    needs: &[caps::SESSION],
    produces: &[],
    after: &["visits"],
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
