//! The `publish` placeholder: declares the stage's place in the plan and passes items through.
//! Compiled when the feature `stage-publish` is off.

use std::time::Duration;

use crate::partition::Partition;
use crate::stage::{FailurePolicy, StageRegistration, StageSpec, placeholder};

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: "publish",
    description: "external publication (placeholder: passes items through)",
    needs: &[],
    produces: &[],
    after: &["malware"],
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
