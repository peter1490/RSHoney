//! The attached `cluster` stage, compiled with the feature `stage-cluster`.
//!
//! Not attached yet: this stub is the placeholder under another name, so that the feature
//! builds from the first day. Its owner replaces this file (or turns it into a directory).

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
