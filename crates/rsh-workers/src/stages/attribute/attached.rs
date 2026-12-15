//! The attached `attribute` stage, compiled with the feature `stage-attribute`.
//!
//! Not attached yet: this stub is the placeholder under another name, so that the feature
//! builds from the first day. Its owner replaces this file (or turns it into a directory).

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
