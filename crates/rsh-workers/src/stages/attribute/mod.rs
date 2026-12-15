//! Placeholder: attribution (docs/06 §4) — vulnerability, exploit stage, technique and tool,
//! source class beyond local evidence, actor. To be attached by the attribution crate's owner.
//!
//! Will consume: the parsed event (`item.event`), canonical forms (`annotations.normalised`),
//! fingerprints, the source annotation, the session annotation; state per lane (partitioned by
//! session) for multi-event patterns, checkpointed through `snapshot`/`restore`.
//! Will emit: writes `rshoney.attribution.*` and `rshoney.actor.*` into the event (so the
//! session summary picks them up), `DerivedRecord::Finding` for detections.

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
