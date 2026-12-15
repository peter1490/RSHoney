//! Placeholder: publishing to external consumers (docs/06 §9) — indicator feeds, exports.
//! To be attached by the publishing crate's owner. (The pipeline's own sinks — event store,
//! derived records, live-feed bus subjects — are not stages; see `sinks`.)
//!
//! Will consume: `DerivedRecord::Indicator` and `DerivedRecord::Alert` already on items and
//! carriers, closed session records; the publication policy (exposure class, TLP) from the
//! event's `rshoney.decoy.exposure`.
//! Will emit: `DerivedRecord::Custom` (`kind: "publication"`) or a typed variant added for it.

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
