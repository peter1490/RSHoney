//! Placeholder: clustering and campaign linking (docs/06 §6). To be attached by the clustering
//! crate's owner.
//!
//! Will consume: closed session records (`DerivedRecord::Session` with phase `closed`, on
//! carriers: set `sees_carriers`), visit records, token trips, fingerprints, credential
//! records; cross-session state in its own store or checkpointed per lane.
//! Will emit: `DerivedRecord::Link` with evidence, `DerivedRecord::Finding`.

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
