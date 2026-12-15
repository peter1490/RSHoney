//! Publishing to external consumers (docs/06 §9) — indicator feeds, exports.
//! To be attached by the publishing crate's owner. (The pipeline's own sinks — event store,
//! derived records, live-feed bus subjects — are not stages; see `sinks`.)
//!
//! Will consume: `DerivedRecord::Indicator` and `DerivedRecord::Alert` already on items and
//! carriers, closed session records; the publication policy (exposure class, TLP) from the
//! event's `rshoney.decoy.exposure`.
//! Will emit: `DerivedRecord::Custom` (`kind: "publication"`) or a typed variant added for it.
//!
//! Built with the feature `stage-publish`, this directory is the attached stage (`attached`);
//! without it, a pass-through placeholder (`pending`). See `STAGES.md` §1.

#[cfg(feature = "stage-publish")]
mod attached;
#[cfg(not(feature = "stage-publish"))]
mod pending;

#[cfg(feature = "stage-publish")]
pub use attached::{SPEC, registration};
#[cfg(not(feature = "stage-publish"))]
pub use pending::{SPEC, registration};
