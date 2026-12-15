//! Clustering and campaign linking (docs/06 §6). To be attached by the clustering
//! crate's owner.
//!
//! Will consume: closed session records (`DerivedRecord::Session` with phase `closed`, on
//! carriers: set `sees_carriers`), visit records, token trips, fingerprints, credential
//! records; cross-session state in its own store or checkpointed per lane.
//! Will emit: `DerivedRecord::Link` with evidence, `DerivedRecord::Finding`.
//!
//! Built with the feature `stage-cluster`, this directory is the attached stage (`attached`);
//! without it, a pass-through placeholder (`pending`). See `STAGES.md` §1.

#[cfg(feature = "stage-cluster")]
mod attached;
#[cfg(not(feature = "stage-cluster"))]
mod pending;

#[cfg(feature = "stage-cluster")]
pub use attached::{SPEC, registration};
#[cfg(not(feature = "stage-cluster"))]
pub use pending::{SPEC, registration};
