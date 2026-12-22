//! The stage registry: one line per stage.
//!
//! A stage lives in its own directory, `src/stages/<name>/`, whose `mod.rs` exposes
//! `pub fn registration() -> StageRegistration`. Adding a stage means creating that directory,
//! declaring its module and adding its name to the list below (see `STAGES.md`). Registry order
//! breaks ties between stages that have no ordering constraint between them.

use crate::stage::StageRegistration;

// The modules are declared one by one, not by the macro: `cargo fmt` follows `mod` items only,
// and left every file below a macro-declared module unformatted.
pub mod alert;
pub mod attribute;
pub mod cluster;
pub mod credentials;
pub mod enrich;
pub mod ingest;
pub mod malware;
pub mod normalise;
pub mod novelty;
pub mod publish;
pub mod sessionise;
pub mod visits;

macro_rules! registry {
    ($($name:ident),* $(,)?) => {
        /// Every built-in stage, in registry order.
        pub fn registrations() -> Vec<StageRegistration> {
            vec![$($name::registration()),*]
        }
    };
}

registry! {
    ingest,
    normalise,
    enrich,
    credentials,
    sessionise,
    visits,
    attribute,
    novelty,
    cluster,
    alert,
    malware,
    publish,
}
