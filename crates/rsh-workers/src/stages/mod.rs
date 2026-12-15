//! The stage registry: one line per stage.
//!
//! A stage lives in its own directory, `src/stages/<name>/`, whose `mod.rs` exposes
//! `pub fn registration() -> StageRegistration`. Adding a stage means creating that directory
//! and adding its name to the list below — nothing else (see `STAGES.md`). Registry order
//! breaks ties between stages that have no ordering constraint between them.

use crate::stage::StageRegistration;

macro_rules! stages {
    ($($name:ident),* $(,)?) => {
        $(pub mod $name;)*

        /// Every built-in stage, in registry order.
        pub fn registrations() -> Vec<StageRegistration> {
            vec![$($name::registration()),*]
        }
    };
}

stages! {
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
