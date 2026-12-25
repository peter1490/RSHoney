//! The integration tests, in one binary (`cargo test --test it`; one file's tests:
//! `cargo test --test it mod_actors::`).
//!
//! Every suite runs twice: at the top level on the in-memory ports, and under `store::` on the
//! `rsh-store` adapters (state, events and object stores on `rsh-store`'s in-memory doubles;
//! the audit chain verified by the store at the end of every test). The backend is chosen by
//! the copy of the harness a suite sees: `store::common` is the same file instantiated under
//! `store::` (see `common::store_backend`). The contract checks and the property tests of the
//! parsers do not depend on the backend and run once. `store::adapters` and `store::docker`
//! hold what only the adapters do (Docker tests skip without Docker or a local image).

// Each suite file is compiled twice on purpose, once per backend (see above).
#![allow(clippy::duplicate_mod)]

mod admin;
mod artifact_names;
mod asset_imports;
mod auth;
mod binary;
mod campaign_aliases;
mod capabilities;
mod case_tool;
mod common;
mod console_alerts;
mod console_lists;
mod contract;
mod cti;
mod delivery;
mod detection;
mod detection_state;
mod dev_key;
mod estate;
mod feeds;
mod fleet;
mod fleet_kill;
mod inventory;
mod json_server;
mod limits;
mod matrix;
mod miss_queue;
mod miss_records;
mod mod_actors;
mod mod_admin;
mod mod_artifacts;
mod mod_cases;
mod mod_credentials;
mod mod_detection;
mod mod_exploits;
mod mod_fleet;
mod mod_honeytokens;
mod mod_live;
mod mod_marks;
mod mod_overview;
mod mod_profiles;
mod mod_reports;
mod mod_sessions;
mod mod_sharing;
mod mod_world;
mod node_delivery;
mod persistence_docker;
mod pipeline;
mod profile_registry;
mod props;
mod rules_lint;
mod sealing;
mod sessions;
mod smoke;

/// The same suites on the `rsh-store` adapters.
mod store {
    #[path = "../admin.rs"]
    mod admin;
    #[path = "../asset_imports.rs"]
    mod asset_imports;
    #[path = "../auth.rs"]
    mod auth;
    #[path = "../campaign_aliases.rs"]
    mod campaign_aliases;
    #[path = "../common/mod.rs"]
    mod common;
    #[path = "../delivery.rs"]
    pub(crate) mod delivery;
    #[path = "../detection.rs"]
    mod detection;
    #[path = "../detection_state.rs"]
    mod detection_state;
    #[path = "../dev_key.rs"]
    mod dev_key;
    #[path = "../feeds.rs"]
    pub(crate) mod feeds;
    #[path = "../fleet.rs"]
    mod fleet;
    #[path = "../fleet_kill.rs"]
    mod fleet_kill;
    #[path = "../lab_worker.rs"]
    mod lab_worker;
    #[path = "../limits.rs"]
    mod limits;
    #[path = "../matrix.rs"]
    mod matrix;
    #[path = "../miss_records.rs"]
    mod miss_records;
    #[path = "../mod_actors.rs"]
    mod mod_actors;
    #[path = "../mod_admin.rs"]
    mod mod_admin;
    #[path = "../mod_artifacts.rs"]
    mod mod_artifacts;
    #[path = "../mod_cases.rs"]
    mod mod_cases;
    #[path = "../mod_credentials.rs"]
    mod mod_credentials;
    #[path = "../mod_detection.rs"]
    pub(crate) mod mod_detection;
    #[path = "../mod_exploits.rs"]
    mod mod_exploits;
    #[path = "../mod_fleet.rs"]
    pub(crate) mod mod_fleet;
    #[path = "../mod_honeytokens.rs"]
    mod mod_honeytokens;
    #[path = "../mod_live.rs"]
    mod mod_live;
    #[path = "../mod_overview.rs"]
    mod mod_overview;
    #[path = "../mod_profiles.rs"]
    mod mod_profiles;
    #[path = "../mod_reports.rs"]
    mod mod_reports;
    #[path = "../mod_sessions.rs"]
    mod mod_sessions;
    #[path = "../mod_sharing.rs"]
    mod mod_sharing;
    #[path = "../mod_world.rs"]
    mod mod_world;
    #[path = "../node_delivery.rs"]
    mod node_delivery;
    #[path = "../profile_registry.rs"]
    mod profile_registry;
    #[path = "../sessions.rs"]
    mod sessions;
    #[path = "../smoke.rs"]
    mod smoke;

    mod adapters;
    mod audit_forward;
    pub(crate) mod docker;
    mod evidence;
    mod fleet_health;
    mod reports;
    mod retention;
}
