//! Overview (docs/05 §2.1). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: SessionStore (aggregations), an alert repository, honeytoken trips, fleet health, the exposure-correlation port.
use serde_json::Value;
use schemars::JsonSchema;
use serde::Deserialize;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "overview",
    title: "Overview",
    description: "What is happening now and what changed since yesterday: sessions by product and exploit, new and novel activity, top actors, internal hits, token trips, exposure call-outs, decoy health, fidelity status.",
    status: ModuleStatus::Contract,
};

/// Parameters of the global search.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GlobalSearch {
    /// The term (1–256 characters).
    pub q: String,
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/overview", "getOverview", Access::Permission(Permission::Read))
            .summary("What is happening now and what changed since yesterday")
            .query::<crate::modules::assist::Window>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/search", "globalSearch", Access::Permission(Permission::Read))
            .summary("Search everything by one term (addresses, hashes, identifiers, names)")
            .query::<GlobalSearch>()
            .ok::<Value>(200, "The result."),
    );
}
