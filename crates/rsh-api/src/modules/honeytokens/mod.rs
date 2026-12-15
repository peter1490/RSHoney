//! Honeytokens (docs/05 §2.8). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: A honeytoken repository, a placement repository, a trip store, SecretBox for token values.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "honeytokens",
    title: "Honeytokens",
    description: "Tokens (credentials, API keys, URLs, DNS names, documents, secrets, cookies), placements and trips.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/honeytokens", "listHoneytokens", Access::Permission(Permission::Read))
            .summary("List honeytokens")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/honeytokens", "createHoneytoken", Access::Permission(Permission::DeceptionManage))
            .summary("Create a honeytoken")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
    r.stub(
        Op::get("/api/v1/honeytokens/trips", "listTokenTrips", Access::Permission(Permission::Read))
            .summary("List token trips")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/honeytokens/{id}", "getHoneytoken", Access::Permission(Permission::Read))
            .summary("Get a honeytoken with its placements")
            .path_param::<rsh_core::HoneytokenId>("id", "Token identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/honeytokens/{id}/graph", "getHoneytokenGraph", Access::Permission(Permission::Read))
            .summary("Path of a token from where it was taken to where it was used")
            .path_param::<rsh_core::HoneytokenId>("id", "Token identifier.")
            .ok::<Value>(200, "The result."),
    );
}
