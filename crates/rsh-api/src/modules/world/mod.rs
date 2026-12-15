//! World builder (docs/05 §2.10). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: A world repository, a content-generation job queue, the persona repository (fleet).
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "world",
    title: "World builder",
    description: "Fictional organisations and their hosts, users, content and certificates; content generation; consistency checks; fact sheets.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/worlds", "listWorlds", Access::Permission(Permission::Read))
            .summary("List fictional organisations")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/worlds", "createWorld", Access::Permission(Permission::DeceptionManage))
            .summary("Create a fictional organisation")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
    r.stub(
        Op::get("/api/v1/worlds/{id}", "getWorld", Access::Permission(Permission::Read))
            .summary("Get a fictional organisation")
            .path_param::<crate::ids::WorldId>("id", "World identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::put("/api/v1/worlds/{id}", "replaceWorld", Access::Permission(Permission::DeceptionManage))
            .summary("Replace a fictional organisation")
            .path_param::<crate::ids::WorldId>("id", "World identifier.")
            .body::<Value>()
            .if_match()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/worlds/{id}/check", "checkWorld", Access::Permission(Permission::Read))
            .summary("Consistency check")
            .path_param::<crate::ids::WorldId>("id", "World identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/worlds/{id}/content", "generateWorldContent", Access::Permission(Permission::DeceptionManage))
            .summary("Generate content")
            .path_param::<crate::ids::WorldId>("id", "World identifier.")
            .body::<Value>()
            .ok::<Value>(202, "Accepted."),
    );
    r.stub(
        Op::get("/api/v1/personas/{id}/fact-sheet", "getPersonaFactSheet", Access::Permission(Permission::Read))
            .summary("Exportable fact sheet of a persona")
            .path_param::<rsh_core::PersonaId>("id", "Persona identifier.")
            .ok::<Value>(200, "The result."),
    );
}
