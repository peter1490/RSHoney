//! Actors and campaigns (docs/05 §2.4). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: An actor store (the attribution engine's clusters), a campaign store, SessionStore for timelines.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "actors",
    title: "Actors and campaigns",
    description: "Clusters of sources sharing fingerprints, behaviour, payloads or honeytokens; campaigns; merge, split, name and annotate.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/actors", "listActors", Access::Permission(Permission::Read))
            .summary("List actors")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/actors/{id}", "getActor", Access::Permission(Permission::Read))
            .summary("Actor page: infrastructure, fingerprints, tools, decoys, timeline, ATT&CK view")
            .path_param::<rsh_core::ActorId>("id", "Actor identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::patch("/api/v1/actors/{id}", "updateActor", Access::Permission(Permission::IntelWrite))
            .summary("Name or annotate an actor")
            .path_param::<rsh_core::ActorId>("id", "Actor identifier.")
            .body::<Value>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/actors/{id}/merge", "mergeActors", Access::Permission(Permission::IntelWrite))
            .summary("Merge other actors into this one")
            .path_param::<rsh_core::ActorId>("id", "Actor identifier.")
            .body::<Value>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/actors/{id}/split", "splitActor", Access::Permission(Permission::IntelWrite))
            .summary("Split sources out of an actor")
            .path_param::<rsh_core::ActorId>("id", "Actor identifier.")
            .body::<Value>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/campaigns", "listCampaigns", Access::Permission(Permission::Read))
            .summary("List campaigns")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/campaigns/{id}", "getCampaign", Access::Permission(Permission::Read))
            .summary("Get a campaign")
            .path_param::<rsh_core::CampaignId>("id", "Campaign identifier.")
            .ok::<Value>(200, "The result."),
    );
}
