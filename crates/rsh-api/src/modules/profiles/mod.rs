//! Profile studio and fidelity lab (docs/05 §2.11). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: A profile registry (bundles and signatures), the fidelity-lab port (scorecards, diffs, replays), a corpus store, a miss store.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "profiles",
    title: "Profile studio and fidelity lab",
    description: "Profile registry, fidelity scorecards, difference viewer, corpora, miss queue, vuln packs, release pipeline.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/profiles", "listProfiles", Access::Permission(Permission::Read))
            .summary("List profiles with versions")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/profiles/{name}/scorecard", "getFidelityScorecard", Access::Permission(Permission::Read))
            .summary("Fidelity scorecard per layer")
            .path_param::<String>("name", "Profile name.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/profiles/{name}/diff", "getProfileDiff", Access::Permission(Permission::Read))
            .summary("Reference bytes beside decoy bytes")
            .path_param::<String>("name", "Profile name.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/corpora", "listCorpora", Access::Permission(Permission::Read))
            .summary("List probe corpora")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/misses", "listMisses", Access::Permission(Permission::Read))
            .summary("Miss queue")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/misses/{id}/replay", "replayMiss", Access::Permission(Permission::DeceptionManage))
            .summary("Replay a miss in the lab")
            .path_param::<crate::ids::MissId>("id", "Miss identifier.")
            .ok::<Value>(202, "Accepted."),
    );
    r.stub(
        Op::post("/api/v1/misses/{id}/close", "closeMiss", Access::Permission(Permission::DeceptionManage))
            .summary("Close a miss")
            .path_param::<crate::ids::MissId>("id", "Miss identifier.")
            .body::<Value>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/profile-versions/{id}/promote", "promoteProfileVersion", Access::Permission(Permission::DeceptionManage))
            .summary("Promote a profile version (development, canary, fleet)")
            .path_param::<String>("id", "Profile version key.")
            .body::<Value>()
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::put("/api/v1/decoys/{id}/vuln-packs", "setDecoyVulnPacks", Access::Permission(Permission::DeceptionManage))
            .summary("Enable or disable vuln packs on a decoy")
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .body::<Value>()
            .if_match()
            .ok::<Value>(200, "The result."),
    );
}
