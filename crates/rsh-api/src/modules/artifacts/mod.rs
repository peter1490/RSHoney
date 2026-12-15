//! Artifacts and malware (docs/05 §2.7). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: An artifact store (metadata and analysis results), ObjectStore (bytes), an archive builder, a CTI sink.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "artifacts",
    title: "Artifacts and malware",
    description: "Files, scripts, webshells and payload URLs: static analysis, sandbox, family and configuration extraction, safe download, push to the CTI platform.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/artifacts", "listArtifacts", Access::Permission(Permission::Read))
            .summary("List artifacts")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::get("/api/v1/artifacts/{sha256}", "getArtifact", Access::Permission(Permission::Read))
            .summary("Artifact page: hashes, analysis, sandbox, family, links")
            .path_param::<rsh_core::Sha256Digest>("sha256", "SHA-256 of the artifact.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::post("/api/v1/artifacts/{sha256}/archive", "createArtifactArchive", Access::Permission(Permission::Download))
            .summary("Build an encrypted archive for safe download")
            .path_param::<rsh_core::Sha256Digest>("sha256", "SHA-256 of the artifact.")
            .ok::<Value>(202, "Accepted."),
    );
    r.stub(
        Op::post("/api/v1/artifacts/{sha256}/share", "shareArtifact", Access::Permission(Permission::FeedsPublish))
            .summary("Push the artifact bundle to the CTI platform")
            .path_param::<rsh_core::Sha256Digest>("sha256", "SHA-256 of the artifact.")
            .ok::<Value>(202, "Accepted."),
    );
}
