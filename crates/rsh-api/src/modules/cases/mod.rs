//! Cases (docs/05 §2.13): a light case object and two-way synchronisation with an existing
//! case tool. Contract only, except the [`CaseDirectory`] port alerts link through.

use std::collections::BTreeSet;
use std::sync::Arc;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::CaseId;
use serde_json::Value;

use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "cases",
    title: "Cases",
    description: "Cases grouping alerts, sessions, artifacts and notes; evidence export with \
                  hashes and custody; synchronisation with the existing case tool.",
    status: ModuleStatus::Contract,
};

/// Which cases exist (the case module or the external case tool).
pub trait CaseDirectory: Send + Sync + 'static {
    /// Whether `id` names an open case.
    fn exists(&self, id: CaseId) -> BoxFuture<'_, Result<bool, String>>;
}

/// In-memory [`CaseDirectory`].
#[derive(Default)]
pub struct MemoryCaseDirectory {
    /// Known cases.
    pub cases: RwLock<BTreeSet<CaseId>>,
}

impl CaseDirectory for MemoryCaseDirectory {
    fn exists(&self, id: CaseId) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move { Ok(self.cases.read().contains(&id)) })
    }
}

const READ: Access = Access::Permission(Permission::Read);
const WRITE: Access = Access::Permission(Permission::CasesWrite);

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.port(|| Arc::new(MemoryCaseDirectory::default()) as Arc<dyn CaseDirectory>);
    let id = "Case identifier.";
    r.stub(Op::get("/api/v1/cases", "listCases", READ).summary("List cases").ok::<Vec<Value>>(200, "Cases."));
    r.stub(Op::post("/api/v1/cases", "createCase", WRITE).summary("Open a case").body::<Value>().ok::<Value>(201, "The case."));
    r.stub(Op::get("/api/v1/cases/{id}", "getCase", READ).summary("Get a case").path_param::<CaseId>("id", id).ok::<Value>(200, "The case."));
    r.stub(
        Op::patch("/api/v1/cases/{id}", "updateCase", WRITE)
            .summary("Update a case (status, assignee, title)")
            .path_param::<CaseId>("id", id)
            .if_match()
            .body::<Value>()
            .ok::<Value>(200, "The case."),
    );
    r.stub(
        Op::post("/api/v1/cases/{id}/items", "addCaseItem", WRITE)
            .summary("Attach an alert, session, artifact or note")
            .path_param::<CaseId>("id", id)
            .body::<Value>()
            .ok::<Value>(201, "The item."),
    );
    r.stub(
        Op::post("/api/v1/cases/{id}/evidence-exports", "exportCaseEvidence", Access::Permission(Permission::Download))
            .summary("Export evidence with hashes and a custody record")
            .path_param::<CaseId>("id", id)
            .ok::<Value>(202, "The export job."),
    );
    r.stub(
        Op::post("/api/v1/cases/{id}/sync", "syncCase", WRITE)
            .summary("Synchronise with the external case tool")
            .path_param::<CaseId>("id", id)
            .ok::<Value>(202, "Accepted."),
    );
}
