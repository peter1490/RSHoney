//! Reports (docs/05 §2.15). Contract only: every operation is described and answers
//! 501 naming the module until it is completed (see `MODULES.md`).
//!
//! Ports this module will need: A report store, a renderer port, a schedule repository.
use serde_json::Value;
use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::list::Page;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "reports",
    title: "Reports",
    description: "Weekly SOC digest, monthly management report, per-vulnerability and per-actor reports, scheduled or on demand.",
    status: ModuleStatus::Contract,
};

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.stub(
        Op::get("/api/v1/reports", "listReports", Access::Permission(Permission::Read))
            .summary("List reports")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/reports", "createReport", Access::Permission(Permission::IntelWrite))
            .summary("Produce a report on demand")
            .body::<Value>()
            .ok::<Value>(202, "Accepted."),
    );
    r.stub(
        Op::get("/api/v1/reports/{id}", "getReport", Access::Permission(Permission::Read))
            .summary("Get a report")
            .path_param::<crate::ids::ReportId>("id", "Report identifier.")
            .ok::<Value>(200, "The result."),
    );
    r.stub(
        Op::get("/api/v1/report-schedules", "listReportSchedules", Access::Permission(Permission::Read))
            .summary("List report schedules")
            .ok::<Page<Value>>(200, "A page."),
    );
    r.stub(
        Op::post("/api/v1/report-schedules", "createReportSchedule", Access::Permission(Permission::IntelWrite))
            .summary("Schedule a report")
            .body::<Value>()
            .ok::<Value>(201, "Created."),
    );
}
