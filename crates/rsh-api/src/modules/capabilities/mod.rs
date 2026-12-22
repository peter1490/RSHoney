//! What this server can do: every capability that can answer `501 not_configured`, whether an
//! adapter stands behind it, and the operations that answer so without one. A console disables
//! those before the first try.
//!
//! The list is read from what decides the answers: the ports of the running application
//! ([`crate::inventory`]) and [`REFUSALS`]. It holds names and fixed texts only: no setting,
//! address or secret.

use std::collections::BTreeSet;

use axum::Json;
use schemars::JsonSchema;
use serde::Serialize;

use crate::app::{Ctx, Registrar};
use crate::authz::Access;
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::ApiError;
use crate::inventory::{CAPABILITIES, FIDELITY_LAB, LAB_REPLAY, REFUSALS};
use crate::modules::profiles::ports::FidelityLab;
use crate::modules::sessions::actions::LabReplayQueue;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "capabilities",
    title: "Capabilities",
    description: "What this deployment can do: each capability that can answer \
                  `501 not_configured`, and the operations concerned.",
    status: ModuleStatus::Framework,
};

/// The value of a field that selects the refused requests of an operation.
#[derive(Debug, Serialize, JsonSchema)]
pub struct RequestVariant {
    /// Parameter or body member, dotted (`action`, `kind`, `change.kind`).
    pub field: String,
    /// Its value; `non_empty` stands for a list with something in it.
    pub value: String,
}

/// An operation that needs a capability.
#[derive(Debug, Serialize, JsonSchema)]
pub struct DependentOperation {
    /// Operation id.
    pub operation_id: String,
    /// Which requests of it (absent: all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<RequestVariant>,
}

/// One capability.
#[derive(Debug, Serialize, JsonSchema)]
pub struct CapabilityView {
    /// Stable name: the `capability` member of the `501` answers.
    pub id: String,
    /// Whether an adapter stands behind it. A configured one can still miss a part (a sharing
    /// partner without a connector), which the operation then says. `fidelity_lab` and
    /// `lab_replay` are not configured until a lab worker is registered: nothing would take
    /// their jobs.
    pub configured: bool,
    /// The `detail` of the `501` answers when it is not.
    pub detail: String,
    /// The operations that answer `501 not_configured` without it. Where only the lab worker
    /// is missing, what is recorded stays readable and is not listed.
    pub operations: Vec<DependentOperation>,
}

/// Every capability.
#[derive(Debug, Serialize, JsonSchema)]
pub struct CapabilityList {
    /// In a fixed order.
    pub capabilities: Vec<CapabilityView>,
}

/// Registers the route.
pub fn register(r: &mut Registrar) {
    r.add(
        Op::get(
            "/api/v1/capabilities",
            "listCapabilities",
            Access::Authenticated,
        )
        .summary("List what this server has configured")
        .ok::<CapabilityList>(200, "Every capability and the operations that need it."),
        list,
    );
}

/// Operations of a lab that answer from what it recorded.
const READS_OF_A_LAB: [&str; 2] = ["getFidelityScorecard", "getProfileDiff"];

/// The lab capabilities whose adapter is there while nothing takes its jobs: what
/// `replayMiss`, `createProfileLabJob` and `replay_in_lab` ask before they queue.
async fn without_worker(ctx: &Ctx) -> Result<BTreeSet<&'static str>, ApiError> {
    let mut idle = BTreeSet::new();
    if let Some(lab) = ctx.state.port::<dyn FidelityLab>()
        && !lab.available().await?
    {
        idle.insert(FIDELITY_LAB.name);
    }
    if let Some(queue) = ctx.state.port::<dyn LabReplayQueue>()
        && !queue
            .available()
            .await
            .map_err(|_| ApiError::unavailable().detail("the lab queue is unavailable"))?
    {
        idle.insert(LAB_REPLAY.name);
    }
    Ok(idle)
}

async fn list(ctx: Ctx) -> Result<Json<CapabilityList>, ApiError> {
    let missing: BTreeSet<&str> = ctx
        .state
        .inventory()
        .iter()
        .filter_map(|p| p.unconfigured.map(|c| c.name))
        .collect();
    let idle = without_worker(&ctx).await?;
    let capabilities = CAPABILITIES
        .iter()
        .map(|c| CapabilityView {
            id: c.name.to_owned(),
            configured: !missing.contains(c.name) && !idle.contains(c.name),
            detail: c.detail.to_owned(),
            operations: REFUSALS
                .iter()
                .filter(|(of, _)| of.name == c.name)
                .flat_map(|(_, operations)| operations.iter())
                // What a lab has recorded is served without a worker.
                .filter(|o| !(idle.contains(c.name) && READS_OF_A_LAB.contains(&o.operation)))
                .map(|o| DependentOperation {
                    operation_id: o.operation.to_owned(),
                    variant: o.variant.map(|(field, value)| RequestVariant {
                        field: field.to_owned(),
                        value: value.to_owned(),
                    }),
                })
                .collect(),
        })
        .collect();
    Ok(Json(CapabilityList { capabilities }))
}
