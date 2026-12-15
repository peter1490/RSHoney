//! Detection and alerting (docs/05 §2.12): alerts and their triage, suppression and mute rules,
//! webhook subscriptions with signed deliveries; rules, routing, maintenance windows, known
//! scanners and the detection-content factory are described by the contract only.

pub mod alerts;
pub mod webhooks;

use std::sync::Arc;

use rsh_core::AlertId;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use serde_json::{Value, json};

use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::openapi::WebhookSpec as HookDoc;
use crate::contract::{ModuleInfo, ModuleStatus, Op, schema_of};
use crate::error::ErrorCode;
use crate::ids::WebhookId;
use crate::list::{ListSpec, NoParams};
use crate::modules::shared::crud;
use crate::store::{MemoryRepository, Repository};
use alerts::{Alert, AlertView, Assign, Close, LinkCase, Suppression, alert_fields};
use webhooks::{AlertEventPayload, MemorySender, WebhookRecord, WebhookSender, WebhookView, WebhookWithSecret, webhook_fields};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "detection",
    title: "Detection and alerting",
    description: "Alerts and triage, suppression and mute rules, webhook subscriptions with \
                  signed deliveries; alert rules, routing, maintenance windows, known scanners \
                  and the detection-content factory.",
    status: ModuleStatus::Partial,
};

const READ: Access = Access::Permission(Permission::Read);
const TRIAGE: Access = Access::Permission(Permission::CasesWrite);
const RULES: Access = Access::Permission(Permission::DetectionWrite);
const ADMIN: Access = Access::Permission(Permission::AdminManage);

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let env = r.env();
    r.port(|| Arc::new(MemoryRepository::<Alert>::new(1_000_000)) as Arc<dyn Repository<Alert>>);
    r.port(|| Arc::new(MemoryRepository::<WebhookRecord>::new(1_000)) as Arc<dyn Repository<WebhookRecord>>);
    r.port(|| Arc::new(MemorySender::default()) as Arc<dyn WebhookSender>);
    r.port(|| {
        Arc::new(MemorySecretBox::new(rsh_base::random_array(env.as_ref()), "memory", env.clone()))
            as Arc<dyn SecretBox>
    });
    r.port(|| crate::modules::shared::memory_repo::<Suppression>(10_000));

    let id = "Alert identifier.";
    r.add(
        Op::get("/api/v1/alerts", "listAlerts", READ)
            .summary("List alerts")
            .list::<AlertView, NoParams>(ListSpec { fields: alert_fields, default_sort: "-raised_at" }),
        alerts::list,
    );
    r.add(
        Op::get("/api/v1/alerts/{id}", "getAlert", READ)
            .summary("Get an alert")
            .path_param::<AlertId>("id", id)
            .ok::<AlertView>(200, "The alert.")
            .etag(),
        alerts::get,
    );
    r.add(
        Op::post("/api/v1/alerts/{id}/ack", "acknowledgeAlert", TRIAGE)
            .summary("Acknowledge an alert")
            .path_param::<AlertId>("id", id)
            .if_match()
            .ok::<AlertView>(200, "The alert.")
            .etag()
            .error(ErrorCode::Conflict),
        alerts::ack,
    );
    r.add(
        Op::post("/api/v1/alerts/{id}/assign", "assignAlert", TRIAGE)
            .summary("Assign an alert")
            .path_param::<AlertId>("id", id)
            .if_match()
            .body::<Assign>()
            .ok::<AlertView>(200, "The alert.")
            .etag()
            .error(ErrorCode::Conflict),
        alerts::assign,
    );
    r.add(
        Op::post("/api/v1/alerts/{id}/close", "closeAlert", TRIAGE)
            .summary("Close an alert with a reason")
            .path_param::<AlertId>("id", id)
            .if_match()
            .body::<Close>()
            .body_example(json!({"reason": "authorised", "comment": "Quarterly pentest, ticket SEC-881"}))
            .ok::<AlertView>(200, "The alert.")
            .etag()
            .error(ErrorCode::Conflict),
        alerts::close,
    );
    r.add(
        Op::post("/api/v1/alerts/{id}/case", "linkAlertToCase", TRIAGE)
            .summary("Link an alert to a case")
            .path_param::<AlertId>("id", id)
            .if_match()
            .body::<LinkCase>()
            .ok::<AlertView>(200, "The alert.")
            .etag(),
        alerts::link_case,
    );
    crud::<Suppression, Suppression>(
        r,
        "/api/v1/suppressions",
        "/api/v1/suppressions/{id}",
        ["listSuppressions", "createSuppression", "getSuppression", "replaceSuppression", "deleteSuppression"],
        ["List suppression and mute rules", "Create a suppression or mute rule (expiry mandatory)", "Get a suppression rule", "Replace a suppression rule", "Delete a suppression rule"],
        Permission::Read,
        Permission::DetectionWrite,
        "-created_at",
    );
    let wid = "Webhook identifier.";
    r.add(
        Op::get("/api/v1/webhooks", "listWebhooks", ADMIN)
            .summary("List webhook subscriptions")
            .list::<WebhookView, NoParams>(ListSpec { fields: webhook_fields, default_sort: "-created_at" }),
        webhooks::list,
    );
    r.add(
        Op::post("/api/v1/webhooks", "createWebhook", ADMIN)
            .summary("Subscribe a receiver (the signing secret is shown once)")
            .body::<webhooks::WebhookSpec>()
            .body_example(json!({"name": "SOAR", "url": "https://soar.example.test/hooks/rshoney", "events": ["alert.raised"], "min_severity": "medium"}))
            .ok::<WebhookWithSecret>(201, "The subscription and its secret.")
            .etag(),
        webhooks::create,
    );
    r.add(
        Op::get("/api/v1/webhooks/{id}", "getWebhook", ADMIN)
            .summary("Get a webhook subscription")
            .path_param::<WebhookId>("id", wid)
            .ok::<WebhookView>(200, "The subscription.")
            .etag(),
        webhooks::get,
    );
    r.add(
        Op::put("/api/v1/webhooks/{id}", "replaceWebhook", ADMIN)
            .summary("Replace a webhook subscription")
            .path_param::<WebhookId>("id", wid)
            .if_match()
            .body::<webhooks::WebhookSpec>()
            .ok::<WebhookView>(200, "The subscription.")
            .etag(),
        webhooks::replace,
    );
    r.add(
        Op::delete("/api/v1/webhooks/{id}", "deleteWebhook", ADMIN)
            .summary("Delete a webhook subscription")
            .path_param::<WebhookId>("id", wid)
            .if_match()
            .no_content("Deleted."),
        webhooks::delete,
    );
    r.add(
        Op::post("/api/v1/webhooks/{id}/rotate-secret", "rotateWebhookSecret", ADMIN)
            .summary("Replace the signing secret (shown once)")
            .path_param::<WebhookId>("id", wid)
            .if_match()
            .ok::<WebhookWithSecret>(200, "The subscription and its new secret.")
            .etag(),
        webhooks::rotate,
    );
    r.add(
        Op::post("/api/v1/webhooks/{id}/test", "testWebhook", ADMIN)
            .summary("Queue a signed `ping` delivery")
            .path_param::<WebhookId>("id", wid)
            .ok::<webhooks::Queued>(202, "The queued delivery."),
        webhooks::test,
    );
    r.webhook(HookDoc {
        name: "alert.raised",
        summary: "An alert was raised",
        description: "Sent to subscriptions of `alert.raised` whose minimum severity the alert reaches.",
        schema: schema_of::<AlertEventPayload>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "alert.updated",
        summary: "An alert changed state",
        description: "Acknowledged, assigned, closed or linked to a case.",
        schema: schema_of::<AlertEventPayload>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "honeytoken.tripped",
        summary: "A honeytoken was used",
        description: "A trip on a decoy or in production.",
        schema: schema_of::<Value>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "artifact.captured",
        summary: "A new artifact was captured",
        description: "A file dropped or fetched during a session.",
        schema: schema_of::<Value>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "fidelity.event",
        summary: "A fidelity event",
        description: "A surge of misses, or drift from the reference.",
        schema: schema_of::<Value>,
        example: None,
    });

    for (path, opid, summary) in [
        ("/api/v1/detection/rules", "listAlertRules", "List alert rules"),
        ("/api/v1/detection/routes", "listNotificationRoutes", "List notification routes (SIEM, chat, e-mail, paging)"),
        ("/api/v1/detection/maintenance-windows", "listMaintenanceWindows", "List maintenance windows"),
        ("/api/v1/detection/known-scanners", "listKnownScanners", "List known research scanners"),
        ("/api/v1/detection/drafts", "listRuleDrafts", "List drafted Sigma, Suricata and YARA rules"),
    ] {
        r.stub(Op::get(path, opid, READ).summary(summary).ok::<Vec<Value>>(200, "Items."));
    }
    for (path, opid, summary) in [
        ("/api/v1/detection/rules", "createAlertRule", "Create an alert rule"),
        ("/api/v1/detection/routes", "createNotificationRoute", "Create a notification route"),
        ("/api/v1/detection/maintenance-windows", "createMaintenanceWindow", "Create a maintenance window"),
        ("/api/v1/detection/known-scanners", "addKnownScanner", "Add a known scanner"),
        ("/api/v1/detection/drafts", "draftRule", "Draft a rule from a session or a payload cluster"),
    ] {
        r.stub(Op::post(path, opid, RULES).summary(summary).body::<Value>().ok::<Value>(201, "Created."));
    }
    r.stub(
        Op::post("/api/v1/detection/drafts/{id}/test", "testRuleDraft", RULES)
            .summary("Test a drafted rule against stored traffic")
            .path_param::<crate::ids::RuleDraftId>("id", "Draft identifier.")
            .ok::<Value>(202, "The test job."),
    );
    r.stub(
        Op::post("/api/v1/detection/drafts/{id}/export", "exportRuleDraft", RULES)
            .summary("Export a tested rule to the rule repository")
            .path_param::<crate::ids::RuleDraftId>("id", "Draft identifier.")
            .ok::<Value>(202, "The export job."),
    );
}
