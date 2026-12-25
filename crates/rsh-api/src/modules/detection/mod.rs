//! Detection and alerting (docs/05 §2.12): alerts and their triage, suppression and mute rules,
//! webhook subscriptions with signed deliveries, alert rules in the `rsh-alert` format with
//! back-tests, notification routes, maintenance windows, known scanners, and the
//! detection-content factory (Sigma, Suricata and YARA drafts, tested, then exported).

pub mod alerts;
pub mod backtest;
pub mod deliveries;
pub mod drafts;
pub mod export;
pub mod jobs;
pub mod live;
pub mod render;
pub mod routing;
pub mod rules;
pub mod webhooks;

use std::sync::Arc;

use rsh_core::AlertId;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use serde_json::json;

use crate::app::Registrar;
use crate::authz::{Access, Permission};
use crate::contract::openapi::WebhookSpec as HookDoc;
use crate::contract::{ModuleInfo, ModuleStatus, Op, schema_of};
use crate::error::ErrorCode;
use crate::ids::{DeliveryId, DetectionJobId, RuleDraftId, WebhookId};
use crate::list::{ListSpec, NoParams};
use crate::modules::shared::{
    Resource, create_resource, crud_served, delete_resource, get_resource, replace_resource,
};
use crate::outbound::feed::{ChangeFeed, MemoryChangeFeed};
use alerts::{Alert, AlertView, Assign, Close, LinkCase, Suppression, alert_fields};
use live::LoadedView;
use webhooks::{
    AlertEventPayload, MemorySender, WebhookRecord, WebhookSender, WebhookView, WebhookWithSecret,
    webhook_fields,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "detection",
    title: "Detection and alerting",
    description: "Alerts and triage, suppression and mute rules, webhook subscriptions with \
                  signed deliveries; alert rules, routing, maintenance windows, known scanners \
                  and the detection-content factory.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const TRIAGE: Access = Access::Permission(Permission::CasesWrite);
const RULES: Access = Access::Permission(Permission::DetectionWrite);
const ADMIN: Access = Access::Permission(Permission::AdminManage);

/// The alert rules: [`shared::crud_served`](crate::modules::shared::crud_served) with a list of
/// its own, which reads both forms of `exclusive`.
fn register_rules(r: &mut Registrar) {
    const BASE: &str = "/api/v1/detection/rules";
    const ITEM: &str = "/api/v1/detection/rules/{id}";
    let spec = ListSpec {
        fields: <rules::AlertRule as Resource>::fields,
        default_sort: "id",
    };
    r.add(
        Op::get(BASE, "listAlertRules", READ)
            .summary("List alert rules")
            .list::<rules::AlertRuleView, NoParams>(spec),
        rules::list,
    );
    r.add(
        Op::post(BASE, "createAlertRule", RULES)
            .summary("Create an alert rule (rsh-alert rule format)")
            .describe(<rules::AlertRule as Resource>::WRITE_NOTE)
            .body::<rules::AlertRule>()
            .ok::<rules::AlertRuleView>(201, "Created.")
            .etag()
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::PolicyViolation]),
        create_resource::<rules::AlertRule>,
    );
    r.add(
        Op::get(ITEM, "getAlertRule", READ)
            .summary("Get an alert rule")
            .path_param::<String>("id", "Identifier.")
            .ok::<rules::AlertRuleView>(200, "The resource.")
            .etag(),
        get_resource::<rules::AlertRule>,
    );
    r.add(
        Op::put(ITEM, "replaceAlertRule", RULES)
            .summary("Replace an alert rule (the version increases when the logic changes)")
            .describe(<rules::AlertRule as Resource>::WRITE_NOTE)
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .body::<rules::AlertRule>()
            .ok::<rules::AlertRuleView>(200, "Replaced.")
            .etag()
            .errors(&[ErrorCode::PolicyViolation, ErrorCode::ApprovalRequired]),
        replace_resource::<rules::AlertRule>,
    );
    r.add(
        Op::delete(ITEM, "deleteAlertRule", RULES)
            .summary("Delete an alert rule")
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .no_content("Deleted.")
            .error(ErrorCode::InUse),
        delete_resource::<rules::AlertRule>,
    );
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let env = r.env();
    r.repository::<Alert>("alert", 1_000_000);
    r.repository::<WebhookRecord>("webhook_record", 1_000);
    r.repository::<rsh_publish::delivery::outbox::OutboxEntry>(
        "outbox",
        crate::outbound::MAX_QUEUED,
    );
    r.repository::<crate::outbound::WatchCursor>("event_cursor", 16);
    r.port(|| Arc::new(MemorySender::default()) as Arc<dyn WebhookSender>);
    r.port(|| Arc::new(MemoryChangeFeed::default()) as Arc<dyn ChangeFeed>);
    r.port(|| Arc::new(live::MemoryLiveAlertConfig::default()) as Arc<dyn live::LiveAlertConfig>);
    r.port(|| {
        Arc::new(MemorySecretBox::new(
            rsh_base::random_array(env.as_ref()),
            "memory",
            env.clone(),
        )) as Arc<dyn SecretBox>
    });
    r.resource_repository::<Suppression>(10_000);

    let id = "Alert identifier.";
    r.add(
        Op::get("/api/v1/alerts", "listAlerts", READ)
            .summary("List alerts")
            .list::<AlertView, NoParams>(ListSpec {
                fields: alert_fields,
                default_sort: "-raised_at",
            }),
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
            .body_example(
                json!({"reason": "authorised", "comment": "Quarterly pentest, ticket SEC-881"}),
            )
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
            .etag()
            .error(ErrorCode::Conflict),
        alerts::link_case,
    );
    crud_served::<Suppression, Suppression, LoadedView<Suppression>>(
        r,
        "/api/v1/suppressions",
        "/api/v1/suppressions/{id}",
        [
            "listSuppressions",
            "createSuppression",
            "getSuppression",
            "replaceSuppression",
            "deleteSuppression",
        ],
        [
            "List suppression and mute rules",
            "Create a suppression or mute rule (expiry mandatory)",
            "Get a suppression rule",
            "Replace a suppression rule",
            "Delete a suppression rule",
        ],
        Permission::Read,
        Permission::DetectionWrite,
        "-created_at",
    );
    let wid = "Webhook identifier.";
    r.add(
        Op::get("/api/v1/webhooks", "listWebhooks", ADMIN)
            .summary("List webhook subscriptions")
            .list::<WebhookView, NoParams>(ListSpec {
                fields: webhook_fields,
                default_sort: "-created_at",
            }),
        webhooks::list,
    );
    r.add(
        Op::post("/api/v1/webhooks", "createWebhook", ADMIN)
            .summary("Subscribe a receiver (the signing secret is shown once)")
            .body::<webhooks::WebhookSpec>()
            .body_example(json!({"name": "SOAR", "url": "https://soar.example.test/hooks/rshoney", "events": ["alert.raised"], "min_severity": "medium"}))
            .ok::<WebhookWithSecret>(201, "The subscription and its secret.")
            .etag()
        .error(crate::error::ErrorCode::NotConfigured),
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
            .etag()
            .error(crate::error::ErrorCode::NotConfigured),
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
        Op::post(
            "/api/v1/webhooks/{id}/rotate-secret",
            "rotateWebhookSecret",
            ADMIN,
        )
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
            .ok::<webhooks::Queued>(202, "The queued delivery.")
            .errors(&[ErrorCode::Conflict, ErrorCode::NotConfigured]),
        webhooks::test,
    );
    r.add(
        Op::get("/api/v1/deliveries", "listDeliveries", ADMIN)
            .summary("The outbound queue and its dead letters")
            .describe(
                "What waits to be sent (webhooks and notifications) and what was given up \
                 (`dead` set). Bodies are not served.",
            )
            .list::<deliveries::DeliveryView, NoParams>(ListSpec {
                fields: deliveries::delivery_fields,
                default_sort: "-created_at",
            }),
        deliveries::list,
    );
    let did = "Delivery identifier.";
    r.add(
        Op::post("/api/v1/deliveries/{id}/retry", "retryDelivery", ADMIN)
            .summary("Send a dead letter again")
            .describe(
                "Queues it with its attempts counted afresh and the same identifier; it is \
                 signed again when sent.",
            )
            .path_param::<DeliveryId>("id", did)
            .ok::<deliveries::DeliveryView>(202, "The queued delivery.")
            .errors(&[ErrorCode::Conflict])
            .error(ErrorCode::NotConfigured),
        deliveries::retry,
    );
    r.add(
        Op::delete("/api/v1/deliveries/{id}", "discardDelivery", ADMIN)
            .summary("Drop a dead letter")
            .path_param::<DeliveryId>("id", did)
            .no_content("Dropped.")
            .errors(&[ErrorCode::Conflict]),
        deliveries::discard,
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
        schema: schema_of::<crate::outbound::watch::TripEventPayload>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "artifact.captured",
        summary: "A new artifact was captured",
        description: "A file dropped or fetched during a session.",
        schema: schema_of::<crate::outbound::watch::ArtifactEventPayload>,
        example: None,
    });
    r.webhook(HookDoc {
        name: "fidelity.event",
        summary: "A fidelity event",
        description: "A surge of unanswered request shapes (drift is not reported).",
        schema: schema_of::<crate::outbound::watch::FidelityEventPayload>,
        example: None,
    });

    register_content(r);
}

/// Alert rules, routes, maintenance windows, known scanners, drafts and jobs.
fn register_content(r: &mut Registrar) {
    let sessions = r.port(|| {
        Arc::new(crate::modules::sessions::model::MemorySessionStore::default())
            as Arc<dyn crate::modules::sessions::model::SessionStore>
    });
    r.port(|| Arc::new(rules::EngineRuleValidator) as Arc<dyn rules::RuleValidator>);
    r.port(|| Arc::new(jobs::MemoryRuleTester::new(sessions)) as Arc<dyn jobs::RuleTester>);
    r.port(|| Arc::new(jobs::MemoryRuleRepository::default()) as Arc<dyn jobs::RuleRepository>);
    r.repository::<jobs::DetectionJob>("detection_job", 100_000);
    r.repository::<backtest::BacktestRun>("backtest_run", 1_000);
    r.repository::<drafts::DraftRecord>("draft_record", 100_000);
    r.resource_repository::<rules::AlertRule>(10_000);
    r.resource_repository::<routing::NotificationRoute>(1_000);
    r.resource_repository::<routing::MaintenanceWindow>(10_000);
    r.resource_repository::<routing::KnownScanner>(10_000);

    register_rules(r);
    r.add(
        Op::post(
            "/api/v1/detection/rules/{id}/backtest",
            "backtestAlertRule",
            RULES,
        )
        .summary("Back-test an alert rule over recorded events")
        .describe(
            "Runs through the rule tester port and answers with a job. `from`/`to` default \
                 to the last seven days; at most 31 days.",
        )
        .path_param::<String>("id", "Rule id.")
        .body::<rules::BacktestWindow>()
        .ok::<jobs::JobView>(202, "The back-test job."),
        rules::backtest,
    );
    crud_served::<
        routing::NotificationRoute,
        routing::NotificationRoute,
        routing::NotificationRouteView,
    >(
        r,
        "/api/v1/detection/routes",
        "/api/v1/detection/routes/{id}",
        [
            "listNotificationRoutes",
            "createNotificationRoute",
            "getNotificationRoute",
            "replaceNotificationRoute",
            "deleteNotificationRoute",
        ],
        [
            "List notification routes (SIEM, chat, e-mail, paging)",
            "Create a notification route",
            "Get a notification route",
            "Replace a notification route",
            "Delete a notification route",
        ],
        Permission::Read,
        Permission::DetectionWrite,
        "name",
    );
    crud_served::<
        routing::MaintenanceWindow,
        routing::MaintenanceWindow,
        LoadedView<routing::MaintenanceWindow>,
    >(
        r,
        "/api/v1/detection/maintenance-windows",
        "/api/v1/detection/maintenance-windows/{id}",
        [
            "listMaintenanceWindows",
            "createMaintenanceWindow",
            "getMaintenanceWindow",
            "replaceMaintenanceWindow",
            "deleteMaintenanceWindow",
        ],
        [
            "List maintenance windows",
            "Create a maintenance window",
            "Get a maintenance window",
            "Replace a maintenance window",
            "Delete a maintenance window",
        ],
        Permission::Read,
        Permission::DetectionWrite,
        "-start",
    );
    crud_served::<routing::KnownScanner, routing::KnownScanner, LoadedView<routing::KnownScanner>>(
        r,
        "/api/v1/detection/known-scanners",
        "/api/v1/detection/known-scanners/{id}",
        [
            "listKnownScanners",
            "addKnownScanner",
            "getKnownScanner",
            "replaceKnownScanner",
            "deleteKnownScanner",
        ],
        [
            "List known research scanners",
            "Add a known scanner",
            "Get a known scanner",
            "Replace a known scanner",
            "Delete a known scanner",
        ],
        Permission::Read,
        Permission::DetectionWrite,
        "name",
    );

    let did = "Draft identifier.";
    r.add(
        Op::get("/api/v1/detection/drafts", "listRuleDrafts", READ)
            .summary("List drafted Sigma, Suricata and YARA rules")
            .list::<drafts::DraftView, NoParams>(ListSpec {
                fields: drafts::draft_fields,
                default_sort: "-created_at",
            }),
        drafts::list,
    );
    r.add(
        Op::post("/api/v1/detection/drafts", "draftRule", RULES)
            .summary("Draft a rule from a session or a payload cluster")
            .describe(
                "Conditions are structured fields; the rule text is generated with strict \
                 escaping (`rendered`). With no conditions and a `source.session`, they are \
                 derived from that session.",
            )
            .body::<drafts::DraftSpec>()
            .body_example(json!({
                "name": "Path traversal on the VPN portal",
                "format": "suricata",
                "severity": "high",
                "conditions": [{"field": "http.uri", "op": "contains", "value": "/../../"}],
                "attack": ["T1190"]
            }))
            .ok::<drafts::DraftView>(201, "The draft.")
            .etag(),
        drafts::create,
    );
    r.add(
        Op::get("/api/v1/detection/drafts/{id}", "getRuleDraft", READ)
            .summary("Get a drafted rule with its generated text")
            .path_param::<RuleDraftId>("id", did)
            .ok::<drafts::DraftView>(200, "The draft.")
            .etag(),
        drafts::get,
    );
    r.add(
        Op::put("/api/v1/detection/drafts/{id}", "replaceRuleDraft", RULES)
            .summary("Replace a drafted rule (a changed definition must be tested again)")
            .path_param::<RuleDraftId>("id", did)
            .if_match()
            .body::<drafts::DraftSpec>()
            .ok::<drafts::DraftView>(200, "The draft.")
            .etag(),
        drafts::replace,
    );
    r.add(
        Op::delete("/api/v1/detection/drafts/{id}", "deleteRuleDraft", RULES)
            .summary("Delete a drafted rule")
            .path_param::<RuleDraftId>("id", did)
            .if_match()
            .no_content("Deleted."),
        drafts::delete,
    );
    r.add(
        Op::post("/api/v1/detection/drafts/{id}/test", "testRuleDraft", RULES)
            .summary("Test a drafted rule against stored traffic")
            .describe(
                "True positives on the source session and cluster, false positives on everything \
                 else. Runs through the rule tester port and answers with a job.",
            )
            .path_param::<RuleDraftId>("id", did)
            .if_match()
            .ok::<jobs::JobView>(202, "The test job."),
        drafts::test,
    );
    r.add(
        Op::post(
            "/api/v1/detection/drafts/{id}/export",
            "exportRuleDraft",
            RULES,
        )
        .summary("Export a tested rule to the rule repository")
        .describe("Refused (409) until the current definition has passed a test.")
        .path_param::<RuleDraftId>("id", did)
        .if_match()
        .ok::<jobs::JobView>(202, "The export job.")
        .error(ErrorCode::Conflict)
        .error(crate::error::ErrorCode::NotConfigured),
        drafts::export,
    );
    r.add(
        Op::get("/api/v1/detection/jobs/{id}", "getDetectionJob", READ)
            .summary("Get a detection job (draft test, export or back-test)")
            .path_param::<DetectionJobId>("id", "Job identifier.")
            .ok::<jobs::JobView>(200, "The job."),
        jobs::get_job,
    );
}
