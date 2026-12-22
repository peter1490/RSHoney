//! Administration (docs/05 §2.16): API keys, named grants, the audit log. Users and roles come
//! from the identity provider (group→role mapping in configuration), so there is no user
//! management here and no password anywhere.
//!
//! * **API keys** are created by people only, shown once, stored as a SHA-256 hash, always
//!   expiring, and can never carry more than their creator holds.
//! * **Named grants** open a ○ permission of the matrix to one person, with a reason and an
//!   expiry. Nobody grants themselves.
//! * **The audit log** is read with `audit.read`; every read is itself audited.
//! * **Integrations** ([`integrations`]) keep their secrets write-only, sealed with `SecretBox`.
//! * **Retention and single sign-on** ([`settings`]) — lowering retention below the documented
//!   floor, any single sign-on change and turning off audit forwarding take two people
//!   ([`changes`]).
//! * **Backups and the licence register** ([`backups`]).
//! * **Pipeline maintenance** ([`pipeline`]): roll-up rebuilds (audited) and the quarantined
//!   events by reason code.

pub mod backups;
pub mod changes;
pub mod integrations;
pub mod pipeline;
pub mod secrets;
pub mod settings;

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::{AuditEvent, AuditLog, AuditRecord, audit_fields};
use crate::auth::apikey::ApiKeyRecord;
use crate::auth::secret::{API_KEY_PREFIX, format_token, hash_secret, new_secret};
use crate::authz::grants::{Grant, grant_fields};
use crate::authz::{Access, Mode, Permission, Role, best_mode, mode_of, needs_grant_somewhere};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{ApiKeyId, ApprovalId, AuditRecordId, BackupId, GrantId, IntegrationId};
use crate::list::export::ListSource;
use crate::list::{ExportFormat, FieldSet, ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::shared::repo_source;
use crate::store::{Repository, Versioned};
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "admin",
    title: "Administration",
    description: "API keys, named grants, the audit log; integrations with write-only secrets, \
                  retention, single sign-on settings, two-person administrative changes, \
                  licence register and backups. Users and roles come from single sign-on.",
    status: ModuleStatus::Complete,
};

const MANAGE: Access = Access::Permission(Permission::AdminManage);
const AUDIT: Access = Access::Permission(Permission::AuditRead);
/// Longest name of a key.
const MAX_NAME: usize = 100;
/// Longest description or reason.
const MAX_TEXT: usize = 1000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    api_key_routes(r);
    grant_routes(r);
    audit_routes(r);
    integration_routes(r);
    settings_routes(r);
    change_routes(r);
    backup_routes(r);
    pipeline_routes(r);
    secret_routes(r);
}

fn secret_routes(r: &mut Registrar) {
    use secrets as s;
    r.add(
        Op::post("/api/v1/admin/secrets/reseal", "resealSecrets", MANAGE)
            .summary("Seal stored secrets again under the current key")
            .describe(
                "After a key rotation: honeytoken values, webhook signing secrets and \
                 integration secrets sealed with an older key of the key file are sealed with \
                 the first one. Values whose key is no longer in the file are counted as \
                 unreadable and left as they are. No value is returned. Run again while \
                 `conflicts` is not zero.",
            )
            .ok::<s::ResealReport>(200, "What was re-sealed."),
        s::reseal,
    );
}

fn pipeline_routes(r: &mut Registrar) {
    use pipeline as p;
    r.port(|| Arc::new(p::NoPipelineStores) as Arc<dyn p::PipelineMaintenance>);
    r.add(
        Op::post("/api/v1/admin/rollups/rebuild", "rebuildRollups", MANAGE)
            .summary("Rebuild the events store's roll-ups over whole days")
            .describe(
                "Recomputes every roll-up (overview, per source, per credential, per user \
                 name, per vulnerability, per session) over the UTC days covering `from` to \
                 `to`, at most 31 days. Use it after re-delivered events (the views count them \
                 twice until a rebuild) or when a roll-up was added after the events. The \
                 audit record is written before the store is asked.",
            )
            .body::<p::RebuildRollups>()
            .ok::<p::RollupRebuild>(200, "The days rebuilt.")
            .errors(&[ErrorCode::InvalidTimeRange, ErrorCode::Unavailable]),
        p::rebuild,
    );
    r.add(
        Op::get("/api/v1/admin/quarantines", "listQuarantines", MANAGE)
            .summary("Events the pipeline quarantined, by reason code")
            .describe(
                "Counts per reason code and the newest quarantined events (of `code` when \
                 given): stage, bus position, payload digest and length. The payload stays in \
                 the dead-letter stream and is never served.",
            )
            .query::<p::QuarantineParams>()
            .ok::<p::QuarantineReport>(200, "Codes and events.")
            .error(ErrorCode::InvalidParameter),
        p::quarantines,
    );
}

fn integration_routes(r: &mut Registrar) {
    use integrations as i;
    let env = r.env();
    r.repository::<i::IntegrationRecord>("integration_record", 1_000);
    r.port(|| Arc::new(i::MemoryAuditForwarder) as Arc<dyn i::AuditForwarder>);
    r.port(|| {
        Arc::new(MemorySecretBox::new(
            rsh_base::random_array(env.as_ref()),
            "memory",
            env.clone(),
        )) as Arc<dyn SecretBox>
    });
    let iid = "Integration identifier.";
    r.add(
        Op::get("/api/v1/admin/integrations", "listIntegrations", MANAGE)
            .summary("List integrations (SIEM, SOAR, EDR, firewall, CTI, chat, e-mail, ticketing)")
            .describe(
                "Secrets are never returned: `secrets` shows which are set, when and by whom.",
            )
            .list::<i::IntegrationView, NoParams>(ListSpec {
                fields: i::integration_fields,
                default_sort: "name",
            }),
        i::list,
    );
    r.add(
        Op::post("/api/v1/admin/integrations", "createIntegration", MANAGE)
            .summary("Add an integration")
            .describe(
                "`secrets` are write-only: sealed at once, never returned, logged or audited. \
                 The endpoint never carries credentials (no user information or query string); \
                 setting names that name a secret are refused.",
            )
            .body::<i::IntegrationSpec>()
            .body_example(json!({
                "name": "SOC SIEM",
                "kind": "siem",
                "endpoint": "https://siem.example.org:8088/services/collector",
                "forward_audit": true,
                "settings": {"index": "rshoney"},
                "secrets": {"hec_token": "<token>"}
            }))
            .ok::<i::IntegrationView>(201, "The integration (without secrets).")
            .etag()
            .error(crate::error::ErrorCode::NotConfigured),
        i::create,
    );
    r.add(
        Op::get("/api/v1/admin/integrations/{id}", "getIntegration", MANAGE)
            .summary("Get an integration (without secrets)")
            .path_param::<IntegrationId>("id", iid)
            .ok::<i::IntegrationView>(200, "The integration.")
            .etag(),
        i::get,
    );
    r.add(
        Op::put(
            "/api/v1/admin/integrations/{id}",
            "replaceIntegration",
            MANAGE,
        )
        .summary("Replace an integration")
        .describe(
            "Secrets: a value sets, `null` removes, an omitted name keeps. On an integration \
                 that forwards the audit log, turning forwarding off, disabling it or changing \
                 its endpoint answers `approval_required` (see `requestAdminChange`).",
        )
        .path_param::<IntegrationId>("id", iid)
        .if_match()
        .body::<i::IntegrationSpec>()
        .ok::<i::IntegrationView>(200, "The integration.")
        .etag()
        .error(ErrorCode::ApprovalRequired)
        .error(crate::error::ErrorCode::NotConfigured),
        i::replace,
    );
    r.add(
        Op::post(
            "/api/v1/admin/integrations/{id}/audit-forwarding/reset",
            "resetAuditForwarding",
            MANAGE,
        )
        .summary("Send the audit log to a destination again, from its first record")
        .describe(
            "A destination is stopped when the log no longer continues what was sent to it (a \
             restore, a cut, a rewrite): see `audit_forwarding` on the integration. A reset \
             sends every record of the log as it is stored now, so the receiver sees what \
             changed. Where the stored log itself does not continue (`broken_at`), \
             `accept_break_at` sends that record and what follows, marked `chain_break`.",
        )
        .path_param::<IntegrationId>("id", iid)
        .body::<i::AuditForwardingReset>()
        .body_example(json!({"reason": "restored from last night's backup"}))
        .ok::<i::IntegrationView>(200, "The integration.")
        .etag()
        .error(ErrorCode::Conflict)
        .error(crate::error::ErrorCode::NotConfigured),
        i::reset_forwarding,
    );
    r.add(
        Op::delete(
            "/api/v1/admin/integrations/{id}",
            "deleteIntegration",
            MANAGE,
        )
        .summary("Delete an integration")
        .describe(
            "An integration that forwards the audit log is deleted through `requestAdminChange`.",
        )
        .path_param::<IntegrationId>("id", iid)
        .if_match()
        .no_content("Deleted.")
        .error(ErrorCode::ApprovalRequired),
        i::delete,
    );
}

fn settings_routes(r: &mut Registrar) {
    use settings as s;
    r.repository::<s::RetentionRecord>("retention_record", 1);
    r.repository::<crate::backend::retention::PassRecord>(crate::backend::retention::PASSES, 4);
    r.repository::<crate::backend::lease::LeaseRecord>(crate::backend::lease::LEASES, 64);
    r.repository::<crate::backend::audit_forward::AuditCursor>(
        crate::backend::audit_forward::CURSORS,
        1_000,
    );
    r.repository::<s::SsoRecord>("sso_record", 1);
    r.port(|| Arc::new(s::MemoryRetentionApplier::default()) as Arc<dyn s::RetentionApplier>);
    r.port(|| Arc::new(s::MemoryRetentionGuard) as Arc<dyn s::RetentionGuard>);
    r.port(|| Arc::new(s::MemorySsoApplier::default()) as Arc<dyn s::SsoApplier>);
    r.add(
        Op::get("/api/v1/admin/retention", "getRetention", MANAGE)
            .summary("Retention settings in force, with the floors")
            .ok::<s::RetentionView>(200, "The settings.")
            .etag(),
        s::get_retention,
    );
    r.add(
        Op::put("/api/v1/admin/retention", "replaceRetention", MANAGE)
            .summary("Change retention settings")
            .describe(
                "A period below its floor (events 90 days hot, 395 in all; captures 30; \
                 credentials 90) answers `approval_required`: request it with \
                 `requestAdminChange` (kind `retention`). The audit log is kept at least 395 \
                 days, always. Revision 0 (`If-Match` of the defaults) until first changed.",
            )
            .if_match()
            .body::<s::RetentionSettings>()
            .ok::<s::RetentionView>(200, "The settings.")
            .etag()
            .error(ErrorCode::ApprovalRequired)
            .error(crate::error::ErrorCode::NotConfigured),
        s::replace_retention,
    );
    r.add(
        Op::get(
            "/api/v1/admin/retention/preview",
            "previewRetention",
            MANAGE,
        )
        .summary("Count what retention settings would delete now")
        .describe(
            "Nothing is changed or deleted. Periods left out are those in force. To be read \
             before a period is shortened: the next expiry pass after the change deletes that \
             much.",
        )
        .query::<s::RetentionPreviewParams>()
        .ok::<s::RetentionPreview>(200, "The counts.")
        .error(ErrorCode::NotConfigured),
        s::preview_retention,
    );
    r.add(
        Op::get("/api/v1/admin/sso", "getSsoSettings", MANAGE)
            .summary("Single sign-on settings")
            .describe("Changed only through `requestAdminChange` (kind `sso_settings`), approved by a second person.")
            .ok::<s::SsoView>(200, "The settings.")
            .etag(),
        s::get_sso,
    );
}

fn change_routes(r: &mut Registrar) {
    use changes as c;
    for kind in c::KINDS {
        r.approval_executor(kind, Arc::new(c::AdminChangeExecutor(kind)));
    }
    let aid = "Change request identifier.";
    r.add(
        Op::get("/api/v1/admin/changes", "listAdminChanges", MANAGE)
            .summary("List two-person administrative changes")
            .list::<c::AdminChangeView, NoParams>(ListSpec {
                fields: c::change_fields,
                default_sort: "-requested_at",
            }),
        c::list,
    );
    r.add(
        Op::post("/api/v1/admin/changes", "requestAdminChange", MANAGE)
            .summary("Request a change that takes two people")
            .describe(
                "Kinds: `sso_settings`, `retention`, `audit_forwarding`. People only. The change \
                 is validated now and bound to the object's current revision; another person \
                 approves it, then someone executes it once.",
            )
            .body::<c::NewAdminChange>()
            .body_example(json!({
                "change": {"kind": "audit_forwarding", "integration": "int_01kdvdna00erasy2sdkcqxvy45", "operation": "disable_forwarding"},
                "reason": "CHG-118: SIEM migration, new forwarder already active"
            }))
            .ok::<c::AdminChangeView>(201, "The request.")
            .etag()
            .error(ErrorCode::HumanRequired)
        .error(crate::error::ErrorCode::NotConfigured),
        c::request,
    );
    r.add(
        Op::get("/api/v1/admin/changes/{id}", "getAdminChange", MANAGE)
            .summary("Get a change request")
            .path_param::<ApprovalId>("id", aid)
            .ok::<c::AdminChangeView>(200, "The request.")
            .etag(),
        c::get,
    );
    let decision_errors = [
        ErrorCode::HumanRequired,
        ErrorCode::SelfApprovalForbidden,
        ErrorCode::ApprovalNotPending,
        ErrorCode::ApprovalExpired,
        ErrorCode::Conflict,
    ];
    r.add(
        Op::post(
            "/api/v1/admin/changes/{id}/approve",
            "approveAdminChange",
            MANAGE,
        )
        .summary("Approve a change (a second person)")
        .describe("Never the requester; people only.")
        .path_param::<ApprovalId>("id", aid)
        .body::<c::ChangeDecision>()
        .ok::<c::AdminChangeView>(200, "The request.")
        .etag()
        .errors(&decision_errors),
        c::approve,
    );
    r.add(
        Op::post(
            "/api/v1/admin/changes/{id}/reject",
            "rejectAdminChange",
            MANAGE,
        )
        .summary("Reject a change (a second person)")
        .describe("Never the requester, who cancels instead; people only.")
        .path_param::<ApprovalId>("id", aid)
        .body::<c::ChangeDecision>()
        .ok::<c::AdminChangeView>(200, "The request.")
        .etag()
        .errors(&decision_errors),
        c::reject,
    );
    r.add(
        Op::post(
            "/api/v1/admin/changes/{id}/cancel",
            "cancelAdminChange",
            MANAGE,
        )
        .summary("Withdraw a change request (the requester)")
        .path_param::<ApprovalId>("id", aid)
        .ok::<c::AdminChangeView>(200, "The request.")
        .etag()
        .errors(&[
            ErrorCode::NotOwner,
            ErrorCode::ApprovalNotPending,
            ErrorCode::Conflict,
        ]),
        c::cancel,
    );
    r.add(
        Op::post(
            "/api/v1/admin/changes/{id}/execute",
            "executeAdminChange",
            MANAGE,
        )
        .summary("Execute an approved change, once")
        .describe(
            "People only. `approval_stale` when the object changed since the request (the \
                 request then fails; request again).",
        )
        .path_param::<ApprovalId>("id", aid)
        .ok::<c::AdminChangeView>(200, "The executed request.")
        .etag()
        .errors(&[
            ErrorCode::HumanRequired,
            ErrorCode::ApprovalNotApproved,
            ErrorCode::ApprovalExpired,
            ErrorCode::ApprovalAlreadyExecuted,
            ErrorCode::ApprovalStale,
            ErrorCode::Conflict,
        ])
        .error(crate::error::ErrorCode::NotConfigured),
        c::execute,
    );
}

fn backup_routes(r: &mut Registrar) {
    use backups as b;
    r.repository::<b::BackupRecord>("backup_record", 10_000);
    r.port(|| Arc::new(b::MemoryBackupRunner::default()) as Arc<dyn b::BackupRunner>);
    r.resource_repository::<b::Licence>(10_000);
    r.add(
        Op::get("/api/v1/admin/backups", "listBackups", MANAGE)
            .summary("List backups")
            .list::<b::BackupView, NoParams>(ListSpec {
                fields: b::backup_fields,
                default_sort: "-requested_at",
            }),
        b::list,
    );
    r.add(
        Op::post("/api/v1/admin/backups", "startBackup", MANAGE)
            .summary("Start a backup (one at a time)")
            .body::<b::NewBackup>()
            .ok::<b::BackupView>(202, "Started.")
            .etag()
            .error(ErrorCode::Conflict)
            .error(crate::error::ErrorCode::NotConfigured),
        b::start,
    );
    r.add(
        Op::get("/api/v1/admin/backups/{id}", "getBackup", MANAGE)
            .summary("Get a backup and its progress")
            .path_param::<BackupId>("id", "Backup identifier.")
            .ok::<b::BackupView>(200, "The backup.")
            .etag(),
        b::get,
    );
    crate::modules::shared::crud::<b::Licence, b::Licence>(
        r,
        "/api/v1/admin/licences",
        "/api/v1/admin/licences/{id}",
        [
            "listLicences",
            "addLicence",
            "getLicence",
            "replaceLicence",
            "deleteLicence",
        ],
        [
            "Licence register of product images",
            "Register a licence (never a key)",
            "Get a licence",
            "Replace a licence",
            "Delete a licence",
        ],
        Permission::AdminManage,
        Permission::AdminManage,
        "vendor",
    );
}

fn text_ok(field: &str, s: &str, min: usize, max: usize) -> Result<(), ApiError> {
    let n = s.chars().count();
    if n < min || n > max || s.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters, no control characters"),
        ));
    }
    Ok(())
}

fn expiry(
    ctx: &Ctx,
    field: &str,
    at: Option<Timestamp>,
    max: std::time::Duration,
) -> Result<Timestamp, ApiError> {
    let now = ctx.now();
    let limit = now.checked_add(max).ok_or_else(ApiError::internal)?;
    let at = at.unwrap_or(limit);
    if at <= now || at > limit {
        return Err(ApiError::new(ErrorCode::PolicyViolation).field(
            crate::error::FieldProblem::new(
                crate::error::Location::Body,
                field,
                format!(
                    "must be in the future and at most {} days ahead",
                    max.as_secs() / 86_400
                ),
            ),
        ));
    }
    Ok(at)
}

fn require_human(ctx: &Ctx, what: &str) -> Result<(), ApiError> {
    if ctx.principal().is_human() {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::HumanRequired).detail(format!("only a person can {what}")))
    }
}

// ---------------------------------------------------------------------------------------------
// API keys

/// An API key as served (never its secret or its hash).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ApiKeyView {
    /// Identifier.
    pub id: ApiKeyId,
    /// Name.
    pub name: String,
    /// Purpose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Roles.
    pub roles: BTreeSet<Role>,
    /// Creator and owner.
    pub owner: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Source address of the last use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_from: Option<String>,
    /// Revocation time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Who revoked it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    /// `active`, `expired` or `revoked`, now.
    pub state: CredentialState,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

crate::macros::api_enum! {
    /// State of a key or a grant now.
    pub enum CredentialState {
        /// Usable.
        Active => "active",
        /// Past its expiry.
        Expired => "expired",
        /// Revoked.
        Revoked => "revoked",
    }
}

fn state_of(revoked: Option<Timestamp>, expires_at: Timestamp, now: Timestamp) -> CredentialState {
    if revoked.is_some() {
        CredentialState::Revoked
    } else if now >= expires_at {
        CredentialState::Expired
    } else {
        CredentialState::Active
    }
}

impl ApiKeyView {
    fn of(v: Versioned<ApiKeyRecord>, now: Timestamp) -> Self {
        let k = v.value;
        let id = k.id.to_string();
        Self {
            etag: etag("api_key", &id, v.revision),
            revision: v.revision,
            state: state_of(k.revoked_at, k.expires_at, now),
            id: k.id,
            name: k.name,
            description: k.description,
            roles: k.roles,
            owner: k.owner,
            created_at: k.created_at,
            expires_at: k.expires_at,
            last_used_at: k.last_used_at,
            last_used_from: k.last_used_from,
            revoked_at: k.revoked_at,
            revoked_by: k.revoked_by,
        }
    }
}

/// A new API key.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewApiKey {
    /// Name (1–100 characters).
    pub name: String,
    /// Purpose.
    #[serde(default)]
    pub description: Option<String>,
    /// Roles (at least one). Every permission they give must be held by the creator at least
    /// as strongly. Grant-only (○) and two-person (◐) permissions stay unusable by keys.
    pub roles: BTreeSet<Role>,
    /// Expiry (default and maximum from configuration).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

/// A created key with its token, shown once.
#[derive(Serialize, JsonSchema)]
pub struct CreatedApiKey {
    /// The key.
    #[serde(flatten)]
    pub key: ApiKeyView,
    /// Bearer token. Shown once; store it now.
    pub token: String,
}

fn api_key_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("name", "/name", "Name.")
            .sortable()
            .enumeration("role", "/roles", "Roles.", crate::enum_values!(Role))
            .keyword("owner", "/owner", "Creator and owner.")
            .sortable()
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .date("last_used_at", "/last_used_at", "Last use.")
            .sortable()
            .date("revoked_at", "/revoked_at", "Revocation time.")
            .free_text("/name")
            .free_text("/description")
            .build()
    });
    &SET
}

fn rank(m: Mode) -> u8 {
    match m {
        Mode::Direct => 3,
        Mode::TwoPerson => 2,
        Mode::NamedGrant => 1,
    }
}

/// The permissions `roles` would give that `creator` does not hold at least as strongly.
pub fn escalations(creator: &BTreeSet<Role>, roles: &BTreeSet<Role>) -> Vec<Permission> {
    Permission::ALL
        .iter()
        .copied()
        .filter(|p| {
            let wanted = roles.iter().filter_map(|r| mode_of(*r, *p)).map(rank).max();
            let held = best_mode(creator, *p).map(rank);
            match (wanted, held) {
                (None, _) => false,
                (Some(_), None) => true,
                (Some(w), Some(h)) => w > h,
            }
        })
        .collect()
}

fn api_key_routes(r: &mut Registrar) {
    let spec = ListSpec {
        fields: api_key_fields,
        default_sort: "-created_at",
    };
    r.add(
        Op::get("/api/v1/admin/api-keys", "listApiKeys", MANAGE)
            .summary("List API keys (never their secrets)")
            .list::<ApiKeyView, NoParams>(spec),
        list_keys,
    );
    r.add(
        Op::post("/api/v1/admin/api-keys", "createApiKey", MANAGE)
            .summary("Create an API key (the token is shown once)")
            .describe(
                "People only. The key's roles cannot give a permission the creator does not hold \
                 at least as strongly. Keys never hold named grants and never approve two-person \
                 changes. The expiry is mandatory (default and maximum from configuration).",
            )
            .body::<NewApiKey>()
            .body_example(json!({
                "name": "soar-enrichment",
                "description": "SOAR playbook: session lookup",
                "roles": ["viewer"],
                "expires_at": "2027-06-30T00:00:00Z"
            }))
            .ok::<CreatedApiKey>(201, "The key and its token.")
            .etag()
            .errors(&[ErrorCode::HumanRequired, ErrorCode::PolicyViolation]),
        create_key,
    );
    r.add(
        Op::get("/api/v1/admin/api-keys/{id}", "getApiKey", MANAGE)
            .summary("Get an API key")
            .path_param::<ApiKeyId>("id", "Key identifier.")
            .ok::<ApiKeyView>(200, "The key.")
            .etag(),
        get_key,
    );
    r.add(
        Op::delete("/api/v1/admin/api-keys/{id}", "revokeApiKey", MANAGE)
            .summary("Revoke an API key")
            .path_param::<ApiKeyId>("id", "Key identifier.")
            .if_match()
            .no_content("Revoked (or already revoked)."),
        revoke_key,
    );
}

fn keys(ctx: &Ctx) -> Result<Arc<dyn Repository<ApiKeyRecord>>, ApiError> {
    ctx.port::<dyn Repository<ApiKeyRecord>>()
}

async fn list_keys(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let now = ctx.now();
    let source = repo_source(keys(&ctx)?, move |_, v| ApiKeyView::of(v, now));
    ctx.list(req, source).await
}

async fn create_key(ctx: Ctx, ApiJson(body): ApiJson<NewApiKey>) -> Result<Response, ApiError> {
    require_human(&ctx, "create an API key")?;
    text_ok("name", &body.name, 1, MAX_NAME)?;
    if let Some(d) = &body.description {
        text_ok("description", d, 0, MAX_TEXT)?;
    }
    if body.roles.is_empty() {
        return Err(ApiError::invalid_field("roles", "at least one role"));
    }
    let over = escalations(&ctx.principal().roles, &body.roles);
    if !over.is_empty() {
        let names: Vec<&str> = over.iter().map(|p| p.as_str()).collect();
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "the roles would give permissions you do not hold: {}",
            names.join(", ")
        )));
    }
    let expires_at = expiry(
        &ctx,
        "expires_at",
        body.expires_at,
        ctx.config().api_key_max_lifetime,
    )?;
    let id = ApiKeyId::generate(ctx.env());
    let secret = new_secret(ctx.env());
    let rec = ApiKeyRecord {
        id,
        name: body.name,
        description: body.description,
        roles: body.roles,
        owner: ctx.principal().id.clone(),
        secret_sha256: hash_secret(&secret),
        created_at: ctx.now(),
        expires_at,
        last_used_at: None,
        last_used_from: None,
        revoked_at: None,
        revoked_by: None,
    };
    let view = ApiKeyView::of(
        Versioned {
            revision: 1,
            value: rec.clone(),
        },
        ctx.now(),
    );
    ctx.audit_write(
        AuditEvent::object("api_key", id)
            .after(&view)
            .detail(json!({
                "name": view.name,
                "roles": view.roles,
                "expires_at": view.expires_at,
            })),
    )
    .await?;
    let stored = keys(&ctx)?.insert(&id.to_string(), rec).await?;
    let mut key = view;
    key.revision = stored.revision;
    key.etag = etag("api_key", &id.to_string(), stored.revision);
    let tag = key.etag.clone();
    let out = CreatedApiKey {
        token: format_token(API_KEY_PREFIX, &id.to_string(), &secret),
        key,
    };
    Ok(tagged(StatusCode::CREATED, &tag, &out))
}

async fn get_key(ctx: Ctx, ApiPath(id): ApiPath<ApiKeyId>) -> Result<Response, ApiError> {
    let v = keys(&ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("API key"))?;
    let view = ApiKeyView::of(v, ctx.now());
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

async fn revoke_key(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ApiKeyId>,
) -> Result<Response, ApiError> {
    let repo = keys(&ctx)?;
    let key = id.to_string();
    let cur = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("API key"))?;
    if_match.check(&etag("api_key", &key, cur.revision))?;
    if cur.value.revoked_at.is_some() {
        ctx.audit(AuditEvent::object("api_key", id).detail(json!({"already_revoked": true})))
            .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    next.revoked_by = Some(ctx.principal().id.clone());
    ctx.audit_write(
        AuditEvent::object("api_key", id)
            .before(&ApiKeyView::of(cur.clone(), ctx.now()))
            .after(&ApiKeyView::of(
                Versioned {
                    revision: cur.revision.saturating_add(1),
                    value: next.clone(),
                },
                ctx.now(),
            )),
    )
    .await?;
    repo.update(&key, cur.revision, next).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------------
// Named grants

/// A grant as served.
#[derive(Serialize, JsonSchema)]
pub struct GrantView {
    /// The grant.
    #[serde(flatten)]
    pub grant: Grant,
    /// State now.
    pub state: CredentialState,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl GrantView {
    fn of(v: Versioned<Grant>, now: Timestamp) -> Self {
        let id = v.value.id.to_string();
        Self {
            state: state_of(v.value.revoked_at, v.value.expires_at, now),
            etag: etag("grant", &id, v.revision),
            revision: v.revision,
            grant: v.value,
        }
    }
}

/// A new named grant.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGrant {
    /// The person (`user:<subject>` as `whoAmI` reports it). Never the creator.
    pub principal: String,
    /// A permission the matrix gives with a named grant (`credentials.cleartext`).
    pub permission: Permission,
    /// Why (ticket, case, investigation; 3–1000 characters).
    pub reason: String,
    /// Expiry (default and maximum from configuration).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

fn grant_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/admin/grants", "listGrants", MANAGE)
            .summary("List named grants")
            .list::<GrantView, NoParams>(ListSpec {
                fields: grant_fields,
                default_sort: "-created_at",
            }),
        list_grants,
    );
    r.add(
        Op::post("/api/v1/admin/grants", "createGrant", MANAGE)
            .summary("Grant a person a named-grant permission (reason and expiry)")
            .describe(
                "Only permissions the matrix gives with a named grant (○). The grantee must also \
                 hold a role that lists the permission with ○; the grant does not add roles. \
                 Nobody grants themselves.",
            )
            .body::<NewGrant>()
            .body_example(json!({
                "principal": "user:CgVhbGljZRIFbG9jYWw",
                "permission": "credentials.cleartext",
                "reason": "INC-2291: confirm the sprayed passwords match the leaked list",
                "expires_at": "2027-01-15T18:00:00Z"
            }))
            .ok::<GrantView>(201, "The grant.")
            .etag()
            .errors(&[
                ErrorCode::HumanRequired,
                ErrorCode::PolicyViolation,
                ErrorCode::SelfApprovalForbidden,
            ]),
        create_grant,
    );
    r.add(
        Op::get("/api/v1/admin/grants/{id}", "getGrant", MANAGE)
            .summary("Get a named grant")
            .path_param::<GrantId>("id", "Grant identifier.")
            .ok::<GrantView>(200, "The grant.")
            .etag(),
        get_grant,
    );
    r.add(
        Op::delete("/api/v1/admin/grants/{id}", "revokeGrant", MANAGE)
            .summary("Revoke a named grant")
            .path_param::<GrantId>("id", "Grant identifier.")
            .if_match()
            .no_content("Revoked (or already revoked)."),
        revoke_grant,
    );
}

fn grants(ctx: &Ctx) -> Result<Arc<dyn Repository<Grant>>, ApiError> {
    ctx.port::<dyn Repository<Grant>>()
}

async fn list_grants(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let now = ctx.now();
    let source = repo_source(grants(&ctx)?, move |_, v| GrantView::of(v, now));
    ctx.list(req, source).await
}

fn principal_ok(p: &str) -> bool {
    p.strip_prefix("user:").is_some_and(|sub| {
        !sub.is_empty() && sub.len() <= 255 && sub.bytes().all(|b| b.is_ascii_graphic())
    })
}

async fn create_grant(ctx: Ctx, ApiJson(body): ApiJson<NewGrant>) -> Result<Response, ApiError> {
    require_human(&ctx, "create a named grant")?;
    if !principal_ok(&body.principal) {
        return Err(ApiError::invalid_field(
            "principal",
            "`user:<subject>`, 1–255 visible characters",
        ));
    }
    if body.principal == ctx.principal().id {
        return Err(
            ApiError::new(ErrorCode::SelfApprovalForbidden).detail("nobody grants themselves")
        );
    }
    if !needs_grant_somewhere(body.permission) {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "`{}` is not given through named grants",
            body.permission
        )));
    }
    text_ok("reason", &body.reason, 3, MAX_TEXT)?;
    let expires_at = expiry(
        &ctx,
        "expires_at",
        body.expires_at,
        ctx.config().grant_max_lifetime,
    )?;
    let id = GrantId::generate(ctx.env());
    let grant = Grant {
        id,
        principal: body.principal,
        permission: body.permission,
        reason: body.reason,
        created_at: ctx.now(),
        created_by: ctx.principal().id.clone(),
        expires_at,
        revoked_at: None,
        revoked_by: None,
    };
    ctx.audit_write(AuditEvent::object("grant", id).after(&grant).detail(json!({
        "principal": grant.principal,
        "permission": grant.permission,
        "expires_at": grant.expires_at,
    })))
    .await?;
    let stored = grants(&ctx)?.insert(&id.to_string(), grant).await?;
    let view = GrantView::of(stored, ctx.now());
    Ok(tagged(StatusCode::CREATED, &view.etag.clone(), &view))
}

async fn get_grant(ctx: Ctx, ApiPath(id): ApiPath<GrantId>) -> Result<Response, ApiError> {
    let v = grants(&ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("grant"))?;
    let view = GrantView::of(v, ctx.now());
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

async fn revoke_grant(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<GrantId>,
) -> Result<Response, ApiError> {
    let repo = grants(&ctx)?;
    let key = id.to_string();
    let cur = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("grant"))?;
    if_match.check(&etag("grant", &key, cur.revision))?;
    if cur.value.revoked_at.is_some() {
        ctx.audit(AuditEvent::object("grant", id).detail(json!({"already_revoked": true})))
            .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    next.revoked_by = Some(ctx.principal().id.clone());
    ctx.audit_write(
        AuditEvent::object("grant", id)
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    repo.update(&key, cur.revision, next).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------------
// Audit log

fn audit_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/admin/audit", "listAuditRecords", AUDIT)
            .summary("Search the audit log")
            .describe(
                "Every read of the audit log is itself recorded (before the answer), including \
                 exports. Records are hash-chained: `hash` covers `prev_hash` and the record.",
            )
            .list::<AuditRecord, NoParams>(ListSpec {
                fields: audit_fields,
                default_sort: "-seq",
            })
            .audit_read(),
        list_audit,
    );
    r.add(
        Op::get("/api/v1/admin/audit/{id}", "getAuditRecord", AUDIT)
            .summary("Get an audit record")
            .path_param::<AuditRecordId>("id", "Record identifier.")
            .ok::<AuditRecord>(200, "The record.")
            .audit_read(),
        get_audit,
    );
}

fn audit_unavailable(e: crate::audit::AuditError) -> ApiError {
    tracing::error!(error = %e, "audit log read failed");
    ApiError::unavailable()
}

async fn list_audit(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    // Exports are recorded by `Ctx::list` (`listAuditRecords.export`); pages are recorded here.
    if req.format == ExportFormat::Json {
        ctx.audit(AuditEvent::new().detail(json!({
            "filtered": req.query.filter.is_some(),
            "query": req.query.fingerprint,
        })))
        .await?;
    }
    let log = ctx.state.audit_log().clone();
    let source: Arc<dyn ListSource<AuditRecord>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<AuditRecord>, ApiError>> {
            let log = log.clone();
            Box::pin(async move { log.list(&q).await.map_err(audit_unavailable) })
        },
    );
    ctx.list(req, source).await
}

async fn get_audit(
    ctx: Ctx,
    ApiPath(id): ApiPath<AuditRecordId>,
) -> Result<Json<AuditRecord>, ApiError> {
    ctx.audit(AuditEvent::object("audit_record", id)).await?;
    let log: &Arc<dyn AuditLog> = ctx.state.audit_log();
    log.get(&id.to_string())
        .await
        .map_err(audit_unavailable)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("audit record"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_escalation_through_keys() {
        let admin: BTreeSet<Role> = [Role::Admin].into();
        let analyst: BTreeSet<Role> = [Role::Analyst].into();
        assert!(escalations(&admin, &[Role::Viewer, Role::Analyst].into()).is_empty());
        assert!(escalations(&admin, &[Role::Admin].into()).is_empty());
        assert_eq!(
            escalations(&analyst, &[Role::Auditor].into()),
            vec![Permission::AuditRead]
        );
        assert!(!escalations(&analyst, &[Role::Admin].into()).is_empty());
        assert!(escalations(&analyst, &[Role::Viewer].into()).is_empty());
    }

    #[test]
    fn grant_principals() {
        assert!(principal_ok("user:alice"));
        assert!(!principal_ok("apikey:key_x"));
        assert!(!principal_ok("user:"));
        assert!(!principal_ok("user:a b"));
    }
}
