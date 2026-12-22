//! Integrations (docs/05 §2.16): SIEM, SOAR, EDR, firewall, CTI, chat, e-mail, ticketing.
//!
//! Settings that are secrets (tokens, passwords, webhook URLs that embed a credential) are
//! **write-only**: they are sealed at once through the `SecretBox` port under a context bound to
//! the integration and the secret's name, and are never returned, logged or audited. Responses
//! show only that a secret is set, when and by whom. The endpoint never carries a credential
//! (no user information, no query string).
//!
//! An integration that forwards the audit log cannot lose that role through one person:
//! turning forwarding off, disabling or deleting it, or pointing it elsewhere answers
//! `approval_required`; the change goes through `requestAdminChange` (kind `audit_forwarding`).

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::event::SealedSecret;
use rsh_core::ports::SecretBox;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::backend::audit_forward::{
    AcceptedBreak, AuditCursor, MAX_ACCEPTED_BREAKS,
};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::IntegrationId;
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;
use crate::modules::sharing::check_text;
use crate::store::{Repository, Versioned};

/// Sends the audit log to the integrations that ask for it (`forward_audit`). Without one, an
/// integration that claims to receive the audit log would receive nothing.
pub trait AuditForwarder: Send + Sync + 'static {}

/// The development and test [`AuditForwarder`]: it forwards nothing.
#[derive(Default)]
pub struct MemoryAuditForwarder;

impl AuditForwarder for MemoryAuditForwarder {}

/// Kind name (audit objects, entity tags).
pub const KIND: &str = "integration";
/// Most secrets per integration.
pub const MAX_SECRETS: usize = 16;
/// Longest secret, bytes.
pub const MAX_SECRET_BYTES: usize = 8192;
/// Most plain settings per integration.
pub const MAX_SETTINGS: usize = 32;
/// Longest plain setting value, characters.
pub const MAX_SETTING_CHARS: usize = 512;

/// Words that mark a setting name as a secret: such settings belong in `secrets`.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "key",
    "credential",
    "auth",
    "bearer",
    "cookie",
    "signature",
    "private",
    "session",
    "pin",
    "otp",
];

api_enum! {
    /// What an integration connects to.
    pub enum IntegrationKind {
        /// Security information and event management.
        Siem => "siem",
        /// Orchestration and response.
        Soar => "soar",
        /// Endpoint detection and response.
        Edr => "edr",
        /// Firewall or blocking point.
        Firewall => "firewall",
        /// Threat-intelligence platform.
        Cti => "cti",
        /// Chat notifications.
        Chat => "chat",
        /// E-mail notifications.
        Email => "email",
        /// Ticketing.
        Ticketing => "ticketing",
        /// Generic webhook.
        Webhook => "webhook",
    }
}

/// An integration as written (create and replace).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrationSpec {
    /// Name (1–100 characters).
    pub name: String,
    /// Kind.
    pub kind: IntegrationKind,
    /// Endpoint: `https://host[:port][/path]`, or `tls://host:port` (syslog over TLS, `siem`
    /// only). No user information, query or fragment: a URL that embeds a credential is a
    /// secret (`secrets.url`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// In use.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Receives the audit log. Turning it off later takes two people.
    #[serde(default)]
    pub forward_audit: bool,
    /// Plain settings (at most 32; names `[a-z][a-z0-9_]{0,63}`, none that names a secret;
    /// values at most 512 characters).
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    /// Secrets, write-only: a value sets the secret, `null` removes it, an omitted name keeps
    /// it. At most 16; values 1–8192 bytes.
    #[serde(default)]
    #[schemars(with = "BTreeMap<String, Option<String>>")]
    pub secrets: BTreeMap<String, Option<String>>,
}

fn yes() -> bool {
    true
}

/// A sealed secret as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredSecret {
    /// Ciphertext.
    pub sealed: SealedSecret,
    /// Last set.
    pub updated_at: Timestamp,
    /// By.
    pub updated_by: String,
}

/// An integration as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IntegrationRecord {
    /// Identifier.
    pub id: IntegrationId,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: IntegrationKind,
    /// Endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// In use.
    pub enabled: bool,
    /// Receives the audit log.
    pub forward_audit: bool,
    /// Plain settings.
    pub settings: BTreeMap<String, String>,
    /// Sealed secrets.
    pub secrets: BTreeMap<String, StoredSecret>,
    /// Creation.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Last change.
    pub updated_at: Timestamp,
    /// By.
    pub updated_by: String,
}

impl IntegrationRecord {
    /// Whether the integration forwards the audit log now.
    pub fn forwarding(&self) -> bool {
        self.enabled && self.forward_audit
    }
}

/// Whether a secret is set (never its value).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SecretState {
    /// Always true for a listed name.
    pub set: bool,
    /// Last set.
    pub updated_at: Timestamp,
    /// By.
    pub updated_by: String,
}

/// Where the audit log stands with one destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardingStatus {
    /// Last record the destination took (0: none yet).
    pub last_seq: u64,
    /// When it took records last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<Timestamp>,
    /// Failures since the last success.
    pub failures: u32,
    /// What went wrong last: it names the record forwarding is stuck at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Nothing more is sent until the destination is reset: the log no longer continues what
    /// was sent.
    pub stopped: bool,
    /// The record it stopped at because the log itself does not continue there: what a reset
    /// may accept (`accept_break_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_at: Option<u64>,
    /// Records whose break was accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_breaks: Vec<u64>,
}

impl From<&AuditCursor> for ForwardingStatus {
    fn from(c: &AuditCursor) -> Self {
        Self {
            last_seq: c.seq,
            sent_at: c.sent_at,
            failures: c.failures,
            problem: c.problem.clone(),
            stopped: c.stopped.is_some(),
            broken_at: c.broken.as_ref().map(|b| b.seq),
            accepted_breaks: c.accepted.iter().map(|a| a.at.seq).collect(),
        }
    }
}

/// The body of `resetAuditForwarding`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditForwardingReset {
    /// Why (1–500 characters).
    pub reason: String,
    /// Accept that the log does not continue at this record (`broken_at` of the status): it and
    /// what follows are sent, marked as a break. Without it a broken log stops there again.
    #[serde(default)]
    pub accept_break_at: Option<u64>,
}

/// `view` with where its audit forwarding stands, for a destination that forwards.
async fn with_forwarding(
    cursors: Option<&Arc<dyn Repository<AuditCursor>>>,
    mut view: IntegrationView,
) -> Result<IntegrationView, ApiError> {
    if view.forward_audit
        && let Some(cursors) = cursors
    {
        view.audit_forwarding = cursors
            .get(&view.id.to_string())
            .await?
            .map(|c| ForwardingStatus::from(&c.value));
    }
    Ok(view)
}

/// An integration as served: no secret, only whether each is set.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct IntegrationView {
    /// Identifier.
    pub id: IntegrationId,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: IntegrationKind,
    /// Endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// In use.
    pub enabled: bool,
    /// Receives the audit log.
    pub forward_audit: bool,
    /// Plain settings.
    pub settings: BTreeMap<String, String>,
    /// Secrets that are set.
    pub secrets: BTreeMap<String, SecretState>,
    /// Where its audit forwarding stands (absent until something was tried, and on an
    /// integration that does not forward).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_forwarding: Option<ForwardingStatus>,
    /// Creation.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Last change.
    pub updated_at: Timestamp,
    /// By.
    pub updated_by: String,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl IntegrationView {
    /// The served form of a stored integration.
    pub fn of(v: &Versioned<IntegrationRecord>) -> Self {
        let r = &v.value;
        Self {
            id: r.id,
            name: r.name.clone(),
            kind: r.kind,
            endpoint: r.endpoint.clone(),
            enabled: r.enabled,
            forward_audit: r.forward_audit,
            settings: r.settings.clone(),
            audit_forwarding: None,
            secrets: r
                .secrets
                .iter()
                .map(|(k, s)| {
                    (
                        k.clone(),
                        SecretState {
                            set: true,
                            updated_at: s.updated_at,
                            updated_by: s.updated_by.clone(),
                        },
                    )
                })
                .collect(),
            created_at: r.created_at,
            created_by: r.created_by.clone(),
            updated_at: r.updated_at,
            updated_by: r.updated_by.clone(),
            revision: v.revision,
            etag: etag(KIND, &r.id.to_string(), v.revision),
        }
    }
}

/// Filterable fields (stored and served shapes agree on these pointers).
pub fn integration_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("name", "/name", "Name.")
            .sortable()
            .enumeration(
                "kind",
                "/kind",
                "Kind.",
                crate::enum_values!(IntegrationKind),
            )
            .sortable()
            .boolean("enabled", "/enabled", "In use.")
            .boolean("forward_audit", "/forward_audit", "Receives the audit log.")
            .date("updated_at", "/updated_at", "Last change.")
            .sortable()
            .time()
            .free_text("/name")
            .build()
    });
    &SET
}

/// The integration repository.
pub fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<IntegrationRecord>>, ApiError> {
    ctx.port::<dyn Repository<IntegrationRecord>>()
}

fn name_ok(n: &str) -> bool {
    let mut b = n.bytes();
    n.len() <= 64
        && b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn names_secret(n: &str) -> bool {
    n.split('_').any(|seg| SECRET_WORDS.contains(&seg))
        || ["apikey", "passwd", "password", "secret", "token"]
            .iter()
            .any(|w| n.contains(w))
}

/// Checks an endpoint: `https://` (any kind) or `tls://` (`siem`), host and optional port and
/// path, printable ASCII, no user information, query or fragment.
pub fn endpoint_ok(kind: IntegrationKind, e: &str) -> Result<(), &'static str> {
    if e.is_empty() || e.len() > 2048 || !e.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("1 to 2048 printable ASCII characters");
    }
    let (rest, tls) = if let Some(r) = e.strip_prefix("https://") {
        (r, false)
    } else if let Some(r) = e.strip_prefix("tls://") {
        (r, true)
    } else {
        return Err("`https://` (or `tls://` for syslog to a SIEM)");
    };
    if tls && kind != IntegrationKind::Siem {
        return Err("`tls://` is for syslog to a SIEM only");
    }
    if e.contains(['?', '#', '@', '\\']) {
        return Err("no user information, query string or fragment: put credentials in `secrets`");
    }
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if tls && !path.is_empty() {
        return Err("`tls://host:port` takes no path");
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, after) = h.split_once(']').ok_or("an IPv6 host closes with `]`")?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("an IPv6 host in brackets");
        }
        (h, after.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && (host.contains(':')
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
    if !host_ok {
        return Err("a host name or address");
    }
    match port {
        Some(p) if p.parse::<u16>().ok().is_some_and(|n| n > 0) => {}
        Some(_) => return Err("a port between 1 and 65535"),
        None if tls => return Err("`tls://host:port` needs a port"),
        None => {}
    }
    Ok(())
}

fn validate(spec: &IntegrationSpec) -> Result<(), ApiError> {
    let n = spec.name.chars().count();
    if n == 0 || n > 100 || spec.name.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "1 to 100 characters, no control characters",
        ));
    }
    if let Some(e) = &spec.endpoint {
        endpoint_ok(spec.kind, e).map_err(|m| ApiError::invalid_field("endpoint", m))?;
    }
    if spec.enabled && spec.forward_audit && spec.endpoint.is_none() {
        return Err(ApiError::invalid_field(
            "endpoint",
            "forwarding the audit log needs a destination",
        ));
    }
    if spec.settings.len() > MAX_SETTINGS {
        return Err(ApiError::invalid_field("settings", "at most 32 settings"));
    }
    for (k, v) in &spec.settings {
        if !name_ok(k) {
            return Err(ApiError::invalid_field(
                "settings",
                "names match `[a-z][a-z0-9_]{0,63}`",
            ));
        }
        if names_secret(k) {
            return Err(ApiError::invalid_field(
                format!("settings.{k}"),
                "this names a secret: put it in `secrets` (write-only)",
            ));
        }
        if v.chars().count() > MAX_SETTING_CHARS || v.chars().any(char::is_control) {
            return Err(ApiError::invalid_field(
                format!("settings.{k}"),
                "at most 512 characters, no control characters",
            ));
        }
    }
    if spec.secrets.len() > MAX_SECRETS {
        return Err(ApiError::invalid_field("secrets", "at most 16 secrets"));
    }
    for (k, v) in &spec.secrets {
        if !name_ok(k) {
            return Err(ApiError::invalid_field(
                "secrets",
                "names match `[a-z][a-z0-9_]{0,63}`",
            ));
        }
        // The message never repeats the value.
        if v.as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > MAX_SECRET_BYTES)
        {
            return Err(ApiError::invalid_field(
                format!("secrets.{k}"),
                "1 to 8192 bytes, or null to remove",
            ));
        }
    }
    Ok(())
}

/// The sealing context of secret `name` of integration `id`.
pub fn secret_context(id: IntegrationId, name: &str) -> String {
    format!("rshoney.admin.integration.{id}.{name}")
}

/// Applies the `secrets` of a write to `current`: seals new values, drops removed ones.
async fn merge_secrets(
    ctx: &Ctx,
    id: IntegrationId,
    mut current: BTreeMap<String, StoredSecret>,
    changes: &BTreeMap<String, Option<String>>,
) -> Result<(BTreeMap<String, StoredSecret>, Vec<String>, Vec<String>), ApiError> {
    let sbox = ctx.port::<dyn SecretBox>()?;
    let (mut set, mut removed) = (Vec::new(), Vec::new());
    for (name, value) in changes {
        match value {
            Some(plain) => {
                let sealed = sbox
                    .seal(&secret_context(id, name), plain.as_bytes())
                    .await
                    .map_err(|_| {
                        tracing::error!(integration = %id, secret = %name, "sealing failed");
                        ApiError::unavailable()
                    })?;
                current.insert(
                    name.clone(),
                    StoredSecret {
                        sealed,
                        updated_at: ctx.now(),
                        updated_by: ctx.principal().id.clone(),
                    },
                );
                set.push(name.clone());
            }
            None => {
                if current.remove(name).is_some() {
                    removed.push(name.clone());
                }
            }
        }
    }
    if current.len() > MAX_SECRETS {
        return Err(ApiError::invalid_field("secrets", "at most 16 secrets"));
    }
    Ok((current, set, removed))
}

fn approval_needed(what: &str) -> ApiError {
    ApiError::new(ErrorCode::ApprovalRequired).detail(format!(
        "{what} of an integration that forwards the audit log takes two people: \
         request it with `requestAdminChange` (kind `audit_forwarding`)"
    ))
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = repo(&ctx)?;
    let cursors = ctx.state.port::<dyn Repository<AuditCursor>>();
    let source: Arc<dyn ListSource<IntegrationView>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<IntegrationView>, ApiError>> {
            let repo = repo.clone();
            let cursors = cursors.clone();
            Box::pin(async move {
                let mut page = repo
                    .list(&q)
                    .await?
                    .map(|(_, v)| IntegrationView::of(&v));
                for item in &mut page.items {
                    *item = with_forwarding(cursors.as_ref(), item.clone()).await?;
                }
                Ok(page)
            })
        },
    );
    ctx.list(req, source).await
}

pub(super) async fn create(
    ctx: Ctx,
    ApiJson(spec): ApiJson<IntegrationSpec>,
) -> Result<Response, ApiError> {
    validate(&spec)?;
    if spec.enabled && spec.forward_audit {
        ctx.port::<dyn AuditForwarder>()?;
    }
    let id = IntegrationId::generate(ctx.env());
    let (secrets, set, _) = merge_secrets(&ctx, id, BTreeMap::new(), &spec.secrets).await?;
    let now = ctx.now();
    let me = ctx.principal().id.clone();
    let rec = IntegrationRecord {
        id,
        name: spec.name,
        kind: spec.kind,
        endpoint: spec.endpoint,
        enabled: spec.enabled,
        forward_audit: spec.forward_audit,
        settings: spec.settings,
        secrets,
        created_at: now,
        created_by: me.clone(),
        updated_at: now,
        updated_by: me,
    };
    let preview = IntegrationView::of(&Versioned {
        revision: 1,
        value: rec.clone(),
    });
    ctx.audit_write(AuditEvent::object(KIND, id).after(&preview).detail(json!({
        "name": preview.name,
        "kind": preview.kind.as_str(),
        "forward_audit": preview.forward_audit,
        "secrets_set": set,
    })))
    .await?;
    let v = repo(&ctx)?.insert(&id.to_string(), rec).await?;
    let out = IntegrationView::of(&v);
    Ok(tagged(StatusCode::CREATED, &out.etag.clone(), &out))
}

async fn load(ctx: &Ctx, id: IntegrationId) -> Result<Versioned<IntegrationRecord>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found(KIND))
}

pub(super) async fn get(
    ctx: Ctx,
    ApiPath(id): ApiPath<IntegrationId>,
) -> Result<Response, ApiError> {
    let out = IntegrationView::of(&load(&ctx, id).await?);
    let cursors = ctx.state.port::<dyn Repository<AuditCursor>>();
    let out = with_forwarding(cursors.as_ref(), out).await?;
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

pub(super) async fn reset_forwarding(
    ctx: Ctx,
    ApiPath(id): ApiPath<IntegrationId>,
    ApiJson(body): ApiJson<AuditForwardingReset>,
) -> Result<Response, ApiError> {
    check_text("reason", &body.reason, 1, 500)?;
    ctx.port::<dyn AuditForwarder>()?;
    let cur = load(&ctx, id).await?;
    if !cur.value.forwarding() {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this integration does not forward the audit log"));
    }
    let cursors = ctx.port::<dyn Repository<AuditCursor>>()?;
    let key = id.to_string();
    let before = cursors.get(&key).await?;
    let mut next = AuditCursor::beginning();
    if let Some(v) = &before {
        next.accepted.clone_from(&v.value.accepted);
    }
    if let Some(seq) = body.accept_break_at {
        let broken = before
            .as_ref()
            .and_then(|v| v.value.broken.clone())
            .filter(|b| b.seq == seq)
            .ok_or_else(|| {
                ApiError::new(ErrorCode::Conflict).detail(
                    "forwarding has not stopped at a break at that record: see `broken_at`",
                )
            })?;
        next.accepted.retain(|a| a.at.seq != seq);
        if next.accepted.len() >= MAX_ACCEPTED_BREAKS {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail("too many breaks of this log were accepted already"));
        }
        next.accepted.push(AcceptedBreak {
            at: broken,
            by: ctx.principal().id.clone(),
            reason: body.reason.trim().to_owned(),
            accepted_at: ctx.now(),
        });
    }
    ctx.audit_write(
        AuditEvent::object(KIND, id)
            .action("integrations.audit_forwarding.reset")
            .detail(json!({
                "reason": body.reason.trim(),
                "accept_break_at": body.accept_break_at,
                "was": before.as_ref().map(|b| ForwardingStatus::from(&b.value)),
            })),
    )
    .await?;
    match before {
        Some(v) => {
            cursors.update(&key, v.revision, next).await?;
        }
        None => {
            cursors.insert(&key, next).await?;
        }
    }
    let out = with_forwarding(Some(&cursors), IntegrationView::of(&cur)).await?;
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

pub(super) async fn replace(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<IntegrationId>,
    ApiJson(spec): ApiJson<IntegrationSpec>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    if_match.check(&etag(KIND, &id.to_string(), cur.revision))?;
    validate(&spec)?;
    let old = &cur.value;
    if old.forwarding() {
        if !(spec.enabled && spec.forward_audit) {
            return Err(approval_needed("Turning off audit forwarding"));
        }
        if spec.endpoint != old.endpoint {
            return Err(approval_needed("Pointing elsewhere the audit forwarding"));
        }
    }
    if spec.enabled && spec.forward_audit {
        ctx.port::<dyn AuditForwarder>()?;
    }
    let (secrets, set, removed) =
        merge_secrets(&ctx, id, old.secrets.clone(), &spec.secrets).await?;
    let mut next = old.clone();
    next.name = spec.name;
    next.kind = spec.kind;
    next.endpoint = spec.endpoint;
    next.enabled = spec.enabled;
    next.forward_audit = spec.forward_audit;
    next.settings = spec.settings;
    next.secrets = secrets;
    next.updated_at = ctx.now();
    next.updated_by = ctx.principal().id.clone();
    let after = IntegrationView::of(&Versioned {
        revision: cur.revision.saturating_add(1),
        value: next.clone(),
    });
    ctx.audit_write(
        AuditEvent::object(KIND, id)
            .before(&IntegrationView::of(&cur))
            .after(&after)
            .detail(json!({ "secrets_set": set, "secrets_removed": removed })),
    )
    .await?;
    let v = repo(&ctx)?
        .update(&id.to_string(), cur.revision, next)
        .await?;
    let out = IntegrationView::of(&v);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

pub(super) async fn delete(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<IntegrationId>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    if_match.check(&etag(KIND, &id.to_string(), cur.revision))?;
    if cur.value.forwarding() {
        return Err(approval_needed("Deleting"));
    }
    ctx.audit_write(AuditEvent::object(KIND, id).before(&IntegrationView::of(&cur)))
        .await?;
    repo(&ctx)?.delete(&id.to_string(), cur.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

api_enum! {
    /// A change to an audit-forwarding integration that takes two people.
    pub enum ForwardingOperation {
        /// Stop forwarding the audit log (`forward_audit` becomes false).
        DisableForwarding => "disable_forwarding",
        /// Disable the integration.
        DisableIntegration => "disable_integration",
        /// Delete the integration.
        Delete => "delete",
    }
}

/// Applies an approved forwarding change (the caller audits). Fails with `approval_stale` when
/// the integration changed since the request.
pub async fn apply_forwarding(
    ctx: &Ctx,
    id: IntegrationId,
    op: ForwardingOperation,
    base_revision: u64,
) -> Result<(), ApiError> {
    let cur = load(ctx, id).await?;
    if cur.revision != base_revision {
        return Err(ApiError::new(ErrorCode::ApprovalStale)
            .detail("the integration changed since the request"));
    }
    let repo = repo(ctx)?;
    let key = id.to_string();
    let mut next = cur.value.clone();
    next.updated_at = ctx.now();
    next.updated_by = ctx.principal().id.clone();
    match op {
        ForwardingOperation::DisableForwarding => next.forward_audit = false,
        ForwardingOperation::DisableIntegration => next.enabled = false,
        ForwardingOperation::Delete => {
            repo.delete(&key, cur.revision).await?;
            return Ok(());
        }
    }
    repo.update(&key, cur.revision, next).await?;
    Ok(())
}

/// The current revision of integration `id` and whether it forwards the audit log.
pub async fn forwarding_state(ctx: &Ctx, id: IntegrationId) -> Result<(u64, bool), ApiError> {
    let v = load(ctx, id).await?;
    Ok((v.revision, v.value.forwarding()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        use IntegrationKind as K;
        assert!(endpoint_ok(K::Siem, "https://siem.example.org:8088/services/collector").is_ok());
        assert!(endpoint_ok(K::Siem, "tls://10.0.0.5:6514").is_ok());
        assert!(endpoint_ok(K::Chat, "https://[2001:db8::1]:443/hook").is_ok());
        for bad in [
            "http://siem.example.org",
            "https://user:pass@siem.example.org",
            "https://siem.example.org/hook?token=abc",
            "https://siem.example.org/#x",
            "https://siem.example.org:0/",
            "https://siem.example.org:99999/",
            "https:///path",
            "tls://siem.example.org",
            "javascript:alert(1)",
            "https://exa mple.org",
        ] {
            assert!(endpoint_ok(K::Siem, bad).is_err(), "{bad}");
        }
        assert!(endpoint_ok(K::Chat, "tls://host:6514").is_err());
    }

    #[test]
    fn secret_names() {
        for n in [
            "api_key",
            "password",
            "token",
            "client_secret",
            "auth_header",
            "apikey",
        ] {
            assert!(names_secret(n), "{n}");
        }
        for n in ["index", "sourcetype", "channel", "region"] {
            assert!(!names_secret(n), "{n}");
        }
    }
}
