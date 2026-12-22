//! Credential intelligence (docs/05 §2.6). Attempted secrets are sealed at field level (decision
//! D7); analysts see a keyed hash that matches equal secrets blind. The clear text needs
//! `credentials.cleartext`, which the matrix gives only through a named grant; every reveal is
//! audited with the grant before the secret is decrypted.
//!
//! Also served here: spraying and stuffing patterns ([`patterns`]), directory matches on names
//! only ([`directory`]), honey credentials ([`honey`]) and the validity check of decision D7,
//! off by default and behind two people ([`validity`]).

pub mod directory;
pub mod honey;
pub mod patterns;
pub mod rows;
pub mod seals;
pub mod validity;

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::Response;
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::event::SecretField;
use rsh_core::event::credential::SECRET_CONTEXT;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::{DecoyId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::{ApiPath, Ctx, ListReq, Registrar};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::ids::{CredentialAttemptId, GrantId};
use crate::list::eval::select;
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, ListSpec, NoParams, PageOut};
use crate::store::StoreError;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "credentials",
    title: "Credential intelligence",
    description: "Attempted user names and secrets (keyed hashes by default; clear text only \
                  under a named grant, every reveal audited), spraying patterns, directory \
                  matches, honey credentials, validity checks (off by default, two people).",
    status: ModuleStatus::Complete,
};

/// One credential attempt, without its secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialAttempt {
    /// Identifier.
    pub id: CredentialAttemptId,
    /// Time of the attempt.
    pub at: Timestamp,
    /// Session.
    pub session_id: SessionId,
    /// Decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<DecoyId>,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Engine protocol (`ssh`, `smb`, `http`…).
    pub service: String,
    /// Mechanism (`password`, `ntlm`, `basic`…).
    pub mechanism: String,
    /// User name attempted.
    pub username: String,
    /// Domain attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Form of the secret (`plaintext`, `hash`, `challenge_response`, `public_key`…).
    pub secret_kind: String,
    /// Keyed hash of the secret: equal secrets give equal hashes, without the clear text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<String>,
    /// The persona's verdict (`accepted`, `rejected`).
    pub result: String,
    /// The user name is a planted honey account.
    #[serde(default)]
    pub honey_account: bool,
}

/// An attempt as stored: the description plus the sealed secret.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredAttempt {
    /// Description.
    pub attempt: CredentialAttempt,
    /// Secret (sealed in storage; `redacted` when the store dropped it).
    pub secret: SecretField,
}

/// A stored attempt with the record identifier its seal is bound to, when known (see
/// [`CredentialStore::get_bound`]).
pub type BoundAttempt = (StoredAttempt, Option<String>);

/// Read side of credential attempts (the events store in production).
pub trait CredentialStore: Send + Sync + 'static {
    /// Attempts matching `query`.
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialAttempt>, StoreError>>;
    /// One attempt with its sealed secret.
    fn get(
        &self,
        id: CredentialAttemptId,
    ) -> BoxFuture<'_, Result<Option<StoredAttempt>, StoreError>>;
    /// One attempt with its sealed secret and the record identifier the pipeline bound the
    /// seal to (`rshoney.credential.extra.credintel.record_id`), when the store knows it. By
    /// default, [`CredentialStore::get`] without a binding.
    fn get_bound(
        &self,
        id: CredentialAttemptId,
    ) -> BoxFuture<'_, Result<Option<BoundAttempt>, StoreError>> {
        Box::pin(async move { Ok(self.get(id).await?.map(|a| (a, None))) })
    }
}

/// In-memory [`CredentialStore`], bounded.
pub struct MemoryCredentialStore {
    rows: RwLock<Vec<(String, StoredAttempt, Value)>>,
    capacity: usize,
}

impl Default for MemoryCredentialStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl MemoryCredentialStore {
    /// A store holding at most `capacity` attempts.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: RwLock::new(Vec::new()),
            capacity,
        }
    }

    /// Adds an attempt. Refuses a clear secret (it must be sealed first) and drops the oldest
    /// attempt at capacity.
    pub fn insert(&self, a: StoredAttempt) -> Result<(), StoreError> {
        if matches!(a.secret, SecretField::Clear { .. }) {
            return Err(StoreError::Unavailable(
                "clear secrets must be sealed before storage".into(),
            ));
        }
        let json =
            serde_json::to_value(&a.attempt).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let key = a.attempt.id.to_string();
        let mut rows = self.rows.write();
        rows.retain(|r| r.0 != key);
        if rows.len() >= self.capacity && !rows.is_empty() {
            rows.remove(0);
        }
        rows.push((key, a, json));
        Ok(())
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialAttempt>, StoreError>> {
        Box::pin(async move {
            let rows = self.rows.read();
            let sel = select(rows.iter().map(|(id, _, j)| (id.as_str(), j)), query);
            let index: std::collections::HashMap<&str, &StoredAttempt> =
                rows.iter().map(|(id, a, _)| (id.as_str(), a)).collect();
            Ok(PageOut {
                items: sel
                    .ids
                    .iter()
                    .filter_map(|i| index.get(i.as_str()).map(|a| a.attempt.clone()))
                    .collect(),
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn get(
        &self,
        id: CredentialAttemptId,
    ) -> BoxFuture<'_, Result<Option<StoredAttempt>, StoreError>> {
        Box::pin(async move {
            let key = id.to_string();
            Ok(self
                .rows
                .read()
                .iter()
                .find(|r| r.0 == key)
                .map(|r| r.1.clone()))
        })
    }
}

/// Filterable fields of credential attempts.
pub fn attempt_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .date("at", "/at", "Time of the attempt.")
            .sortable()
            .time()
            .keyword("session", "/session_id", "Session.")
            .keyword("decoy", "/decoy_id", "Decoy.")
            .ip("source.ip", "/source_ip", "Source address.")
            .sortable()
            .keyword("service", "/service", "Engine protocol.")
            .sortable()
            .keyword("mechanism", "/mechanism", "Mechanism.")
            .keyword("username", "/username", "User name attempted.")
            .sortable()
            .keyword("domain", "/domain", "Domain attempted.")
            .keyword("secret_kind", "/secret_kind", "Form of the secret.")
            .keyword("secret_hash", "/secret_hash", "Keyed hash of the secret.")
            .keyword("result", "/result", "Verdict.")
            .boolean("honey_account", "/honey_account", "Planted honey account.")
            .free_text("/username")
            .build()
    });
    &SET
}

/// A revealed secret.
#[derive(Serialize, JsonSchema)]
pub struct Revealed {
    /// Attempt.
    pub id: CredentialAttemptId,
    /// The secret in rsh-credintel's form (`RevealedSecret::to_json`), whichever key sealed
    /// it: `{"type":"password","text":…|null,"hex":…}`,
    /// `{"type":"challenge_response","scheme":…,"challenge":<hex>,"response":<hex>,
    /// "crackable":…|null}`, `{"type":"hash","scheme":…,"text":…|null,"hex":…}`; an offered
    /// public key (not a secret) as `{"type":"public_key","algorithm":…,
    /// "fingerprint_sha256":…,"blob":<hex>}`.
    pub secret: Value,
    /// Named grant the reveal was made under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<GrantId>,
    /// Expiry of that grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_expires_at: Option<Timestamp>,
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let env = r.env();
    r.port(|| Arc::new(MemoryCredentialStore::default()) as Arc<dyn CredentialStore>);
    r.port(|| {
        let key: [u8; 32] = rsh_base::random_array(env.as_ref());
        Arc::new(MemorySecretBox::new(key, "memory", env.clone())) as Arc<dyn SecretBox>
    });
    let read = Access::Permission(Permission::Read);
    let clear = Access::Permission(Permission::CleartextPasswords);
    r.add(
        Op::get(
            "/api/v1/credentials/attempts",
            "listCredentialAttempts",
            read,
        )
        .summary("List credential attempts")
        .describe("Secrets appear only as keyed hashes; see `revealCredentialSecret`.")
        .list::<CredentialAttempt, NoParams>(ListSpec {
            fields: attempt_fields,
            default_sort: "-at",
        }),
        list,
    );
    r.add(
        Op::get(
            "/api/v1/credentials/attempts/{id}",
            "getCredentialAttempt",
            read,
        )
        .summary("Get a credential attempt")
        .path_param::<CredentialAttemptId>("id", "Attempt identifier.")
        .ok::<CredentialAttempt>(200, "The attempt (secret as a keyed hash)."),
        get,
    );
    r.add(
        Op::post(
            "/api/v1/credentials/attempts/{id}/reveal",
            "revealCredentialSecret",
            clear,
        )
        .summary("Reveal the clear secret of an attempt")
        .describe(
            "Needs an active named grant for `credentials.cleartext` (reason and expiry, \
                 see `createGrant`). The reveal is audited with the grant before the secret is \
                 decrypted; if the audit cannot be written, nothing is revealed.",
        )
        .path_param::<CredentialAttemptId>("id", "Attempt identifier.")
        .ok::<Revealed>(200, "The secret.")
        .error(ErrorCode::GrantRequired)
        .audit_read(),
        reveal,
    );
    r.port(|| Arc::new(patterns::MemoryPatternStore::default()) as Arc<dyn patterns::PatternStore>);
    let denv = r.env();
    r.port(|| {
        Arc::new(directory::MemoryDirectoryIndex::empty(denv.as_ref()))
            as Arc<dyn directory::DirectoryIndex>
    });
    r.port(|| {
        Arc::new(honey::MemoryHoneyCredentials::default()) as Arc<dyn honey::HoneyCredentialStore>
    });
    r.port(|| Arc::new(validity::ValiditySettings::default()));
    r.port(|| Arc::new(validity::RefusingValidityChecker) as Arc<dyn validity::ValidityChecker>);
    r.repository::<validity::ValidityCheck>("validity_check", 10_000);
    r.approval_executor(
        crate::authz::approvals::ApprovalKind::CredentialValidityCheck,
        Arc::new(validity::ValidityCheckExecutor),
    );
    r.add(
        Op::get(
            "/api/v1/credentials/patterns",
            "listCredentialPatterns",
            read,
        )
        .summary("Spraying and stuffing patterns")
        .describe(
            "Pattern findings of credential intelligence: spraying, brute force, stuffing, \
                 default credentials, reuse, shared word lists. Secrets appear as keyed hashes.",
        )
        .list::<patterns::CredentialPattern, NoParams>(ListSpec {
            fields: patterns::pattern_fields,
            default_sort: "-detected_at",
        }),
        list_patterns,
    );
    r.add(
        Op::get(
            "/api/v1/credentials/directory-matches",
            "listDirectoryMatches",
            read,
        )
        .summary("Attempted user names that exist in the corporate directory")
        .describe(
            "Names only: attempted user names are compared with the directory by keyed hash; \
                 no password is read, opened or compared. Hits on real, privileged or executive \
                 accounts are flagged. Built from at most `MAX_DIRECTORY_SCAN` recent attempts.",
        )
        .list::<directory::DirectoryMatchRow, NoParams>(ListSpec {
            fields: directory::directory_match_fields,
            default_sort: "-last_seen",
        }),
        list_directory_matches,
    );
    r.add(
        Op::get("/api/v1/credentials/honey", "listHoneyCredentials", read)
            .summary("Honey credentials: where planted, where used")
            .list::<honey::HoneyCredential, NoParams>(ListSpec {
                fields: honey::honey_fields,
                default_sort: "-planted_on",
            }),
        list_honey,
    );
    r.add(
        Op::post(
            "/api/v1/credentials/attempts/{id}/validity-check",
            "checkCredentialValidity",
            clear,
        )
        .summary("Request a check of whether an attempted pair is a valid corporate credential")
        .describe(
            "Off by default (decision D7): refused unless configuration enables it with a \
                 recorded approval. Needs a named grant for `credentials.cleartext`. Files a \
                 request that a different person holding the grant must approve \
                 (`approveValidityCheck`) before it expires; it then runs once through the \
                 validity checker, whose default refuses every check. Audited at each step.",
        )
        .path_param::<CredentialAttemptId>("id", "Attempt identifier.")
        .body::<validity::NewValidityCheck>()
        .body_example(json!({
            "reason": "INC-7: the identity team asks whether this sprayed password is live",
            "ttl_seconds": 3600
        }))
        .ok::<validity::ValidityCheckView>(202, "The request, waiting for a second person.")
        .etag()
        .errors(&[ErrorCode::PolicyViolation, ErrorCode::HumanRequired])
        .error(crate::error::ErrorCode::NotConfigured),
        validity::request,
    );
    r.add(
        Op::get(
            "/api/v1/credentials/validity-checks",
            "listValidityChecks",
            clear,
        )
        .summary("List validity-check requests")
        .describe("Named grant; every read is audited.")
        .list::<validity::ValidityCheckView, NoParams>(ListSpec {
            fields: validity::validity_fields,
            default_sort: "-requested_at",
        })
        .audit_read(),
        validity::list,
    );
    r.add(
        Op::get(
            "/api/v1/credentials/validity-checks/{id}",
            "getValidityCheck",
            clear,
        )
        .summary("Get a validity-check request")
        .describe("Named grant; every read is audited.")
        .path_param::<validity::ValidityCheckId>("id", "Request identifier.")
        .ok::<validity::ValidityCheckView>(200, "The request.")
        .etag()
        .audit_read(),
        validity::get,
    );
    r.add(
        Op::post(
            "/api/v1/credentials/validity-checks/{id}/approve",
            "approveValidityCheck",
            clear,
        )
        .summary("Approve a validity check as the second person, and run it once")
        .describe(
            "The requester cannot approve their own request; people only. The check runs \
                 through the validity checker; when it refuses (the default), the request is \
                 closed as `refused` and nothing is checked.",
        )
        .path_param::<validity::ValidityCheckId>("id", "Request identifier.")
        .if_match()
        .body::<validity::ValidityDecision>()
        .ok::<validity::ValidityCheckView>(200, "The executed request, with its outcome.")
        .etag()
        .errors(&[
            ErrorCode::SelfApprovalForbidden,
            ErrorCode::HumanRequired,
            ErrorCode::ApprovalNotPending,
            ErrorCode::ApprovalExpired,
            ErrorCode::PolicyViolation,
        ])
        .error(crate::error::ErrorCode::NotConfigured),
        validity::approve,
    );
    r.add(
        Op::post(
            "/api/v1/credentials/validity-checks/{id}/reject",
            "rejectValidityCheck",
            clear,
        )
        .summary("Reject a validity check as the second person")
        .path_param::<validity::ValidityCheckId>("id", "Request identifier.")
        .if_match()
        .body::<validity::ValidityDecision>()
        .ok::<validity::ValidityCheckView>(200, "The rejected request.")
        .etag()
        .errors(&[
            ErrorCode::SelfApprovalForbidden,
            ErrorCode::HumanRequired,
            ErrorCode::ApprovalNotPending,
            ErrorCode::ApprovalExpired,
        ]),
        validity::reject,
    );
}

/// Most credential attempts scanned to build directory matches.
pub const MAX_DIRECTORY_SCAN: usize = 100_000;
/// Most distinct attempted names classified at once.
pub const MAX_DIRECTORY_NAMES: usize = 50_000;

async fn list_patterns(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let store = ctx.port::<dyn patterns::PatternStore>()?;
    let source: Arc<dyn ListSource<patterns::CredentialPattern>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<patterns::CredentialPattern>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?) })
        },
    );
    ctx.list(req, source).await
}

async fn list_honey(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let store = ctx.port::<dyn honey::HoneyCredentialStore>()?;
    let source: Arc<dyn ListSource<honey::HoneyCredential>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<honey::HoneyCredential>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?) })
        },
    );
    ctx.list(req, source).await
}

#[derive(Default)]
struct NameAgg {
    username: String,
    domain: Option<String>,
    attempts: u64,
    accepted: u64,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
    sources: Vec<IpAddr>,
    decoys: Vec<String>,
    services: Vec<String>,
}

fn push_bounded<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if v.len() < 16 && !v.contains(&x) {
        v.push(x);
    }
}

/// Aggregates attempted names over the credential store (descriptions only: the store's
/// `search` carries no secret) and classifies them against the directory index.
pub async fn directory_matches(
    store: &dyn CredentialStore,
    index: &dyn directory::DirectoryIndex,
) -> Result<Vec<(String, directory::DirectoryMatchRow)>, ApiError> {
    let mut by_name: std::collections::BTreeMap<(String, Option<String>), NameAgg> =
        std::collections::BTreeMap::new();
    let mut q = ListQuery::all(attempt_fields(), 500);
    q.sort = crate::list::SortSpec::parse("-at", attempt_fields())?;
    let mut scanned = 0usize;
    loop {
        let page = store.search(&q).await?;
        for a in &page.items {
            let key = directory::normalise(&a.username, a.domain.as_deref());
            if !by_name.contains_key(&key) && by_name.len() >= MAX_DIRECTORY_NAMES {
                continue;
            }
            let agg = by_name.entry(key.clone()).or_default();
            agg.username = key.0.clone();
            agg.domain = key.1.clone();
            agg.attempts = agg.attempts.saturating_add(1);
            if a.result == "accepted" {
                agg.accepted = agg.accepted.saturating_add(1);
            }
            agg.first = Some(agg.first.map_or(a.at, |f| f.min(a.at)));
            agg.last = Some(agg.last.map_or(a.at, |l| l.max(a.at)));
            if let Some(ip) = a.source_ip {
                push_bounded(&mut agg.sources, ip);
            }
            if let Some(d) = a.decoy_id {
                push_bounded(&mut agg.decoys, d.to_string());
            }
            push_bounded(&mut agg.services, a.service.clone());
        }
        scanned = scanned.saturating_add(page.items.len());
        match page.next {
            Some(next) if scanned < MAX_DIRECTORY_SCAN && !page.items.is_empty() => {
                q.after = Some(next)
            }
            Some(_) => {
                tracing::warn!(
                    scanned,
                    "directory matches built from the most recent attempts only"
                );
                break;
            }
            None => break,
        }
    }
    let names: Vec<directory::AttemptedName> = by_name
        .keys()
        .map(|(u, d)| directory::AttemptedName {
            username: u.clone(),
            domain: d.clone(),
        })
        .collect();
    let mut matches = Vec::with_capacity(names.len());
    for chunk in names.chunks(1000) {
        matches.extend(index.classify(chunk).await?);
    }
    let mut rows = Vec::new();
    for ((_, agg), m) in by_name.into_iter().zip(matches) {
        if m.class == directory::MatchClass::NoMatch {
            continue;
        }
        let (Some(first), Some(last)) = (agg.first, agg.last) else {
            continue;
        };
        let key = format!("{}\0{}", agg.username, agg.domain.as_deref().unwrap_or(""));
        let id = rsh_core::Sha256Digest::of(key.as_bytes()).to_hex()[..32].to_owned();
        rows.push((
            id.clone(),
            directory::DirectoryMatchRow {
                id,
                username: agg.username,
                domain: agg.domain,
                class: m.class,
                strength: m.strength,
                account_ids: m.account_ids,
                flags: m.flags,
                attempts: agg.attempts,
                accepted: agg.accepted,
                first_seen: first,
                last_seen: last,
                source_ips: agg.sources,
                decoys: agg.decoys,
                services: agg.services,
                snapshot_version: m.snapshot_version,
            },
        ));
    }
    Ok(rows)
}

async fn list_directory_matches(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let store = ctx.port::<dyn CredentialStore>()?;
    let index = ctx.port::<dyn directory::DirectoryIndex>()?;
    let source: Arc<dyn ListSource<directory::DirectoryMatchRow>> =
        Arc::new(
            move |q: ListQuery| -> BoxFuture<
                'static,
                Result<PageOut<directory::DirectoryMatchRow>, ApiError>,
            > {
                let store = store.clone();
                let index = index.clone();
                Box::pin(async move {
                    let rows = directory_matches(store.as_ref(), index.as_ref()).await?;
                    Ok(rows::select_rows(rows, &q))
                })
            },
        );
    ctx.list(req, source).await
}

async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let store = ctx.port::<dyn CredentialStore>()?;
    let source: Arc<dyn ListSource<CredentialAttempt>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<CredentialAttempt>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?) })
        },
    );
    ctx.list(req, source).await
}

async fn get(
    ctx: Ctx,
    ApiPath(id): ApiPath<CredentialAttemptId>,
) -> Result<Json<CredentialAttempt>, ApiError> {
    ctx.port::<dyn CredentialStore>()?
        .get(id)
        .await?
        .map(|a| Json(a.attempt))
        .ok_or_else(|| ApiError::not_found("credential attempt"))
}

async fn reveal(
    ctx: Ctx,
    ApiPath(id): ApiPath<CredentialAttemptId>,
) -> Result<Json<Revealed>, ApiError> {
    let grant = ctx.req.decision.grant().cloned();
    let (stored, binding) = ctx
        .port::<dyn CredentialStore>()?
        .get_bound(id)
        .await?
        .ok_or_else(|| ApiError::not_found("credential attempt"))?;
    let SecretField::Sealed(sealed) = &stored.secret else {
        return Err(
            ApiError::not_found("stored secret").detail("no secret is stored for this attempt")
        );
    };
    // The pipeline's record-bound seals open with rsh-credintel's opener when one is wired;
    // anything else with the API's secret box.
    let opener = binding
        .as_deref()
        .zip(ctx.state.port::<dyn seals::SealedSecretOpener>());
    // Audit first: a reveal that cannot be recorded does not happen.
    let record = ctx
        .audit(AuditEvent::object("credential_attempt", id).detail(json!({
            "grant": grant.as_ref().map(|g| g.id.to_string()),
            "reason": grant.as_ref().map(|g| g.reason.clone()),
            "session": stored.attempt.session_id.to_string(),
            "username": stored.attempt.username,
            "record": binding,
            "opener": if opener.is_some() { "rsh-credintel" } else { "secret_box" },
        })))
        .await?;
    if let Some((record_id, opener)) = opener {
        let grant_id = grant.as_ref().map(|g| g.id.to_string());
        let audit_id = record.id.to_string();
        let principal = ctx.principal().id.clone();
        let reason = grant.as_ref().map(|g| g.reason.clone()).unwrap_or_default();
        let secret = opener
            .open(
                record_id,
                sealed,
                seals::OpenAuthorization {
                    principal: &principal,
                    grant: grant_id.as_deref(),
                    audit_id: &audit_id,
                    reason: &reason,
                },
            )
            .await
            .map_err(|e| match e {
                seals::OpenError::Denied(m) => {
                    ApiError::forbidden(Permission::CleartextPasswords).detail(m)
                }
                e => {
                    tracing::error!(error = %e, attempt = %id, "credential seal did not open");
                    ApiError::unavailable().detail("the secret cannot be opened now")
                }
            })?;
        return Ok(Json(Revealed {
            id,
            secret,
            grant: grant.as_ref().map(|g| g.id),
            grant_expires_at: grant.map(|g| g.expires_at),
        }));
    }
    let bytes = ctx
        .port::<dyn SecretBox>()?
        .open(SECRET_CONTEXT, sealed)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, attempt = %id, "secret box refused to open a credential");
            ApiError::unavailable().detail("the secret cannot be opened now")
        })?;
    // Typed decoding (rsh-core's captured secret) into rsh-credintel's served form.
    let secret = seals::served_secret(&bytes)
        .map_err(|_| {
            tracing::error!(attempt = %id, "opened credential secret is too large");
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::not_found("stored secret").detail("no secret was presented in this attempt")
        })?;
    Ok(Json(Revealed {
        id,
        secret,
        grant: grant.as_ref().map(|g| g.id),
        grant_expires_at: grant.map(|g| g.expires_at),
    }))
}
