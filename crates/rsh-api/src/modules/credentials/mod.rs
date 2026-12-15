//! Credential intelligence (docs/05 §2.6). Attempted secrets are sealed at field level (decision
//! D7); analysts see a keyed hash that matches equal secrets blind. The clear text needs
//! `credentials.cleartext`, which the matrix gives only through a named grant; every reveal is
//! audited with the grant before the secret is decrypted.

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
                  matches, honey credentials.",
    status: ModuleStatus::Partial,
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

/// Read side of credential attempts (the events store in production).
pub trait CredentialStore: Send + Sync + 'static {
    /// Attempts matching `query`.
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CredentialAttempt>, StoreError>>;
    /// One attempt with its sealed secret.
    fn get(&self, id: CredentialAttemptId) -> BoxFuture<'_, Result<Option<StoredAttempt>, StoreError>>;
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
            return Err(StoreError::Unavailable("clear secrets must be sealed before storage".into()));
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

    fn get(&self, id: CredentialAttemptId) -> BoxFuture<'_, Result<Option<StoredAttempt>, StoreError>> {
        Box::pin(async move {
            let key = id.to_string();
            Ok(self.rows.read().iter().find(|r| r.0 == key).map(|r| r.1.clone()))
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
    /// The secret as captured (`{"kind": "plaintext", "password": …}` and the other forms).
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
        Op::get("/api/v1/credentials/attempts", "listCredentialAttempts", read)
            .summary("List credential attempts")
            .describe("Secrets appear only as keyed hashes; see `revealCredentialSecret`.")
            .list::<CredentialAttempt, NoParams>(ListSpec {
                fields: attempt_fields,
                default_sort: "-at",
            }),
        list,
    );
    r.add(
        Op::get("/api/v1/credentials/attempts/{id}", "getCredentialAttempt", read)
            .summary("Get a credential attempt")
            .path_param::<CredentialAttemptId>("id", "Attempt identifier.")
            .ok::<CredentialAttempt>(200, "The attempt (secret as a keyed hash)."),
        get,
    );
    r.add(
        Op::post("/api/v1/credentials/attempts/{id}/reveal", "revealCredentialSecret", clear)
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
    for (path, id, summary) in [
        ("/api/v1/credentials/patterns", "listCredentialPatterns", "Spraying and stuffing patterns"),
        (
            "/api/v1/credentials/directory-matches",
            "listDirectoryMatches",
            "Attempted user names that exist in the corporate directory",
        ),
        ("/api/v1/credentials/honey", "listHoneyCredentials", "Honey credentials: where planted, where used"),
    ] {
        r.stub(Op::get(path, id, read).summary(summary).ok::<Vec<Value>>(200, "Items."));
    }
    r.stub(
        Op::post("/api/v1/credentials/attempts/{id}/validity-check", "checkCredentialValidity", clear)
            .summary("Check whether an attempted pair is a valid corporate credential")
            .describe("Off by default (decision D7). Named grant, audited.")
            .path_param::<CredentialAttemptId>("id", "Attempt identifier.")
            .ok::<Value>(202, "The check was queued.")
            .audit_read(),
    );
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
    let stored = ctx
        .port::<dyn CredentialStore>()?
        .get(id)
        .await?
        .ok_or_else(|| ApiError::not_found("credential attempt"))?;
    let SecretField::Sealed(sealed) = &stored.secret else {
        return Err(ApiError::not_found("stored secret")
            .detail("no secret is stored for this attempt"));
    };
    // Audit first: a reveal that cannot be recorded does not happen.
    ctx.audit(AuditEvent::object("credential_attempt", id).detail(json!({
        "grant": grant.as_ref().map(|g| g.id.to_string()),
        "reason": grant.as_ref().map(|g| g.reason.clone()),
        "session": stored.attempt.session_id.to_string(),
        "username": stored.attempt.username,
    })))
    .await?;
    let bytes = ctx
        .port::<dyn SecretBox>()?
        .open(SECRET_CONTEXT, sealed)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, attempt = %id, "secret box refused to open a credential");
            ApiError::unavailable().detail("the secret cannot be opened now")
        })?;
    let secret = serde_json::from_slice::<Value>(&bytes).map_err(|_| {
        tracing::error!(attempt = %id, "opened credential secret is not JSON");
        ApiError::internal()
    })?;
    Ok(Json(Revealed {
        id,
        secret,
        grant: grant.as_ref().map(|g| g.id),
        grant_expires_at: grant.map(|g| g.expires_at),
    }))
}
