//! Audit: every state change and every access to sensitive data writes a record — who, what,
//! which object, from where, outcome, request id, digests of the object before and after.
//!
//! Records go through the [`AuditLog`] port **before** the response is sent and before the
//! change is committed: when the write fails, the action fails (`503 audit_unavailable`). A
//! change that fails after its record was written gets a second record with outcome `failed`.
//!
//! [`MemoryAuditLog`] chains records by hash (each record's `hash` covers its content and the
//! previous hash), so a removed or edited record is detectable with
//! [`MemoryAuditLog::verify_chain`]. Reading the audit log is itself restricted (`audit.read`)
//! and audited.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::{Principal, PrincipalKind};
use crate::authz::{Mode, Permission, Role};
use crate::ids::{ApiKeyId, ApprovalId, AuditRecordId, GrantId};
use crate::list::eval::select;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;

api_enum! {
    /// Outcome of an audited action.
    pub enum AuditOutcome {
        /// The action was allowed and performed (or the data was returned).
        Success => "success",
        /// The action was refused by authorisation.
        Denied => "denied",
        /// The action was allowed but failed.
        Failed => "failed",
    }
}

/// Who acted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditActor {
    /// Principal identifier.
    pub id: String,
    /// Principal kind.
    pub kind: PrincipalKind,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Roles held at the time.
    pub roles: BTreeSet<Role>,
    /// API key used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ApiKeyId>,
    /// Owner of the API key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl AuditActor {
    /// The actor for `p`.
    pub fn of(p: &Principal) -> Self {
        Self {
            id: p.id.clone(),
            kind: p.kind,
            name: p.display_name.clone(),
            roles: p.roles.clone(),
            api_key: p.api_key,
            owner: p.owner.clone(),
        }
    }
}

/// The object acted on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditObject {
    /// Object kind (`decoy`, `alert`, `api_key`…).
    pub kind: String,
    /// Identifier.
    pub id: String,
}

/// What a handler records: the parts the request context does not know.
#[derive(Clone, Debug, Default)]
pub struct AuditEvent {
    /// Object.
    pub object: Option<AuditObject>,
    /// Digest of the object before.
    pub before: Option<Sha256Digest>,
    /// Digest of the object after.
    pub after: Option<Sha256Digest>,
    /// Small structured detail (never secrets).
    pub detail: Option<Value>,
    /// Approval executed.
    pub approval: Option<ApprovalId>,
    /// Overrides the action (defaults to the operation id).
    pub action: Option<String>,
}

/// Canonical digest of a serialisable value (for before/after).
pub fn digest_of<T: Serialize>(value: &T) -> Option<Sha256Digest> {
    serde_json::to_vec(value).ok().map(|b| Sha256Digest::of(&b))
}

impl AuditEvent {
    /// An event about `kind`/`id`.
    pub fn object(kind: &str, id: impl ToString) -> Self {
        Self {
            object: Some(AuditObject {
                kind: kind.to_owned(),
                id: id.to_string(),
            }),
            ..Self::default()
        }
    }

    /// An event without object.
    pub fn new() -> Self {
        Self::default()
    }

    /// Digest of the object before the change.
    pub fn before<T: Serialize>(mut self, v: &T) -> Self {
        self.before = digest_of(v);
        self
    }

    /// Digest of the object after the change.
    pub fn after<T: Serialize>(mut self, v: &T) -> Self {
        self.after = digest_of(v);
        self
    }

    /// Structured detail.
    pub fn detail(mut self, v: Value) -> Self {
        self.detail = Some(v);
        self
    }

    /// The approval executed.
    pub fn approval(mut self, id: ApprovalId) -> Self {
        self.approval = Some(id);
        self
    }

    /// A specific action name.
    pub fn action(mut self, a: &str) -> Self {
        self.action = Some(a.to_owned());
        self
    }
}

/// A record before the log assigns sequence and hashes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Identifier.
    pub id: AuditRecordId,
    /// Time.
    pub at: Timestamp,
    /// Request identifier.
    pub request_id: String,
    /// Actor.
    pub actor: AuditActor,
    /// Client address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Action (operation id, or a specific action).
    pub action: String,
    /// HTTP method and route template.
    pub route: String,
    /// Permission used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<Permission>,
    /// How the permission was held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Named grant used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<GrantId>,
    /// Approval executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
    /// Object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<AuditObject>,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Response status, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Error code, for refusals and failures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Digest of the object before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Sha256Digest>,
    /// Digest of the object after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Sha256Digest>,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// A stored audit record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Position in the log (1-based).
    pub seq: u64,
    /// Identifier.
    pub id: AuditRecordId,
    /// Time.
    pub at: Timestamp,
    /// Request identifier.
    pub request_id: String,
    /// Actor.
    pub actor: AuditActor,
    /// Client address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Action.
    pub action: String,
    /// HTTP method and route template.
    pub route: String,
    /// Permission used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<Permission>,
    /// How the permission was held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Named grant used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<GrantId>,
    /// Approval executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
    /// Object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<AuditObject>,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Response status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Digest before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Sha256Digest>,
    /// Digest after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Sha256Digest>,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<serde_json::Map<String, Value>>")]
    pub detail: Option<Value>,
    /// Hash of the previous record (zero for the first).
    pub prev_hash: Sha256Digest,
    /// Hash of this record: SHA-256 of `prev_hash` and the canonical JSON of the entry.
    pub hash: Sha256Digest,
}

impl AuditRecord {
    fn entry(&self) -> AuditEntry {
        AuditEntry {
            id: self.id,
            at: self.at,
            request_id: self.request_id.clone(),
            actor: self.actor.clone(),
            source: self.source.clone(),
            action: self.action.clone(),
            route: self.route.clone(),
            permission: self.permission,
            mode: self.mode,
            grant: self.grant,
            approval: self.approval,
            object: self.object.clone(),
            outcome: self.outcome,
            status: self.status,
            error: self.error.clone(),
            before: self.before,
            after: self.after,
            detail: self.detail.clone(),
        }
    }
}

/// Hash of a record.
pub fn chain_hash(prev: &Sha256Digest, entry: &AuditEntry) -> Sha256Digest {
    let mut bytes = prev.0.to_vec();
    bytes.extend(serde_json::to_vec(entry).unwrap_or_default());
    Sha256Digest::of(&bytes)
}

/// The audit write failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("audit log unavailable: {0}")]
pub struct AuditError(pub String);

/// The audit log port.
pub trait AuditLog: Send + Sync + 'static {
    /// Appends a record. Must be durable when it returns `Ok`.
    fn append(&self, entry: AuditEntry) -> BoxFuture<'_, Result<AuditRecord, AuditError>>;
    /// Whether records can be committed in the same transaction as the state write they
    /// describe ([`Ctx::audit_write`](crate::app::Ctx::audit_write) then stages them in the
    /// request's [`AuditUnit`] and the state repositories commit them with their write).
    fn transactional(&self) -> bool {
        false
    }
    /// Appends several records, in order (records staged by a request and not committed by a
    /// state write). Fails as a whole when one append fails.
    fn append_many(&self, entries: Vec<AuditEntry>) -> BoxFuture<'_, Result<(), AuditError>> {
        Box::pin(async move {
            for e in entries {
                self.append(e).await?;
            }
            Ok(())
        })
    }
    /// One page of records matching `query` (fields of [`audit_fields`]).
    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<AuditRecord>, AuditError>>;
    /// One record.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<AuditRecord>, AuditError>>;
}

tokio::task_local! {
    static UNIT: Arc<AuditUnit>;
}

/// The audit records of one request that wait to be committed together with the request's
/// state write (same transaction). Staged by [`Ctx::audit_write`](crate::app::Ctx::audit_write)
/// when the audit log is [`AuditLog::transactional`]; taken by the state repositories when they
/// write; whatever is left when the handler returns is appended by the operation middleware
/// (success) or dropped in favour of the failure record (error).
#[derive(Default)]
pub struct AuditUnit {
    staged: Mutex<Vec<AuditEntry>>,
}

impl AuditUnit {
    /// Stages a record.
    pub fn stage(&self, entry: AuditEntry) {
        self.staged.lock().push(entry);
    }

    /// Takes every staged record (a state write commits them).
    pub fn take(&self) -> Vec<AuditEntry> {
        std::mem::take(&mut *self.staged.lock())
    }

    /// Puts records back in front (the write that took them failed).
    pub fn restore(&self, mut entries: Vec<AuditEntry>) {
        if entries.is_empty() {
            return;
        }
        let mut staged = self.staged.lock();
        entries.append(&mut staged);
        *staged = entries;
    }

    /// Whether nothing is staged.
    pub fn is_empty(&self) -> bool {
        self.staged.lock().is_empty()
    }

    /// The unit of the current request, if the caller runs inside one.
    pub fn current() -> Option<Arc<AuditUnit>> {
        UNIT.try_with(Arc::clone).ok()
    }

    /// Runs `f` with `unit` as the current unit.
    pub async fn scope<F: std::future::Future>(unit: Arc<AuditUnit>, f: F) -> F::Output {
        UNIT.scope(unit, f).await
    }
}

/// Filterable fields of the audit log.
pub fn audit_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .number("seq", "/seq", "Position in the log.")
            .sortable()
            .date("at", "/at", "Time of the record.")
            .sortable()
            .time()
            .keyword("id", "/id", "Record identifier.")
            .keyword("request_id", "/request_id", "Request identifier.")
            .keyword("actor", "/actor/id", "Principal identifier.")
            .sortable()
            .enumeration(
                "actor_kind",
                "/actor/kind",
                "Principal kind.",
                crate::enum_values!(PrincipalKind),
            )
            .keyword("source", "/source", "Client address.")
            .keyword("action", "/action", "Action (operation id).")
            .sortable()
            .keyword("route", "/route", "Method and route.")
            .enumeration(
                "permission",
                "/permission",
                "Permission used.",
                crate::enum_values!(Permission),
            )
            .keyword("grant", "/grant", "Named grant used.")
            .keyword("approval", "/approval", "Approval executed.")
            .keyword("object_kind", "/object/kind", "Object kind.")
            .keyword("object_id", "/object/id", "Object identifier.")
            .enumeration(
                "outcome",
                "/outcome",
                "Outcome.",
                crate::enum_values!(AuditOutcome),
            )
            .sortable()
            .number("status", "/status", "Response status.")
            .keyword("error", "/error", "Error code.")
            .free_text("/action")
            .free_text("/actor/name")
            .build()
    });
    &SET
}

/// In-memory, hash-chained [`AuditLog`] with a failure switch for tests.
pub struct MemoryAuditLog {
    records: Mutex<Vec<(AuditRecord, Value)>>,
    failing: AtomicBool,
    capacity: usize,
}

impl Default for MemoryAuditLog {
    fn default() -> Self {
        Self::new(1_000_000)
    }
}

impl MemoryAuditLog {
    /// A log holding at most `capacity` records (appends fail beyond: nothing is dropped).
    pub fn new(capacity: usize) -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            failing: AtomicBool::new(false),
            capacity,
        }
    }

    /// Makes every append fail (tests).
    pub fn set_failing(&self, v: bool) {
        self.failing.store(v, Ordering::SeqCst);
    }

    /// Every record, in order.
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().iter().map(|(r, _)| r.clone()).collect()
    }

    /// Checks the hash chain; returns the first broken sequence number.
    pub fn verify_chain(&self) -> Result<(), u64> {
        let records = self.records.lock();
        let mut prev = Sha256Digest([0; 32]);
        for (r, _) in records.iter() {
            if r.prev_hash != prev || chain_hash(&prev, &r.entry()) != r.hash {
                return Err(r.seq);
            }
            prev = r.hash;
        }
        Ok(())
    }

    /// Replaces a record (tests of tamper detection).
    #[doc(hidden)]
    pub fn tamper(&self, seq: u64, f: impl FnOnce(&mut AuditRecord)) {
        let mut records = self.records.lock();
        if let Some((r, _)) = records.iter_mut().find(|(r, _)| r.seq == seq) {
            f(r);
        }
    }
}

impl AuditLog for MemoryAuditLog {
    fn append(&self, entry: AuditEntry) -> BoxFuture<'_, Result<AuditRecord, AuditError>> {
        Box::pin(async move {
            if self.failing.load(Ordering::SeqCst) {
                return Err(AuditError("audit backend failure (injected)".into()));
            }
            let mut records = self.records.lock();
            if records.len() >= self.capacity {
                return Err(AuditError("audit log full".into()));
            }
            let prev = records
                .last()
                .map(|(r, _)| r.hash)
                .unwrap_or(Sha256Digest([0; 32]));
            let seq = u64::try_from(records.len())
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            let hash = chain_hash(&prev, &entry);
            let record = AuditRecord {
                seq,
                id: entry.id,
                at: entry.at,
                request_id: entry.request_id,
                actor: entry.actor,
                source: entry.source,
                action: entry.action,
                route: entry.route,
                permission: entry.permission,
                mode: entry.mode,
                grant: entry.grant,
                approval: entry.approval,
                object: entry.object,
                outcome: entry.outcome,
                status: entry.status,
                error: entry.error,
                before: entry.before,
                after: entry.after,
                detail: entry.detail,
                prev_hash: prev,
                hash,
            };
            let json = serde_json::to_value(&record).unwrap_or(Value::Null);
            records.push((record.clone(), json));
            Ok(record)
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<AuditRecord>, AuditError>> {
        Box::pin(async move {
            if self.failing.load(Ordering::SeqCst) {
                return Err(AuditError("audit backend failure (injected)".into()));
            }
            let records = self.records.lock();
            let ids: Vec<String> = records.iter().map(|(r, _)| r.id.to_string()).collect();
            let sel = select(
                ids.iter()
                    .map(String::as_str)
                    .zip(records.iter().map(|(_, j)| j)),
                query,
            );
            let index: std::collections::HashMap<&str, usize> = ids
                .iter()
                .enumerate()
                .map(|(i, id)| (id.as_str(), i))
                .collect();
            let items = sel
                .ids
                .iter()
                .filter_map(|id| index.get(id.as_str()).and_then(|&i| records.get(i)))
                .map(|(r, _)| r.clone())
                .collect();
            Ok(PageOut {
                items,
                next: sel.next,
                total: Some(sel.total),
            })
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<AuditRecord>, AuditError>> {
        Box::pin(async move {
            Ok(self
                .records
                .lock()
                .iter()
                .find(|(r, _)| r.id.to_string() == id)
                .map(|(r, _)| r.clone()))
        })
    }
}
