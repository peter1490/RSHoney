//! The API's audit log on the state store's hash-chained audit table: one chain for the whole
//! platform (the API's records, the stores' own jobs, other components).
//!
//! Each API record is stored as one chain record: `actor` = principal id, `action` = the API
//! action, `subject_kind`/`subject_id` = the object, and `details = {"api": <the full entry>}`
//! (canonical JSON, covered by the chain hash). Reading converts back; records written by other
//! components appear with actor kind `system` and their own details. Sequence numbers and
//! hashes are the chain's.
//!
//! The state store has no filtered audit query, so lists and look-ups by id read the newest
//! [`BackendLimits::max_audit_scan`](super::BackendLimits) records (bounded) and filter them in
//! memory with the API's list semantics; older records stay in the chain and in
//! `verify_audit`, not in the filtered view (gap listed in the README).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rsh_base::BoxFuture;
use rsh_core::Sha256Digest;
use rsh_store::state::{AuditInput, AuditVerification, ChangeSet, StateStoreExt};
use serde_json::{Value, json};

use super::{StateShared, clean_text};
use crate::audit::{
    AuditActor, AuditEntry, AuditError, AuditLog, AuditObject, AuditOutcome, AuditRecord,
};
use crate::auth::PrincipalKind;
use crate::ids::AuditRecordId;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};

/// Longest chain field the store accepts (actor, action, subject).
const FIELD_MAX: usize = rsh_store::state::audit::MAX_AUDIT_FIELD;
/// Records read per page.
const PAGE: u32 = 1_000;
/// Actor of records not written on behalf of a principal.
pub const SYSTEM_ACTOR: &str = "system:rsh-api";

/// [`AuditLog`] on the state store's audit chain.
pub struct StateAuditLog {
    shared: Arc<StateShared>,
}

fn audit_err(e: rsh_store::StoreError) -> AuditError {
    AuditError(e.to_string())
}

/// The chain actor of a set of entries (one request: one principal).
pub(crate) fn actor_of(entries: &[AuditEntry]) -> String {
    entries
        .first()
        .map(|e| clean_text(&e.actor.id, FIELD_MAX))
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| SYSTEM_ACTOR.to_owned())
}

/// The chain input of an API entry.
pub(crate) fn input_of(e: &AuditEntry) -> AuditInput {
    let (kind, id) = e
        .object
        .as_ref()
        .map(|o| (o.kind.as_str(), o.id.as_str()))
        .unwrap_or(("", ""));
    let details = super::clean_json(json!({ "api": e }));
    AuditInput::new(
        clean_text(&e.action, FIELD_MAX),
        clean_text(kind, FIELD_MAX),
        clean_text(id, FIELD_MAX),
    )
    .with_details(details)
}

fn synthetic_id(r: &rsh_store::state::AuditRecord) -> Option<AuditRecordId> {
    let millis =
        u128::try_from(r.at.unix_nanos().div_euclid(1_000_000)).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    let seq = u128::try_from(r.seq).unwrap_or(0);
    let v = (millis << 80)
        | (7u128 << 76)
        | (((seq >> 62) & 0xFFF) << 64)
        | (0b10u128 << 62)
        | (seq & ((1u128 << 62) - 1));
    AuditRecordId::from_uuid(uuid::Uuid::from_u128(v)).ok()
}

/// The API form of a chain record.
pub(crate) fn to_api(r: &rsh_store::state::AuditRecord, env: &dyn rsh_base::Env) -> AuditRecord {
    let details: Value = serde_json::from_str(&r.details).unwrap_or(Value::Null);
    if let Some(entry) = details
        .get("api")
        .and_then(|v| serde_json::from_value::<AuditEntry>(v.clone()).ok())
    {
        return AuditRecord {
            seq: u64::try_from(r.seq).unwrap_or(0),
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
            prev_hash: Sha256Digest(r.prev_hash),
            hash: Sha256Digest(r.hash),
        };
    }
    let kind = if r.actor.starts_with("user:") {
        PrincipalKind::User
    } else {
        PrincipalKind::System
    };
    AuditRecord {
        seq: u64::try_from(r.seq).unwrap_or(0),
        id: synthetic_id(r).unwrap_or_else(|| AuditRecordId::generate(env)),
        at: r.at,
        request_id: String::new(),
        actor: AuditActor {
            id: r.actor.clone(),
            kind,
            name: None,
            roles: Default::default(),
            api_key: None,
            owner: None,
        },
        source: None,
        action: r.action.clone(),
        route: String::new(),
        permission: None,
        mode: None,
        grant: None,
        approval: None,
        object: (!r.subject_kind.is_empty() || !r.subject_id.is_empty()).then(|| AuditObject {
            kind: r.subject_kind.clone(),
            id: r.subject_id.clone(),
        }),
        outcome: AuditOutcome::Success,
        status: None,
        error: None,
        before: None,
        after: None,
        detail: details.is_object().then_some(details),
        prev_hash: Sha256Digest(r.prev_hash),
        hash: Sha256Digest(r.hash),
    }
}

impl StateAuditLog {
    /// The log over the shared state store.
    pub fn new(shared: Arc<StateShared>) -> Self {
        Self { shared }
    }

    /// Makes every audit write fail (tests).
    pub fn set_failing(&self, v: bool) {
        self.shared.set_audit_failing(v);
    }

    /// At most `limit` chain records after sequence number `seq`, oldest first.
    pub(crate) async fn records_after(
        &self,
        seq: i64,
        limit: u32,
    ) -> Result<Vec<rsh_store::state::AuditRecord>, AuditError> {
        self.shared
            .state
            .audit_records(seq, limit)
            .await
            .map_err(audit_err)
    }

    pub(crate) fn env(&self) -> &dyn rsh_base::Env {
        self.shared.env.as_ref()
    }

    async fn exists(&self, seq: i64) -> Result<bool, rsh_store::StoreError> {
        if seq < 1 {
            return Ok(true);
        }
        Ok(!self
            .shared
            .state
            .audit_records(seq.saturating_sub(1), 1)
            .await?
            .is_empty())
    }

    /// The last sequence number of the chain (sequences have no gaps).
    pub async fn tail(&self) -> Result<i64, AuditError> {
        let mut lo = self.shared.last_seq.load(Ordering::SeqCst).max(0);
        if !self.exists(lo).await.map_err(audit_err)? {
            lo = 0;
        }
        let mut step: i64 = 1;
        loop {
            let probe = lo.saturating_add(step);
            if probe == lo || !self.exists(probe).await.map_err(audit_err)? {
                break;
            }
            lo = probe;
            step = step.saturating_mul(2);
        }
        let mut hi = lo.saturating_add(step);
        while hi.saturating_sub(lo) > 1 {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            if self.exists(mid).await.map_err(audit_err)? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        self.shared.note_seq(lo);
        Ok(lo)
    }

    /// The newest records (at most `max`), oldest first.
    pub async fn newest(
        &self,
        max: usize,
    ) -> Result<Vec<rsh_store::state::AuditRecord>, AuditError> {
        let tail = self.tail().await?;
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let mut after = tail.saturating_sub(max).max(0);
        let mut out = Vec::new();
        loop {
            let page = self
                .shared
                .state
                .audit_records(after, PAGE)
                .await
                .map_err(audit_err)?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            let short = page.len() < PAGE as usize;
            out.extend(page);
            if short || after >= tail {
                break;
            }
        }
        Ok(out)
    }

    /// Every record of the bounded window, in the API's form (tests, tooling).
    pub async fn records(&self) -> Result<Vec<AuditRecord>, AuditError> {
        Ok(self
            .newest(self.shared.limits.max_audit_scan)
            .await?
            .iter()
            .map(|r| to_api(r, self.shared.env.as_ref()))
            .collect())
    }

    /// Verifies the whole chain.
    pub async fn verify(&self) -> Result<AuditVerification, AuditError> {
        self.shared.state.verify_audit().await.map_err(audit_err)
    }

    async fn apply(&self, entries: &[AuditEntry]) -> Result<Vec<i64>, AuditError> {
        if self.shared.audit_failing() {
            return Err(AuditError("audit backend failure (injected)".into()));
        }
        let mut cs = ChangeSet::new(actor_of(entries));
        cs.audit = entries.iter().map(input_of).collect();
        let applied = self.shared.state.apply(&cs).await.map_err(audit_err)?;
        if let Some(m) = applied.audit_seqs.iter().max() {
            self.shared.note_seq(*m);
        }
        Ok(applied.audit_seqs)
    }
}

impl AuditLog for StateAuditLog {
    fn append(&self, entry: AuditEntry) -> BoxFuture<'_, Result<AuditRecord, AuditError>> {
        Box::pin(async move {
            let seqs = self.apply(std::slice::from_ref(&entry)).await?;
            let seq = seqs
                .first()
                .copied()
                .ok_or_else(|| AuditError("no sequence returned".into()))?;
            let stored = self
                .shared
                .state
                .audit_records(seq.saturating_sub(1), 1)
                .await
                .map_err(audit_err)?;
            stored
                .first()
                .map(|r| to_api(r, self.shared.env.as_ref()))
                .ok_or_else(|| AuditError("record not found after append".into()))
        })
    }

    fn transactional(&self) -> bool {
        true
    }

    fn append_many(&self, entries: Vec<AuditEntry>) -> BoxFuture<'_, Result<(), AuditError>> {
        Box::pin(async move {
            // One transaction per principal (a request has one).
            let mut start = 0usize;
            while start < entries.len() {
                let actor = entries.get(start).map(|e| e.actor.id.clone());
                let end = entries
                    .iter()
                    .skip(start)
                    .position(|e| Some(&e.actor.id) != actor.as_ref())
                    .map_or(entries.len(), |n| start.saturating_add(n));
                self.apply(entries.get(start..end).unwrap_or(&[])).await?;
                start = end.max(start.saturating_add(1));
            }
            Ok(())
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<AuditRecord>, AuditError>> {
        Box::pin(async move {
            let records: Vec<AuditRecord> = self
                .newest(self.shared.limits.max_audit_scan)
                .await?
                .iter()
                .map(|r| to_api(r, self.shared.env.as_ref()))
                .collect();
            let ids: Vec<String> = records.iter().map(|r| r.id.to_string()).collect();
            let json: Vec<Value> = records
                .iter()
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .collect();
            let sel = select(ids.iter().map(String::as_str).zip(json.iter()), query);
            let index: std::collections::HashMap<&str, usize> = ids
                .iter()
                .enumerate()
                .map(|(i, id)| (id.as_str(), i))
                .collect();
            let items = sel
                .ids
                .iter()
                .filter_map(|id| index.get(id.as_str()).and_then(|&i| records.get(i)))
                .cloned()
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
            if id.len() > 64 {
                return Ok(None);
            }
            Ok(self
                .newest(self.shared.limits.max_audit_scan)
                .await?
                .iter()
                .map(|r| to_api(r, self.shared.env.as_ref()))
                .find(|r| r.id.to_string() == id))
        })
    }
}
