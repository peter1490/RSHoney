//! Alerts on the rows the workers pipeline writes (`alerts` and `alert_details`, rsh-store
//! migration 0003), as the detection module's `Repository<Alert>`.
//!
//! * Lists run on `alert_details` with filter, sort, cursor and limit pushed down
//!   ([`super::rows`]); a request that does not map falls back to a bounded scan evaluated in
//!   memory.
//! * The entity tag's revision is the `alert_details` row's. Acknowledging, assigning,
//!   linking a case and closing update that row with the revision the analyst read, and the
//!   `alerts` row's status in the same transaction with the staged audit records. The
//!   pipeline only touches its own fields (sessions, counts, times, sources) and only ever
//!   closes; each side's change survives the other's (revision-checked read-merge-write on
//!   both sides).

use std::sync::Arc;

use ipnet::IpNet;
use rsh_base::BoxFuture;
use rsh_core::ids::kind as core;
use rsh_core::{ActorId, AlertId, CaseId, SessionId};
use rsh_store::state::model::{Alert as AlertRow, AlertStatus as RowStatus};
use rsh_store::state::{
    AlertDetails, ChangeSet, Entity, Op, RowFilter, RowQuery, StateStoreExt, StoredRow,
};

use super::audit::{actor_of, input_of};
use super::rows::{Col, RowMap, id_codec, page, total};
use super::{StateShared, rev_in, rev_out, store_error};
use crate::audit::AuditUnit;
use crate::ids::SuppressionId;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::modules::detection::alerts::{Alert, AlertStatus, CloseReason};
use crate::store::{Keyed, Repository, StoreError, Versioned};

/// Longest text kept in a field the console writes.
const MAX_TEXT: usize = 4096;

fn map() -> RowMap {
    RowMap {
        table: AlertDetails::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col::new("title", "title"),
            Col::new("severity", "severity"),
            Col::new("status", "status"),
            Col::new("rule", "rule"),
            Col::new("raised_at", "raised_at"),
            Col::new("session", "sessions"),
            Col::new("decoy", "decoy_id"),
            Col::new("source.ip", "source_ip"),
            Col::new("actor", "actor_id"),
            Col::new("assignee", "assignee"),
            Col::new("case", "case_id"),
            Col::new("close_reason", "close_reason"),
        ],
        free_text: vec![("/title", "title")],
        id: id_codec::<core::Alert>(),
    }
}

/// The API's view of a details row.
pub(crate) fn to_api(d: &AlertDetails) -> Alert {
    // A row from before the cut was recorded is taken for cut when its list is long enough.
    let cut = d
        .sessions_cut
        .unwrap_or(d.sessions.len() >= rsh_store::jobs::UNRECORDED_CUT);
    Alert {
        id: d.id,
        title: d.title.clone(),
        severity: d.severity,
        status: d.status.parse().unwrap_or(AlertStatus::Open),
        rule: Some(d.rule.clone()).filter(|r| !r.is_empty()),
        raised_at: d.raised_at,
        sessions: d
            .sessions
            .iter()
            .filter_map(|s| s.parse::<SessionId>().ok())
            .collect(),
        sessions_total: d
            .sessions_total
            .filter(|_| cut)
            .and_then(|t| u64::try_from(t).ok()),
        sessions_cut: cut.then_some(true),
        decoy_id: d.decoy_id.clone(),
        source_ip: d.source_ip,
        actor_id: d
            .actor_id
            .as_deref()
            .and_then(|a| a.parse::<ActorId>().ok()),
        assignee: d.assignee.clone(),
        acknowledged_by: d.acknowledged_by.clone(),
        acknowledged_at: d.acknowledged_at,
        closed_by: d.closed_by.clone(),
        closed_at: d.closed_at,
        close_reason: d
            .close_reason
            .as_deref()
            .and_then(|r| r.parse::<CloseReason>().ok()),
        close_comment: d.close_comment.clone(),
        case_id: d.case_id.as_deref().and_then(|c| c.parse::<CaseId>().ok()),
        suppressed_by: d
            .suppressed_by
            .as_deref()
            .and_then(|s| s.parse::<SuppressionId>().ok()),
        decoy_exposure: d.decoy_exposure,
        exposure_correlation: d.exposure_correlation.clone(),
    }
}

fn clean(s: &str) -> String {
    super::clean_text(s, MAX_TEXT)
}

/// `cur` (the pipeline's fields) with the console's fields of `a`.
fn merged(a: &Alert, cur: Option<&AlertDetails>) -> AlertDetails {
    let base = cur.cloned().unwrap_or_else(|| AlertDetails {
        id: a.id,
        rule: String::new(),
        title: String::new(),
        severity: a.severity,
        status: String::new(),
        raised_at: a.raised_at,
        last_seen: a.raised_at,
        occurrences: 1,
        sessions: Vec::new(),
        decoy_id: None,
        decoys: Vec::new(),
        source_ip: None,
        sources: Vec::new(),
        actor_id: None,
        actors: Vec::new(),
        reasons: Vec::new(),
        dedup_key: None,
        summary: None,
        decoy_exposure: None,
        exposure_correlation: None,
        assignee: None,
        acknowledged_by: None,
        acknowledged_at: None,
        closed_by: None,
        closed_at: None,
        close_reason: None,
        close_comment: None,
        case_id: None,
        suppressed_by: None,
        sessions_total: None,
        sessions_cut: None,
    });
    AlertDetails {
        rule: a.rule.as_deref().map(clean).unwrap_or(base.rule.clone()),
        title: clean(&a.title),
        severity: a.severity,
        status: a.status.as_str().to_owned(),
        raised_at: a.raised_at,
        sessions: a.sessions.iter().map(ToString::to_string).collect(),
        decoy_id: a.decoy_id.as_deref().map(clean),
        decoys: if base.decoys.is_empty() {
            a.decoy_id.iter().map(|d| clean(d)).collect()
        } else {
            base.decoys.clone()
        },
        source_ip: a.source_ip,
        actor_id: a.actor_id.map(|x| x.to_string()),
        assignee: a.assignee.as_deref().map(clean),
        acknowledged_by: a.acknowledged_by.as_deref().map(clean),
        acknowledged_at: a.acknowledged_at,
        closed_by: a.closed_by.as_deref().map(clean),
        closed_at: a.closed_at,
        close_reason: a.close_reason.map(|r| r.as_str().to_owned()),
        close_comment: a.close_comment.as_deref().map(clean),
        case_id: a.case_id.map(|c| c.to_string()),
        suppressed_by: a.suppressed_by.map(|s| s.to_string()),
        ..base
    }
}

/// The `alerts` row status of a console state.
fn row_status(a: &Alert) -> RowStatus {
    match a.status {
        AlertStatus::Open => RowStatus::Open,
        AlertStatus::Acknowledged => RowStatus::Acknowledged,
        AlertStatus::Closed if a.suppressed_by.is_some() => RowStatus::Suppressed,
        AlertStatus::Closed => RowStatus::Resolved,
    }
}

/// [`Repository<Alert>`] on `alert_details` and `alerts`.
pub struct AlertRepository {
    shared: Arc<StateShared>,
    map: RowMap,
}

impl AlertRepository {
    /// Over the state store of `shared`.
    pub fn new(shared: Arc<StateShared>) -> Self {
        Self { shared, map: map() }
    }

    pub(crate) fn decode(row: &StoredRow) -> Result<Versioned<Alert>, StoreError> {
        let id = rsh_core::ids::Id::<core::Alert>::from_uuid(row.id)
            .map_err(|e| StoreError::Unavailable(format!("alert row id: {e}")))?;
        let d = AlertDetails::from_row(id, row.values.clone())
            .map_err(|e| StoreError::Unavailable(format!("alert row: {e}")))?;
        Ok(Versioned {
            revision: rev_out(row.meta.revision),
            value: to_api(&d),
        })
    }

    /// Commits `ops` with the staged audit records; the revision of the op at `main`.
    async fn commit(&self, ops: Vec<Op>, main: usize) -> Result<i64, StoreError> {
        let unit = AuditUnit::current();
        let staged = unit.as_ref().map(|u| u.take()).unwrap_or_default();
        let give_back = |staged| {
            if let Some(u) = &unit {
                u.restore(staged);
            }
        };
        if !staged.is_empty() && self.shared.audit_failing() {
            give_back(staged);
            return Err(StoreError::AuditUnavailable(
                "audit backend failure (injected)".into(),
            ));
        }
        let mut cs = ChangeSet::new(actor_of(&staged));
        cs.ops = ops;
        cs.audit = staged.iter().map(input_of).collect();
        match self.shared.state.apply(&cs).await {
            Ok(applied) => {
                if let Some(m) = applied.audit_seqs.iter().max() {
                    self.shared.note_seq(*m);
                }
                Ok(applied
                    .metas
                    .get(main)
                    .copied()
                    .flatten()
                    .map_or(0, |m| m.revision))
            }
            Err(e) => {
                give_back(staged);
                Err(e)
            }
        }
        .map_err(|e| match e {
            // The `alerts` row moved under us (the pipeline): the caller retries.
            rsh_store::StoreError::Conflict { kind, .. } if kind == AlertRow::TABLE.name => {
                StoreError::Unavailable(ROW_RACE.into())
            }
            other => store_error(other),
        })
    }

    /// The `alerts` row op that mirrors the console's state, if that row exists.
    async fn row_op(&self, a: &Alert) -> Result<Option<Op>, StoreError> {
        let cur = self
            .shared
            .state
            .get::<AlertRow>(a.id)
            .await
            .map_err(store_error)?;
        Ok(cur.and_then(|c| {
            let status = row_status(a);
            if c.record.status == status {
                return None;
            }
            let mut n = c.record.clone();
            n.status = status;
            Some(Op::Update {
                table: AlertRow::TABLE,
                id: a.id.uuid(),
                expected_revision: c.meta.revision,
                values: n.to_row(),
            })
        }))
    }
}

const ROW_RACE: &str = "alerts row changed concurrently";

impl Repository<Alert> for AlertRepository {
    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Versioned<Alert>>, StoreError>> {
        Box::pin(async move {
            let Ok(id) = id.parse::<AlertId>() else {
                return Ok(None);
            };
            let row = self
                .shared
                .state
                .get_row(AlertDetails::TABLE, id.uuid())
                .await
                .map_err(store_error)?;
            match row {
                Some(r) if r.meta.deleted_at.is_none() => Self::decode(&r).map(Some),
                _ => Ok(None),
            }
        })
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<Alert>>, StoreError>> {
        Box::pin(async move {
            if let Some((rows, next)) =
                page(self.shared.state.as_ref(), &self.map, query, RowFilter::All).await?
            {
                let items = rows
                    .iter()
                    .map(|r| Self::decode(r).map(|v| (v.value.id.to_string(), v)))
                    .collect::<Result<Vec<_>, _>>()?;
                let total =
                    total(self.shared.state.as_ref(), &self.map, query, RowFilter::All).await?;
                return Ok(PageOut { items, next, total });
            }
            // Not expressible on the columns: a bounded scan, evaluated in memory.
            let all = self.scan(self.shared.limits.max_collection_scan).await?;
            let rows: Vec<(String, serde_json::Value)> = all
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        serde_json::to_value(&v.value).unwrap_or_default(),
                    )
                })
                .collect();
            let sel = select(rows.iter().map(|(k, j)| (k.as_str(), j)), query);
            let index: std::collections::HashMap<&str, &Versioned<Alert>> =
                all.iter().map(|(k, v)| (k.as_str(), v)).collect();
            Ok(PageOut {
                items: sel
                    .ids
                    .iter()
                    .filter_map(|k| index.get(k.as_str()).map(|v| (k.clone(), (*v).clone())))
                    .collect(),
                next: sel.next,
                // With the scan at its bound more may exist: the total is then not known.
                total: (all.len() < self.shared.limits.max_collection_scan).then_some(sel.total),
            })
        })
    }

    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: Alert,
    ) -> BoxFuture<'a, Result<Versioned<Alert>, StoreError>> {
        Box::pin(async move {
            if id != value.id.to_string() {
                return Err(StoreError::InvalidQuery("key and identifier differ".into()));
            }
            let d = merged(&value, None);
            let first = value.sessions.first().map(ToString::to_string);
            let row = AlertRow {
                id: value.id,
                rule: if d.rule.is_empty() {
                    "manual".into()
                } else {
                    d.rule.clone()
                },
                severity: value.severity,
                status: row_status(&value),
                title: d.title.clone(),
                summary: None,
                source_ip: value.source_ip.map(IpNet::from),
                session_id: first,
                actor_id: None,
                case_id: None,
                first_seen: value.raised_at,
                last_seen: value.raised_at,
                occurrences: 1,
                assignee: None,
            };
            let ops = vec![
                Op::Insert {
                    table: AlertRow::TABLE,
                    id: value.id.uuid(),
                    values: row.to_row(),
                },
                Op::Insert {
                    table: AlertDetails::TABLE,
                    id: value.id.uuid(),
                    values: d.to_row(),
                },
            ];
            let rev = self.commit(ops, 1).await?;
            Ok(Versioned {
                revision: rev_out(rev).max(1),
                value: to_api(&d),
            })
        })
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: Alert,
    ) -> BoxFuture<'a, Result<Versioned<Alert>, StoreError>> {
        Box::pin(async move {
            let Ok(aid) = id.parse::<AlertId>() else {
                return Err(StoreError::NotFound);
            };
            if aid != value.id {
                return Err(StoreError::InvalidQuery("key and identifier differ".into()));
            }
            for _ in 0..4 {
                let cur = self
                    .shared
                    .state
                    .get::<AlertDetails>(aid)
                    .await
                    .map_err(store_error)?
                    .ok_or(StoreError::NotFound)?;
                if rev_out(cur.meta.revision) != expected {
                    return Err(StoreError::Conflict {
                        current: rev_out(cur.meta.revision),
                    });
                }
                let d = merged(&value, Some(&cur.record));
                let mut ops = vec![Op::Update {
                    table: AlertDetails::TABLE,
                    id: aid.uuid(),
                    expected_revision: rev_in(expected),
                    values: d.to_row(),
                }];
                if let Some(op) = self.row_op(&value).await? {
                    ops.push(op);
                }
                match self.commit(ops, 0).await {
                    Ok(rev) => {
                        return Ok(Versioned {
                            revision: rev_out(rev),
                            value: to_api(&d),
                        });
                    }
                    Err(StoreError::Unavailable(m)) if m == ROW_RACE => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(StoreError::Unavailable(ROW_RACE.into()))
        })
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let Ok(aid) = id.parse::<AlertId>() else {
                return Err(StoreError::NotFound);
            };
            for _ in 0..4 {
                let mut ops = vec![Op::Delete {
                    table: AlertDetails::TABLE,
                    id: aid.uuid(),
                    expected_revision: rev_in(expected),
                }];
                if let Some(r) = self
                    .shared
                    .state
                    .get::<AlertRow>(aid)
                    .await
                    .map_err(store_error)?
                {
                    ops.push(Op::Delete {
                        table: AlertRow::TABLE,
                        id: aid.uuid(),
                        expected_revision: r.meta.revision,
                    });
                }
                match self.commit(ops, 0).await {
                    Ok(_) => return Ok(()),
                    Err(StoreError::Unavailable(m)) if m == ROW_RACE => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(StoreError::Unavailable(ROW_RACE.into()))
        })
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<Alert>>, StoreError>> {
        Box::pin(async move {
            let per = self.shared.state.limits().max_list_rows;
            let mut q = RowQuery::new(per);
            let mut out = Vec::new();
            while out.len() < limit {
                let page = self
                    .shared
                    .state
                    .query_rows(AlertDetails::TABLE, &q)
                    .await
                    .map_err(store_error)?;
                for r in &page.rows {
                    let v = Self::decode(r)?;
                    out.push((v.value.id.to_string(), v));
                }
                match page.next {
                    Some(c) => q.after = Some(c),
                    None => break,
                }
            }
            out.truncate(limit);
            Ok(out)
        })
    }
}
