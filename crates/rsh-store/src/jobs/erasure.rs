//! The parts of [`super::Jobs::erase_source`] that work on the state store: the pipeline and
//! intake tables (purged), the cluster's source memberships (purged), and the alert rows and
//! their history snapshots (rewritten so they no longer name an erased address).
//!
//! An address is "erased" when it lies inside the request's network. Every notation of it that
//! [`super::notation`] reads is replaced.
//!
//! A pass that has to examine rows rather than delete them all goes on where the last run of
//! the request stopped ([`Resume`]), so a request ends however many rows its probes list.
//! Rows written behind a position after it was passed are not looked at again by that request.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::Jobs;
use super::keyed::KeyedPosition;
use super::names::Names;
use super::notation::{
    canonical, in_network, names_network, rare_probes, redact_json, redact_opt, redact_string,
    text_probes,
};
use crate::error::{StoreError, StoreResult};
use crate::events::RefKind;
use crate::state::model::{ActorLink, Alert};
use crate::state::table::snapshot;
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, Entity, ListQuery, Op, OutboxMessage, RowCursor,
    RowFilter, RowQuery, SourceLinkRow, SqlValue, StateStoreExt, StoredRow, TextOp, Versioned,
};

/// Most addresses enumerated to probe text columns by exact value (a network above this size
/// is scanned instead).
const MAX_PROBED_ADDRESSES: u64 = 4_096;
/// Addresses per probing query of a text array column (one filter node each).
const ALERT_PROBE_CHUNK: usize = 100;
/// Fragment sets per probing query of the text columns (each costs up to ten filter nodes).
const FRAGMENT_PROBE_CHUNK: usize = 40;
/// Attempts of a read-rewrite of one row under concurrent changes.
const REWRITE_ATTEMPTS: usize = 8;

/// Where one pass of an erasure stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassPosition {
    /// The probe (query) of the pass in progress; past the last one, the pass is done.
    pub probe: usize,
    /// The last row examined by that probe.
    pub after: Option<Uuid>,
}

/// Where the passes that examine rows stopped, kept in an unfinished request's report. It
/// holds row identifiers only, never an address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resume {
    /// `source_links`.
    pub source_links: PassPosition,
    /// `actor_links`.
    pub actor_links: PassPosition,
    /// `alerts`.
    pub alerts: PassPosition,
    /// `alert_details`.
    pub alert_details: PassPosition,
    /// `sessions`.
    pub sessions: RowPosition,
    /// `visits`.
    pub visits: RowPosition,
    /// `findings`.
    pub findings: RowPosition,
    /// `credential_records`.
    pub credential_records: RowPosition,
    /// `enrichment_updates`.
    pub enrichment_updates: RowPosition,
    /// The documents, by table (`probe` 1: that table is done).
    pub documents: BTreeMap<String, PassPosition>,
    /// The keyed documents.
    pub keyed: KeyedPosition,
    /// The queued messages.
    pub outbox: OutboxPosition,
}

/// Where the pass over the outbox stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboxPosition {
    /// The last message examined.
    pub after: i64,
    /// The pass reached the end.
    pub done: bool,
}

/// Where the pass over the rows of one table stands. A later run goes on behind the last row
/// examined, so rows a legal hold keeps are not listed again, however many there are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RowPosition {
    /// The last row examined.
    pub after: Option<Uuid>,
    /// Rows a legal hold kept, over all the runs.
    pub kept: u64,
}

/// An alert row without the erased addresses; whether it changed.
fn redact_alert(a: &mut Alert, net: &IpNet) -> bool {
    let mut changed = false;
    if a.source_ip.is_some_and(|n| net.contains(&n.trunc())) {
        a.source_ip = None;
        changed = true;
    }
    changed |= redact_string(&mut a.title, net);
    changed |= redact_opt(&mut a.summary, net);
    changed
}

/// An alert-details row without the erased addresses; whether it changed.
fn redact_details(d: &mut AlertDetails, net: &IpNet) -> bool {
    let mut changed = false;
    if d.source_ip.is_some_and(|ip| in_network(net, ip)) {
        d.source_ip = None;
        changed = true;
    }
    let before = d.sources.len();
    d.sources.retain(|s| !names_network(net, s));
    changed |= d.sources.len() != before;
    changed |= redact_string(&mut d.title, net);
    changed |= redact_opt(&mut d.summary, net);
    changed |= redact_opt(&mut d.close_comment, net);
    changed |= redact_opt(&mut d.close_reason, net);
    for r in &mut d.reasons {
        changed |= redact_string(r, net);
    }
    if let Some(x) = d.exposure_correlation.as_mut() {
        changed |= redact_json(x, net);
    }
    changed
}

/// Counts of the state-store part of an erasure.
#[derive(Debug, Default)]
pub(super) struct StateErasure {
    pub deleted: u64,
    pub kept: u64,
    pub more: bool,
}

/// Counts of the alert rewrite.
#[derive(Debug, Default)]
pub(super) struct AlertRewrite {
    pub rows: u64,
    pub history: u64,
    pub more: bool,
}

/// Addresses known to belong to the erased network (probes of text columns).
#[derive(Debug, Default)]
pub(super) struct Known {
    pub addresses: BTreeSet<String>,
    pub truncated: bool,
}

impl Known {
    pub(super) fn add(&mut self, ip: IpAddr, cap: usize) {
        if self.addresses.len() >= cap {
            self.truncated = true;
            return;
        }
        self.addresses.insert(canonical(ip).to_string());
    }
}

/// The textual forms the probes look for: every address of a small network, or the known
/// addresses of a larger one (`exact` tells which).
pub(super) fn probe_addresses(net: &IpNet, known: &Known) -> (Vec<String>, bool) {
    match crate::events::enumerate_network(*net, MAX_PROBED_ADDRESSES) {
        Some(all) => (all, true),
        None => (known.addresses.iter().cloned().collect(), false),
    }
}

/// The sessions a row of `E` is of: a legal hold on one of them keeps it.
pub(super) type SessionsOf<E> = dyn Fn(&E) -> Vec<String> + Sync;

impl Jobs<'_> {
    /// Purges the rows of `E` matching `conditions` except those of a session that `held`
    /// names (the sessions of a row are what `of` gives), page by page: one change set and
    /// one audit record per page. Goes on from `at` and examines about `bound` rows; `kept`
    /// counts every row spared since `at` was new. Addresses of the purged rows go into
    /// `known` (for the alert probes).
    pub(super) async fn erase_rows<E: Entity>(
        &self,
        conditions: Vec<Cond>,
        (verb, subject_kind, subject): (&str, &str, &str),
        (held, of): (&Names<'_>, &SessionsOf<E>),
        address: &(dyn Fn(&E) -> Option<IpAddr> + Sync),
        known: &mut Known,
        (at, bound): (&mut RowPosition, usize),
    ) -> StoreResult<StateErasure> {
        let mut out = StateErasure::default();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut q = ListQuery::new(page_size.min(u32::try_from(bound).unwrap_or(u32::MAX).max(1)));
        q.conditions = conditions;
        q.after = at.after;
        let mut listed = 0usize;
        loop {
            let page = self.state.list::<E>(&q).await?;
            let sessions = page.items.iter().flat_map(|v| of(&v.record)).collect();
            let sessions = held.among(RefKind::Session, sessions).await?;
            let mut cs = ChangeSet::new(self.actor);
            for v in &page.items {
                listed = listed.saturating_add(1);
                at.after = Some(v.record.id().uuid());
                if of(&v.record).iter().any(|s| sessions.contains(s)) {
                    at.kept += 1;
                    continue;
                }
                if let Some(ip) = address(&v.record) {
                    known.add(ip, super::MAX_ERASURE_ADDRESSES as usize);
                }
                cs = cs.op(Op::Purge {
                    table: E::TABLE,
                    id: v.record.id().uuid(),
                });
            }
            let n = cs.ops.len() as u64;
            if n > 0 {
                cs = cs.audit(
                    AuditInput::new(format!("{}.{verb}", E::TABLE.name), subject_kind, subject)
                        .with_details(serde_json::json!({ "rows": n })),
                );
                self.state.apply(&cs).await?;
                out.deleted += n;
            }
            match page.next {
                Some(next) if listed < bound => q.after = Some(next),
                Some(_) => {
                    out.more = true;
                    break;
                }
                None => break,
            }
        }
        out.kept = at.kept;
        Ok(out)
    }

    /// Purges the rows the probes list and `gone` confirms, going on from `at`.
    async fn purge_listed<E: Entity>(
        &self,
        probes: &[RowFilter],
        gone: &(dyn Fn(&E) -> bool + Sync),
        request: &str,
        (at, bound): (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let mut out = StateErasure::default();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut listed = 0usize;
        while let Some(probe) = probes.get(at.probe) {
            if listed >= bound {
                out.more = true;
                break;
            }
            let mut q = RowQuery::new(page_size);
            q.filter = probe.clone();
            q.after = at.after.map(|id| RowCursor {
                values: Vec::new(),
                id,
            });
            let page = self.state.query_records::<E>(&q).await?;
            let mut cs = ChangeSet::new(self.actor);
            for v in &page.items {
                listed = listed.saturating_add(1);
                if gone(&v.record) {
                    cs = cs.op(Op::Purge {
                        table: E::TABLE,
                        id: v.record.id().uuid(),
                    });
                }
            }
            let n = cs.ops.len() as u64;
            if n > 0 {
                cs = cs.audit(
                    AuditInput::new(
                        format!("{}.erase", E::TABLE.name),
                        "ErasureRequest",
                        request,
                    )
                    .with_details(serde_json::json!({ "rows": n })),
                );
                self.state.apply(&cs).await?;
                out.deleted += n;
            }
            match page.next {
                Some(next) => at.after = Some(next.id),
                None => {
                    *at = PassPosition {
                        probe: at.probe.saturating_add(1),
                        after: None,
                    }
                }
            }
        }
        Ok(out)
    }

    /// Purges the `source_links` rows one end of which names an address of `net`.
    pub(super) async fn erase_source_links(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        position: (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let probes: Vec<RowFilter> = if exact {
            let forms: Vec<SqlValue> = addresses
                .iter()
                .flat_map(|a| [a.clone(), format!("source:{a}")])
                .map(SqlValue::Text)
                .collect();
            forms
                .chunks(max_in)
                .flat_map(|chunk| {
                    ["from_ref", "to_ref"]
                        .map(|col| RowFilter::Cond(Cond::In(col.into(), chunk.to_vec())))
                })
                .collect()
        } else {
            // A large network: every link with a source end, checked one by one.
            vec![RowFilter::Or(vec![
                RowFilter::text("from_ref", TextOp::Prefix, "source:"),
                RowFilter::text("to_ref", TextOp::Prefix, "source:"),
            ])]
        };
        self.purge_listed::<SourceLinkRow>(
            &probes,
            &|r| names_network(net, &r.from_ref) || names_network(net, &r.to_ref),
            request,
            position,
        )
        .await
    }

    /// Purges the cluster's memberships of erased sources (`actor_links` of target kind
    /// `source`).
    pub(super) async fn erase_actor_links(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        position: (&mut PassPosition, usize),
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let source = RowFilter::Cond(Cond::Eq(
            "target_kind".into(),
            SqlValue::Text("source".into()),
        ));
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let probes: Vec<RowFilter> = if exact {
            addresses
                .chunks(max_in)
                .map(|chunk| {
                    let targets = chunk.iter().map(|a| SqlValue::Text(a.clone())).collect();
                    RowFilter::And(vec![
                        source.clone(),
                        RowFilter::Cond(Cond::In("target".into(), targets)),
                    ])
                })
                .collect()
        } else {
            vec![source]
        };
        self.purge_listed::<ActorLink>(
            &probes,
            &|l| names_network(net, &l.target),
            request,
            position,
        )
        .await
    }

    /// Rewrites the `alerts` and `alert_details` rows that name an erased address, and the
    /// history snapshots of those rows.
    pub(super) async fn rewrite_alerts(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
        resume: &mut Resume,
        bound: usize,
    ) -> StoreResult<(AlertRewrite, AlertRewrite)> {
        let (addresses, exact) = probe_addresses(net, known);
        let within = |col: &str| RowFilter::Cond(Cond::Within(col.into(), *net));
        // Probes: the address column, then in every text column the parts any notation of an
        // address of the network has. They find more rows than they should; `redact` decides.
        // The addresses of a large network are not all known: its every row is examined.
        let (mut alert_filters, mut detail_filters) = if exact {
            (vec![within("source_ip")], vec![within("source_ip")])
        } else {
            (vec![RowFilter::All], vec![RowFilter::All])
        };
        let addresses = if exact { addresses } else { Vec::new() };
        for chunk in addresses.chunks(ALERT_PROBE_CHUNK) {
            let listed = chunk
                .iter()
                .map(|a| RowFilter::Cond(Cond::Contains("sources".into(), a.clone())))
                .collect();
            detail_filters.push(RowFilter::Or(listed));
        }
        let holds = |col: &str, fragments: &[String]| {
            RowFilter::And(
                fragments
                    .iter()
                    .map(|f| RowFilter::text(col, TextOp::Contains, f.clone()))
                    .collect(),
            )
        };
        let mut probes = text_probes(&addresses);
        probes.extend(rare_probes(&addresses));
        probes.sort_unstable();
        probes.dedup();
        for chunk in probes.chunks(FRAGMENT_PROBE_CHUNK) {
            let over = |cols: &[&str]| {
                RowFilter::Or(
                    chunk
                        .iter()
                        .flat_map(|f| cols.iter().map(|c| holds(c, f)))
                        .collect(),
                )
            };
            alert_filters.push(over(&["title", "summary"]));
            detail_filters.push(over(&["title", "summary", "reasons"]));
        }
        let alerts = self
            .rewrite_table::<Alert>(
                &alert_filters,
                net,
                request,
                &redact_alert,
                (&mut resume.alerts, bound),
            )
            .await?;
        let details = self
            .rewrite_table::<AlertDetails>(
                &detail_filters,
                net,
                request,
                &redact_details,
                (&mut resume.alert_details, bound),
            )
            .await?;
        Ok((alerts, details))
    }

    async fn rewrite_table<E: Entity>(
        &self,
        filters: &[RowFilter],
        net: &IpNet,
        request: &str,
        redact: &(dyn Fn(&mut E, &IpNet) -> bool + Sync),
        (at, bound): (&mut PassPosition, usize),
    ) -> StoreResult<AlertRewrite> {
        let mut out = AlertRewrite::default();
        let mut seen = BTreeSet::new();
        let page_size = self.state.limits().max_list_rows.clamp(1, 200);
        let mut listed = 0usize;
        while let Some(filter) = filters.get(at.probe) {
            if listed >= bound {
                out.more = true;
                break;
            }
            let mut q = RowQuery::new(page_size);
            q.filter = filter.clone();
            q.include_deleted = true;
            q.after = at.after.map(|id| RowCursor {
                values: Vec::new(),
                id,
            });
            let page = self.state.query_records::<E>(&q).await?;
            for v in page.items {
                listed = listed.saturating_add(1);
                if !seen.insert(v.record.id().uuid()) {
                    continue;
                }
                let (row, history) = self.rewrite_row(v, net, request, redact).await?;
                out.rows += u64::from(row);
                out.history += history;
            }
            match page.next {
                Some(next) => at.after = Some(next.id),
                None => {
                    *at = PassPosition {
                        probe: at.probe.saturating_add(1),
                        after: None,
                    }
                }
            }
        }
        Ok(out)
    }

    /// Rewrites the queued messages (the outbox) that name an address of `net`, delivered or
    /// not, going on from `at` and examining about `bound` of them; returns how many changed
    /// and whether there are more.
    pub(super) async fn erase_outbox(
        &self,
        net: &IpNet,
        (at, bound): (&mut OutboxPosition, usize),
    ) -> StoreResult<(u64, bool)> {
        let page = self.state.limits().max_list_rows.clamp(1, 500);
        let rewrite = |m: &mut OutboxMessage| {
            let key = redact_string(&mut m.key, net);
            redact_json(&mut m.payload, net) || key
        };
        let mut changed = 0u64;
        let mut examined = 0usize;
        while !at.done {
            if examined >= bound {
                return Ok((changed, true));
            }
            let done = self.state.rewrite_outbox(at.after, page, &rewrite).await?;
            changed += done.changed;
            examined = examined.saturating_add(page as usize);
            match done.last {
                Some(last) => at.after = last,
                None => at.done = true,
            }
        }
        Ok((changed, false))
    }

    /// Rewrites one row and its history in one change set (retried when an analyst changes
    /// the row meanwhile). Returns whether the row changed and how many snapshots did.
    pub(super) async fn rewrite_row<E: Entity>(
        &self,
        first: Versioned<E>,
        net: &IpNet,
        request: &str,
        redact: &(dyn Fn(&mut E, &IpNet) -> bool + Sync),
    ) -> StoreResult<(bool, u64)> {
        let mut current = first;
        for _ in 0..REWRITE_ATTEMPTS {
            let id = current.record.id();
            let mut record = current.record.clone();
            let row_changed = redact(&mut record, net);
            let mut cs = ChangeSet::new(self.actor);
            // A soft-deleted row keeps its content until purged; only its history and the
            // live columns of a live row are rewritten.
            let live = current.meta.deleted_at.is_none();
            if row_changed && live {
                cs = cs.op(Op::Update {
                    table: E::TABLE,
                    id: id.uuid(),
                    expected_revision: current.meta.revision,
                    values: record.to_row(),
                });
            }
            let mut snapshots = 0u64;
            // A row at revision 1 has one snapshot, its present content: when that names no
            // erased address there is nothing to ask the store for.
            if E::TABLE.history
                && (row_changed || current.meta.revision > 1 || snapshot_names(&current, net))
            {
                for h in self.state.history(E::TABLE, id.uuid()).await? {
                    let mut snap = h.snapshot;
                    if redact_json(&mut snap, net) {
                        cs = cs.op(Op::RewriteHistory {
                            table: E::TABLE,
                            id: id.uuid(),
                            revision: h.revision,
                            snapshot: snap,
                        });
                        snapshots += 1;
                    }
                }
            }
            if cs.ops.is_empty() {
                return Ok((false, 0));
            }
            cs = cs.audit(
                AuditInput::new(
                    format!("{}.erase", E::TABLE.name),
                    "ErasureRequest",
                    request,
                )
                .with_details(serde_json::json!({
                    "row": id.to_string(),
                    "rewritten": row_changed && live,
                    "history_snapshots": snapshots,
                })),
            );
            match self.state.apply(&cs).await {
                Ok(_) => return Ok((row_changed && live, snapshots)),
                Err(StoreError::Conflict { .. }) => match self.state.get_any::<E>(id).await? {
                    Some(v) => current = v,
                    None => return Ok((false, 0)),
                },
                Err(e) => return Err(e),
            }
        }
        Err(StoreError::Unavailable(format!(
            "{}: row kept changing during the erasure",
            E::TABLE.name
        )))
    }
}

/// Whether the row's present content, as a history snapshot, names an address of `net`.
fn snapshot_names<E: Entity>(row: &Versioned<E>, net: &IpNet) -> bool {
    let stored = StoredRow {
        id: row.record.id().uuid(),
        meta: row.meta,
        values: row.record.to_row(),
    };
    redact_json(&mut snapshot(E::TABLE, &stored), net)
}

/// The host address of a network column, when it is one address.
pub(super) fn host_of_net(n: Option<IpNet>) -> Option<IpAddr> {
    n.filter(|n| n.prefix_len() == n.max_prefix_len())
        .map(|n| canonical(n.addr()))
}

#[cfg(test)]
mod tests;
