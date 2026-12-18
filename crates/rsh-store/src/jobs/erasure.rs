//! The parts of [`super::Jobs::erase_source`] that work on the state store: the pipeline and
//! intake tables (purged), the cluster's source memberships (purged), and the alert rows and
//! their history snapshots (rewritten so they no longer name an erased address).
//!
//! An address is "erased" when it lies inside the request's network. Text is scanned for
//! address tokens (IPv4, IPv6, IPv4-mapped IPv6, `address:port`), so any address of the
//! network is found whatever the network's size; tokens are replaced by [`ERASED`].

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::Value;

use super::{Jobs, MAX_RECORDS_PER_RUN};
use crate::error::{StoreError, StoreResult};
use crate::state::model::{ActorLink, Alert};
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, Entity, ListQuery, Op, RowFilter, RowQuery,
    SourceLinkRow, SqlValue, StateStoreExt, TextOp, Versioned,
};

/// What replaces an erased address inside text.
pub const ERASED: &str = "[erased]";

/// Most addresses enumerated to probe text columns by exact value (a network above this size
/// is scanned instead).
const MAX_PROBED_ADDRESSES: u64 = 4_096;
/// Addresses per probing query of the alert tables (each one costs a few filter nodes).
const ALERT_PROBE_CHUNK: usize = 100;
/// Attempts of a read-rewrite of one row under concurrent changes.
const REWRITE_ATTEMPTS: usize = 8;
/// Deepest JSON level a snapshot rewrite visits.
const MAX_JSON_DEPTH: usize = 64;

/// The address as the network sees it: IPv4-mapped IPv6 addresses as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Whether `ip` lies inside `net`.
pub fn in_network(net: &IpNet, ip: IpAddr) -> bool {
    net.contains(&canonical(ip))
}

/// Whether `s`, as a whole, names an address or a network inside `net` (also as a cluster
/// reference `source:<address>`).
pub fn names_network(net: &IpNet, s: &str) -> bool {
    let t = s.trim();
    let t = t.strip_prefix("source:").unwrap_or(t);
    if let Ok(ip) = t.parse::<IpAddr>() {
        return in_network(net, ip);
    }
    if let Ok(n) = t.parse::<IpNet>() {
        let n = match (n, canonical(n.addr())) {
            (IpNet::V6(v6), IpAddr::V4(a)) => {
                IpNet::new(IpAddr::V4(a), v6.prefix_len().saturating_sub(96)).unwrap_or(n)
            }
            _ => n,
        };
        return net.contains(&n.trunc());
    }
    false
}

fn is_addr_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == '.' || c == ':'
}

/// The byte range inside `run` (a maximal run of address characters) of an address in `net`.
fn address_in_run(net: &IpNet, run: &str) -> Option<(usize, usize)> {
    let core = run.trim_end_matches(['.', ':']);
    let mut candidates: Vec<(usize, &str)> = vec![(0, core)];
    if core.starts_with(':')
        && !core.starts_with("::")
        && let Some(rest) = core.get(1..)
    {
        candidates.push((1, rest));
    }
    for (offset, c) in candidates {
        if let Ok(ip) = c.parse::<IpAddr>() {
            return in_network(net, ip).then_some((offset, offset + c.len()));
        }
        // `address:port`
        if let Some((host, port)) = c.rsplit_once(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && let Ok(ip) = host.parse::<std::net::Ipv4Addr>()
        {
            return in_network(net, IpAddr::V4(ip)).then_some((offset, offset + host.len()));
        }
    }
    None
}

/// `s` with every address of `net` replaced by [`ERASED`]; `None` when there is none.
pub fn redact_addresses(s: &str, net: &IpNet) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut last = 0usize;
    let mut start: Option<usize> = None;
    let mut flush = |from: usize, to: usize, out: &mut String, last: &mut usize| {
        let Some(run) = s.get(from..to) else { return };
        if let Some((a, b)) = address_in_run(net, run) {
            out.push_str(s.get(*last..from + a).unwrap_or(""));
            out.push_str(ERASED);
            *last = from + b;
            changed = true;
        }
    };
    for (i, c) in s.char_indices() {
        match (is_addr_char(c), start) {
            (true, None) => start = Some(i),
            (false, Some(st)) => {
                flush(st, i, &mut out, &mut last);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(st) = start {
        flush(st, s.len(), &mut out, &mut last);
    }
    if !changed {
        return None;
    }
    out.push_str(s.get(last..).unwrap_or(""));
    Some(out)
}

/// Removes every mention of an address of `net` from `v`: a string naming such an address
/// becomes `null` in an object and is dropped from an array; addresses inside other strings
/// are replaced by [`ERASED`]. Returns whether anything changed.
pub fn redact_json(v: &mut Value, net: &IpNet) -> bool {
    redact_json_at(v, net, 0)
}

fn redact_json_at(v: &mut Value, net: &IpNet, depth: usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match v {
        Value::String(s) => match redact_addresses(s, net) {
            Some(r) => {
                *s = r;
                true
            }
            None => false,
        },
        Value::Array(a) => {
            let before = a.len();
            a.retain(|x| !matches!(x, Value::String(s) if names_network(net, s)));
            let mut changed = a.len() != before;
            for x in a.iter_mut() {
                changed |= redact_json_at(x, net, depth + 1);
            }
            changed
        }
        Value::Object(o) => {
            let mut changed = false;
            for (_, x) in o.iter_mut() {
                if matches!(x, Value::String(s) if names_network(net, s)) {
                    *x = Value::Null;
                    changed = true;
                } else {
                    changed |= redact_json_at(x, net, depth + 1);
                }
            }
            changed
        }
        _ => false,
    }
}

fn redact_opt(s: &mut Option<String>, net: &IpNet) -> bool {
    match s.as_deref().and_then(|x| redact_addresses(x, net)) {
        Some(r) => {
            *s = Some(r);
            true
        }
        None => false,
    }
}

fn redact_string(s: &mut String, net: &IpNet) -> bool {
    match redact_addresses(s, net) {
        Some(r) => {
            *s = r;
            true
        }
        None => false,
    }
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

impl Jobs<'_> {
    /// Purges the rows of `E` matching `conditions` except those `keep` spares, page by page:
    /// one change set and one audit record per page. Addresses of the purged rows go into
    /// `known` (for the alert probes).
    pub(super) async fn erase_rows<E: Entity>(
        &self,
        conditions: Vec<Cond>,
        (verb, subject_kind, subject): (&str, &str, &str),
        keep: &(dyn Fn(&E) -> bool + Sync),
        address: &(dyn Fn(&E) -> Option<IpAddr> + Sync),
        known: &mut Known,
    ) -> StoreResult<StateErasure> {
        let mut out = StateErasure::default();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut q = ListQuery::new(page_size);
        q.conditions = conditions;
        let mut listed = 0usize;
        loop {
            let page = self.state.list::<E>(&q).await?;
            let mut cs = ChangeSet::new(self.actor);
            for v in &page.items {
                listed = listed.saturating_add(1);
                if keep(&v.record) {
                    out.kept += 1;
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
                Some(next) if listed < MAX_RECORDS_PER_RUN => q.after = Some(next),
                Some(_) => {
                    out.more = true;
                    break;
                }
                None => break,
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
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let mut out = StateErasure::default();
        let mut seen = BTreeSet::new();
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let mut forms: Vec<SqlValue> = Vec::with_capacity(addresses.len() * 2);
        for a in &addresses {
            forms.push(SqlValue::Text(a.clone()));
            forms.push(SqlValue::Text(format!("source:{a}")));
        }
        let mut filters: Vec<RowFilter> = Vec::new();
        for chunk in forms.chunks(max_in) {
            for col in ["from_ref", "to_ref"] {
                filters.push(RowFilter::Cond(Cond::In(col.into(), chunk.to_vec())));
            }
        }
        if !exact {
            // A large network: every link with a source end, checked one by one.
            filters.push(RowFilter::Or(vec![
                RowFilter::text("from_ref", TextOp::Prefix, "source:"),
                RowFilter::text("to_ref", TextOp::Prefix, "source:"),
            ]));
        }
        let mut listed = 0usize;
        for filter in filters {
            let mut q = RowQuery::new(page_size);
            q.filter = filter;
            loop {
                let page = self.state.query_records::<SourceLinkRow>(&q).await?;
                let mut cs = ChangeSet::new(self.actor);
                for v in &page.items {
                    listed = listed.saturating_add(1);
                    let r = &v.record;
                    if !seen.insert(r.id) {
                        continue;
                    }
                    if names_network(net, &r.from_ref) || names_network(net, &r.to_ref) {
                        cs = cs.op(Op::Purge {
                            table: SourceLinkRow::TABLE,
                            id: r.id.uuid(),
                        });
                    }
                }
                let n = cs.ops.len() as u64;
                if n > 0 {
                    cs = cs.audit(
                        AuditInput::new("source_links.erase", "ErasureRequest", request)
                            .with_details(serde_json::json!({ "rows": n })),
                    );
                    self.state.apply(&cs).await?;
                    out.deleted += n;
                }
                match page.next {
                    Some(next) if listed < MAX_RECORDS_PER_RUN => q.after = Some(next),
                    Some(_) => {
                        out.more = true;
                        return Ok(out);
                    }
                    None => break,
                }
            }
        }
        Ok(out)
    }

    /// Purges the cluster's memberships of erased sources (`actor_links` of target kind
    /// `source`).
    pub(super) async fn erase_actor_links(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
    ) -> StoreResult<StateErasure> {
        let (addresses, exact) = probe_addresses(net, known);
        let source = Cond::Eq("target_kind".into(), SqlValue::Text("source".into()));
        let max_in = self.state.limits().max_in_values.clamp(1, 1_000);
        let mut out = StateErasure::default();
        let mut probes: Vec<Vec<Cond>> = addresses
            .chunks(max_in)
            .map(|chunk| {
                vec![
                    source.clone(),
                    Cond::In(
                        "target".into(),
                        chunk.iter().map(|a| SqlValue::Text(a.clone())).collect(),
                    ),
                ]
            })
            .collect();
        if !exact {
            probes.push(vec![source.clone()]);
        }
        let mut ignored = Known::default();
        for conditions in probes {
            let r = self
                .erase_rows::<ActorLink>(
                    conditions,
                    ("erase", "ErasureRequest", request),
                    &|l: &ActorLink| !names_network(net, &l.target),
                    &|_| None,
                    &mut ignored,
                )
                .await?;
            out.deleted += r.deleted;
            out.more |= r.more;
        }
        Ok(out)
    }

    /// Rewrites the `alerts` and `alert_details` rows that name an erased address, and the
    /// history snapshots of those rows.
    pub(super) async fn rewrite_alerts(
        &self,
        net: &IpNet,
        known: &Known,
        request: &str,
    ) -> StoreResult<(AlertRewrite, AlertRewrite)> {
        let (addresses, _) = probe_addresses(net, known);
        let within = |col: &str| RowFilter::Cond(Cond::Within(col.into(), *net));
        // Probes: the address column, then the known addresses in every text column.
        let mut alert_filters = vec![within("source_ip")];
        let mut detail_filters = vec![within("source_ip")];
        for chunk in addresses.chunks(ALERT_PROBE_CHUNK) {
            let mut a = Vec::with_capacity(chunk.len() * 2);
            let mut d = Vec::with_capacity(chunk.len() * 4);
            for addr in chunk {
                for col in ["title", "summary"] {
                    a.push(RowFilter::text(col, TextOp::Contains, addr.clone()));
                }
                d.push(RowFilter::Cond(Cond::Contains(
                    "sources".into(),
                    addr.clone(),
                )));
                for col in ["title", "summary", "reasons"] {
                    d.push(RowFilter::text(col, TextOp::Contains, addr.clone()));
                }
            }
            alert_filters.push(RowFilter::Or(a));
            detail_filters.push(RowFilter::Or(d));
        }
        let alerts = self
            .rewrite_table::<Alert>(alert_filters, net, request, &redact_alert)
            .await?;
        let details = self
            .rewrite_table::<AlertDetails>(detail_filters, net, request, &redact_details)
            .await?;
        Ok((alerts, details))
    }

    async fn rewrite_table<E: Entity>(
        &self,
        filters: Vec<RowFilter>,
        net: &IpNet,
        request: &str,
        redact: &(dyn Fn(&mut E, &IpNet) -> bool + Sync),
    ) -> StoreResult<AlertRewrite> {
        let mut out = AlertRewrite::default();
        let mut seen = BTreeSet::new();
        let page_size = self.state.limits().max_list_rows.clamp(1, 200);
        let mut listed = 0usize;
        for filter in filters {
            let mut q = RowQuery::new(page_size);
            q.filter = filter;
            q.include_deleted = true;
            loop {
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
                    Some(next) if listed < MAX_RECORDS_PER_RUN => q.after = Some(next),
                    Some(_) => {
                        out.more = true;
                        return Ok(out);
                    }
                    None => break,
                }
            }
        }
        Ok(out)
    }

    /// Rewrites one row and its history in one change set (retried when an analyst changes
    /// the row meanwhile). Returns whether the row changed and how many snapshots did.
    async fn rewrite_row<E: Entity>(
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
            if E::TABLE.history {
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

/// The host address of a network column, when it is one address.
pub(super) fn host_of_net(n: Option<IpNet>) -> Option<IpAddr> {
    n.filter(|n| n.prefix_len() == n.max_prefix_len())
        .map(|n| canonical(n.addr()))
}
