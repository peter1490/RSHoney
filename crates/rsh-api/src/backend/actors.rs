//! Actors and campaigns on the rows the workers' cluster stage writes (rsh-store's `actors`,
//! `actor_links` and `campaigns` tables), with the pipeline's session summaries (`sessions`,
//! by `actor_id` and by the cluster's `session` links) for the facts the clustering engine
//! keeps per source.
//!
//! Lists whose filter and sort map onto the table's columns (identifier, first and last
//! activity, cohesion) are paged at the store; every other list is evaluated in memory over a
//! bounded scan of the most recent rows ([`super::BackendLimits::max_collection_scan`], at most
//! [`MAX_SCAN`]). Each summary reads at most [`MAX_LINKS`] links and [`MAX_SESSIONS`] session
//! rows.
//!
//! Analyst operations (merge, split, pin, rename, notes, undo) belong to the clustering engine,
//! which this adapter does not reach: they are refused with a conflict that says so, and the
//! operation log is empty.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::ids::kind as core;
use rsh_core::vocab::SourceClass;
use rsh_core::{ActorId, CampaignId, SessionId, Timestamp};
use rsh_store::state::model::{
    Actor as ActorRow, ActorLink, Campaign as CampaignRow, CampaignStatus,
};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    Cond, Entity, ListQuery as StateQuery, RowFilter, SessionRow, StateStore, StateStoreExt,
    StoredRow, TextOp, Versioned,
};
use serde_json::Value;

use super::rows::{Col, RowMap, id_codec, page};
use super::store_error;
use crate::etag::etag;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::modules::actors::model::*;
use crate::modules::actors::store::{
    ACTOR_KIND, AnalystOp, ClusterOpError, ClusterPort, OpOutcome, sort_timeline,
};
use crate::store::StoreError;

/// Most rows a list evaluated in memory scans.
pub const MAX_SCAN: usize = 2_000;
/// Most links read per actor or campaign.
pub const MAX_LINKS: u32 = 500;
/// Most session rows read per actor.
pub const MAX_SESSIONS: u32 = 200;
/// Most items of a list inside a summary.
const MAX_LIST: usize = 200;
const MAX_ADDRESSES: usize = 50;

const OPS_REFUSED: &str = "analyst operations are applied by the clustering engine, which this \
                           API deployment does not reach";

fn actor_map() -> RowMap {
    RowMap {
        table: ActorRow::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col::new("first_seen", "first_seen"),
            Col::new("last_seen", "last_seen"),
            Col::new("cohesion", "confidence"),
        ],
        free_text: Vec::new(),
        id: id_codec::<core::Actor>(),
    }
}

fn campaign_map() -> RowMap {
    RowMap {
        table: CampaignRow::TABLE,
        columns: vec![
            Col::new("id", "id"),
            Col::new("start", "first_seen"),
            Col::new("last_seen", "last_seen"),
        ],
        free_text: Vec::new(),
        id: id_codec::<core::Campaign>(),
    }
}

fn decode<E: Entity>(row: &StoredRow) -> Result<Versioned<E>, StoreError> {
    let id = rsh_core::ids::Id::<E::Kind>::from_uuid(row.id)
        .map_err(|e| StoreError::Unavailable(format!("{} row id: {e}", E::TABLE.name)))?;
    let record = E::from_row(id, row.values.clone())
        .map_err(|e| StoreError::Unavailable(format!("{} row: {e}", E::TABLE.name)))?;
    Ok(Versioned {
        record,
        meta: row.meta,
    })
}

fn revision(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// What the store knows about one actor.
#[derive(Default)]
struct Facts {
    links: Vec<ActorLink>,
    sessions: Vec<SessionRow>,
    session_total: u64,
}

impl Facts {
    /// Member sources: the cluster's links, then the sessions' addresses.
    fn sources(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .links
            .iter()
            .filter(|l| l.target_kind == "source" && l.relation == "member")
            .map(|l| l.target.clone())
            .collect();
        out.extend(
            self.sessions
                .iter()
                .filter_map(|s| s.source_ip.map(|ip| ip.to_string())),
        );
        out
    }

    fn linked(&self, kind: &str, relation: &str) -> Vec<&str> {
        self.links
            .iter()
            .filter(|l| l.target_kind == kind && l.relation == relation)
            .map(|l| l.target.as_str())
            .collect()
    }
}

/// Values carried by the sessions of each source, counted by source.
fn counted<'a>(
    rows: &'a [SessionRow],
    f: impl Fn(&'a SessionRow) -> Vec<&'a str>,
) -> Vec<ValueCount> {
    let mut by_value: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for s in rows {
        let src = s.source_ip.map(|i| i.to_string()).unwrap_or_default();
        for v in f(s) {
            by_value.entry(v).or_default().insert(src.clone());
        }
    }
    let mut out: Vec<ValueCount> = by_value
        .into_iter()
        .map(|(v, s)| ValueCount {
            value: v.to_owned(),
            sources: u64::try_from(s.len()).unwrap_or(u64::MAX),
        })
        .collect();
    out.sort_by(|a, b| {
        b.sources
            .cmp(&a.sources)
            .then_with(|| a.value.cmp(&b.value))
    });
    out.truncate(MAX_LIST);
    out
}

fn distinct<'a>(it: impl Iterator<Item = &'a str>) -> Vec<String> {
    let set: BTreeSet<&str> = it.filter(|s| !s.is_empty()).collect();
    set.into_iter().take(MAX_LIST).map(str::to_owned).collect()
}

fn status_of(v: &Versioned<ActorRow>) -> ActorStatus {
    let tags = &v.record.tags;
    if tags.iter().any(|t| t.starts_with("merged_into:")) {
        ActorStatus::Merged
    } else if v.meta.deleted_at.is_some() || tags.iter().any(|t| t == "retired") {
        ActorStatus::Retired
    } else {
        ActorStatus::Live
    }
}

/// [`ClusterPort`] on the cluster stage's rows.
pub struct StoreClusterPort {
    state: Arc<dyn StateStore>,
    max_scan: usize,
    actors: RowMap,
    campaigns: RowMap,
}

impl StoreClusterPort {
    /// Over `state`; lists evaluated in memory scan at most `max_scan` rows (capped at
    /// [`MAX_SCAN`]).
    pub fn new(state: Arc<dyn StateStore>, max_scan: usize) -> Self {
        Self {
            state,
            max_scan: max_scan.clamp(1, MAX_SCAN),
            actors: actor_map(),
            campaigns: campaign_map(),
        }
    }

    async fn facts(&self, id: ActorId) -> Result<Facts, StoreError> {
        let by_actor = || Cond::Eq("actor_id".into(), SqlValue::Uuid(id.uuid()));
        let links = self
            .state
            .list::<ActorLink>(&StateQuery::new(MAX_LINKS).when(by_actor()))
            .await
            .map_err(store_error)?
            .items
            .into_iter()
            .map(|v| v.record)
            .collect::<Vec<_>>();
        let mut q = StateQuery::new(MAX_SESSIONS).when(by_actor());
        q.descending = true;
        let mut sessions: Vec<SessionRow> = self
            .state
            .list::<SessionRow>(&q)
            .await
            .map_err(store_error)?
            .items
            .into_iter()
            .map(|v| v.record)
            .collect();
        let session_total = self
            .state
            .count_rows(SessionRow::TABLE, &[by_actor()], false)
            .await
            .map_err(store_error)?;
        // Sessions the cluster linked before the summary named the actor.
        let mut have: BTreeSet<SessionId> = sessions.iter().map(|s| s.id).collect();
        let mut extra = 0u64;
        for l in links
            .iter()
            .filter(|l| l.target_kind == "session" && l.relation == "member")
        {
            let Ok(sid) = l.target.parse::<SessionId>() else {
                continue;
            };
            if have.contains(&sid) {
                continue;
            }
            extra = extra.saturating_add(1);
            if sessions.len() >= MAX_SESSIONS as usize {
                continue;
            }
            if let Some(s) = self
                .state
                .get::<SessionRow>(sid)
                .await
                .map_err(store_error)?
            {
                have.insert(sid);
                sessions.push(s.record);
            }
        }
        sessions.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(Facts {
            links,
            sessions,
            session_total: session_total.saturating_add(extra),
        })
    }

    /// The live actor whose cluster label is `label`.
    async fn by_label(&self, label: &str) -> Result<Option<ActorId>, StoreError> {
        let q = StateQuery::new(1).when(Cond::Eq("label".into(), SqlValue::Text(label.to_owned())));
        Ok(self
            .state
            .list::<ActorRow>(&q)
            .await
            .map_err(store_error)?
            .items
            .first()
            .map(|v| v.record.id))
    }

    async fn summary(
        &self,
        v: &Versioned<ActorRow>,
        f: &Facts,
    ) -> Result<ActorSummary, StoreError> {
        let a = &v.record;
        let sources = f.sources();
        let mut addresses: BTreeSet<IpAddr> = sources
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect();
        addresses.extend(f.sessions.iter().filter_map(|s| s.source_ip));
        let classes: BTreeSet<SourceClass> = f
            .sessions
            .iter()
            .filter_map(|s| s.source_class.as_deref().and_then(|c| c.parse().ok()))
            .collect();
        let merged_into = match f.linked("actor", "merged_into").first() {
            Some(label) => self.by_label(label).await?,
            None => None,
        };
        let session_count = u64::try_from(f.sessions.len()).unwrap_or(u64::MAX);
        Ok(ActorSummary {
            id: a.id,
            name: None,
            status: status_of(v),
            source_count: u64::try_from(sources.len()).unwrap_or(u64::MAX),
            sessions: f.session_total.max(session_count),
            first_seen: Some(a.first_seen),
            last_seen: Some(a.last_seen),
            source_classes: classes.into_iter().collect(),
            addresses: addresses.into_iter().take(MAX_ADDRESSES).collect(),
            vulns: distinct(
                f.sessions
                    .iter()
                    .flat_map(|s| s.vulns.iter().map(String::as_str)),
            ),
            tools: distinct(f.sessions.iter().filter_map(|s| s.tool.as_deref())),
            techniques: distinct(
                f.sessions
                    .iter()
                    .flat_map(|s| s.techniques.iter().map(String::as_str)),
            ),
            decoys: distinct(f.sessions.iter().filter_map(|s| s.decoy_id.as_deref())),
            cohesion: a
                .confidence
                .is_finite()
                .then_some(a.confidence.clamp(0.0, 1.0)),
            review_required: a.tags.iter().any(|t| t == "review_required"),
            note_count: 0,
            merged_into,
            created_at: v.meta.created_at,
            updated_at: v.meta.updated_at,
            revision: revision(v.meta.revision),
            etag: etag(ACTOR_KIND, &a.id.to_string(), revision(v.meta.revision)),
        })
    }

    /// The summary of each row, with its member sources for the `source` filter.
    async fn summaries(
        &self,
        rows: &[Versioned<ActorRow>],
    ) -> Result<Vec<(ActorSummary, Vec<String>)>, StoreError> {
        let mut out = Vec::with_capacity(rows.len());
        for v in rows {
            let f = self.facts(v.record.id).await?;
            let s = self.summary(v, &f).await?;
            out.push((s, f.sources().into_iter().take(MAX_LIST).collect()));
        }
        Ok(out)
    }

    /// The most recent rows of `E` (at most the scan bound), deleted ones when `deleted`.
    async fn scan<E: Entity>(&self, deleted: bool) -> Result<Vec<Versioned<E>>, StoreError> {
        let mut out = Vec::new();
        let mut q = StateQuery::new(u32::try_from(self.max_scan.min(1_000)).unwrap_or(1_000));
        q.descending = true;
        q.include_deleted = deleted;
        while out.len() < self.max_scan {
            let page = self.state.list::<E>(&q).await.map_err(store_error)?;
            let n = page.items.len();
            out.extend(page.items);
            match page.next {
                Some(after) if n > 0 => q.after = Some(after),
                _ => break,
            }
        }
        out.truncate(self.max_scan);
        Ok(out)
    }

    async fn campaign_summary(
        &self,
        v: &Versioned<CampaignRow>,
    ) -> Result<(CampaignSummary, Vec<(ActorLink, Versioned<ActorRow>)>), StoreError> {
        let c = &v.record;
        let q = StateQuery::new(MAX_LINKS)
            .when(Cond::Eq(
                "target_kind".into(),
                SqlValue::Text("campaign".into()),
            ))
            .when(Cond::Eq("target".into(), SqlValue::Text(c.name.clone())));
        let links = self
            .state
            .list::<ActorLink>(&q)
            .await
            .map_err(store_error)?
            .items;
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        let mut sources = 0u64;
        for l in links {
            if !seen.insert(l.record.actor_id) {
                continue;
            }
            let Some(a) = self
                .state
                .get::<ActorRow>(l.record.actor_id)
                .await
                .map_err(store_error)?
            else {
                continue;
            };
            let n = self
                .state
                .count_rows(
                    ActorLink::TABLE,
                    &[
                        Cond::Eq("actor_id".into(), SqlValue::Uuid(a.record.id.uuid())),
                        Cond::Eq("target_kind".into(), SqlValue::Text("source".into())),
                    ],
                    false,
                )
                .await
                .map_err(store_error)?;
            sources = sources.saturating_add(n);
            members.push((l.record, a));
        }
        let themes: Vec<CampaignTheme> = c
            .tags
            .iter()
            .filter_map(|t| {
                let (kind, value) = t.split_once(':')?;
                Some(CampaignTheme {
                    kind: kind.parse().ok()?,
                    value: value.to_owned(),
                })
            })
            .take(MAX_LIST)
            .collect();
        let vulns = themes
            .iter()
            .filter(|t| t.kind == ThemeKind::Vuln)
            .map(|t| t.value.clone())
            .collect();
        let ongoing = c.status == CampaignStatus::Active && v.meta.deleted_at.is_none();
        let actor_ids: Vec<ActorId> = members
            .iter()
            .filter(|(_, a)| status_of(a) == ActorStatus::Live)
            .map(|(_, a)| a.record.id)
            .collect();
        Ok((
            CampaignSummary {
                id: c.id,
                ongoing,
                start: c.first_seen,
                end: (!ongoing).then_some(c.last_seen),
                last_seen: c.last_seen,
                themes,
                vulns,
                products: Vec::new(),
                tools: Vec::new(),
                techniques: Vec::new(),
                actor_count: u64::try_from(members.len()).unwrap_or(u64::MAX),
                actor_ids,
                source_count: sources,
            },
            members,
        ))
    }

    async fn summaries_page(
        &self,
        rows: Vec<Versioned<ActorRow>>,
        next: Option<crate::list::CursorPos>,
    ) -> Result<PageOut<ActorSummary>, StoreError> {
        let items = self
            .summaries(&rows)
            .await?
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        Ok(PageOut {
            items,
            next,
            total: None,
        })
    }
}

/// `items` evaluated against `query` in memory: `(id, document, item)`.
fn in_memory<T: Clone>(items: &[(String, Value, T)], query: &ListQuery) -> PageOut<T> {
    let sel = select(items.iter().map(|(k, d, _)| (k.as_str(), d)), query);
    let index: BTreeMap<&str, &T> = items.iter().map(|(k, _, t)| (k.as_str(), t)).collect();
    PageOut {
        items: sel
            .ids
            .iter()
            .filter_map(|k| index.get(k.as_str()).map(|t| (*t).clone()))
            .collect(),
        next: sel.next,
        total: Some(sel.total),
    }
}

fn to_doc<T: serde::Serialize>(t: &T) -> Result<Value, StoreError> {
    serde_json::to_value(t).map_err(|e| StoreError::Unavailable(format!("encoding: {e}")))
}

fn role_of(relation: &str) -> CampaignRole {
    relation.parse().unwrap_or(CampaignRole::Participant)
}

impl ClusterPort for StoreClusterPort {
    fn list_actors<'a>(
        &'a self,
        query: &'a ListQuery,
        include_retired: bool,
    ) -> BoxFuture<'a, Result<PageOut<ActorSummary>, StoreError>> {
        Box::pin(async move {
            let current = RowFilter::Not(Box::new(RowFilter::Or(vec![
                RowFilter::text("tags", TextOp::Prefix, "merged_into:"),
                RowFilter::text("tags", TextOp::Equals, "retired"),
            ])));
            let extra = if include_retired {
                RowFilter::All
            } else {
                current
            };
            if let Some((rows, next)) =
                page(self.state.as_ref(), &self.actors, query, extra).await?
            {
                let rows = rows
                    .iter()
                    .map(decode::<ActorRow>)
                    .collect::<Result<Vec<_>, _>>()?;
                return self.summaries_page(rows, next).await;
            }
            // Not expressible on the columns: a bounded scan, evaluated in memory.
            let rows = self.scan::<ActorRow>(include_retired).await?;
            let mut docs = Vec::with_capacity(rows.len());
            for (s, members) in self.summaries(&rows).await? {
                if !include_retired && s.status != ActorStatus::Live {
                    continue;
                }
                let mut doc = to_doc(&s)?;
                if let Value::Object(m) = &mut doc {
                    m.insert(
                        "member_sources".into(),
                        Value::Array(members.into_iter().map(Value::String).collect()),
                    );
                }
                docs.push((s.id.to_string(), doc, s));
            }
            Ok(in_memory(&docs, query))
        })
    }

    fn actor<'a>(&'a self, id: ActorId) -> BoxFuture<'a, Result<Option<ActorDetail>, StoreError>> {
        Box::pin(async move {
            let Some(v) = self
                .state
                .get_any::<ActorRow>(id)
                .await
                .map_err(store_error)?
            else {
                return Ok(None);
            };
            let f = self.facts(id).await?;
            let summary = self.summary(&v, &f).await?;
            let mut per_source: BTreeMap<String, SourceView> = BTreeMap::new();
            for src in f.sources() {
                per_source.insert(
                    src.clone(),
                    SourceView {
                        source: src,
                        first_seen: v.record.first_seen,
                        last_seen: v.record.last_seen,
                        class: None,
                        sessions: 0,
                    },
                );
            }
            let mut first_of: BTreeMap<String, Timestamp> = BTreeMap::new();
            for s in &f.sessions {
                let Some(ip) = s.source_ip.map(|i| i.to_string()) else {
                    continue;
                };
                let e = per_source.entry(ip.clone()).or_insert(SourceView {
                    source: ip.clone(),
                    first_seen: s.started_at,
                    last_seen: s.last_seen,
                    class: None,
                    sessions: 0,
                });
                let first = first_of.entry(ip).or_insert(s.started_at);
                *first = (*first).min(s.started_at);
                e.first_seen = *first;
                e.last_seen = if e.sessions == 0 {
                    s.last_seen
                } else {
                    e.last_seen.max(s.last_seen)
                };
                e.sessions = e.sessions.saturating_add(1);
                if e.class.is_none() {
                    e.class = s.source_class.as_deref().and_then(|c| c.parse().ok());
                }
            }
            let mut sources: Vec<SourceView> = per_source.into_values().collect();
            sources.sort_by(|x, y| {
                y.last_seen
                    .cmp(&x.last_seen)
                    .then_with(|| x.source.cmp(&y.source))
            });
            let sources_truncated = sources.len() > 500;
            sources.truncate(500);

            let mut fp: BTreeMap<(FingerprintKind, String), BTreeSet<String>> = BTreeMap::new();
            for s in &f.sessions {
                let src = s.source_ip.map(|i| i.to_string()).unwrap_or_default();
                for (kind, value) in [
                    (FingerprintKind::TlsClient, &s.ja3),
                    (FingerprintKind::TlsClient, &s.ja4),
                    (FingerprintKind::SshClient, &s.hassh),
                ] {
                    if let Some(v) = value.as_deref().filter(|v| !v.is_empty()) {
                        fp.entry((kind, v.to_owned()))
                            .or_default()
                            .insert(src.clone());
                    }
                }
            }
            let mut fingerprints: Vec<FingerprintCount> = fp
                .into_iter()
                .map(|((kind, value), s)| FingerprintCount {
                    kind,
                    value,
                    sources: u64::try_from(s.len()).unwrap_or(u64::MAX),
                })
                .collect();
            fingerprints.sort_by(|a, b| {
                b.sources
                    .cmp(&a.sources)
                    .then_with(|| a.value.cmp(&b.value))
            });
            fingerprints.truncate(MAX_LIST);

            let asns: BTreeSet<u32> = f
                .sessions
                .iter()
                .filter_map(|s| s.asn.and_then(|a| u32::try_from(a).ok()))
                .collect();
            let mut campaigns = Vec::new();
            for l in f.links.iter().filter(|l| l.target_kind == "campaign") {
                let q = StateQuery::new(1)
                    .when(Cond::Eq("name".into(), SqlValue::Text(l.target.clone())));
                if let Some(c) = self
                    .state
                    .list::<CampaignRow>(&q)
                    .await
                    .map_err(store_error)?
                    .items
                    .first()
                {
                    campaigns.push(CampaignRef {
                        id: c.record.id,
                        role: role_of(&l.relation),
                        ongoing: c.record.status == CampaignStatus::Active,
                    });
                }
            }
            let split_from = match f.linked("actor", "split_from").first() {
                Some(label) => self.by_label(label).await?,
                None => None,
            };
            let absorbed = {
                let q = StateQuery::new(MAX_LINKS)
                    .when(Cond::Eq(
                        "target_kind".into(),
                        SqlValue::Text("actor".into()),
                    ))
                    .when(Cond::Eq(
                        "target".into(),
                        SqlValue::Text(v.record.label.clone()),
                    ));
                let mut out: Vec<ActorId> = self
                    .state
                    .list::<ActorLink>(&q)
                    .await
                    .map_err(store_error)?
                    .items
                    .into_iter()
                    .filter(|l| l.record.relation == "merged_into")
                    .map(|l| l.record.actor_id)
                    .collect();
                out.sort();
                out.dedup();
                out
            };
            let mut timeline: Vec<TimelineEntry> = f
                .sessions
                .iter()
                .map(|s| TimelineEntry {
                    at: s.started_at,
                    kind: TimelineKind::Session,
                    detail: format!(
                        "session from {} on {}",
                        s.source_ip
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "?".into()),
                        s.decoy_id.as_deref().unwrap_or("?")
                    ),
                    session: Some(s.id),
                    operation: None,
                })
                .collect();
            timeline.extend(sources.iter().map(|s| TimelineEntry {
                at: s.first_seen,
                kind: TimelineKind::FirstSeen,
                detail: format!("source {} first seen", s.source),
                session: None,
                operation: None,
            }));
            sort_timeline(&mut timeline);
            Ok(Some(ActorDetail {
                infrastructure: Infrastructure {
                    addresses: summary.addresses.clone(),
                    networks: Vec::new(),
                    autonomous_systems: asns.into_iter().take(MAX_LIST).collect(),
                    hosting: Vec::new(),
                },
                summary,
                sources,
                sources_truncated,
                fingerprints,
                tool_counts: counted(&f.sessions, |s| s.tool.as_deref().into_iter().collect()),
                decoy_counts: counted(&f.sessions, |s| s.decoy_id.as_deref().into_iter().collect()),
                products: counted(&f.sessions, |s| s.profile.as_deref().into_iter().collect()),
                attack: counted(&f.sessions, |s| {
                    s.techniques.iter().map(String::as_str).collect()
                }),
                honeytokens: HoneytokenUse::default(),
                intel_refs: Vec::new(),
                notes: Vec::new(),
                lineage: Lineage {
                    merged_into: None,
                    split_from,
                    absorbed,
                },
                campaigns,
                timeline,
                recent_sessions: Vec::new(),
                recent_sessions_total: None,
            })
            .map(|mut d| {
                d.lineage.merged_into = d.summary.merged_into;
                d
            }))
        })
    }

    fn apply<'a>(&'a self, _op: AnalystOp) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move {
            Err(ClusterOpError::Conflict {
                op: None,
                message: OPS_REFUSED.into(),
            })
        })
    }

    fn undo<'a>(
        &'a self,
        _op: ActorOpId,
        _author: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move {
            Err(ClusterOpError::Conflict {
                op: None,
                message: OPS_REFUSED.into(),
            })
        })
    }

    fn operation<'a>(
        &'a self,
        _op: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ActorOperation>, StoreError>> {
        Box::pin(async move { Ok(None) })
    }

    fn operations<'a>(
        &'a self,
        _query: &'a ListQuery,
        _actor: Option<ActorId>,
    ) -> BoxFuture<'a, Result<PageOut<ActorOperation>, StoreError>> {
        Box::pin(async move {
            Ok(PageOut {
                items: Vec::new(),
                next: None,
                total: Some(0),
            })
        })
    }

    fn list_campaigns<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CampaignSummary>, StoreError>> {
        Box::pin(async move {
            if let Some((rows, next)) =
                page(self.state.as_ref(), &self.campaigns, query, RowFilter::All).await?
            {
                let mut items = Vec::with_capacity(rows.len());
                for r in &rows {
                    let v = decode::<CampaignRow>(r)?;
                    items.push(self.campaign_summary(&v).await?.0);
                }
                return Ok(PageOut {
                    items,
                    next,
                    total: None,
                });
            }
            let rows = self.scan::<CampaignRow>(false).await?;
            let mut docs = Vec::with_capacity(rows.len());
            for v in &rows {
                let s = self.campaign_summary(v).await?.0;
                docs.push((s.id.to_string(), to_doc(&s)?, s));
            }
            Ok(in_memory(&docs, query))
        })
    }

    fn campaign<'a>(
        &'a self,
        id: CampaignId,
    ) -> BoxFuture<'a, Result<Option<Campaign>, StoreError>> {
        Box::pin(async move {
            let Some(v) = self
                .state
                .get::<CampaignRow>(id)
                .await
                .map_err(store_error)?
            else {
                return Ok(None);
            };
            let (summary, members) = self.campaign_summary(&v).await?;
            let mut actors = Vec::with_capacity(members.len());
            let first = members.iter().map(|(_, a)| a.record.first_seen).min();
            for (link, a) in members.iter().take(MAX_LIST) {
                let f = self.facts(a.record.id).await?;
                actors.push(CampaignActorView {
                    actor: Some(a.record.id),
                    name: None,
                    role: role_of(&link.relation),
                    originator: first == Some(a.record.first_seen),
                    sources: f.sources().into_iter().take(MAX_ADDRESSES).collect(),
                    first: a.record.first_seen,
                    last: a.record.last_seen,
                });
            }
            Ok(Some(Campaign {
                summary,
                decoy_groups: Vec::new(),
                actors,
                resumptions: Vec::new(),
                participants_dropped: 0,
            }))
        })
    }
}
