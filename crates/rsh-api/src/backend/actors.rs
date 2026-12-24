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
//! Analyst operations: names and notes (and their undo) are kept by the API when an operation
//! log is attached ([`StoreClusterPort::with_analyst_log`]): an overlay document per actor and
//! a log of operations on the state store, with the same rules as the in-memory port (author,
//! reason and time recorded; an undo refused while a later operation in force changed the same
//! actor). Merge, split and pins re-partition sources, which only the clustering engine in the
//! workers does. With a queue attached ([`StoreClusterPort::with_queue`]) they are written as
//! requests to the engine's queue (keyed documents in namespace [`CLUSTER_OPS_NAMESPACE`],
//! the shape the workers' cluster stage reads: `id`, `actor` (the cluster's identifier, the
//! row's `label`), `expected_revision`, `action` (the serde form of
//! `rsh_cluster::AnalystAction`), `requested_by`, `requested_at`, `status` `pending`, `detail`,
//! `new_actors`) and served as [`ClusterOperation`]s once the engine marks them `applied` or
//! `refused`; without one they are refused with a conflict that says so.
//!
//! Mapping: actor identifiers become the rows' cluster labels (and back, for the actors the
//! engine created); a source that is an address becomes `source:<address>`, a session
//! identifier `session:<id>`, a source already prefixed stays as given. The cluster revision
//! the request expects is the actor row's `cluster_revision:<n>` tag when the row carries one
//! and the caller sent `If-Match` (otherwise `null`: the engine applies whatever the revision).
//! An applied request's `detail` is the engine's operation identifier, served as
//! `engine_operation`. The undo of an applied request is queued as `{"action": "undo", "op": …}`
//! naming the queue request identifier, which the workers resolve to the engine's operation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::ids::kind as core;
use rsh_core::ports::{ActorStateStore, SwapOutcome};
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

use super::rows::{Col, RowMap, id_codec, page, total};
use super::store_error;
use crate::etag::etag;
use crate::list::eval::select;
use crate::list::{ListQuery, PageOut};
use crate::modules::actors::model::*;
use crate::modules::actors::store::{
    ACTOR_KIND, AnalystOp, ClusterOpError, ClusterOpStatus, ClusterOperation, ClusterPort,
    OpOutcome, Submission, sort_timeline,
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
/// Members of a campaign whose sessions give its products, tools and techniques.
const MAX_CAMPAIGN_ACTORS: usize = 20;
/// Sessions read per member for that.
const MAX_CAMPAIGN_SESSIONS: u32 = 50;
const MAX_ADDRESSES: usize = 50;
/// The tag of a row absorbed by another, followed by the survivor's name.
const MERGED_INTO: &str = "merged_into:";
/// Most merges followed from an absorbed campaign.
const MAX_MERGE_HOPS: usize = 32;

const OPS_REFUSED: &str = "analyst operations are applied by the clustering engine, which this \
                           API deployment does not reach";
const PARTITION_REFUSED: &str = "merge, split and pins are applied by the clustering engine \
                                 (rsh-cluster, in the workers), which this API deployment does \
                                 not reach; names and notes are kept here";
/// Most notes per actor.
pub const MAX_NOTES: usize = 1_000;
/// Most operations scanned to list the log.
pub const MAX_OPERATIONS: usize = 100_000;

/// Namespace of the clustering engine's request queue.
pub const CLUSTER_OPS_NAMESPACE: &str = "cluster_ops";
/// Largest queued request read back, bytes.
const MAX_QUEUE_DOC: usize = 65_536;
/// Most created actors mapped back to rows per request.
const MAX_NEW_ACTORS: usize = 64;

/// The clustering engine's request queue.
pub struct ClusterQueue {
    /// Keyed documents shared with the workers (revisions required).
    pub docs: Arc<dyn ActorStateStore>,
    /// Namespace ([`CLUSTER_OPS_NAMESPACE`] unless the workers are configured otherwise).
    pub namespace: String,
    /// Clock and identifiers.
    pub env: Arc<dyn rsh_base::Env>,
}

fn queue_error(e: impl std::fmt::Display) -> StoreError {
    StoreError::Unavailable(format!("cluster operation queue: {e}"))
}

fn cluster_actor(label: &str) -> Result<rsh_cluster::ActorId, ClusterOpError> {
    rsh_cluster::ActorId::new(label).map_err(|e| ClusterOpError::Invalid {
        field: "actor",
        message: format!("the actor has no cluster identifier the engine accepts: {e}"),
    })
}

/// The engine's source identifier of an API source.
fn cluster_source(field: &'static str, s: &str) -> Result<rsh_cluster::SourceId, ClusterOpError> {
    let id = if s.starts_with("source:") || s.starts_with("session:") {
        s.to_owned()
    } else if s.parse::<SessionId>().is_ok() {
        format!("session:{s}")
    } else {
        format!("source:{s}")
    };
    rsh_cluster::SourceId::new(&id).map_err(|e| ClusterOpError::Invalid {
        field,
        message: e.to_string(),
    })
}

/// The cluster revision an actor row carries (`cluster_revision:<n>` tag).
fn cluster_revision(row: &ActorRow) -> Option<u64> {
    row.tags
        .iter()
        .filter_map(|t| t.strip_prefix("cluster_revision:"))
        .filter_map(|n| n.parse::<u64>().ok())
        .max()
}

/// What the API keeps about an actor on top of the cluster's rows: its analyst name and notes.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorOverlay {
    /// Analyst-given name.
    #[serde(default)]
    pub name: Option<String>,
    /// Notes, oldest first.
    #[serde(default)]
    pub notes: Vec<NoteView>,
}

/// A logged operation and what it replaced (the undo restores it).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggedOperation {
    /// The operation as served.
    pub operation: ActorOperation,
    /// The name before a rename.
    #[serde(default)]
    pub previous_name: Option<String>,
}

/// Where the analyst overlay and the operation log are kept.
pub struct AnalystLog {
    /// Overlay per actor (keyed by actor identifier).
    pub overlays: Arc<dyn crate::store::Repository<ActorOverlay>>,
    /// Operations (keyed by operation identifier).
    pub operations: Arc<dyn crate::store::Repository<LoggedOperation>>,
    /// Clock and identifiers.
    pub env: Arc<dyn rsh_base::Env>,
}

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
    analyst: Option<AnalystLog>,
    queue: Option<ClusterQueue>,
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
            analyst: None,
            queue: None,
        }
    }

    /// Queues merge, split and pins (and their undo) for the clustering engine on `queue`.
    pub fn with_queue(mut self, queue: ClusterQueue) -> Self {
        self.queue = Some(queue);
        self
    }

    /// The live row of `id`.
    async fn row_of(&self, id: ActorId) -> Result<Versioned<ActorRow>, ClusterOpError> {
        self.state
            .get::<ActorRow>(id)
            .await
            .map_err(store_error)?
            .ok_or(ClusterOpError::NotFound("actor"))
    }

    /// Writes a pending request.
    async fn enqueue(
        &self,
        q: &ClusterQueue,
        context: Option<ActorId>,
        label: String,
        expected_revision: Option<u64>,
        action: rsh_cluster::AnalystAction,
        author: &str,
    ) -> Result<ClusterOperation, ClusterOpError> {
        let id = ActorOpId::generate(q.env.as_ref());
        let now = Timestamp::now(q.env.as_ref());
        let action_value = serde_json::to_value(&action).map_err(queue_error)?;
        let kind = action_value
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let doc = serde_json::json!({
            "id": id.to_string(),
            "actor": label,
            "expected_revision": expected_revision,
            "action": action_value,
            "requested_by": author,
            "requested_at": now,
            "status": "pending",
            "detail": null,
            "new_actors": [],
        });
        let bytes = serde_json::to_vec(&doc).map_err(queue_error)?;
        match q
            .docs
            .compare_and_swap(
                &q.namespace,
                &id.to_string(),
                None,
                Bytes::from(bytes),
                None,
            )
            .await
            .map_err(queue_error)?
        {
            SwapOutcome::Applied { .. } => {}
            SwapOutcome::Conflict { .. } => {
                return Err(ClusterOpError::Store(queue_error(
                    "a request with this identifier exists",
                )));
            }
        }
        Ok(ClusterOperation {
            id,
            status: ClusterOpStatus::Pending,
            actor: context,
            cluster_actor: label,
            kind,
            action: action_value,
            expected_revision,
            requested_by: author.to_owned(),
            requested_at: now,
            detail: None,
            engine_operation: None,
            current_revision: None,
            new_actors: Vec::new(),
            new_actor_ids: Vec::new(),
        })
    }

    /// A queued request as the engine left it.
    async fn queued(
        &self,
        q: &ClusterQueue,
        id: ActorOpId,
    ) -> Result<Option<ClusterOperation>, StoreError> {
        let Some(bytes) = q
            .docs
            .get(&q.namespace, &id.to_string())
            .await
            .map_err(queue_error)?
        else {
            return Ok(None);
        };
        if bytes.len() > MAX_QUEUE_DOC {
            return Err(queue_error("request document too large"));
        }
        let doc: Value = serde_json::from_slice(&bytes).map_err(queue_error)?;
        let text = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_owned);
        let status = match text("status").as_deref() {
            Some("applied") => ClusterOpStatus::Applied,
            Some("refused") => ClusterOpStatus::Refused,
            _ => ClusterOpStatus::Pending,
        };
        let label = crate::error::clip(&text("actor").unwrap_or_default(), 256);
        let action = doc.get("action").cloned().unwrap_or(Value::Null);
        let kind = action
            .get("action")
            .and_then(Value::as_str)
            .map(|k| crate::error::clip(k, 64))
            .unwrap_or_default();
        let detail = text("detail").map(|d| crate::error::clip(&d, 1024));
        let current_revision = match (status, &detail) {
            (ClusterOpStatus::Refused, Some(d)) => d.trim().parse::<u64>().ok(),
            _ => None,
        };
        // An applied request's `detail` is the engine's operation identifier (one token).
        let engine_operation = match (status, &detail) {
            (ClusterOpStatus::Applied, Some(d)) => Some(d.trim())
                .filter(|d| !d.is_empty() && d.len() <= 256 && !d.contains(char::is_whitespace))
                .filter(|d| rsh_cluster::OpId::new(d).is_ok())
                .map(str::to_owned),
            _ => None,
        };
        let new_actors: Vec<String> = doc
            .get("new_actors")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .take(MAX_NEW_ACTORS)
                    .map(|s| crate::error::clip(s, 256))
                    .collect()
            })
            .unwrap_or_default();
        let mut new_actor_ids = Vec::new();
        for l in &new_actors {
            if let Some(a) = self.by_label(l).await? {
                new_actor_ids.push(a);
            }
        }
        Ok(Some(ClusterOperation {
            id,
            status,
            actor: if label.is_empty() {
                None
            } else {
                self.by_label(&label).await?
            },
            cluster_actor: label,
            kind,
            action,
            expected_revision: doc.get("expected_revision").and_then(Value::as_u64),
            requested_by: crate::error::clip(&text("requested_by").unwrap_or_default(), 256),
            requested_at: text("requested_at")
                .and_then(|t| Timestamp::parse(&t).ok())
                .unwrap_or_else(|| Timestamp::now(q.env.as_ref())),
            detail,
            engine_operation,
            current_revision,
            new_actors,
            new_actor_ids,
        }))
    }

    /// Queues merge, split or pins.
    async fn submit_partition(
        &self,
        q: &ClusterQueue,
        op: AnalystOp,
    ) -> Result<ClusterOperation, ClusterOpError> {
        use rsh_cluster::AnalystAction as C;
        let context = self
            .current_summary(op.context)
            .await?
            .ok_or(ClusterOpError::NotFound("actor"))?;
        if op.expect_revision.is_some_and(|r| r != context.revision) {
            return Err(ClusterOpError::Stale);
        }
        self.live_summary(op.context).await?;
        let row = self.row_of(op.context).await?;
        let label = row.record.label.clone();
        let action = match &op.action {
            AnalystAction::Merge { survivor, absorbed } => {
                if *survivor != op.context {
                    return Err(ClusterOpError::Invalid {
                        field: "actors",
                        message: "the actor in the path survives".into(),
                    });
                }
                let mut seen = BTreeSet::from([op.context]);
                let mut actors = vec![cluster_actor(&label)?];
                for a in absorbed {
                    if !seen.insert(*a) {
                        return Err(ClusterOpError::Invalid {
                            field: "actors",
                            message: "an actor is listed twice or is the survivor".into(),
                        });
                    }
                    self.live_summary(*a).await?;
                    actors.push(cluster_actor(&self.row_of(*a).await?.record.label)?);
                }
                C::Merge { actors }
            }
            AnalystAction::Split {
                actor,
                sources,
                name,
                ..
            } => {
                let actor_label = if *actor == op.context {
                    label.clone()
                } else {
                    self.live_summary(*actor).await?;
                    self.row_of(*actor).await?.record.label
                };
                C::Split {
                    actor: cluster_actor(&actor_label)?,
                    sources: sources
                        .iter()
                        .map(|s| cluster_source("sources", s))
                        .collect::<Result<_, _>>()?,
                    name: name.clone(),
                }
            }
            AnalystAction::PinTogether { a, b } => C::PinTogether {
                a: cluster_source("a", a)?,
                b: cluster_source("b", b)?,
            },
            AnalystAction::PinApart { a, b } => C::PinApart {
                a: cluster_source("a", a)?,
                b: cluster_source("b", b)?,
            },
            _ => {
                return Err(ClusterOpError::Invalid {
                    field: "action",
                    message: "not an operation of the clustering engine".into(),
                });
            }
        };
        let expected = op.expect_revision.and(cluster_revision(&row.record));
        self.enqueue(q, Some(op.context), label, expected, action, &op.author)
            .await
    }

    /// Keeps analyst names, notes and their operations in `log`.
    pub fn with_analyst_log(mut self, log: AnalystLog) -> Self {
        self.analyst = Some(log);
        self
    }

    /// The overlay of `id` and its revision (0 when none).
    async fn overlay(&self, id: ActorId) -> Result<(ActorOverlay, u64), StoreError> {
        let Some(log) = &self.analyst else {
            return Ok((ActorOverlay::default(), 0));
        };
        Ok(match log.overlays.get(&id.to_string()).await? {
            Some(v) => (v.value, v.revision),
            None => (ActorOverlay::default(), 0),
        })
    }

    /// Writes the overlay of `id` over revision `rev` (0: absent).
    async fn put_overlay(
        &self,
        log: &AnalystLog,
        id: ActorId,
        rev: u64,
        o: ActorOverlay,
    ) -> Result<(), ClusterOpError> {
        let key = id.to_string();
        let r = if rev == 0 {
            log.overlays.insert(&key, o).await.map(|_| ())
        } else {
            log.overlays.update(&key, rev, o).await.map(|_| ())
        };
        r.map_err(|e| match e {
            StoreError::Conflict { .. } | StoreError::AlreadyExists => ClusterOpError::Stale,
            e => ClusterOpError::Store(e),
        })
    }

    /// The summary of a live actor `id`, or why it cannot be changed.
    async fn live_summary(&self, id: ActorId) -> Result<ActorSummary, ClusterOpError> {
        let v = self
            .state
            .get::<ActorRow>(id)
            .await
            .map_err(store_error)?
            .ok_or(ClusterOpError::NotFound("actor"))?;
        let f = self.facts(id).await?;
        let s = self.summary(&v, &f).await?;
        if s.status != ActorStatus::Live {
            return Err(ClusterOpError::Conflict {
                op: None,
                message: format!("the actor is {}", s.status.as_str()),
            });
        }
        Ok(s)
    }

    async fn current_summary(&self, id: ActorId) -> Result<Option<ActorSummary>, StoreError> {
        let Some(v) = self
            .state
            .get_any::<ActorRow>(id)
            .await
            .map_err(store_error)?
        else {
            return Ok(None);
        };
        let f = self.facts(id).await?;
        Ok(Some(self.summary(&v, &f).await?))
    }

    async fn outcome(
        &self,
        operation: ActorOperation,
        context: ActorId,
    ) -> Result<OpOutcome, ClusterOpError> {
        let mut ids = vec![context];
        ids.extend(operation.actors.iter().copied().filter(|a| *a != context));
        let mut actors = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(s) = self.current_summary(id).await? {
                actors.push(s);
            }
        }
        Ok(OpOutcome { operation, actors })
    }

    async fn record(&self, log: &AnalystLog, entry: LoggedOperation) -> Result<(), ClusterOpError> {
        log.operations
            .insert(&entry.operation.id.to_string(), entry)
            .await
            .map(|_| ())
            .map_err(ClusterOpError::Store)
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
        let (overlay, overlay_rev) = self.overlay(a.id).await?;
        let rev = revision(v.meta.revision).saturating_add(overlay_rev);
        Ok(ActorSummary {
            id: a.id,
            name: overlay.name,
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
            note_count: u64::try_from(overlay.notes.len()).unwrap_or(u64::MAX),
            merged_into,
            created_at: v.meta.created_at,
            updated_at: v.meta.updated_at,
            revision: rev,
            etag: etag(ACTOR_KIND, &a.id.to_string(), rev),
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

    /// The campaign that took `c` in, following later merges: its row carries the tag
    /// `merged_into:<name of the survivor>`, as an absorbed actor's does. `None` when it was
    /// not absorbed, or the campaign named is not stored.
    async fn absorbed_into(&self, c: &CampaignRow) -> Result<Option<CampaignId>, StoreError> {
        let survivor = |tags: &[String]| {
            tags.iter()
                .find_map(|t| t.strip_prefix(MERGED_INTO))
                .map(str::to_owned)
        };
        let mut seen = BTreeSet::from([c.name.clone()]);
        let mut next = survivor(&c.tags);
        let mut found = None;
        while let Some(name) = next.take() {
            // A chain that comes back on itself, or is implausibly long, ends here.
            if seen.len() > MAX_MERGE_HOPS || !seen.insert(name.clone()) {
                break;
            }
            let q = StateQuery::new(1).when(Cond::Eq("name".into(), SqlValue::Text(name)));
            let Some(row) = self
                .state
                .list::<CampaignRow>(&q)
                .await
                .map_err(store_error)?
                .items
                .into_iter()
                .next()
            else {
                break;
            };
            found = Some(row.record.id);
            next = survivor(&row.record.tags);
        }
        Ok(found)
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
        // Products, tools and techniques: from the recent sessions of the first members.
        let mut products: BTreeSet<String> = BTreeSet::new();
        let mut tools: BTreeSet<String> = BTreeSet::new();
        let mut techniques: BTreeSet<String> = BTreeSet::new();
        for (_, a) in members.iter().take(MAX_CAMPAIGN_ACTORS) {
            let mut q = StateQuery::new(MAX_CAMPAIGN_SESSIONS).when(Cond::Eq(
                "actor_id".into(),
                SqlValue::Uuid(a.record.id.uuid()),
            ));
            q.descending = true;
            let rows = self
                .state
                .list::<SessionRow>(&q)
                .await
                .map_err(store_error)?
                .items;
            for r in rows {
                let r = r.record;
                if let Some(p) = r.profile.filter(|p| !p.is_empty())
                    && products.len() < MAX_LIST
                {
                    products.insert(p);
                }
                if let Some(t) = r.tool.filter(|t| !t.is_empty())
                    && tools.len() < MAX_LIST
                {
                    tools.insert(t);
                }
                for t in r.techniques {
                    if techniques.len() >= MAX_LIST {
                        break;
                    }
                    if !t.is_empty() {
                        techniques.insert(t);
                    }
                }
            }
        }
        let merged_into = self.absorbed_into(c).await?;
        let ongoing = merged_into.is_none()
            && c.status == CampaignStatus::Active
            && v.meta.deleted_at.is_none();
        let actor_ids: Vec<ActorId> = members
            .iter()
            .filter(|(_, a)| status_of(a) == ActorStatus::Live)
            .map(|(_, a)| a.record.id)
            .collect();
        Ok((
            CampaignSummary {
                id: c.id,
                merged_into,
                ongoing,
                start: c.first_seen,
                end: (!ongoing).then_some(c.last_seen),
                last_seen: c.last_seen,
                themes,
                vulns,
                products: products.into_iter().collect(),
                tools: tools.into_iter().collect(),
                techniques: techniques.into_iter().collect(),
                actor_count: u64::try_from(members.len()).unwrap_or(u64::MAX),
                actor_ids,
                source_count: sources,
            },
            members,
        ))
    }

    /// `page` of a scan that read `read` rows: with the scan at its bound, more may exist and
    /// the total is not known.
    fn bounded<T>(&self, mut page: PageOut<T>, read: usize) -> PageOut<T> {
        if read >= self.max_scan {
            page.total = None;
        }
        page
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
            let counted = extra.clone();
            if let Some((rows, next)) =
                page(self.state.as_ref(), &self.actors, query, extra).await?
            {
                let rows = rows
                    .iter()
                    .map(decode::<ActorRow>)
                    .collect::<Result<Vec<_>, _>>()?;
                let mut out = self.summaries_page(rows, next).await?;
                out.total = total(self.state.as_ref(), &self.actors, query, counted).await?;
                return Ok(out);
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
            Ok(self.bounded(in_memory(&docs, query), rows.len()))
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
                notes: self.overlay(id).await?.0.notes,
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

    fn apply<'a>(&'a self, op: AnalystOp) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move {
            let Some(log) = &self.analyst else {
                return Err(ClusterOpError::Conflict {
                    op: None,
                    message: OPS_REFUSED.into(),
                });
            };
            let target = match &op.action {
                AnalystAction::Name { actor, .. } | AnalystAction::Annotate { actor, .. } => *actor,
                AnalystAction::Undo { .. } => {
                    return Err(ClusterOpError::Invalid {
                        field: "action",
                        message: "use undo".into(),
                    });
                }
                _ => {
                    return Err(ClusterOpError::Conflict {
                        op: None,
                        message: PARTITION_REFUSED.into(),
                    });
                }
            };
            let context = self
                .current_summary(op.context)
                .await?
                .ok_or(ClusterOpError::NotFound("actor"))?;
            if op.expect_revision.is_some_and(|r| r != context.revision) {
                return Err(ClusterOpError::Stale);
            }
            self.live_summary(target).await?;
            let now = Timestamp::now(log.env.as_ref());
            let op_id = ActorOpId::generate(log.env.as_ref());
            let (mut overlay, rev) = self.overlay(target).await?;
            let mut previous_name = None;
            match &op.action {
                AnalystAction::Name { name, .. } => {
                    previous_name = overlay.name.take();
                    overlay.name = name.clone();
                }
                AnalystAction::Annotate { note, .. } => {
                    if overlay.notes.len() >= MAX_NOTES {
                        return Err(ClusterOpError::Conflict {
                            op: None,
                            message: "the actor has the most notes allowed".into(),
                        });
                    }
                    overlay.notes.push(NoteView {
                        author: op.author.clone(),
                        text: note.clone(),
                        at: now,
                        op: op_id,
                    });
                }
                _ => {}
            }
            let operation = ActorOperation {
                id: op_id,
                at: now,
                author: op.author.clone(),
                reason: op.reason.clone(),
                action: op.action.clone(),
                actors: vec![target],
                active: true,
                undone: None,
            };
            self.put_overlay(log, target, rev, overlay).await?;
            self.record(
                log,
                LoggedOperation {
                    operation: operation.clone(),
                    previous_name,
                },
            )
            .await?;
            self.outcome(operation, op.context).await
        })
    }

    fn undo<'a>(
        &'a self,
        op: ActorOpId,
        author: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move {
            let Some(log) = &self.analyst else {
                return Err(ClusterOpError::Conflict {
                    op: None,
                    message: OPS_REFUSED.into(),
                });
            };
            let key = op.to_string();
            let cur = log
                .operations
                .get(&key)
                .await?
                .ok_or(ClusterOpError::NotFound("operation"))?;
            let rec = cur.value.clone();
            if matches!(rec.operation.action, AnalystAction::Undo { .. }) {
                return Err(ClusterOpError::Conflict {
                    op: Some(op),
                    message: "an undo cannot be undone; apply the operation again".into(),
                });
            }
            if let Some(u) = &rec.operation.undone {
                return Err(ClusterOpError::Conflict {
                    op: Some(u.op),
                    message: "the operation is already undone".into(),
                });
            }
            let touched: BTreeSet<ActorId> = rec.operation.actors.iter().copied().collect();
            if let Some(later) = log
                .operations
                .scan(MAX_OPERATIONS)
                .await?
                .into_iter()
                .map(|(_, v)| v.value.operation)
                .filter(|o| {
                    o.active
                        && o.id != op
                        && (o.at, o.id) > (rec.operation.at, rec.operation.id)
                        && o.actors.iter().any(|a| touched.contains(a))
                })
                .min_by_key(|o| (o.at, o.id))
            {
                return Err(ClusterOpError::Conflict {
                    op: Some(later.id),
                    message: "a later operation changed the same actors; undo it first".into(),
                });
            }
            let now = Timestamp::now(log.env.as_ref());
            let undo_id = ActorOpId::generate(log.env.as_ref());
            for actor in &rec.operation.actors {
                let (mut overlay, rev) = self.overlay(*actor).await?;
                match &rec.operation.action {
                    AnalystAction::Name { .. } => overlay.name = rec.previous_name.clone(),
                    AnalystAction::Annotate { .. } => overlay.notes.retain(|n| n.op != op),
                    _ => continue,
                }
                self.put_overlay(log, *actor, rev, overlay).await?;
            }
            let mut done = rec.clone();
            done.operation.active = false;
            done.operation.undone = Some(UndoInfo {
                op: undo_id,
                author: author.to_owned(),
                reason: reason.to_owned(),
                at: now,
            });
            log.operations
                .update(&key, cur.revision, done)
                .await
                .map_err(|e| match e {
                    StoreError::Conflict { .. } => ClusterOpError::Stale,
                    e => ClusterOpError::Store(e),
                })?;
            let undo = ActorOperation {
                id: undo_id,
                at: now,
                author: author.to_owned(),
                reason: reason.to_owned(),
                action: AnalystAction::Undo { op },
                actors: rec.operation.actors.clone(),
                active: false,
                undone: None,
            };
            self.record(
                log,
                LoggedOperation {
                    operation: undo.clone(),
                    previous_name: None,
                },
            )
            .await?;
            let context = rec
                .operation
                .actors
                .first()
                .copied()
                .ok_or(ClusterOpError::NotFound("actor"))?;
            self.outcome(undo, context).await
        })
    }

    fn operation<'a>(
        &'a self,
        op: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ActorOperation>, StoreError>> {
        Box::pin(async move {
            let Some(log) = &self.analyst else {
                return Ok(None);
            };
            Ok(log
                .operations
                .get(&op.to_string())
                .await?
                .map(|v| v.value.operation))
        })
    }

    fn operations<'a>(
        &'a self,
        query: &'a ListQuery,
        actor: Option<ActorId>,
    ) -> BoxFuture<'a, Result<PageOut<ActorOperation>, StoreError>> {
        Box::pin(async move {
            let Some(log) = &self.analyst else {
                return Ok(PageOut {
                    items: Vec::new(),
                    next: None,
                    total: Some(0),
                });
            };
            let mut rows: Vec<(String, Value, ActorOperation)> = Vec::new();
            for (_, v) in log.operations.scan(MAX_OPERATIONS).await? {
                let o = v.value.operation;
                if actor.is_some_and(|a| !o.actors.contains(&a)) {
                    continue;
                }
                let j =
                    serde_json::to_value(&o).map_err(|e| StoreError::Unavailable(e.to_string()))?;
                rows.push((o.id.to_string(), j, o));
            }
            let sel = select(rows.iter().map(|(id, j, _)| (id.as_str(), j)), query);
            let index: std::collections::HashMap<&str, &ActorOperation> =
                rows.iter().map(|(id, _, o)| (id.as_str(), o)).collect();
            Ok(PageOut {
                items: sel
                    .ids
                    .iter()
                    .filter_map(|id| index.get(id.as_str()).map(|o| (*o).clone()))
                    .collect(),
                next: sel.next,
                total: Some(sel.total),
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
                let total =
                    total(self.state.as_ref(), &self.campaigns, query, RowFilter::All).await?;
                return Ok(PageOut { items, next, total });
            }
            let rows = self.scan::<CampaignRow>(false).await?;
            let mut docs = Vec::with_capacity(rows.len());
            for v in &rows {
                let s = self.campaign_summary(v).await?.0;
                docs.push((s.id.to_string(), to_doc(&s)?, s));
            }
            Ok(self.bounded(in_memory(&docs, query), rows.len()))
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

    fn submit<'a>(&'a self, op: AnalystOp) -> BoxFuture<'a, Result<Submission, ClusterOpError>> {
        Box::pin(async move {
            let partition = matches!(
                op.action,
                AnalystAction::Merge { .. }
                    | AnalystAction::Split { .. }
                    | AnalystAction::PinTogether { .. }
                    | AnalystAction::PinApart { .. }
            );
            match &self.queue {
                Some(q) if partition => self.submit_partition(q, op).await.map(Submission::Queued),
                _ => self.apply(op).await.map(Submission::Applied),
            }
        })
    }

    fn submit_undo<'a>(
        &'a self,
        op: ActorOpId,
        author: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<Submission, ClusterOpError>> {
        Box::pin(async move {
            let Some(q) = &self.queue else {
                return self.undo(op, author, reason).await.map(Submission::Applied);
            };
            // Names and notes are the API's own operations: undone here.
            if let Some(log) = &self.analyst
                && log.operations.get(&op.to_string()).await?.is_some()
            {
                return self.undo(op, author, reason).await.map(Submission::Applied);
            }
            let request = self
                .queued(q, op)
                .await?
                .ok_or(ClusterOpError::NotFound("operation"))?;
            match request.status {
                ClusterOpStatus::Pending => {
                    return Err(ClusterOpError::Conflict {
                        op: Some(op),
                        message: "the clustering engine has not applied the request yet".into(),
                    });
                }
                ClusterOpStatus::Refused => {
                    return Err(ClusterOpError::Conflict {
                        op: Some(op),
                        message: "the clustering engine refused the request: nothing to undo"
                            .into(),
                    });
                }
                ClusterOpStatus::Applied => {}
            }
            if request.kind == "undo" {
                return Err(ClusterOpError::Conflict {
                    op: Some(op),
                    message: "an undo cannot be undone; request the operation again".into(),
                });
            }
            // The undo names the queue request: the workers resolve it to the engine's own
            // operation (`engine_operation`), which they recorded when they applied it.
            let target = op.to_string();
            let target = rsh_cluster::OpId::new(&target).map_err(|e| ClusterOpError::Invalid {
                field: "op",
                message: e.to_string(),
            })?;
            let queued = self
                .enqueue(
                    q,
                    request.actor,
                    request.cluster_actor,
                    None,
                    rsh_cluster::AnalystAction::Undo { op: target },
                    author,
                )
                .await?;
            Ok(Submission::Queued(queued))
        })
    }

    fn cluster_operation<'a>(
        &'a self,
        id: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ClusterOperation>, StoreError>> {
        Box::pin(async move {
            match &self.queue {
                Some(q) => self.queued(q, id).await,
                None => Ok(None),
            }
        })
    }
}
