//! The clustering seam: [`ClusterPort`] is what this module needs from the clustering engine
//! (`rsh-cluster`'s `Clusterer`: actors, campaigns, analyst operations with undo), and
//! [`MemoryClusterPort`] is a deterministic in-memory implementation for tests and
//! development.
//!
//! The in-memory port does not cluster: it keeps per-source facts and an actor per set of
//! sources, as seeded, and applies analyst operations to that partition. Operations record
//! author, reason and time, refuse contradictions with an earlier pin, merge or split (naming
//! the operation in the way, as `rsh_cluster::OpError::Conflict` does), and undo restores the
//! exact prior membership, names, notes and lineage.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use parking_lot::RwLock;
use rsh_base::{BoxFuture, Env};
use rsh_core::vocab::{AttackStage, SourceClass};
use rsh_core::{ActorId, CampaignId, Timestamp};
use serde::Deserialize;
use serde_json::Value;

use super::model::*;
use crate::macros::api_enum;
use crate::etag::etag;
use crate::list::eval::select;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::store::StoreError;

/// Entity-tag kind of actors.
pub const ACTOR_KIND: &str = "actor";

/// One analyst operation, as handed to the port.
#[derive(Clone, Debug)]
pub struct AnalystOp {
    /// Author (principal identifier).
    pub author: String,
    /// Reason.
    pub reason: String,
    /// What to do.
    pub action: AnalystAction,
    /// The actor the request is about (path parameter).
    pub context: ActorId,
    /// Revision of `context` the caller edited (`None`: any).
    pub expect_revision: Option<u64>,
}

/// The outcome of an operation.
#[derive(Clone, Debug)]
pub struct OpOutcome {
    /// The recorded operation.
    pub operation: ActorOperation,
    /// Actors changed, the context actor first.
    pub actors: Vec<ActorSummary>,
}

/// Why an operation was refused.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum ClusterOpError {
    /// An actor, source or operation does not exist.
    #[error("{0} not found")]
    NotFound(&'static str),
    /// The request is malformed for the current state.
    #[error("invalid {field}: {message}")]
    Invalid {
        /// Field at fault.
        field: &'static str,
        /// What is wrong.
        message: String,
    },
    /// Contradicts an operation in force (or the state forbids it).
    #[error("conflict: {message}")]
    Conflict {
        /// Operation in the way, when one is.
        op: Option<ActorOpId>,
        /// What is in the way.
        message: String,
    },
    /// The context actor changed since the caller read it.
    #[error("stale revision")]
    Stale,
    /// Storage failure.
    #[error(transparent)]
    Store(#[from] StoreError),
}

api_enum! {
    /// State of a request queued for the clustering engine.
    pub enum ClusterOpStatus {
        /// Written by the API, not yet taken by the engine.
        Pending => "pending",
        /// Applied by the engine.
        Applied => "applied",
        /// Refused by the engine (reason in `detail`).
        Refused => "refused",
    }
}

/// A request queued for the clustering engine (merge, split, pins and their undo), with what
/// the engine reported.
#[derive(Clone, Debug, PartialEq, serde::Serialize, Deserialize, schemars::JsonSchema)]
pub struct ClusterOperation {
    /// Identifier (also the queue key).
    pub id: ActorOpId,
    /// State.
    pub status: ClusterOpStatus,
    /// The actor the request is about, when its row is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorId>,
    /// That actor's cluster identifier (`act_000042`).
    pub cluster_actor: String,
    /// Kind (`merge`, `split`, `pin_together`, `pin_apart`, `undo`).
    pub kind: String,
    /// The operation in the clustering engine's form (`rsh_cluster::AnalystAction`).
    pub action: Value,
    /// Cluster revision of the actor the request expects (`null`: any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    /// Who asked.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// What the engine wrote back: the refusal reason of a refused request, the engine's
    /// operation identifier of an applied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The clustering engine's own operation identifier, once it applied the request (the
    /// identifier its operation log and its undo know). Undo through this API names the
    /// request (`id`); the workers resolve it to this operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_operation: Option<String>,
    /// The actor's current cluster revision, when the request was refused as stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
    /// Actors the engine created (cluster identifiers).
    #[serde(default)]
    pub new_actors: Vec<String>,
    /// The same actors, where their rows are known.
    #[serde(default)]
    pub new_actor_ids: Vec<ActorId>,
}

/// What became of a submitted operation.
#[derive(Clone, Debug)]
pub enum Submission {
    /// Applied at once.
    Applied(OpOutcome),
    /// Queued for the clustering engine.
    Queued(ClusterOperation),
}

/// What the actors module needs from the clustering engine. An adapter over
/// `rsh_cluster::Clusterer` (its `actors`, `actor`, `profile`, `campaigns`, `apply`, `undo`
/// and `op_log`) implements it in the integration crate.
pub trait ClusterPort: Send + Sync + 'static {
    /// Actors matching `query` (fields of [`actor_fields`]); `include_retired` lists merged,
    /// split and retired actors too.
    fn list_actors<'a>(
        &'a self,
        query: &'a ListQuery,
        include_retired: bool,
    ) -> BoxFuture<'a, Result<PageOut<ActorSummary>, StoreError>>;
    /// The actor page, without the session-store parts (`recent_sessions`).
    fn actor<'a>(&'a self, id: ActorId) -> BoxFuture<'a, Result<Option<ActorDetail>, StoreError>>;
    /// Applies an analyst operation.
    fn apply<'a>(&'a self, op: AnalystOp) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>>;
    /// Undoes an operation.
    fn undo<'a>(
        &'a self,
        op: ActorOpId,
        author: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>>;
    /// One operation.
    fn operation<'a>(
        &'a self,
        op: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ActorOperation>, StoreError>>;
    /// Operations matching `query` (fields of [`operation_fields`]), restricted to those that
    /// changed `actor` when given.
    fn operations<'a>(
        &'a self,
        query: &'a ListQuery,
        actor: Option<ActorId>,
    ) -> BoxFuture<'a, Result<PageOut<ActorOperation>, StoreError>>;
    /// Campaigns matching `query` (fields of [`campaign_fields`]).
    fn list_campaigns<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CampaignSummary>, StoreError>>;
    /// One campaign.
    fn campaign<'a>(
        &'a self,
        id: CampaignId,
    ) -> BoxFuture<'a, Result<Option<Campaign>, StoreError>>;
    /// Submits an operation: applied at once ([`ClusterPort::apply`], the default) or queued
    /// for a clustering engine in another process.
    fn submit<'a>(&'a self, op: AnalystOp) -> BoxFuture<'a, Result<Submission, ClusterOpError>> {
        Box::pin(async move { self.apply(op).await.map(Submission::Applied) })
    }
    /// Submits the undo of `op` (an operation or a queued request), like [`ClusterPort::submit`].
    fn submit_undo<'a>(
        &'a self,
        op: ActorOpId,
        author: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<Submission, ClusterOpError>> {
        Box::pin(async move {
            self.undo(op, author, reason)
                .await
                .map(Submission::Applied)
        })
    }
    /// A queued request (none when the port applies everything at once).
    fn cluster_operation<'a>(
        &'a self,
        id: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ClusterOperation>, StoreError>> {
        let _ = id;
        Box::pin(async { Ok(None) })
    }
}

/// Catalog of `listActors`.
pub fn actor_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Actor identifier.")
            .text("name", "/name", "Analyst-given name.")
            .sortable()
            .enumeration(
                "status",
                "/status",
                "Lifecycle.",
                crate::enum_values!(ActorStatus),
            )
            .number("sources", "/source_count", "Current sources.")
            .sortable()
            .number("sessions", "/sessions", "Sessions from its sources.")
            .sortable()
            .date("first_seen", "/first_seen", "First observation.")
            .sortable()
            .date("last_seen", "/last_seen", "Last observation.")
            .sortable()
            .time()
            .enumeration(
                "class",
                "/source_classes",
                "Source class of any source.",
                crate::enum_values!(SourceClass),
            )
            .ip("address", "/addresses", "Address used by any source.")
            .keyword("vuln", "/vulns", "Vulnerability attempted.")
            .keyword("tool", "/tools", "Tool identified.")
            .keyword("technique", "/techniques", "ATT&CK technique observed.")
            .keyword("decoy", "/decoys", "Decoy touched.")
            .keyword("source", "/member_sources", "Member source identifier.")
            .not_exported()
            .number("cohesion", "/cohesion", "Cluster cohesion (0–1).")
            .sortable()
            .boolean(
                "review_required",
                "/review_required",
                "Growth stopped at the review limit.",
            )
            .keyword("merged_into", "/merged_into", "Survivor of a merge.")
            .date("updated_at", "/updated_at", "Last change.")
            .sortable()
            .free_text("/name")
            .free_text("/vulns")
            .free_text("/tools")
            .free_text("/member_sources")
            .build()
    });
    &SET
}

/// Catalog of `listCampaigns`.
pub fn campaign_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Campaign identifier.")
            .boolean("ongoing", "/ongoing", "Still active.")
            .date("start", "/start", "First activity.")
            .sortable()
            .date("end", "/end", "Last activity, once ended.")
            .sortable()
            .date("last_seen", "/last_seen", "Last activity.")
            .sortable()
            .time()
            .keyword("theme", "/themes/*/value", "Theme value.")
            .keyword("vuln", "/vulns", "Vulnerability targeted.")
            .keyword("product", "/products", "Product targeted.")
            .keyword("tool", "/tools", "Tool seen.")
            .keyword("technique", "/techniques", "Technique seen.")
            .keyword("actor", "/actor_ids", "Actor taking part.")
            .number("actors", "/actor_count", "Actors taking part.")
            .sortable()
            .number("sources", "/source_count", "Sources taking part.")
            .sortable()
            .free_text("/vulns")
            .free_text("/products")
            .free_text("/tools")
            .free_text("/themes/*/value")
            .build()
    });
    &SET
}

/// Catalog of `listActorOperations`.
pub fn operation_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Operation identifier.")
            .enumeration(
                "kind",
                "/action/kind",
                "Kind of operation.",
                ACTION_KINDS.iter().copied(),
            )
            .sortable()
            .keyword("author", "/author", "Author.")
            .sortable()
            .date("at", "/at", "When.")
            .sortable()
            .time()
            .boolean("active", "/active", "In force.")
            .keyword("actor", "/actors", "Actor changed.")
            .text("reason", "/reason", "Reason given.")
            .free_text("/reason")
            .build()
    });
    &SET
}

/// Seed of an actor (tests, development): its sources and analyst metadata.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorSeed {
    /// Identifier (generated when absent).
    #[serde(default)]
    pub id: Option<ActorId>,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Cohesion from the engine.
    #[serde(default)]
    pub cohesion: Option<f64>,
    /// Growth stopped at the review limit.
    #[serde(default)]
    pub review_required: bool,
    /// Sources (each in one actor only).
    pub sources: Vec<SourceFacts>,
}

/// One source's part in a campaign (seed).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipantSeed {
    /// Source identifier.
    pub source: String,
    /// First activity.
    pub first: Timestamp,
    /// Last activity.
    pub last: Timestamp,
    /// Furthest stage reached.
    #[serde(default)]
    pub stage: Option<AttackStage>,
}

/// Seed of a campaign (tests, development). Participants are sources; they are mapped to
/// their current actors when served, so merges and splits show.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignSeed {
    /// Identifier (generated when absent).
    #[serde(default)]
    pub id: Option<CampaignId>,
    /// First activity.
    pub start: Timestamp,
    /// Last activity, once ended.
    #[serde(default)]
    pub end: Option<Timestamp>,
    /// Last activity.
    pub last_seen: Timestamp,
    /// Themes.
    #[serde(default)]
    pub themes: Vec<CampaignTheme>,
    /// Products targeted.
    #[serde(default)]
    pub products: Vec<String>,
    /// Vulnerabilities targeted.
    #[serde(default)]
    pub vulns: Vec<String>,
    /// Decoy groups touched.
    #[serde(default)]
    pub decoy_groups: Vec<String>,
    /// Techniques seen.
    #[serde(default)]
    pub techniques: Vec<String>,
    /// Tools seen.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Participants.
    #[serde(default)]
    pub participants: Vec<ParticipantSeed>,
    /// The first participant.
    #[serde(default)]
    pub originator: Option<String>,
    /// Pauses that ended.
    #[serde(default)]
    pub resumptions: Vec<Resumption>,
    /// Participants not tracked.
    #[serde(default)]
    pub participants_dropped: u64,
}

/// Caps of the in-memory port.
#[derive(Clone, Copy, Debug)]
pub struct ClusterLimits {
    /// Actors (live and retired).
    pub max_actors: usize,
    /// Sources.
    pub max_sources: usize,
    /// Recorded operations.
    pub max_operations: usize,
    /// Notes per actor.
    pub max_notes: usize,
    /// Campaigns.
    pub max_campaigns: usize,
}

impl Default for ClusterLimits {
    fn default() -> Self {
        Self {
            max_actors: 100_000,
            max_sources: 1_000_000,
            max_operations: 100_000,
            max_notes: 1_000,
            max_campaigns: 100_000,
        }
    }
}

/// What undo restores of an actor.
#[derive(Clone, Debug, PartialEq)]
struct Content {
    status: ActorStatus,
    members: BTreeSet<String>,
    merged_into: Option<ActorId>,
    split_from: Option<ActorId>,
    absorbed: Vec<ActorId>,
    name: Option<String>,
    notes: Vec<NoteView>,
}

/// What an operation changed: the previous content of each actor it touched (`None`: the
/// actor did not exist) and the constraint it added.
type Applied = (Vec<(ActorId, Option<Content>)>, Option<Constraint>);

#[derive(Clone, Debug)]
struct ActorRec {
    id: ActorId,
    revision: u64,
    created_at: Timestamp,
    updated_at: Timestamp,
    cohesion: Option<f64>,
    review_required: bool,
    content: Content,
}

#[derive(Clone, Debug)]
enum Constraint {
    /// Sources kept together.
    Together(BTreeSet<String>),
    /// Each source of the first set kept apart from each of the second.
    Apart(BTreeSet<String>, BTreeSet<String>),
}

#[derive(Clone, Debug)]
struct OpRec {
    view: ActorOperation,
    /// Each changed actor before the operation (`None`: it did not exist).
    before: Vec<(ActorId, Option<Content>)>,
    constraint: Option<Constraint>,
}

#[derive(Clone, Debug)]
struct CampaignRec {
    id: CampaignId,
    seed: CampaignSeed,
}

#[derive(Default)]
struct State {
    actors: BTreeMap<ActorId, ActorRec>,
    source_actor: HashMap<String, ActorId>,
    sources: HashMap<String, SourceFacts>,
    campaigns: BTreeMap<CampaignId, CampaignRec>,
    ops: Vec<OpRec>,
}

/// In-memory [`ClusterPort`] (tests, development), bounded by [`ClusterLimits`].
pub struct MemoryClusterPort {
    state: RwLock<State>,
    env: Arc<dyn Env>,
    limits: ClusterLimits,
}

impl MemoryClusterPort {
    /// An empty port; identifiers and times come from `env`.
    pub fn new(env: Arc<dyn Env>) -> Self {
        Self::with_limits(env, ClusterLimits::default())
    }

    /// An empty port with explicit caps.
    pub fn with_limits(env: Arc<dyn Env>, limits: ClusterLimits) -> Self {
        Self {
            state: RwLock::new(State::default()),
            env,
            limits,
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// Adds an actor and its sources. Fails when a source already belongs to an actor, the
    /// identifier exists, or a cap is reached.
    pub fn insert_actor(&self, seed: ActorSeed) -> Result<ActorId, StoreError> {
        let mut st = self.state.write();
        if st.actors.len() >= self.limits.max_actors
            || st.sources.len().saturating_add(seed.sources.len()) > self.limits.max_sources
        {
            return Err(StoreError::Full);
        }
        let id = seed
            .id
            .unwrap_or_else(|| ActorId::generate(self.env.as_ref()));
        if st.actors.contains_key(&id) {
            return Err(StoreError::AlreadyExists);
        }
        let mut members = BTreeSet::new();
        for f in &seed.sources {
            if st.source_actor.contains_key(&f.source) || !members.insert(f.source.clone()) {
                return Err(StoreError::AlreadyExists);
            }
        }
        for f in seed.sources {
            st.source_actor.insert(f.source.clone(), id);
            st.sources.insert(f.source.clone(), f);
        }
        let now = self.now();
        st.actors.insert(
            id,
            ActorRec {
                id,
                revision: 1,
                created_at: now,
                updated_at: now,
                cohesion: seed.cohesion.filter(|c| c.is_finite()),
                review_required: seed.review_required,
                content: Content {
                    status: ActorStatus::Live,
                    members,
                    merged_into: None,
                    split_from: None,
                    absorbed: Vec::new(),
                    name: seed.name,
                    notes: Vec::new(),
                },
            },
        );
        Ok(id)
    }

    /// Adds a campaign.
    pub fn insert_campaign(&self, seed: CampaignSeed) -> Result<CampaignId, StoreError> {
        let mut st = self.state.write();
        if st.campaigns.len() >= self.limits.max_campaigns {
            return Err(StoreError::Full);
        }
        let id = seed
            .id
            .unwrap_or_else(|| CampaignId::generate(self.env.as_ref()));
        if st.campaigns.contains_key(&id) {
            return Err(StoreError::AlreadyExists);
        }
        st.campaigns.insert(id, CampaignRec { id, seed });
        Ok(id)
    }

    /// The actor holding `source`.
    pub fn actor_of(&self, source: &str) -> Option<ActorId> {
        self.state.read().source_actor.get(source).copied()
    }

    /// Current members of `actor`.
    pub fn members(&self, actor: ActorId) -> Option<Vec<String>> {
        self.state
            .read()
            .actors
            .get(&actor)
            .map(|a| a.content.members.iter().cloned().collect())
    }

    fn apply_sync(&self, op: AnalystOp) -> Result<OpOutcome, ClusterOpError> {
        let now = self.now();
        let mut guard = self.state.write();
        let st = &mut *guard;
        if st.ops.len() >= self.limits.max_operations {
            return Err(StoreError::Full.into());
        }
        let ctx = st
            .actors
            .get(&op.context)
            .ok_or(ClusterOpError::NotFound("actor"))?;
        if op.expect_revision.is_some_and(|r| r != ctx.revision) {
            return Err(ClusterOpError::Stale);
        }
        let op_id = ActorOpId::generate(self.env.as_ref());
        let mut action = op.action.clone();
        let (before, constraint) = match &mut action {
            AnalystAction::Merge { survivor, absorbed } => merge(st, *survivor, absorbed, now)?,
            AnalystAction::Split {
                actor,
                sources,
                new_actor,
                name,
            } => {
                let child = ActorId::generate(self.env.as_ref());
                if st.actors.len() >= self.limits.max_actors {
                    return Err(StoreError::Full.into());
                }
                let r = split(st, *actor, sources, child, name.clone(), now)?;
                *new_actor = Some(child);
                r
            }
            AnalystAction::PinTogether { a, b } => pin_together(st, op.context, a, b, now)?,
            AnalystAction::PinApart { a, b } => {
                let child = ActorId::generate(self.env.as_ref());
                pin_apart(st, op.context, a, b, child, now)?
            }
            AnalystAction::Name { actor, name } => {
                let rec = live(st, *actor)?;
                let before = vec![(*actor, Some(rec.content.clone()))];
                if let Some(rec) = st.actors.get_mut(actor) {
                    rec.content.name = name.clone();
                }
                (before, None)
            }
            AnalystAction::Annotate { actor, note } => {
                let rec = live(st, *actor)?;
                if rec.content.notes.len() >= self.limits.max_notes {
                    return Err(ClusterOpError::Conflict {
                        op: None,
                        message: "the actor has the most notes allowed".into(),
                    });
                }
                let before = vec![(*actor, Some(rec.content.clone()))];
                if let Some(rec) = st.actors.get_mut(actor) {
                    rec.content.notes.push(NoteView {
                        author: op.author.clone(),
                        text: note.clone(),
                        at: now,
                        op: op_id,
                    });
                }
                (before, None)
            }
            AnalystAction::Undo { .. } => {
                return Err(ClusterOpError::Invalid {
                    field: "action",
                    message: "use undo".into(),
                });
            }
        };
        let changed: Vec<ActorId> = before.iter().map(|(id, _)| *id).collect();
        touch(st, &changed, now);
        let view = ActorOperation {
            id: op_id,
            at: now,
            author: op.author,
            reason: op.reason,
            action,
            actors: changed.clone(),
            active: true,
            undone: None,
        };
        st.ops.push(OpRec {
            view: view.clone(),
            before,
            constraint,
        });
        Ok(OpOutcome {
            operation: view,
            actors: summaries(st, Some(op.context), &changed),
        })
    }

    fn undo_sync(
        &self,
        target: ActorOpId,
        author: &str,
        reason: &str,
    ) -> Result<OpOutcome, ClusterOpError> {
        let now = self.now();
        let mut guard = self.state.write();
        let st = &mut *guard;
        if st.ops.len() >= self.limits.max_operations {
            return Err(StoreError::Full.into());
        }
        let index = st
            .ops
            .iter()
            .position(|o| o.view.id == target)
            .ok_or(ClusterOpError::NotFound("operation"))?;
        let rec = st
            .ops
            .get(index)
            .cloned()
            .ok_or(ClusterOpError::NotFound("operation"))?;
        if matches!(rec.view.action, AnalystAction::Undo { .. }) {
            return Err(ClusterOpError::Conflict {
                op: Some(target),
                message: "an undo cannot be undone; apply the operation again".into(),
            });
        }
        if let Some(u) = &rec.view.undone {
            return Err(ClusterOpError::Conflict {
                op: Some(u.op),
                message: "the operation is already undone".into(),
            });
        }
        let touched: BTreeSet<ActorId> = rec.view.actors.iter().copied().collect();
        if let Some(later) = st
            .ops
            .iter()
            .skip(index.saturating_add(1))
            .find(|o| o.view.active && o.view.actors.iter().any(|a| touched.contains(a)))
        {
            return Err(ClusterOpError::Conflict {
                op: Some(later.view.id),
                message: "a later operation changed the same actors; undo it first".into(),
            });
        }
        let undo_id = ActorOpId::generate(self.env.as_ref());
        for (id, content) in &rec.before {
            if let Some(a) = st.actors.get_mut(id) {
                match content {
                    Some(c) => a.content = c.clone(),
                    None => {
                        a.content.members.clear();
                        a.content.status = ActorStatus::Retired;
                    }
                }
            }
        }
        reindex(st);
        let changed: Vec<ActorId> = rec.view.actors.clone();
        touch(st, &changed, now);
        let info = UndoInfo {
            op: undo_id,
            author: author.to_owned(),
            reason: reason.to_owned(),
            at: now,
        };
        if let Some(o) = st.ops.get_mut(index) {
            o.view.active = false;
            o.view.undone = Some(info);
        }
        let view = ActorOperation {
            id: undo_id,
            at: now,
            author: author.to_owned(),
            reason: reason.to_owned(),
            action: AnalystAction::Undo { op: target },
            actors: changed.clone(),
            active: false,
            undone: None,
        };
        st.ops.push(OpRec {
            view: view.clone(),
            before: Vec::new(),
            constraint: None,
        });
        Ok(OpOutcome {
            operation: view,
            actors: summaries(st, changed.first().copied(), &changed),
        })
    }
}

fn live(st: &State, id: ActorId) -> Result<&ActorRec, ClusterOpError> {
    let a = st
        .actors
        .get(&id)
        .ok_or(ClusterOpError::NotFound("actor"))?;
    if a.content.status != ActorStatus::Live {
        return Err(ClusterOpError::Conflict {
            op: None,
            message: format!("actor {id} is {}", a.content.status),
        });
    }
    Ok(a)
}

fn active_constraints(st: &State) -> impl Iterator<Item = (ActorOpId, &Constraint)> {
    st.ops
        .iter()
        .filter(|o| o.view.active)
        .filter_map(|o| o.constraint.as_ref().map(|c| (o.view.id, c)))
}

fn merge(
    st: &mut State,
    survivor: ActorId,
    absorbed: &[ActorId],
    now: Timestamp,
) -> Result<Applied, ClusterOpError> {
    let mut before = vec![(survivor, Some(live(st, survivor)?.content.clone()))];
    let mut union: BTreeSet<String> = live(st, survivor)?.content.members.clone();
    for a in absorbed {
        if *a == survivor {
            return Err(ClusterOpError::Invalid {
                field: "actors",
                message: "an actor cannot absorb itself".into(),
            });
        }
        if before.iter().any(|(id, _)| id == a) {
            return Err(ClusterOpError::Invalid {
                field: "actors",
                message: "actors are listed twice".into(),
            });
        }
        let rec = live(st, *a)?;
        union.extend(rec.content.members.iter().cloned());
        before.push((*a, Some(rec.content.clone())));
    }
    for (op, c) in active_constraints(st) {
        if let Constraint::Apart(l, r) = c
            && l.iter().any(|s| union.contains(s))
            && r.iter().any(|s| union.contains(s))
        {
            return Err(ClusterOpError::Conflict {
                op: Some(op),
                message: "an operation in force keeps some of these sources apart".into(),
            });
        }
    }
    for a in absorbed {
        if let Some(rec) = st.actors.get_mut(a) {
            rec.content.members.clear();
            rec.content.status = ActorStatus::Merged;
            rec.content.merged_into = Some(survivor);
        }
    }
    if let Some(rec) = st.actors.get_mut(&survivor) {
        rec.content.members = union.clone();
        rec.content.absorbed.extend(absorbed.iter().copied());
        rec.updated_at = now;
    }
    for s in &union {
        st.source_actor.insert(s.clone(), survivor);
    }
    Ok((before, Some(Constraint::Together(union))))
}

fn split(
    st: &mut State,
    actor: ActorId,
    sources: &[String],
    child: ActorId,
    name: Option<String>,
    now: Timestamp,
) -> Result<Applied, ClusterOpError> {
    let rec = live(st, actor)?;
    let moved: BTreeSet<String> = sources.iter().cloned().collect();
    if moved.len() != sources.len() {
        return Err(ClusterOpError::Invalid {
            field: "sources",
            message: "sources are listed twice".into(),
        });
    }
    if let Some(s) = moved.iter().find(|s| !rec.content.members.contains(*s)) {
        return Err(ClusterOpError::Invalid {
            field: "sources",
            message: format!(
                "`{}` is not a source of this actor",
                crate::error::clip(s, 64)
            ),
        });
    }
    if moved.is_empty() || moved.len() >= rec.content.members.len() {
        return Err(ClusterOpError::Invalid {
            field: "sources",
            message: "name a non-empty proper subset of the actor's sources".into(),
        });
    }
    let remaining: BTreeSet<String> = rec.content.members.difference(&moved).cloned().collect();
    for (op, c) in active_constraints(st) {
        if let Constraint::Together(set) = c
            && set.iter().any(|s| moved.contains(s))
            && set.iter().any(|s| remaining.contains(s))
        {
            return Err(ClusterOpError::Conflict {
                op: Some(op),
                message: "an operation in force keeps some of these sources together".into(),
            });
        }
    }
    let before = vec![(actor, Some(rec.content.clone())), (child, None)];
    if let Some(r) = st.actors.get_mut(&actor) {
        r.content.members = remaining.clone();
    }
    for s in &moved {
        st.source_actor.insert(s.clone(), child);
    }
    st.actors.insert(
        child,
        ActorRec {
            id: child,
            revision: 0,
            created_at: now,
            updated_at: now,
            cohesion: None,
            review_required: false,
            content: Content {
                status: ActorStatus::Live,
                members: moved.clone(),
                merged_into: None,
                split_from: Some(actor),
                absorbed: Vec::new(),
                name,
                notes: Vec::new(),
            },
        },
    );
    Ok((before, Some(Constraint::Apart(moved, remaining))))
}

fn pin_together(
    st: &mut State,
    context: ActorId,
    a: &str,
    b: &str,
    _now: Timestamp,
) -> Result<Applied, ClusterOpError> {
    pin_checks(st, context, a, b)?;
    for (op, c) in active_constraints(st) {
        if let Constraint::Apart(l, r) = c
            && ((l.contains(a) && r.contains(b)) || (l.contains(b) && r.contains(a)))
        {
            return Err(ClusterOpError::Conflict {
                op: Some(op),
                message: "an operation in force keeps these sources apart".into(),
            });
        }
    }
    let other = st
        .source_actor
        .get(b)
        .copied()
        .ok_or(ClusterOpError::NotFound("source"))?;
    let set: BTreeSet<String> = [a.to_owned(), b.to_owned()].into_iter().collect();
    let ctx_content = live(st, context)?.content.clone();
    if other == context {
        return Ok((
            vec![(context, Some(ctx_content))],
            Some(Constraint::Together(set)),
        ));
    }
    let other_content = live(st, other)?.content.clone();
    // `b` leaves its actor unless a constraint in force holds it there.
    for (op, c) in active_constraints(st) {
        if let Constraint::Together(t) = c
            && t.contains(b)
            && other_content
                .members
                .iter()
                .any(|m| m != b && t.contains(m))
        {
            return Err(ClusterOpError::Conflict {
                op: Some(op),
                message: "an operation in force keeps the second source with its actor".into(),
            });
        }
    }
    let before = vec![
        (context, Some(ctx_content)),
        (other, Some(other_content.clone())),
    ];
    if let Some(r) = st.actors.get_mut(&other) {
        r.content.members.remove(b);
        if r.content.members.is_empty() {
            r.content.status = ActorStatus::Retired;
        }
    }
    if let Some(r) = st.actors.get_mut(&context) {
        r.content.members.insert(b.to_owned());
    }
    st.source_actor.insert(b.to_owned(), context);
    Ok((before, Some(Constraint::Together(set))))
}

fn pin_apart(
    st: &mut State,
    context: ActorId,
    a: &str,
    b: &str,
    child: ActorId,
    now: Timestamp,
) -> Result<Applied, ClusterOpError> {
    pin_checks(st, context, a, b)?;
    for (op, c) in active_constraints(st) {
        if let Constraint::Together(t) = c
            && t.contains(a)
            && t.contains(b)
        {
            return Err(ClusterOpError::Conflict {
                op: Some(op),
                message: "an operation in force keeps these sources together".into(),
            });
        }
    }
    let constraint = Constraint::Apart(
        std::iter::once(a.to_owned()).collect(),
        std::iter::once(b.to_owned()).collect(),
    );
    let ctx_content = live(st, context)?.content.clone();
    if !ctx_content.members.contains(b) {
        return Ok((vec![(context, Some(ctx_content))], Some(constraint)));
    }
    let before = vec![(context, Some(ctx_content)), (child, None)];
    if let Some(r) = st.actors.get_mut(&context) {
        r.content.members.remove(b);
    }
    st.source_actor.insert(b.to_owned(), child);
    st.actors.insert(
        child,
        ActorRec {
            id: child,
            revision: 0,
            created_at: now,
            updated_at: now,
            cohesion: None,
            review_required: false,
            content: Content {
                status: ActorStatus::Live,
                members: std::iter::once(b.to_owned()).collect(),
                merged_into: None,
                split_from: Some(context),
                absorbed: Vec::new(),
                name: None,
                notes: Vec::new(),
            },
        },
    );
    Ok((before, Some(constraint)))
}

fn pin_checks(st: &State, context: ActorId, a: &str, b: &str) -> Result<(), ClusterOpError> {
    if a == b {
        return Err(ClusterOpError::Invalid {
            field: "b",
            message: "pin two different sources".into(),
        });
    }
    let ctx = live(st, context)?;
    if !ctx.content.members.contains(a) {
        return Err(ClusterOpError::Invalid {
            field: "a",
            message: "not a source of this actor".into(),
        });
    }
    if !st.sources.contains_key(b) {
        return Err(ClusterOpError::NotFound("source"));
    }
    Ok(())
}

fn reindex(st: &mut State) {
    st.source_actor.clear();
    for (id, a) in &st.actors {
        for s in &a.content.members {
            st.source_actor.insert(s.clone(), *id);
        }
    }
}

fn touch(st: &mut State, changed: &[ActorId], now: Timestamp) {
    for id in changed {
        if let Some(a) = st.actors.get_mut(id) {
            a.revision = a.revision.saturating_add(1);
            a.updated_at = now;
        }
    }
}

fn summaries(st: &State, first: Option<ActorId>, changed: &[ActorId]) -> Vec<ActorSummary> {
    let mut order: Vec<ActorId> = first.into_iter().collect();
    order.extend(changed.iter().copied().filter(|c| Some(*c) != first));
    order
        .iter()
        .filter_map(|id| st.actors.get(id).map(|a| summary(st, a)))
        .collect()
}

/// Output caps of computed lists.
const MAX_LIST: usize = 200;
const MAX_ADDRESSES: usize = 50;
const MAX_SOURCES_SHOWN: usize = 500;
const MAX_TIMELINE: usize = 100;

fn facts<'a>(st: &'a State, a: &ActorRec) -> Vec<&'a SourceFacts> {
    a.content
        .members
        .iter()
        .filter_map(|s| st.sources.get(s))
        .collect()
}

fn counted<'a>(items: impl Iterator<Item = &'a Vec<String>>) -> Vec<ValueCount> {
    let mut m: BTreeMap<&str, u64> = BTreeMap::new();
    for list in items {
        let unique: BTreeSet<&str> = list.iter().map(String::as_str).collect();
        for v in unique {
            let n = m.entry(v).or_insert(0);
            *n = n.saturating_add(1);
        }
    }
    let mut v: Vec<ValueCount> = m
        .into_iter()
        .map(|(value, sources)| ValueCount {
            value: value.to_owned(),
            sources,
        })
        .collect();
    v.sort_by(|a, b| {
        b.sources
            .cmp(&a.sources)
            .then_with(|| a.value.cmp(&b.value))
    });
    v.truncate(MAX_LIST);
    v
}

fn values(counts: &[ValueCount]) -> Vec<String> {
    counts.iter().map(|c| c.value.clone()).collect()
}

fn summary(st: &State, a: &ActorRec) -> ActorSummary {
    let fs = facts(st, a);
    let mut classes: BTreeSet<SourceClass> = BTreeSet::new();
    let mut addresses: BTreeSet<IpAddr> = BTreeSet::new();
    let mut sessions = 0u64;
    let mut first: Option<Timestamp> = None;
    let mut last: Option<Timestamp> = None;
    for f in &fs {
        if let Some(c) = f.class {
            classes.insert(c);
        }
        addresses.extend(f.addresses.iter().copied());
        sessions = sessions.saturating_add(f.sessions);
        first = Some(first.map_or(f.first_seen, |x| x.min(f.first_seen)));
        last = Some(last.map_or(f.last_seen, |x| x.max(f.last_seen)));
    }
    ActorSummary {
        id: a.id,
        name: a.content.name.clone(),
        status: a.content.status,
        source_count: u64::try_from(a.content.members.len()).unwrap_or(u64::MAX),
        sessions,
        first_seen: first,
        last_seen: last,
        source_classes: classes.into_iter().collect(),
        addresses: addresses.into_iter().take(MAX_ADDRESSES).collect(),
        vulns: values(&counted(fs.iter().map(|f| &f.vulns))),
        tools: values(&counted(fs.iter().map(|f| &f.tools))),
        techniques: values(&counted(fs.iter().map(|f| &f.techniques))),
        decoys: values(&counted(fs.iter().map(|f| &f.decoys))),
        cohesion: a.cohesion,
        review_required: a.review_required,
        note_count: u64::try_from(a.content.notes.len()).unwrap_or(u64::MAX),
        merged_into: a.content.merged_into,
        created_at: a.created_at,
        updated_at: a.updated_at,
        revision: a.revision,
        etag: etag(ACTOR_KIND, &a.id.to_string(), a.revision),
    }
}

fn campaign_actor_ids(st: &State, c: &CampaignRec) -> BTreeSet<ActorId> {
    c.seed
        .participants
        .iter()
        .filter_map(|p| st.source_actor.get(&p.source).copied())
        .collect()
}

fn detail(st: &State, a: &ActorRec) -> ActorDetail {
    let fs = facts(st, a);
    let mut sources: Vec<SourceView> = fs
        .iter()
        .map(|f| SourceView {
            source: f.source.clone(),
            first_seen: f.first_seen,
            last_seen: f.last_seen,
            class: f.class,
            sessions: f.sessions,
        })
        .collect();
    sources.sort_by(|x, y| {
        y.last_seen
            .cmp(&x.last_seen)
            .then_with(|| x.source.cmp(&y.source))
    });
    let sources_truncated = sources.len() > MAX_SOURCES_SHOWN;
    sources.truncate(MAX_SOURCES_SHOWN);

    let mut addresses: BTreeSet<IpAddr> = BTreeSet::new();
    let mut asns: BTreeSet<u32> = BTreeSet::new();
    let mut fp: BTreeMap<&Fingerprint, u64> = BTreeMap::new();
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    let mut intel: BTreeSet<&str> = BTreeSet::new();
    for f in &fs {
        addresses.extend(f.addresses.iter().copied());
        asns.extend(f.autonomous_systems.iter().copied());
        let unique: BTreeSet<&Fingerprint> = f.fingerprints.iter().collect();
        for x in unique {
            let n = fp.entry(x).or_insert(0);
            *n = n.saturating_add(1);
        }
        taken.extend(f.honeytokens_taken.iter().map(String::as_str));
        used.extend(f.honeytokens_used.iter().map(String::as_str));
        intel.extend(f.intel_refs.iter().map(String::as_str));
    }
    let mut fingerprints: Vec<FingerprintCount> = fp
        .into_iter()
        .map(|(f, sources)| FingerprintCount {
            kind: f.kind,
            value: f.value.clone(),
            sources,
        })
        .collect();
    fingerprints.sort_by(|x, y| {
        y.sources
            .cmp(&x.sources)
            .then_with(|| x.kind.cmp(&y.kind))
            .then_with(|| x.value.cmp(&y.value))
    });
    fingerprints.truncate(MAX_LIST);

    let mut campaigns: Vec<CampaignRef> = st
        .campaigns
        .values()
        .filter_map(|c| {
            let stage = c
                .seed
                .participants
                .iter()
                .filter(|p| st.source_actor.get(&p.source) == Some(&a.id))
                .map(|p| p.stage)
                .max()?;
            Some(CampaignRef {
                id: c.id,
                role: CampaignRole::from_stage(stage),
                ongoing: c.seed.end.is_none(),
            })
        })
        .collect();
    campaigns.truncate(MAX_LIST);

    let mut timeline: Vec<TimelineEntry> = st
        .ops
        .iter()
        .filter(|o| o.view.actors.contains(&a.id))
        .map(|o| TimelineEntry {
            at: o.view.at,
            kind: TimelineKind::Operation,
            detail: format!(
                "{} by {}{}",
                o.view.action.kind(),
                crate::error::clip(&o.view.author, 64),
                if o.view.undone.is_some() {
                    " (undone)"
                } else {
                    ""
                }
            ),
            session: None,
            operation: Some(o.view.id),
        })
        .collect();
    timeline.extend(fs.iter().map(|f| TimelineEntry {
        at: f.first_seen,
        kind: TimelineKind::FirstSeen,
        detail: format!("source {} first seen", crate::error::clip(&f.source, 64)),
        session: None,
        operation: None,
    }));
    sort_timeline(&mut timeline);

    ActorDetail {
        summary: summary(st, a),
        sources,
        sources_truncated,
        infrastructure: Infrastructure {
            addresses: addresses.into_iter().take(MAX_LIST).collect(),
            networks: counted(fs.iter().map(|f| &f.networks)),
            autonomous_systems: asns.into_iter().take(MAX_LIST).collect(),
            hosting: counted(fs.iter().map(|f| &f.hosting)),
        },
        fingerprints,
        tool_counts: counted(fs.iter().map(|f| &f.tools)),
        decoy_counts: counted(fs.iter().map(|f| &f.decoys)),
        products: counted(fs.iter().map(|f| &f.products)),
        attack: counted(fs.iter().map(|f| &f.techniques)),
        honeytokens: HoneytokenUse {
            taken: taken
                .into_iter()
                .take(MAX_LIST)
                .map(str::to_owned)
                .collect(),
            reused: used.into_iter().take(MAX_LIST).map(str::to_owned).collect(),
        },
        intel_refs: intel
            .into_iter()
            .take(MAX_LIST)
            .map(str::to_owned)
            .collect(),
        notes: a.content.notes.clone(),
        lineage: Lineage {
            merged_into: a.content.merged_into,
            split_from: a.content.split_from,
            absorbed: a.content.absorbed.clone(),
        },
        campaigns,
        timeline,
        recent_sessions: Vec::new(),
        recent_sessions_total: None,
    }
}

/// Sorts a timeline newest first and caps it.
pub fn sort_timeline(t: &mut Vec<TimelineEntry>) {
    t.sort_by(|x, y| y.at.cmp(&x.at).then_with(|| x.detail.cmp(&y.detail)));
    t.truncate(MAX_TIMELINE);
}

fn campaign_view(st: &State, c: &CampaignRec) -> Campaign {
    let mut by_actor: BTreeMap<Option<ActorId>, CampaignActorView> = BTreeMap::new();
    let mut stages: BTreeMap<Option<ActorId>, Option<AttackStage>> = BTreeMap::new();
    for p in &c.seed.participants {
        let actor = st.source_actor.get(&p.source).copied();
        let e = by_actor.entry(actor).or_insert_with(|| CampaignActorView {
            actor,
            name: actor
                .and_then(|id| st.actors.get(&id))
                .and_then(|a| a.content.name.clone()),
            role: CampaignRole::Participant,
            originator: false,
            sources: Vec::new(),
            first: p.first,
            last: p.last,
        });
        if e.sources.len() < MAX_LIST {
            e.sources.push(p.source.clone());
        }
        e.first = e.first.min(p.first);
        e.last = e.last.max(p.last);
        if c.seed.originator.as_deref() == Some(p.source.as_str()) {
            e.originator = true;
        }
        let s = stages.entry(actor).or_insert(None);
        *s = (*s).max(p.stage);
    }
    for (k, v) in by_actor.iter_mut() {
        v.role = CampaignRole::from_stage(stages.get(k).copied().flatten());
    }
    let actors: Vec<CampaignActorView> = by_actor.into_values().collect();
    let sources: BTreeSet<&str> = c
        .seed
        .participants
        .iter()
        .map(|p| p.source.as_str())
        .collect();
    Campaign {
        summary: CampaignSummary {
            id: c.id,
            ongoing: c.seed.end.is_none(),
            start: c.seed.start,
            end: c.seed.end,
            last_seen: c.seed.last_seen,
            themes: c.seed.themes.clone(),
            vulns: c.seed.vulns.clone(),
            products: c.seed.products.clone(),
            tools: c.seed.tools.clone(),
            techniques: c.seed.techniques.clone(),
            actor_ids: campaign_actor_ids(st, c).into_iter().collect(),
            actor_count: u64::try_from(actors.iter().filter(|a| a.actor.is_some()).count())
                .unwrap_or(u64::MAX),
            source_count: u64::try_from(sources.len()).unwrap_or(u64::MAX),
        },
        decoy_groups: c.seed.decoy_groups.clone(),
        actors,
        resumptions: c.seed.resumptions.clone(),
        participants_dropped: c.seed.participants_dropped,
    }
}

fn page<T: Clone>(rows: &[(String, Value, T)], query: &ListQuery) -> PageOut<T> {
    let sel = select(rows.iter().map(|(id, j, _)| (id.as_str(), j)), query);
    let index: HashMap<&str, &T> = rows.iter().map(|(id, _, t)| (id.as_str(), t)).collect();
    PageOut {
        items: sel
            .ids
            .iter()
            .filter_map(|id| index.get(id.as_str()).map(|t| (*t).clone()))
            .collect(),
        next: sel.next,
        total: Some(sel.total),
    }
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value, StoreError> {
    serde_json::to_value(v).map_err(|e| StoreError::Unavailable(e.to_string()))
}

impl ClusterPort for MemoryClusterPort {
    fn list_actors<'a>(
        &'a self,
        query: &'a ListQuery,
        include_retired: bool,
    ) -> BoxFuture<'a, Result<PageOut<ActorSummary>, StoreError>> {
        Box::pin(async move {
            let st = self.state.read();
            let mut rows = Vec::new();
            for a in st.actors.values() {
                if !include_retired && a.content.status != ActorStatus::Live {
                    continue;
                }
                let s = summary(&st, a);
                let mut doc = to_json(&s)?;
                if let Value::Object(m) = &mut doc {
                    m.insert(
                        "member_sources".into(),
                        Value::Array(
                            a.content
                                .members
                                .iter()
                                .map(|x| Value::String(x.clone()))
                                .collect(),
                        ),
                    );
                }
                rows.push((a.id.to_string(), doc, s));
            }
            Ok(page(&rows, query))
        })
    }

    fn actor<'a>(&'a self, id: ActorId) -> BoxFuture<'a, Result<Option<ActorDetail>, StoreError>> {
        Box::pin(async move {
            let st = self.state.read();
            Ok(st.actors.get(&id).map(|a| detail(&st, a)))
        })
    }

    fn apply<'a>(&'a self, op: AnalystOp) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move { self.apply_sync(op) })
    }

    fn undo<'a>(
        &'a self,
        op: ActorOpId,
        author: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<OpOutcome, ClusterOpError>> {
        Box::pin(async move { self.undo_sync(op, author, reason) })
    }

    fn operation<'a>(
        &'a self,
        op: ActorOpId,
    ) -> BoxFuture<'a, Result<Option<ActorOperation>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .state
                .read()
                .ops
                .iter()
                .find(|o| o.view.id == op)
                .map(|o| o.view.clone()))
        })
    }

    fn operations<'a>(
        &'a self,
        query: &'a ListQuery,
        actor: Option<ActorId>,
    ) -> BoxFuture<'a, Result<PageOut<ActorOperation>, StoreError>> {
        Box::pin(async move {
            let st = self.state.read();
            let mut rows = Vec::new();
            for o in &st.ops {
                if actor.is_some_and(|a| !o.view.actors.contains(&a)) {
                    continue;
                }
                rows.push((o.view.id.to_string(), to_json(&o.view)?, o.view.clone()));
            }
            Ok(page(&rows, query))
        })
    }

    fn list_campaigns<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<CampaignSummary>, StoreError>> {
        Box::pin(async move {
            let st = self.state.read();
            let mut rows = Vec::new();
            for c in st.campaigns.values() {
                let s = campaign_view(&st, c).summary;
                rows.push((c.id.to_string(), to_json(&s)?, s));
            }
            Ok(page(&rows, query))
        })
    }

    fn campaign<'a>(
        &'a self,
        id: CampaignId,
    ) -> BoxFuture<'a, Result<Option<Campaign>, StoreError>> {
        Box::pin(async move {
            let st = self.state.read();
            Ok(st.campaigns.get(&id).map(|c| campaign_view(&st, c)))
        })
    }
}
