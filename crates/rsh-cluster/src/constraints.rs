//! Analyst operations and the constraints they impose.
//!
//! Every operation is logged with author, reason and time, and reduces to one *effect*:
//! must-link a set of sources (merge, pin together, confirm a link), cannot-link two sets
//! (split, pin apart), ignore a link's current evidence (reject), or annotate. Effects of
//! operations that have not been undone are the constraints; the clustering function takes
//! them as input, so they survive every re-clustering.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::campaign::Apart;
use crate::ids::{ActorId, CampaignId, OpId, SourceId, Timestamp};
use crate::link::{ContribKey, PairKey};
use crate::partition::Tag;

/// What an analyst asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AnalystAction {
    /// Merge actors; the first keeps its identifier. Their current sources are pinned
    /// together.
    Merge {
        /// Actors to merge (at least two).
        actors: Vec<ActorId>,
    },
    /// Move `sources` out of `actor` into a new actor and keep the two parts apart.
    Split {
        /// The actor.
        actor: ActorId,
        /// Sources to move out (a non-empty proper subset).
        sources: Vec<SourceId>,
        /// Name of the actor that receives them (set on it once the split is applied).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Keep two sources in the same actor.
    PinTogether {
        /// One source.
        a: SourceId,
        /// The other.
        b: SourceId,
    },
    /// Keep two sources in different actors.
    PinApart {
        /// One source.
        a: SourceId,
        /// The other.
        b: SourceId,
    },
    /// Accept an automatic link: it then holds like a pin.
    ConfirmLink {
        /// One source.
        a: SourceId,
        /// The other.
        b: SourceId,
    },
    /// Ignore the evidence currently behind a link. Evidence that arrives later counts.
    RejectLink {
        /// One source.
        a: SourceId,
        /// The other.
        b: SourceId,
    },
    /// Name (or unname) an actor.
    Name {
        /// The actor.
        actor: ActorId,
        /// The name, `None` to clear.
        name: Option<String>,
    },
    /// Add a note to an actor.
    Annotate {
        /// The actor.
        actor: ActorId,
        /// The note.
        note: String,
    },
    /// Let an actor grow past the review limit, up to `limit` sources.
    RaiseReviewLimit {
        /// The actor.
        actor: ActorId,
        /// New limit.
        limit: u32,
    },
    /// Merge campaigns; the first keeps its identifier. They stay merged whatever the
    /// evidence says.
    MergeCampaigns {
        /// Campaigns to merge (at least two).
        campaigns: Vec<CampaignId>,
    },
    /// Move `sources` out of `campaign` into a new campaign and keep the two apart.
    SplitCampaign {
        /// The campaign.
        campaign: CampaignId,
        /// Participants to move out (a non-empty proper subset).
        sources: Vec<SourceId>,
    },
    /// Undo an earlier operation (recorded by `Clusterer::undo`).
    Undo {
        /// The operation undone.
        op: OpId,
    },
}

impl AnalystAction {
    /// Short action name.
    pub fn name(&self) -> &'static str {
        match self {
            AnalystAction::Merge { .. } => "merge",
            AnalystAction::Split { .. } => "split",
            AnalystAction::PinTogether { .. } => "pin_together",
            AnalystAction::PinApart { .. } => "pin_apart",
            AnalystAction::ConfirmLink { .. } => "confirm_link",
            AnalystAction::RejectLink { .. } => "reject_link",
            AnalystAction::Name { .. } => "name",
            AnalystAction::Annotate { .. } => "annotate",
            AnalystAction::RaiseReviewLimit { .. } => "raise_review_limit",
            AnalystAction::MergeCampaigns { .. } => "merge_campaigns",
            AnalystAction::SplitCampaign { .. } => "split_campaign",
            AnalystAction::Undo { .. } => "undo",
        }
    }
}

/// An operation as submitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystOp {
    /// Who.
    pub author: String,
    /// Why.
    pub reason: String,
    /// What.
    pub action: AnalystAction,
}

impl AnalystOp {
    /// Builds an operation.
    pub fn new(
        author: impl Into<String>,
        reason: impl Into<String>,
        action: AnalystAction,
    ) -> Self {
        Self {
            author: author.into(),
            reason: reason.into(),
            action,
        }
    }
}

/// The constraint an operation reduced to, resolved to sources at the time it was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum Effect {
    /// No clustering effect.
    None,
    /// These sources stay together.
    MustLink {
        /// The sources.
        sources: Vec<SourceId>,
    },
    /// No source of `left` shares an actor with a source of `right`.
    CannotLink {
        /// One side.
        left: Vec<SourceId>,
        /// The other side.
        right: Vec<SourceId>,
    },
    /// These contributions of the link are ignored.
    Reject {
        /// The link.
        pair: PairKey,
        /// Its contributions at the time.
        keys: Vec<ContribKey>,
    },
    /// The actor's name changed.
    Name {
        /// The actor.
        actor: ActorId,
        /// Its previous name.
        previous: Option<String>,
    },
    /// A note was added.
    Annotate {
        /// The actor.
        actor: ActorId,
    },
    /// Campaigns were merged.
    CampaignMerge {
        /// The campaign that absorbed the others.
        survivor: CampaignId,
        /// What it was made of before.
        strands: Vec<CampaignId>,
        /// Each campaign absorbed, with what it was made of.
        parts: Vec<(CampaignId, Vec<CampaignId>)>,
    },
    /// Sources were moved into a campaign of their own.
    CampaignSplit {
        /// The campaign they left.
        campaign: CampaignId,
        /// The campaign they are in.
        new_campaign: CampaignId,
        /// The sources moved.
        moved: Vec<SourceId>,
        /// The participants that stayed.
        stayed: Vec<SourceId>,
        /// The strand each moved source came from.
        origins: Vec<(SourceId, CampaignId)>,
    },
    /// These sources may form a larger actor.
    ReviewLimit {
        /// The sources.
        sources: Vec<SourceId>,
        /// The limit.
        limit: u32,
        /// The actor.
        actor: ActorId,
        /// Its review flag before.
        previous_flag: bool,
    },
}

/// Who undid an operation, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoInfo {
    /// The undo operation.
    pub op: OpId,
    /// Author.
    pub author: String,
    /// Reason.
    pub reason: String,
    /// When.
    pub at: Timestamp,
}

/// A logged operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRecord {
    /// Identifier.
    pub id: OpId,
    /// When (processing time).
    pub at: Timestamp,
    /// Author.
    pub author: String,
    /// Reason.
    pub reason: String,
    /// What was asked.
    pub action: AnalystAction,
    /// The resulting constraint.
    pub effect: Effect,
    /// Actor of each affected source just before the operation (used to restore it).
    pub prior: Vec<(SourceId, ActorId)>,
    /// Set once undone.
    pub undone: Option<UndoInfo>,
    /// Actors the operation changed, the actor it names first (at most 64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actors: Vec<ActorId>,
    /// For a split: the actor that received the moved sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_actor: Option<ActorId>,
}

impl OpRecord {
    /// Whether the operation is in force.
    pub fn is_active(&self) -> bool {
        self.undone.is_none()
    }
}

/// Why an operation was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    /// The source is unknown.
    #[error("unknown source {0}")]
    UnknownSource(SourceId),
    /// The actor is unknown or no longer live.
    #[error("unknown or retired actor {0}")]
    UnknownActor(ActorId),
    /// The campaign is unknown.
    #[error("unknown campaign {0}")]
    UnknownCampaign(CampaignId),
    /// The operation is unknown.
    #[error("unknown operation {0}")]
    UnknownOp(OpId),
    /// There is no stored link between the two sources.
    #[error("no link between {0} and {1}")]
    NoSuchLink(SourceId, SourceId),
    /// The operation contradicts an analyst constraint in force.
    #[error("conflicts with operation {0}")]
    Conflict(OpId),
    /// The operation is malformed.
    #[error("invalid operation: {0}")]
    Invalid(String),
    /// The operation was already undone.
    #[error("operation {0} was already undone")]
    AlreadyUndone(OpId),
    /// The operation log is full.
    #[error("operation log is full")]
    LogFull,
    /// The actor changed since the caller read it.
    #[error("actor {actor} is at revision {current}, not {expected}")]
    Stale {
        /// The actor.
        actor: ActorId,
        /// Revision the caller read.
        expected: u64,
        /// Revision now.
        current: u64,
    },
}

/// Constraints in force, indexed for the clustering function.
#[derive(Clone, Debug, Default)]
pub(crate) struct ConstraintIndex {
    pub groups: Vec<(OpId, Vec<SourceId>)>,
    pub group_of: BTreeMap<SourceId, Vec<usize>>,
    pub cannot: BTreeMap<SourceId, Vec<Tag>>,
    pub cannot_ops: Vec<OpId>,
    pub rejected: BTreeMap<PairKey, BTreeSet<ContribKey>>,
    pub pair_ops: BTreeMap<PairKey, Vec<OpId>>,
    pub limits: BTreeMap<SourceId, u32>,
    /// Sources whose campaigns stay apart.
    pub campaigns_apart: Vec<Apart>,
    /// Campaigns and former campaigns an analyst holds together.
    pub campaigns_pinned: BTreeSet<(CampaignId, CampaignId)>,
}

impl ConstraintIndex {
    /// Builds the index from the operation log.
    pub fn build(ops: &[OpRecord]) -> Self {
        let mut ix = Self::default();
        for op in ops.iter().filter(|o| o.is_active()) {
            match &op.effect {
                Effect::MustLink { sources } => {
                    let gi = ix.groups.len();
                    for s in sources {
                        ix.group_of.entry(s.clone()).or_default().push(gi);
                    }
                    if let [a, b] = sources.as_slice()
                        && let Some(p) = PairKey::new(a, b)
                    {
                        ix.pair_ops.entry(p).or_default().push(op.id.clone());
                    }
                    ix.groups.push((op.id.clone(), sources.clone()));
                }
                Effect::CannotLink { left, right } => {
                    let k = u32::try_from(ix.cannot_ops.len()).unwrap_or(u32::MAX);
                    for s in left {
                        ix.cannot.entry(s.clone()).or_default().push((k, true));
                    }
                    for s in right {
                        ix.cannot.entry(s.clone()).or_default().push((k, false));
                    }
                    if let ([a], [b]) = (left.as_slice(), right.as_slice())
                        && let Some(p) = PairKey::new(a, b)
                    {
                        ix.pair_ops.entry(p).or_default().push(op.id.clone());
                    }
                    ix.cannot_ops.push(op.id.clone());
                }
                Effect::Reject { pair, keys } => {
                    ix.rejected
                        .entry(pair.clone())
                        .or_default()
                        .extend(keys.iter().copied());
                    ix.pair_ops
                        .entry(pair.clone())
                        .or_default()
                        .push(op.id.clone());
                }
                Effect::ReviewLimit { sources, limit, .. } => {
                    for s in sources {
                        let e = ix.limits.entry(s.clone()).or_insert(0);
                        *e = (*e).max(*limit);
                    }
                }
                Effect::CampaignMerge {
                    survivor,
                    strands,
                    parts,
                } => {
                    let all = strands
                        .iter()
                        .chain(parts.iter().flat_map(|(id, s)| s.iter().chain([id])));
                    for other in all.filter(|o| *o != survivor) {
                        ix.campaigns_pinned
                            .insert((survivor.clone(), other.clone()));
                    }
                }
                Effect::CampaignSplit { moved, stayed, .. } => {
                    ix.campaigns_apart.push((
                        op.id.clone(),
                        moved.iter().cloned().collect(),
                        stayed.iter().cloned().collect(),
                    ));
                }
                Effect::None | Effect::Name { .. } | Effect::Annotate { .. } => {}
            }
        }
        ix
    }

    /// Sources that must share an actor with `s`.
    pub fn must_partners(&self, s: &SourceId) -> Vec<&SourceId> {
        let mut out = Vec::new();
        if let Some(gs) = self.group_of.get(s) {
            for &g in gs {
                if let Some((_, members)) = self.groups.get(g) {
                    out.extend(members.iter().filter(|m| *m != s));
                }
            }
        }
        out
    }

    /// The must-link closure of `s` (including `s`).
    pub fn closure(&self, s: &SourceId) -> BTreeSet<SourceId> {
        let mut seen = BTreeSet::from([s.clone()]);
        let mut stack = vec![s.clone()];
        while let Some(x) = stack.pop() {
            for p in self.must_partners(&x) {
                if seen.insert(p.clone()) {
                    stack.push(p.clone());
                }
            }
        }
        seen
    }

    /// Cannot-link tags of a set of sources.
    pub fn tags_of<'a>(&self, set: impl IntoIterator<Item = &'a SourceId>) -> BTreeSet<Tag> {
        set.into_iter()
            .filter_map(|s| self.cannot.get(s))
            .flatten()
            .copied()
            .collect()
    }

    /// The cannot-link operation that keeps `x` and `y` apart, if any.
    pub fn separating_op(&self, x: &BTreeSet<Tag>, y: &BTreeSet<Tag>) -> Option<OpId> {
        x.iter()
            .find(|&&(k, side)| y.contains(&(k, !side)))
            .and_then(|&(k, _)| self.cannot_ops.get(usize::try_from(k).ok()?).cloned())
    }

    /// Rejected contributions of a pair.
    pub fn rejected(&self, pair: &PairKey) -> Option<&BTreeSet<ContribKey>> {
        self.rejected.get(pair)
    }
}
