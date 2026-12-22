//! Typed change events, serialised flat with a `type` tag so an alert rule engine can match
//! on `type` and plain fields (see the README for the full list).

use serde::{Deserialize, Serialize};

use crate::campaign::{CampaignRole, Theme};
use crate::evidence::EvidenceClass;
use crate::ids::{ActorId, CampaignId, OpId, SourceId, Timestamp};

/// Why a change happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Cause {
    /// New evidence for a source.
    Evidence,
    /// Deferred re-evaluation (`settle`): populations changed or a region was too large.
    Settle,
    /// An analyst operation.
    Analyst {
        /// The operation.
        op: OpId,
    },
    /// An analyst undid an operation.
    Undo {
        /// The undo operation.
        op: OpId,
    },
    /// Sources not seen for longer than `limits.source_ttl_secs` were forgotten
    /// ([`crate::Clusterer::expire`]).
    Expiry {
        /// Sources forgotten from the actor concerned (at most 32 listed).
        sources: Vec<SourceId>,
        /// How many.
        total: usize,
    },
}

/// One change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    /// A new actor. `split_from` names the actor most of its sources came from.
    ActorCreated {
        /// The actor.
        actor: ActorId,
        /// Its sources.
        sources: Vec<SourceId>,
        /// Lineage parent, if split off an existing actor.
        split_from: Option<ActorId>,
        /// Why.
        cause: Cause,
    },
    /// A retired actor came back with exactly its former sources (for example after undo).
    ActorRevived {
        /// The actor.
        actor: ActorId,
        /// Its sources.
        sources: Vec<SourceId>,
        /// Why.
        cause: Cause,
    },
    /// A source joined an existing actor (new source, or moved from another actor).
    SourceJoined {
        /// The actor joined.
        actor: ActorId,
        /// The source.
        source: SourceId,
        /// Its previous actor.
        previous: Option<ActorId>,
        /// Why.
        cause: Cause,
    },
    /// Actors merged; the survivor keeps its identifier, the others get `merged_into`.
    ActorsMerged {
        /// Surviving actor.
        survivor: ActorId,
        /// Absorbed actors.
        absorbed: Vec<ActorId>,
        /// Size of the survivor afterwards.
        size: usize,
        /// Why.
        cause: Cause,
    },
    /// An actor lost sources to other actors. `parent_retired` when nothing was left. With
    /// no `children` and cause `expiry`, the sources were forgotten (retention).
    ActorSplit {
        /// The actor that was split.
        parent: ActorId,
        /// Actors that received its sources.
        children: Vec<ActorId>,
        /// The parent no longer exists.
        parent_retired: bool,
        /// Why.
        cause: Cause,
    },
    /// Automatic growth stopped at the review limit; an analyst must look.
    ActorReviewRequired {
        /// The actor.
        actor: ActorId,
        /// Its size.
        size: usize,
        /// The limit in force.
        limit: u32,
    },
    /// A link became strong enough to join its sources for the first time.
    LinkEstablished {
        /// One source.
        a: SourceId,
        /// The other.
        b: SourceId,
        /// Strength, 0–1.
        strength: f64,
        /// Contributing evidence classes.
        classes: Vec<EvidenceClass>,
        /// Near-certain (transitive).
        transitive: bool,
    },
    /// A new campaign.
    CampaignStarted {
        /// The campaign.
        campaign: CampaignId,
        /// What it is about.
        themes: Vec<Theme>,
        /// Actors involved.
        actors: Vec<ActorId>,
        /// First activity.
        started: Timestamp,
    },
    /// An actor took part in a campaign for the first time.
    CampaignActorJoined {
        /// The campaign.
        campaign: CampaignId,
        /// The actor.
        actor: ActorId,
        /// Its role so far.
        role: CampaignRole,
    },
    /// A known campaign became active again after a quiet period.
    CampaignResumed {
        /// The campaign.
        campaign: CampaignId,
        /// Length of the quiet period, seconds.
        quiet_secs: u64,
        /// Actors involved.
        actors: Vec<ActorId>,
        /// Activity time that resumed it.
        resumed_at: Timestamp,
    },
    /// A campaign has been quiet longer than the quiet gap.
    CampaignEnded {
        /// The campaign.
        campaign: CampaignId,
        /// Last activity.
        last_seen: Timestamp,
    },
    /// Campaigns that had been merged into one, or sources an analyst split off, are
    /// separate campaigns again.
    CampaignSplit {
        /// The campaign that was divided.
        campaign: CampaignId,
        /// The campaigns taken out of it (an earlier identifier returns where there was one).
        split_off: Vec<CampaignId>,
        /// Why.
        cause: Cause,
    },
    /// An analyst operation was applied.
    AnalystOperation {
        /// The operation.
        op: OpId,
        /// Its action name (`merge`, `split`, `pin_together`…).
        action: String,
        /// Author.
        author: String,
        /// Reason given.
        reason: String,
    },
    /// An analyst operation was undone.
    AnalystUndo {
        /// The undo operation.
        op: OpId,
        /// The operation undone.
        undone: OpId,
        /// Author.
        author: String,
        /// Reason given.
        reason: String,
    },
    /// A limit was reached; work was dropped or deferred.
    CapacityLimit {
        /// Which limit (`max_component_sources`, `max_sources`…).
        limit: String,
        /// Source concerned.
        source: Option<SourceId>,
        /// Detail.
        detail: String,
    },
}

impl Change {
    /// The `type` tag of this change.
    pub fn kind(&self) -> &'static str {
        match self {
            Change::ActorCreated { .. } => "actor_created",
            Change::ActorRevived { .. } => "actor_revived",
            Change::SourceJoined { .. } => "source_joined",
            Change::ActorsMerged { .. } => "actors_merged",
            Change::ActorSplit { .. } => "actor_split",
            Change::ActorReviewRequired { .. } => "actor_review_required",
            Change::LinkEstablished { .. } => "link_established",
            Change::CampaignStarted { .. } => "campaign_started",
            Change::CampaignActorJoined { .. } => "campaign_actor_joined",
            Change::CampaignResumed { .. } => "campaign_resumed",
            Change::CampaignEnded { .. } => "campaign_ended",
            Change::CampaignSplit { .. } => "campaign_split",
            Change::AnalystOperation { .. } => "analyst_operation",
            Change::AnalystUndo { .. } => "analyst_undo",
            Change::CapacityLimit { .. } => "capacity_limit",
        }
    }
}

/// A numbered, timestamped change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChangeEvent {
    /// Monotonic sequence number.
    pub seq: u64,
    /// Processing time (from the environment).
    pub at: Timestamp,
    /// The change, flattened (its `type` tag sits next to `seq` and `at`).
    #[serde(flatten)]
    pub change: Change,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_shape_round_trips() {
        let e = ChangeEvent {
            seq: 7,
            at: Timestamp(1000),
            change: Change::ActorsMerged {
                survivor: ActorId::new("act_1").unwrap(),
                absorbed: vec![ActorId::new("act_2").unwrap()],
                size: 3,
                cause: Cause::Analyst {
                    op: OpId::new("op_1").unwrap(),
                },
            },
        };
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["type"], "actors_merged");
        assert_eq!(v["seq"], 7);
        assert_eq!(v["cause"]["by"], "analyst");
        let back: ChangeEvent = serde_json::from_value(v).unwrap();
        assert_eq!(back, e);
        assert_eq!(back.change.kind(), "actors_merged");
    }
}
