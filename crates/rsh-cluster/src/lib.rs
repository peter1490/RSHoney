//! `rsh-cluster` — links attacker sources into actors and actors' activity into campaigns.
//!
//! An attacker rotates addresses; the platform must still recognise the same hands. This crate
//! takes [`Observation`]s (typed evidence items per source) and maintains:
//!
//! * **links** between sources, each with its kind, calibrated strength, the evidence pairs
//!   behind it and when it was first and last seen ([`link`] documents the combination rule);
//! * **actors**: clusters of sources with stable identifiers and explicit lineage, built by a
//!   deterministic, chaining-resistant algorithm ([`partition`] documents it);
//! * **analyst control**: merge, split, pin together, pin apart, confirm and reject links —
//!   logged, reversible, and always overriding automatic decisions;
//! * **explanations** of any actor or pair, as structured data and plain text;
//! * **campaigns** with start, end or ongoing, targets, techniques, actors and roles, and
//!   detection of a known campaign resuming after a quiet period;
//! * **actor profiles**, derived and recomputable.
//!
//! Everything shared by many sources becomes weak evidence automatically (population
//! discounting over exact counts plus a Count-Min sketch). Infrastructure, or one fingerprint
//! kind, can never join two sources alone. Work per observation is bounded by explicit
//! limits.
//!
//! Purely analytical and standalone: inputs are this crate's own serde types, time comes from
//! [`rsh_base::Env`], nothing touches the network or the file system.
//!
//! ```
//! use std::sync::Arc;
//! use rsh_cluster::*;
//!
//! let env = Arc::new(rsh_base::TestEnv::default());
//! let mut c = Clusterer::new(ClusterConfig::default(), env).unwrap();
//! let a = SourceId::new("ip:203.0.113.5").unwrap();
//! let b = SourceId::new("ip:198.51.100.7").unwrap();
//! let t = Timestamp::from_secs(1_767_225_600);
//! c.ingest(Observation::new(a.clone(), t).with(EvidenceKind::HoneytokenIssued, "AKIA-HONEY-1")).unwrap();
//! c.ingest(Observation::new(b.clone(), t).with(EvidenceKind::HoneytokenUsed, "AKIA-HONEY-1")).unwrap();
//! assert_eq!(c.actor_of(&a), c.actor_of(&b));
//! println!("{}", c.explain_pair(&a, &b).text);
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod actors;
mod behaviour;
mod campaign;
mod config;
mod constraints;
mod engine;
mod events;
mod evidence;
mod explain;
mod ids;
mod index;
pub mod link;
pub mod partition;
mod profile;
mod seed;
mod sketch;
mod source;
mod store;
mod strands;
mod trim;

pub use actors::{ActorRecord, ActorStatus, LineageKind, LineageRecord, Note};
pub use behaviour::{BehaviourSketch, SketchParams, TIMING_BUCKETS};
pub use campaign::{
    CampaignActor, CampaignRole, CampaignView, Facts, Left, Participation, Resumption, Theme,
};
pub use config::{
    ArtifactRule, BehaviourRule, CONFIG_SCHEMA, CampaignRule, ClusterConfig, ClusteringRule,
    ConfigError, FingerprintRule, FrequencySketchConfig, HoneytokenRule, InfrastructureRule,
    KindRule, Limits, OutputConfig, PopulationDiscount,
};
pub use constraints::{AnalystAction, AnalystOp, Effect, OpError, OpRecord, UndoInfo};
pub use engine::{
    Clusterer, Command, CommandError, Counters, ExpireReport, IngestError, IngestReport,
    MaintainReport, OpOutcome, RestoreError, SNAPSHOT_FORMAT, SettleReport, Snapshot, Stats,
};
pub use events::{Cause, Change, ChangeEvent};
pub use evidence::{
    Activity, BehaviourInput, EvidenceClass, EvidenceItem, EvidenceKind, Observation, Signals,
    SourceClass, Stage, Value, canonical_value, display_value,
};
pub use explain::{
    ActorExplanation, ClassStrength, Cohesion, ContributionView, LinkView, OpRef, PairExplanation,
    PairVerdict, PathStep, StepVia,
};
pub use ids::{
    ActorId, CampaignId, EventRef, IdError, MAX_ID_LEN, OpId, SourceId, Timestamp, ValueDigest,
};
pub use index::IndexKey;
pub use link::{
    ContribKey, Contribution, ContributionDetail, EvidenceRef, LinkRecord, PairKey, TokenRelation,
};
pub use profile::{
    ActorProfile, FingerprintSeen, Sophistication, SourceSummary, TimezoneHint, Tooling, WordList,
    WordListOverlap, credential_digest,
};
pub use seed::{PopulationSeed, SeedReport, SeedValue};
pub use sketch::CountMinSketch;
pub use source::{EvidenceEntry, SignalCounts, StoredSketch};
pub use store::{ClusterStore, JournalEntry, JournalError, MemoryStore, StoreError};
