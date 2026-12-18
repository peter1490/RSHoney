//! # rsh-novelty — novelty detection for RSHoney
//!
//! Finds, among the millions of requests hitting decoys, the few that look like a new exploit
//! rather than a scanner walking a list; groups repeats into one candidate; ranks candidates;
//! explains every score so an analyst can triage in a minute; and learns from verdicts.
//!
//! The crate is purely analytical: it never sends, fetches or executes anything, reads no
//! clock (time arrives with observations and [`Engine::tick`]) and uses no randomness.
//!
//! ## Pipeline
//!
//! 1. [`Observation`]: lossless raw bytes plus caller context ([`ObservationContext`]).
//!    HTTP gets a tolerant parsed view ([`http::parse_http`]) that never fails.
//! 2. [`features`]: independent, linear-time extractors with byte-offset evidence, driven by
//!    a serde [`MarkerDescriptor`] (the shipped starter is heuristics, not product facts).
//! 3. [`template`]: deterministic, versioned structural templates and payload sketches.
//! 4. [`state`]: bounded rarity and source-behaviour state ([`NoveltyState`],
//!    [`MemoryState`]) with snapshot/restore and a documented eviction policy.
//! 5. [`followup`]: payload echo, fixed-delay second stages, returns to a candidate path.
//! 6. [`score`]: transparent additive scoring with a per-signal breakdown and explanation.
//! 7. [`candidate`]: the triage queue; [`Engine::observe`] returns [`CandidateUpdate`]s.
//! 8. [`feedback`]: verdicts adjust bounded, reversible priors and may create suppressions;
//!    [`replay()`] evaluates a configuration change on a labelled stream.
//! 9. [`lab`]: replay requests for the lab (data only).
//!
//! ```
//! use rsh_novelty::{Engine, EngineConfig, MarkerDescriptor, Millis, Observation, ObservationContext};
//!
//! let markers = MarkerDescriptor::starter().unwrap();
//! let mut engine = Engine::new(EngineConfig::default(), &markers).unwrap();
//! let ctx = ObservationContext { product: "example-app".into(), decoy: "d1".into(), ..Default::default() };
//! let obs = Observation::new("e1", Millis(1_000), "http", &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..], ctx);
//! let updates = engine.observe(&obs);
//! assert!(updates.is_empty()); // a plain request does not become a candidate
//! let (_analysis, score) = engine.assess(&obs);
//! assert!(score.total < engine.config().scoring.queue_threshold);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod b64serde;
pub mod baseline;
pub mod body;
pub mod candidate;
pub mod decode;
pub mod descriptor;
pub mod engine;
pub mod error;
pub mod features;
pub mod feedback;
pub mod followup;
pub mod hashing;
pub mod http;
pub mod lab;
pub mod observation;
pub mod replay;
pub mod score;
pub mod sketch;
pub mod span;
pub mod state;
pub mod template;

pub use baseline::{Baseline, BaselineLimits, BaselineSnapshot, Contribution};
pub use candidate::{Candidate, CandidateState, QueueConfig};
pub use descriptor::{MarkerDescriptor, STARTER_DESCRIPTOR_JSON};
pub use engine::{
    Analysis, CandidateUpdate, Engine, EngineConfig, EngineSnapshot, EngineStats, Observed,
    UpdateKind,
};
pub use error::NoveltyError;
pub use features::{FeatureKind, FeatureResult};
pub use feedback::{
    PriorConfig, Suppression, SuppressionRequest, SuppressionScope, Verdict, VerdictLabel,
};
pub use followup::{FollowUpConfig, FollowUpEvidence, FollowUpKind};
pub use lab::{ReplayRequest, ReplayStep};
pub use observation::{Millis, Observation, ObservationContext, RouteMatch, SourceClass};
pub use replay::{LabelledObservation, Report, ReportDiff, replay};
pub use score::{NoveltyScore, ScoringConfig, Signal, Term};
pub use span::{Evidence, Field, Span};
pub use state::{MemoryState, MergeReport, NoveltyState, StateLimits};
pub use template::{Template, TemplateConfig};
