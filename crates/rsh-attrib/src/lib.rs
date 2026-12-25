//! # rsh-attrib — what was this?
//!
//! Turns what a decoy observed into an attribution: which known exploit or scanner check,
//! which stage of it, which tool, which ATT&CK technique, and what class of source
//! (docs/06 §4). Synchronous and bounded: it runs on every transaction.
//!
//! * Input: [`Observation`] (one transaction plus context), filled by integration code.
//! * Output: [`Attribution`] — findings per vulnerability with combined confidence, stage,
//!   techniques, tools, and every contributing source so an analyst can see why.
//!
//! Three sources feed one result ([`combine`](crate::combine) documents precedence and
//! arithmetic):
//! 1. **Signatures** in the YAML language documented in `SIGNATURES.md` ([`Library`]),
//!    certain when shipped by a vuln pack whose route answered the request;
//! 2. **IDS alerts** ([`IdsAlert`], [`IdsMapping`], [`IdsAlertIndex`]);
//! 3. **Scanner templates** indexed in reverse ([`TemplateIndexBuilder`]).
//!
//! Tools are identified from a tool library (same file format), sources are classified by
//! [`Classifier`], and [`SessionState`] tracks the furthest stage reached per session.
//!
//! No tool or exploit signatures ship with the crate: real libraries come from lab runs.
//!
//! ```
//! use rsh_attrib::*;
//! let mut lib = Library::new();
//! lib.add_yaml("example.yaml", r#"
//! version: 1
//! signatures:
//!   - id: example-traversal
//!     when: { field: http.path, transforms: [url_decode_all], contains: "/../" }
//!     yields: { stage: check, techniques: [T1190], confidence: 0.6 }
//! "#, &Limits::default()).unwrap();
//! let attrib = Attributor::new(lib, TemplateIndex::default(), AttributorConfig::default()).unwrap();
//! let obs = Observation {
//!     protocol: "http".into(),
//!     http: Some(HttpObservation { method: "GET".into(), target: b"/a/%2e%2e/b".to_vec(), ..Default::default() }),
//!     ..Default::default()
//! };
//! let a = attrib.attribute(&obs);
//! assert_eq!(a.stage, Some(Stage::Check));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attributor;
mod body;
mod classify;
mod combine;
mod condition;
pub mod defaults;
mod dsl;
mod error;
mod features;
mod field;
mod identify;
mod ids;
mod library;
mod limits;
mod matcher;
mod observation;
mod session;
mod stage;
mod templates;
mod transform;

pub use attributor::{Attributor, AttributorConfig, AttributorStats};
pub use classify::{
    ClassScore, Classification, Classifier, ClassifierConfig, ClassifierWeights, DecidingFeature,
    SessionFeatures, SourceClass, SourceList,
};
pub use combine::{Attribution, CombineConfig, Contribution, Finding, SourceKind, ToolAttribution};
pub use condition::Condition;
pub use error::RuleError;
pub use features::{FeatureConfig, FeatureExtractor, FeatureTracker, FeatureTrackers};
pub use field::{FIELD_NAMES, Field};
pub use ids::{
    IdsAlert, IdsAlertIndex, IdsError, IdsMapping, MAX_ALERT_RECORD_BYTES, parse_timestamp_ms,
};
pub use library::{
    FORMAT_VERSION, IndicatorSpec, Library, LoadSummary, LoadedSignature, LoadedTool, SequenceSpec,
    SignatureSpec, StepSpec, TimingSpec, ToolSpec, Yields, is_cve, normalize_vuln_id,
};
pub use limits::Limits;
pub use matcher::MatcherStats;
pub use observation::{
    ConnectionFacts, DecoyFacts, HttpHeader, HttpObservation, Observation, RouteAnnotation,
};
pub use session::{
    HitSnapshot, SESSION_SNAPSHOT_VERSION, SequenceSnapshot, SessionSnapshot, SessionState,
    StageTracker, StageTransition, StepEvidence, TimingStats, ToolHitSnapshot,
};
pub use stage::Stage;
pub use templates::{
    SkippedTemplate, TemplateConfig, TemplateIndex, TemplateIndexBuilder, TemplateInfo,
    TemplateLoadReport,
};
pub use transform::{TRANSFORM_NAMES, Transform};
