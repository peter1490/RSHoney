//! RSHoney profile bundles and the Replica runtime.
//!
//! A *profile* is compiled from captures of a real product. On disk it is a directory
//! (format documented in `FORMAT.md`):
//!
//! ```text
//! profile.yaml          identity, source, surfaces, gate, variables, layers, texts
//! routes/*.yaml         request matchers and response templates
//! interim/*.yaml        interim (1xx) responses preceding routes' answers
//! flows/*.yaml          per-session / per-actor state machines
//! vuln-packs/<id>/      pack.yaml, routes/*.yaml, flows/*.yaml
//! blobs/<sha256>        content-addressed bodies and static assets
//! handlers/<id>.wasm    optional scripted handlers (executed by a HandlerHost)
//! manifest.yaml         sha256 + size of every file (integrity)
//! signature.yaml        optional signature over manifest.yaml
//! ```
//!
//! [`Bundle::load_dir`] parses and validates a bundle with precise error locations;
//! [`Runtime::new`] instantiates it for one decoy (persona facts, enabled vuln packs) and
//! [`Runtime::respond`] turns an [`HttpRequestView`] into an [`Outcome`]: either an answer
//! ([`ResponsePlan`], bytes-exact, with annotations) or a [`Miss`] carrying the nearest
//! degraded answer and the reason.
//!
//! [`TextTemplates`] exposes the same template language (facts, generators, encoders) for
//! non-HTTP banners and texts.
//!
//! Everything fingerprintable comes from the bundle and the persona; time and randomness come
//! only from [`rsh_base::Env`].

#![forbid(unsafe_code)]

mod auth;
mod bundle;
mod coding;
mod compile;
mod cond;
mod error;
mod extras;
mod form;
mod gate;
mod generators;
mod hooks;
mod lit;
mod model;
mod plan;
mod range;
mod render;
mod request;
mod runtime;
pub mod spec;
mod state;
mod template;
mod text;

pub use bundle::{
    Bundle, GateStatus, HandlerModule, LoadOptions, SignatureStatus, build_manifest, manifest_yaml,
    read_dir_files, write_manifest,
};
pub use error::{
    BundleError, Diagnostic, InstantiateError, Location, RenderError, Severity, StateError,
};
pub use extras::{AuthVerdict, ExternalVerdict, MAX_EXTERNAL_VERDICTS, RequestExtras};
pub use form::{BodyForm, FormSpec, HostForm, RequestShape};
pub use gate::{CheckVerdict, GatePolicy, GateRecorded, GateReport, content_digest, record_gate};
pub use generators::{GenContext, Generator, GeneratorFactory, GeneratorRegistry};
pub use hooks::{
    HandlerAnswer, HandlerCall, HandlerEffects, HandlerError, HandlerEvent, HandlerHost,
    HandlerMutation, HandlerOp, HandlerResponse, HandlerScope, HandlerState, HandlerToken,
    HandlerValue, HoneytokenRequest, HoneytokenSource, SignatureVerifier,
};
pub use lit::{ByteLit, TemplateSource};
pub use model::Limits;
pub use plan::{
    Annotations, ChunkPlan, ConnectionDisposition, CredentialAttempt, EarlyAnswer, Framing,
    HandoffDescriptor, HoneytokenEmission, HttpMessage, InterimResponse, LineEnding, MatchTier,
    Miss, MissReason, Outcome, PlannedHeader, PlannedMessage, ResponsePlan, ResponseSource,
    StateChange, TimingPlan, VulnAnnotation,
};
pub use range::byte_range;
pub use render::StateTtls;
pub use request::{HttpRequestView, UNPARSEABLE, anomaly_name, canonical_target, host_name};
pub use runtime::{
    DecoyConfig, HeadCheck, HeadOutcome, RequestContext, Runtime, RuntimeDeps, SeededFile,
    TextRequest,
};
pub use spec::{
    CheckRecord, CheckState, GateCheck, GateMeasurement, MeasuredCorpus, MeasuredReference,
    MeasuredTlsPersona,
};
pub use state::{FlowInstance, FlowValue, MemoryStateStore, ScopeKey, StateKey, StateStore};
pub use template::escape_template;
pub use text::{TextInput, TextState, TextTemplates};
