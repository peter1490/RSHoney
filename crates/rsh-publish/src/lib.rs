//! `rsh-publish` — turns what the decoys learn into things other security tools consume, and
//! delivers it reliably.
//!
//! The crate is a standalone library. Its inputs are its own serde types (indicator candidates,
//! alert envelopes carrying events in the docs/06 §2 shape as [`serde_json::Value`]); it depends
//! on no other workspace crate except `rsh-base`.
//!
//! | Layer | Module | What it does |
//! |---|---|---|
//! | Indicator model | [`indicator`], [`net`] | Typed indicators with confidence, sightings, expiry, source class, tags and the sessions that justify them |
//! | Guard rails | [`policy`], [`compiler`] | [`FeedCompiler`] applies a [`FeedPolicy`] and returns the published set plus a typed reason for every rejected candidate |
//! | Determinism | [`diff`] | Same input, byte-identical output; [`diff::diff`] reports additions, removals and changes |
//! | Formats | [`format`], [`taxii`] | Plain firewall lists, CSV, JSON lines, STIX 2.1, MISP; TAXII 2.1 as pure request→response functions |
//! | Escaping | [`escape`], [`template`] | Per-format escaping of attacker strings; a small safe template language |
//! | Delivery | [`sink`], [`delivery`] | Webhook, SIEM intake, syslog (TCP/TLS, RFC 5424, CEF), chat, paging, file; queue, retry, breaker, rate limit, dead letters, audit log, drain |
//! | Safety | [`destination`], [`egress`], [`secret`], [`opsec`] | Destination validation, an HTTPS client that never reaches internal addresses, secrets behind a resolver and redacted, an opsec filter before anything leaves |
//! | Packages | [`package`] | Evidence and disclosure packages with SHA-256 manifest and custody record |
//!
//! Everything an attacker sent is treated as hostile: no panics on input-derived values, bounded
//! sizes, explicit truncation, and escaping tested per output format.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    warn(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod alert;
pub mod compiler;
pub mod delivery;
pub mod destination;
pub mod diff;
pub mod egress;
pub mod escape;
pub mod format;
pub mod indicator;
pub mod net;
pub mod opsec;
pub mod package;
pub mod policy;
pub mod psl;
pub mod secret;
pub mod sink;
pub mod spellings;
pub mod taxii;
pub mod template;
pub mod timestamp;

pub use alert::{AlertEnvelope, Severity};
pub use compiler::{
    CompileReport, CompiledFeed, FeedCompiler, FeedEntry, Rejection, RejectionReason,
};
pub use diff::{FeedDiff, diff};
pub use indicator::{
    EvidenceRef, ExploitStage, HashAlgorithm, IndicatorCandidate, IndicatorKind, IndicatorValue,
    SourceClass,
};
pub use policy::{AllowCategory, AllowEntry, AllowMatcher, FeedPolicy, FeedPurpose};
pub use psl::{PublicSuffixFile, PublicSuffixList, PublicSuffixPolicy};
pub use secret::{SecretRef, SecretResolver, SecretString};
pub use sink::{Batch, DeliveryError, DeliveryItem, Receipt, Sink};
pub use timestamp::Timestamp;
