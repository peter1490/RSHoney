//! rsh-world — build-time generator and checker of the fictional worlds behind decoys.
//!
//! A *world* is a fictional organisation with its sites, address plan, naming convention,
//! people, groups, service accounts, hosts, certificates, network flows and content (mail,
//! documents, a CMS site, network-device configurations, directory entries, shell state and
//! logs). It is generated deterministically from a seed and a [`spec::WorldSpec`], checked by
//! [`check::check`], frozen to canonical bytes with a content hash ([`freeze`]), refreshed
//! append-only as time passes ([`refresh`]), and turned into `rsh-core` personas
//! ([`persona::derive_persona`]).
//!
//! Nothing here runs per request, opens a connection or reads a clock: the reference time is
//! part of the specification. Product facts (versions, banners, certificate practices) come
//! only from a caller-supplied [`catalog::Catalog`]; the crate ships names, words, templates
//! and calendars ([`packs::Packs`]), never product profiles.
#![forbid(unsafe_code)]

pub mod calendar;
pub mod catalog;
pub mod check;
pub mod error;
pub mod freeze;
pub mod generate;
pub mod hostfs;
pub mod image;
pub mod imported;
pub mod logfmt;
pub mod model;
pub mod naming;
pub mod net;
pub mod packs;
pub mod persona;
pub mod refresh;
pub mod rng;
pub mod spec;
pub mod system;
pub mod text;
pub mod tokens;

pub use catalog::Catalog;
pub use check::{CheckOptions, DenyLists, Finding, Rule, Severity, check, has_errors};
pub use error::WorldError;
pub use freeze::{ChangeKind, Diff, EntityChange, FrozenWorld, content_hash, diff, freeze};
pub use generate::{GenerationReport, generate, generate_with_report, token_marker};
pub use model::World;
pub use packs::Packs;
pub use persona::{decoy_personas, derive_persona, persona_yaml};
pub use refresh::{REFRESH_MUTABLE_FIELDS, RefreshReport, refresh, verify_refresh};
pub use spec::WorldSpec;
pub use tokens::{
    DeterministicMinter, MintedToken, TokenMinter, TokenTrace, fill_tokens, trace_token,
};
