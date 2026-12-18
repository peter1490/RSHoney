//! `rsh-store` — the persistence layer of RSHoney (docs/05 §7, docs/06 §8).
//!
//! Three stores, each behind an object-safe Rust API with a real backend and an in-memory
//! double that behaves the same (checked by the shared [`conformance`] suite):
//!
//! | Store | API | Backend | Double |
//! |---|---|---|---|
//! | Events (sessions, transactions, credential attempts) | [`events::EventStore`] | [`events::ClickHouseEventStore`] | [`events::MemoryEventStore`] |
//! | State (configuration, fleet, intelligence objects, cases, users, audit) | [`state::StateStore`] | [`state::PgStateStore`] | [`state::MemoryStateStore`] |
//! | Objects (captures, bodies, artifacts, by SHA-256) | [`rsh_core::ports::ObjectStore`] + [`objects::ObjectStoreExt`] | [`objects::S3ObjectStore`] | [`objects::MemoryObjects`] |
//! | Actor state (rsh-core port + compare-and-set) | [`actor_state::CasActorStateStore`] | [`actor_state::PgActorStateStore`] | [`actor_state::MemoryCasActorStateStore`] |
//!
//! Retention and privacy jobs live in [`jobs`]; configuration in [`config`]; health in
//! [`health`]; metrics hooks in [`observer`].
//!
//! Every value reaching SQL is a bound parameter; identifiers come from registries. Time and
//! randomness come from [`rsh_base::Env`].
#![forbid(unsafe_code)]

pub mod actor_state;
pub mod config;
pub mod conformance;
pub mod error;
pub mod events;
#[cfg(test)]
mod fuzz;
pub mod health;
mod http;
pub mod jobs;
pub mod objects;
pub mod observer;
pub mod retention;
pub mod sqlfiles;
pub mod state;

pub use config::{Secret, StoreConfig};
pub use error::{ErrorClass, StoreError, StoreResult};
pub use retention::RetentionPolicy;
