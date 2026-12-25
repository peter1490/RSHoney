//! RSHoney workers: the data pipeline between the decoys and the security team.
//!
//! Events arrive on the bus from the farm, untrusted. The pipeline validates them, keeps the
//! raw bytes, adds canonical forms, enriches the source, recognises honeytokens and protects
//! credentials, builds sessions and visits, runs every analysis stage, and writes the results
//! to the stores and to the bus for live consumers — reading the bus at least once and
//! producing every output effectively once, in order per key, observable throughout.
//!
//! Start with [`pipeline::PipelineBuilder`]; stages implement [`stage::Stage`] and are listed
//! in [`stages`] (see `STAGES.md`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alias;
pub mod annotations;
pub mod app;
pub mod cli;
pub mod config;
pub mod console;
pub mod error;
pub mod harness;
pub mod idempotency;
pub mod item;
pub mod metrics;
pub mod misses;
pub mod ops;
pub mod partition;
pub mod pipeline;
pub mod records;
pub mod registry;
pub mod sinks;
pub mod source;
pub mod stage;
pub mod stages;
pub mod state;

pub use error::WorkerError;
pub use item::WorkItem;
pub use pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
pub use registry::{Registry, StageSelection};
pub use stage::{Stage, StageContext, StageError, StageRegistration, StageSpec};
