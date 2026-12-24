//! The integration tests of rsh-workers, linked as one binary (`cargo test --test it`); each
//! former test file is a module, so `cargo test --test it stage_alert::` runs one of them.
//!
//! Shared by all: `support` (rsh-core's samples, the event schema, the process-wide log
//! capture, Docker helpers and the one-stack-at-a-time lock) and the per-stage helpers.

mod support;

mod stage_alert_support;
mod stage_attribute_support;
mod stage_cluster_support;
mod stage_publish_support;

mod console;
mod crash_sim;
mod e2e;
mod functional;
mod jetstream;
mod misses;
mod previous_checkpoint;
mod props;
mod resilience;
mod session_clock;
mod sessions;
mod stage_alert;
mod stage_attribute;
mod stage_cluster;
mod stage_malware;
mod stage_novelty;
mod stage_publish;
mod store_rows;
mod store_sinks;
mod tick_floor;
mod two_farms;
