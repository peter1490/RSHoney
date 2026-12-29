//! # rsh-farm — the farm node
//!
//! The process that *is* the decoys (docs/02 §2, §8, §9; docs/07 §2). It:
//!
//! 1. loads the signed fleet [`rsh_core::fleet::DesiredState`] from a file or pulls it from the
//!    control plane, verifies it against pinned keys and converges on it decoy by decoy
//!    ([`desired`], [`catalog`], [`reconcile`]);
//! 2. accepts connections and datagrams through a [`frontend::Frontend`] (plain sockets today,
//!    a userspace network stack later), within connection budgets ([`budget`]);
//! 3. runs every connection through one session pipeline ([`session`]): identifiers,
//!    recording, the service, fingerprints, typed events with decoy, session, source and
//!    response-source annotations ([`events`]), a summary event for every session;
//! 4. hosts the protocol services ([`services`]), today the complete HTTP/HTTPS service backed
//!    by the profile runtime, with miss handling and twin hand-over ([`twin`]);
//! 5. enforces safety: the kill switches of FR-51, from the control plane's signed kill list
//!    ([`kill_list`], polled on its own loop), the desired state and local files, and the
//!    fail-closed twin gate ([`safety`]);
//! 6. exposes metrics, health and readiness on a separate loopback listener ([`ops`]).
//!
//! [`node::Node`] ties these together; `main.rs` is a thin command-line wrapper.

#![forbid(unsafe_code)]

pub mod budget;
pub mod catalog;
pub mod check;
pub mod config;
pub mod datagram;
pub mod decoy;
pub mod desired;
pub mod error;
pub mod events;
pub mod frontend;
pub mod handover;
pub mod kill_list;
pub mod logging;
pub mod metrics;
pub mod node;
pub mod objects;
pub mod ops;
pub mod outbound;
pub mod reconcile;
pub mod refusals;
pub mod safety;
pub mod sequence;
pub mod services;
pub mod session;
pub mod shared;
pub mod twin;

pub use config::NodeConfig;
pub use error::FarmError;
pub use node::{Node, NodeHandle};
