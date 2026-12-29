//! The twin agent: the one root process of a Firecracker twin host that anything talks to.
//!
//! The Firecracker jailer must start as root, and the farm, which reads hostile bytes, runs
//! with no privilege. So the agent (program `rsh-twin-agent`) runs the driver and the farm
//! drives it through one Unix socket with [`AgentDriver`](crate::driver::agent::AgentDriver),
//! which is a [`TwinDriver`](crate::TwinDriver) like any other.
//!
//! A caller that owns the farm's process can start and destroy twins of the kinds the agent's
//! own configuration lists, and nothing more: a `prepare` whose spec is not equal to the
//! agent's, or has a limit above it, is refused, no request names a file or an address, and everything is bounded.
//!
//! * [`protocol`] — the frames: a version, one request, one reply.
//! * [`config`] — `/etc/rsh/twin-agent.yaml`.
//! * [`Server`] — the server over any [`TwinDriver`](crate::TwinDriver) (Unix).

pub mod config;
pub mod protocol;
#[cfg(unix)]
mod server;

pub use config::{AgentConfig, LoadedConfig, ServerLimits, ServerOptions, SocketConfig};
#[cfg(unix)]
pub use server::Server;
