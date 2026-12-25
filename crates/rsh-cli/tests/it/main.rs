//! Integration tests of `rsh`, in one binary: an in-process HTTP server on 127.0.0.1:0 that
//! checks every request against the contract, a stateful fake of the fleet API, and runs of the
//! command line in process and as a subprocess.

mod api;
mod contract_copy;
mod curated;
mod every;
mod fake;
mod fleet;
mod groups;
mod harness;
mod props;
mod proxy;
mod realapi;
mod safety;
mod server;
#[cfg(target_os = "linux")]
mod tty;
