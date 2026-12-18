//! `rsh-script` — the sandbox that runs profile handlers.
//!
//! Profiles sometimes need logic templates cannot express (a product-specific token
//! algorithm, a multi-step API). That logic ships in the profile bundle as a WebAssembly
//! module built with `rsh-handler-sdk`. Handlers process attacker-controlled requests, so this
//! crate is a security boundary:
//!
//! * **No ambient capability.** A module may import nothing — no WASI, no host function.
//!   Time and randomness arrive as data in the [`Invocation`], so handlers are deterministic
//!   and replayable.
//! * **Fresh instance per call.** Nothing leaks between sessions or attackers; state travels
//!   only through the explicit snapshot and mutations.
//! * **Bounded.** Fuel (CPU), epoch interruption (wall clock), a resource limiter (memory and
//!   tables), input and output size limits, a maximum delay. Every trap and violation becomes
//!   a typed [`ScriptError`]; nothing panics.
//! * **Verified.** Optional ed25519 signatures over the module id and bytes, checked against
//!   trusted keys before compilation ([`signing_message_for`]; [`signing_message`] for
//!   signatures over the bytes alone).
//! * **Operable.** Per-module and per-handler limits ([`CallLimits`]), also given with a module
//!   when it is replaced ([`ScriptHost::upsert_with_limits`], [`ModuleLimits`]), an on-disk compilation
//!   cache and a pooling allocator ([`HostConfig`]), serialised changes of the module set and
//!   hot reload of a module directory ([`ScriptHost::watch_dir`]).
//!
//! The ABI is specified in `ABI.md` next to this crate's manifest; the wire types live in
//! [`rsh_handler_sdk::abi`] and are re-exported here as [`abi`].
//!
//! ```no_run
//! use std::sync::Arc;
//! use rsh_script::{HandlerRef, HostConfig, ModuleSet, ModuleSource, ScriptHost};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let host = ScriptHost::new(HostConfig::default(), Arc::new(rsh_base::SystemEnv::new()))?;
//! let wasm = std::fs::read("handlers/prebuilt/derive_token.wasm")?;
//! host.install(ModuleSet::new().with(ModuleSource::new("tokens", wasm)))?;
//! let mut invocation = rsh_script::abi::Invocation::default();
//! invocation.inputs = host.fresh_inputs();
//! let outcome = host.invoke(&HandlerRef::new("tokens", "derive-token"), &invocation)?;
//! # let _ = outcome; Ok(()) }
//! ```
#![forbid(unsafe_code)]

mod config;
mod error;
mod host;
mod metrics;
mod module;
mod signature;
mod watch;

use serde::{Deserialize, Serialize};

pub use config::{CallLimits, HostConfig, ModuleLimits, PoolingConfig, SignaturePolicy};
pub use error::{LoadError, ScriptError};
pub use host::{CallReport, ScriptHost};
pub use metrics::HandlerMetrics;
pub use module::{ModuleInfo, ModuleSet, ModuleSource};
pub use signature::{
    SIGNING_DOMAIN, SIGNING_DOMAIN_V2, module_digest, signing_message, signing_message_for,
};
pub use watch::{DirWatcher, WatchStatus};

/// The handler ABI: wire types and codec shared with handler modules.
pub use rsh_handler_sdk::abi;
pub use rsh_handler_sdk::abi::{
    ConnectionFacts, DeterministicInputs, Effects, FlowEvent, Invocation, Reply, RequestView,
    StateSnapshot, TlsFacts,
};

/// Which handler to run: a module id from the installed set and a handler name from that
/// module's manifest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandlerRef {
    pub module: String,
    pub handler: String,
}

impl HandlerRef {
    /// Builds a reference.
    pub fn new(module: impl Into<String>, handler: impl Into<String>) -> Self {
        Self {
            module: module.into(),
            handler: handler.into(),
        }
    }
}

/// A successful handler call.
// One value per call; boxing the reply would only complicate call sites.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "reply", rename_all = "snake_case")]
pub enum HandlerOutcome {
    /// The handler has no opinion; the profile continues without it.
    Miss,
    /// The handler's reply: optional response plan, state mutations, annotations.
    Respond(Reply),
}

/// What the profile runtime needs from a handler host. [`ScriptHost`] implements it; the
/// profile crate adapts it to its own `HandlerHost` trait.
pub trait HandlerInvoker: Send + Sync + 'static {
    /// Runs `handler` on `invocation`. Synchronous and bounded by the host's limits.
    fn invoke(
        &self,
        handler: &HandlerRef,
        invocation: &Invocation,
    ) -> Result<HandlerOutcome, ScriptError>;
}

/// Connection facts for an invocation, from the connection identity every engine receives.
pub fn connection_facts(conn: &rsh_base::ConnInfo) -> ConnectionFacts {
    ConnectionFacts {
        peer_ip: conn.peer.ip().to_string(),
        peer_port: conn.peer.port(),
        local_ip: conn.local.ip().to_string(),
        local_port: conn.local.port(),
        transport: match conn.transport {
            rsh_base::Transport::Tcp => "tcp".into(),
            rsh_base::Transport::Udp => "udp".into(),
        },
        decoy_id: conn.decoy_id.clone(),
        session_id: conn.session_id.clone(),
        tls: conn.tls.as_ref().map(|t| TlsFacts {
            version: t.version.clone(),
            cipher_suite: t.cipher_suite.clone(),
            sni: t.sni.clone(),
            alpn: t.alpn.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_facts_copy_conn_info() {
        let facts = connection_facts(&rsh_base::ConnInfo::for_test());
        assert_eq!(facts.peer_ip, "203.0.113.57");
        assert_eq!(facts.peer_port, 51844);
        assert_eq!(facts.local_port, 443);
        assert_eq!(facts.transport, "tcp");
        assert_eq!(facts.session_id, "ses_test");
        assert!(facts.tls.is_none());
    }

    #[test]
    fn outcome_serialises_plainly() {
        let json = serde_json_like(&HandlerOutcome::Miss);
        assert!(json.contains("miss"));
    }

    fn serde_json_like<T: Serialize>(v: &T) -> String {
        // The crate has no JSON dependency; the SDK re-exports serde_json.
        rsh_handler_sdk::serde_json::to_string(v).unwrap_or_default()
    }
}
