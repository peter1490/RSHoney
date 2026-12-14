//! Host limits and trust settings.

use serde::{Deserialize, Serialize};

/// Limits and policy of a [`ScriptHost`](crate::ScriptHost). Operator configuration, not
/// persona data: none of it is visible to an attacker except through timing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostConfig {
    /// WebAssembly fuel per call (instantiation, `rsh_alloc`, `rsh_invoke` together). One unit
    /// is roughly one WebAssembly instruction. Deterministic CPU bound.
    pub fuel_per_call: u64,
    /// Wall-clock bound per call, milliseconds. Backstop for the fuel bound.
    pub timeout_ms: u64,
    /// Granularity of the wall-clock bound, milliseconds (epoch tick).
    pub epoch_tick_ms: u64,
    /// Maximum linear memory of an instance, bytes.
    pub max_memory_bytes: u64,
    /// Maximum table elements of an instance.
    pub max_table_elements: u32,
    /// Maximum WebAssembly stack, bytes.
    pub max_wasm_stack_bytes: u32,
    /// Maximum size of an encoded call, bytes.
    pub max_input_bytes: u32,
    /// Maximum size of an encoded result or manifest, bytes.
    pub max_output_bytes: u32,
    /// Maximum `delay_ms` a handler may ask for.
    pub max_delay_ms: u32,
    /// Maximum size of a module, bytes.
    pub max_module_bytes: u32,
    /// Maximum handlers a module may declare.
    pub max_handlers_per_module: u32,
    /// Maximum length of a handler name, bytes.
    pub max_handler_name_len: u32,
    /// Compiled modules kept in the cache beyond the active set.
    pub max_cached_modules: u32,
    /// Random bytes drawn per call by [`ScriptHost::fresh_inputs`](crate::ScriptHost::fresh_inputs).
    pub random_bytes_per_call: u32,
    pub signatures: SignaturePolicy,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            fuel_per_call: 200_000_000,
            timeout_ms: 250,
            epoch_tick_ms: 10,
            max_memory_bytes: 32 * 1024 * 1024,
            max_table_elements: 10_000,
            max_wasm_stack_bytes: 512 * 1024,
            max_input_bytes: 4 * 1024 * 1024,
            max_output_bytes: 2 * 1024 * 1024,
            max_delay_ms: 60_000,
            max_module_bytes: 16 * 1024 * 1024,
            max_handlers_per_module: 64,
            max_handler_name_len: 128,
            max_cached_modules: 64,
            random_bytes_per_call: 64,
            signatures: SignaturePolicy::default(),
        }
    }
}

/// Which modules may be loaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignaturePolicy {
    /// Refuse modules without a valid signature from a trusted key.
    pub required: bool,
    /// Trusted ed25519 public keys, 64 hexadecimal digits each.
    pub trusted_keys: Vec<String>,
}
