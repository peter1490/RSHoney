//! Host limits and trust settings.

use std::collections::BTreeMap;
use std::path::PathBuf;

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
    /// Limits of some modules or handlers, keyed `<module>` or `<module>/<handler>`. For a
    /// call, each field comes from the handler's entry, else the module's, else the fields
    /// above. A module's entry also bounds its description at load.
    pub handler_limits: BTreeMap<String, CallLimits>,
    /// Directory of an on-disk cache of compiled modules (wasmtime's cache), so a restart
    /// does not compile again. Operator configuration. What it holds is executed as native
    /// code, so on Unix the host refuses a directory that its group or others may write, or
    /// that another account owns; it creates a missing one with mode 0700. `None`: compiled
    /// modules are kept in memory only.
    pub cache_dir: Option<PathBuf>,
    /// Soft limit of the on-disk cache, bytes (older entries are evicted past it).
    pub cache_max_bytes: u64,
    /// Instance memory from a pool reserved at start instead of mapped per call: faster
    /// calls, a fixed bound on concurrent calls. `None`: on-demand allocation.
    pub pooling: Option<PoolingConfig>,
}

/// Limits of one module or handler, overriding the host's ([`HostConfig::handler_limits`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CallLimits {
    pub fuel_per_call: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_output_bytes: Option<u32>,
    pub max_delay_ms: Option<u32>,
}

/// Limits given with a module at [`ScriptHost::upsert_with_limits`](crate::ScriptHost::upsert_with_limits),
/// for that version of the module. For each field of a call's limits the first set one wins:
/// the handler's entry here, the module's entry here, then [`HostConfig::handler_limits`]
/// (handler, then module), then the host's own field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleLimits {
    /// Limits of every call of the module, and of its description at load.
    pub module: CallLimits,
    /// Limits of some of its handlers, by handler name (each must be in its manifest).
    pub handlers: BTreeMap<String, CallLimits>,
}

/// The pooling instance allocator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PoolingConfig {
    /// Instances (one per call in flight, and one per module being described) the pool
    /// holds. A call beyond it waits `max_wait_ms` for one, then fails with
    /// `ScriptError::Instantiation`.
    pub max_instances: u32,
    /// Instance slots kept warm (memory left mapped) after use.
    pub max_unused_warm_slots: u32,
    /// How long a call may wait for a free instance. `0` (the default): it fails at once.
    /// A waiting call blocks its thread.
    pub max_wait_ms: u32,
}

impl Default for PoolingConfig {
    fn default() -> Self {
        Self {
            max_instances: 64,
            max_unused_warm_slots: 16,
            max_wait_ms: 0,
        }
    }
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
            handler_limits: BTreeMap::new(),
            cache_dir: None,
            cache_max_bytes: 512 * 1024 * 1024,
            pooling: None,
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
    /// Accept only signatures that bind the module id too
    /// ([`signing_message_for`](crate::signing_message_for)). Otherwise signatures over the
    /// module bytes alone ([`signing_message`](crate::signing_message)) are accepted as well.
    pub bind_module_id: bool,
}
