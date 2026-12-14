//! The sandbox host.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use rsh_base::Env;
use rsh_handler_sdk::abi::{self, DeterministicInputs, HandlerResult, Invocation};
use serde::{Deserialize, Serialize};
use wasmtime::{
    Config, Engine, InstancePre, Linker, Module, ResourceLimiter, Store, Trap, WasmBacktraceDetails,
};

use crate::config::HostConfig;
use crate::error::{LoadError, ScriptError};
use crate::metrics::{CallOutcome, HandlerMetrics, Metrics};
use crate::module::{self, ModuleInfo, ModuleSet, ModuleSource};
use crate::signature::{TrustStore, module_digest};
use crate::{HandlerInvoker, HandlerOutcome, HandlerRef};

/// Everything known about one call, for callers that record or replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallReport {
    pub outcome: Result<HandlerOutcome, ScriptError>,
    /// The raw result envelope the module returned, when it returned one. Same invocation,
    /// same bytes.
    pub output: Option<Vec<u8>>,
    /// Fuel consumed (instantiation included).
    pub fuel_consumed: u64,
    /// Time spent, as measured by the host's `Env`.
    pub elapsed: Duration,
}

/// Runs handler modules in a WebAssembly sandbox with no imports, a fresh instance per call,
/// and bounded fuel, wall-clock time, memory and output.
///
/// Cheap to share: wrap it in an `Arc`. Calls are synchronous and CPU-bound (bounded by
/// [`HostConfig::timeout_ms`]); from async code use [`ScriptHost::invoke_async`].
pub struct ScriptHost {
    engine: Engine,
    config: HostConfig,
    trust: TrustStore,
    env: Arc<dyn Env>,
    deadline_ticks: u64,
    active: RwLock<Arc<HashMap<String, Arc<LoadedModule>>>>,
    cache: Mutex<HashMap<[u8; 32], Module>>,
    metrics: Metrics,
    _ticker: EpochTicker,
}

impl std::fmt::Debug for ScriptHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHost")
            .field("config", &self.config)
            .field("modules", &self.modules())
            .finish_non_exhaustive()
    }
}

struct LoadedModule {
    info: ModuleInfo,
    digest: [u8; 32],
    pre: InstancePre<CallState>,
    handlers: HashSet<String>,
}

/// Per-call store data: the resource limiter and what it refused.
struct CallState {
    limiter: CallLimiter,
}

struct CallLimiter {
    max_memory: usize,
    max_table_elements: usize,
    hit: bool,
}

impl ResourceLimiter for CallLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory {
            self.hit = true;
            return Err(wasmtime::format_err!(
                "memory growth to {desired} bytes exceeds the limit"
            ));
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            self.hit = true;
            return Err(wasmtime::format_err!(
                "table growth to {desired} elements exceeds the limit"
            ));
        }
        Ok(true)
    }

    fn instances(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        4
    }

    fn memories(&self) -> usize {
        1
    }
}

/// Which export a sandboxed call runs.
enum GuestOp<'a> {
    Describe,
    Invoke(&'a [u8]),
}

/// Increments the engine epoch on a background thread; the thread ends when the host drops.
struct EpochTicker {
    stop: Arc<AtomicBool>,
}

impl EpochTicker {
    fn start(engine: &Engine, tick: Duration) -> Result<Self, LoadError> {
        let weak = engine.weak();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("rsh-script-epoch".into())
            .spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    std::thread::sleep(tick);
                    match weak.upgrade() {
                        Some(engine) => engine.increment_epoch(),
                        None => break,
                    }
                }
            })
            .map_err(|e| LoadError::Config {
                message: format!("cannot start the epoch thread: {e}"),
            })?;
        Ok(Self { stop })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn engine_config(cfg: &HostConfig) -> Config {
    let mut c = Config::new();
    // CPU bound (deterministic) and wall-clock bound (backstop).
    c.consume_fuel(true);
    c.epoch_interruption(true);
    // Determinism: no threads, no non-deterministic SIMD, canonical NaNs.
    c.wasm_threads(false);
    c.wasm_relaxed_simd(false);
    c.relaxed_simd_deterministic(true);
    c.cranelift_nan_canonicalization(true);
    // Surface reduction: core modules only, one 32-bit memory.
    c.wasm_component_model(false);
    c.wasm_memory64(false);
    c.wasm_multi_memory(false);
    c.wasm_gc(false);
    c.wasm_stack_switching(false);
    c.wasm_backtrace_details(WasmBacktraceDetails::Disable);
    c.max_wasm_stack(usize::try_from(cfg.max_wasm_stack_bytes).unwrap_or(512 * 1024));
    c
}

fn to_usize(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

impl ScriptHost {
    /// Creates a host with no module loaded.
    pub fn new(config: HostConfig, env: Arc<dyn Env>) -> Result<Self, LoadError> {
        if config.epoch_tick_ms == 0 || config.timeout_ms == 0 || config.fuel_per_call == 0 {
            return Err(LoadError::Config {
                message: "timeout_ms, epoch_tick_ms and fuel_per_call must be positive".into(),
            });
        }
        let trust = TrustStore::from_policy(&config.signatures)?;
        let engine = Engine::new(&engine_config(&config)).map_err(|e| LoadError::Config {
            message: format!("wasmtime engine: {e}"),
        })?;
        let ticker = EpochTicker::start(&engine, Duration::from_millis(config.epoch_tick_ms))?;
        // One extra tick: the current epoch may be about to end when a call starts.
        let deadline_ticks = config
            .timeout_ms
            .div_ceil(config.epoch_tick_ms)
            .saturating_add(1);
        Ok(Self {
            engine,
            config,
            trust,
            env,
            deadline_ticks,
            active: RwLock::new(Arc::new(HashMap::new())),
            cache: Mutex::new(HashMap::new()),
            metrics: Metrics::default(),
            _ticker: ticker,
        })
    }

    /// The configuration in force.
    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    /// Replaces the active module set. All-or-nothing: every module is verified, compiled,
    /// checked and described first; on any error the previous set stays active. Calls in
    /// flight finish on the modules they started with.
    pub fn install(&self, set: ModuleSet) -> Result<Vec<ModuleInfo>, LoadError> {
        let mut seen = HashSet::new();
        for m in &set.modules {
            if !seen.insert(m.id.as_str()) {
                return Err(LoadError::DuplicateModule {
                    module: m.id.clone(),
                });
            }
        }
        let mut loaded = HashMap::with_capacity(set.modules.len());
        for source in set.modules {
            let module = self.load(source)?;
            loaded.insert(module.info.id.clone(), Arc::new(module));
        }
        let mut infos: Vec<ModuleInfo> = loaded.values().map(|m| m.info.clone()).collect();
        infos.sort_by(|a, b| a.id.cmp(&b.id));
        *self.active.write() = Arc::new(loaded);
        self.prune_cache();
        tracing::info!(modules = infos.len(), "handler module set installed");
        Ok(infos)
    }

    /// Adds a module to the active set, or replaces the module with the same id.
    pub fn upsert(&self, source: ModuleSource) -> Result<ModuleInfo, LoadError> {
        let module = Arc::new(self.load(source)?);
        let info = module.info.clone();
        {
            let mut active = self.active.write();
            let mut next = HashMap::clone(&active);
            next.insert(info.id.clone(), module);
            *active = Arc::new(next);
        }
        self.prune_cache();
        Ok(info)
    }

    /// Removes a module from the active set. Returns whether it was there.
    pub fn remove(&self, id: &str) -> bool {
        let removed = {
            let mut active = self.active.write();
            if !active.contains_key(id) {
                return false;
            }
            let mut next = HashMap::clone(&active);
            next.remove(id);
            *active = Arc::new(next);
            true
        };
        self.prune_cache();
        removed
    }

    /// The active modules, sorted by id.
    pub fn modules(&self) -> Vec<ModuleInfo> {
        let mut out: Vec<_> = self
            .active
            .read()
            .values()
            .map(|m| m.info.clone())
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Counters per handler, sorted by module and handler.
    pub fn metrics(&self) -> Vec<HandlerMetrics> {
        self.metrics.snapshot()
    }

    /// Time and random bytes for an invocation, drawn from the host's `Env`.
    pub fn fresh_inputs(&self) -> DeterministicInputs {
        let unix_time_ms = self
            .env
            .now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let mut random = vec![0u8; to_usize(u64::from(self.config.random_bytes_per_call))];
        self.env.fill_random(&mut random);
        DeterministicInputs {
            unix_time_ms,
            random,
        }
    }

    /// Runs a handler.
    pub fn invoke(
        &self,
        handler: &HandlerRef,
        invocation: &Invocation,
    ) -> Result<HandlerOutcome, ScriptError> {
        self.invoke_detailed(handler, invocation).outcome
    }

    /// Runs a handler on a blocking thread, for async callers.
    pub async fn invoke_async(
        self: &Arc<Self>,
        handler: HandlerRef,
        invocation: Invocation,
    ) -> Result<HandlerOutcome, ScriptError> {
        let host = Arc::clone(self);
        tokio::task::spawn_blocking(move || host.invoke(&handler, &invocation))
            .await
            .unwrap_or_else(|e| {
                Err(ScriptError::Internal {
                    message: format!("blocking task failed: {e}"),
                })
            })
    }

    /// Runs a handler and reports the raw output, fuel and time along with the outcome.
    pub fn invoke_detailed(&self, handler: &HandlerRef, invocation: &Invocation) -> CallReport {
        let failed = |e: ScriptError| CallReport {
            outcome: Err(e),
            output: None,
            fuel_consumed: 0,
            elapsed: Duration::ZERO,
        };
        let Some(module) = self.active.read().get(&handler.module).cloned() else {
            return failed(ScriptError::UnknownModule {
                module: handler.module.clone(),
            });
        };
        if !module.handlers.contains(&handler.handler) {
            return failed(ScriptError::UnknownHandler {
                module: handler.module.clone(),
                handler: handler.handler.clone(),
            });
        }

        let started = self.env.monotonic();
        let (output, fuel) = match abi::encode_call_parts(&handler.handler, invocation) {
            Err(e) => (
                Err(ScriptError::Encode {
                    message: e.to_string(),
                }),
                0,
            ),
            Ok(input) if input.len() > to_usize(u64::from(self.config.max_input_bytes)) => (
                Err(ScriptError::InputTooLarge {
                    len: input.len(),
                    max: to_usize(u64::from(self.config.max_input_bytes)),
                }),
                0,
            ),
            Ok(input) => self.run_guest(&module.pre, GuestOp::Invoke(&input)),
        };
        let outcome = output.as_ref().map_err(Clone::clone).and_then(|bytes| {
            let result = abi::decode_result(bytes).map_err(|e| ScriptError::MalformedOutput {
                message: e.to_string(),
            })?;
            self.check_result(result)
        });
        let elapsed = self.env.monotonic().saturating_sub(started);

        let record = match &outcome {
            Ok(HandlerOutcome::Miss) => CallOutcome::Miss,
            Ok(HandlerOutcome::Respond(_)) => CallOutcome::Reply,
            Err(e) => {
                tracing::debug!(
                    module = %handler.module,
                    handler = %handler.handler,
                    error = %e,
                    "handler call failed"
                );
                CallOutcome::Failure(e)
            }
        };
        self.metrics
            .record(&handler.module, &handler.handler, record, elapsed, fuel);

        CallReport {
            outcome,
            output: output.ok(),
            fuel_consumed: fuel,
            elapsed,
        }
    }

    /// Applies host policy to a decoded result.
    fn check_result(&self, result: HandlerResult) -> Result<HandlerOutcome, ScriptError> {
        match result {
            HandlerResult::Miss => Ok(HandlerOutcome::Miss),
            HandlerResult::Fail { reason } => Err(ScriptError::HandlerFailed {
                reason: truncate(reason, 512),
            }),
            HandlerResult::Respond(reply) => {
                if let Some(plan) = &reply.response
                    && plan.delay_ms > self.config.max_delay_ms
                {
                    return Err(ScriptError::InvalidOutput {
                        message: format!(
                            "delay {} ms exceeds the limit of {} ms",
                            plan.delay_ms, self.config.max_delay_ms
                        ),
                    });
                }
                Ok(HandlerOutcome::Respond(reply))
            }
        }
    }

    /// Verifies, compiles, checks and describes one module.
    fn load(&self, source: ModuleSource) -> Result<LoadedModule, LoadError> {
        let ModuleSource {
            id,
            wasm,
            signature,
        } = source;
        let max = to_usize(u64::from(self.config.max_module_bytes));
        if wasm.len() > max {
            return Err(LoadError::TooLarge {
                module: id,
                len: wasm.len(),
                max,
            });
        }
        let signed_by = self.trust.check(&id, &wasm, signature.as_deref())?;
        let digest = module_digest(&wasm);

        let cached = self.cache.lock().get(&digest).cloned();
        let compiled = match cached {
            Some(m) => m,
            // `from_binary`: the text format is not accepted.
            None => Module::from_binary(&self.engine, &wasm).map_err(|e| LoadError::Compile {
                module: id.clone(),
                message: e.to_string(),
            })?,
        };
        module::validate_shape(&id, &compiled, &self.config)?;
        let pre = Linker::<CallState>::new(&self.engine)
            .instantiate_pre(&compiled)
            .map_err(|e| LoadError::Compile {
                module: id.clone(),
                message: e.to_string(),
            })?;

        let (described, _fuel) = self.run_guest(&pre, GuestOp::Describe);
        let manifest = described
            .and_then(|bytes| {
                abi::decode_manifest(&bytes).map_err(|e| ScriptError::MalformedOutput {
                    message: e.to_string(),
                })
            })
            .map_err(|error| LoadError::Describe {
                module: id.clone(),
                error,
            })?;
        module::validate_manifest(&id, &manifest, &self.config)?;

        self.cache.lock().insert(digest, compiled);
        let info = ModuleInfo {
            id,
            sha256: hex::encode(digest),
            size: wasm.len(),
            handlers: manifest.handlers.clone(),
            sdk_version: truncate(manifest.sdk_version, 128),
            signed_by,
        };
        tracing::debug!(module = %info.id, sha256 = %info.sha256, "handler module loaded");
        Ok(LoadedModule {
            info,
            digest,
            pre,
            handlers: manifest.handlers.into_iter().collect(),
        })
    }

    /// Drops compiled modules that are not active, beyond `max_cached_modules`.
    fn prune_cache(&self) {
        let active: HashSet<[u8; 32]> = self.active.read().values().map(|m| m.digest).collect();
        let keep_extra = to_usize(u64::from(self.config.max_cached_modules));
        let mut cache = self.cache.lock();
        let mut extra = 0usize;
        cache.retain(|digest, _| {
            if active.contains(digest) {
                return true;
            }
            extra = extra.saturating_add(1);
            extra <= keep_extra
        });
    }

    /// Runs one export in a fresh instance. Returns the output bytes and the fuel consumed.
    fn run_guest(
        &self,
        pre: &InstancePre<CallState>,
        op: GuestOp<'_>,
    ) -> (Result<Vec<u8>, ScriptError>, u64) {
        let fuel = self.config.fuel_per_call;
        let mut store = Store::new(
            &self.engine,
            CallState {
                limiter: CallLimiter {
                    max_memory: to_usize(self.config.max_memory_bytes),
                    max_table_elements: to_usize(u64::from(self.config.max_table_elements)),
                    hit: false,
                },
            },
        );
        store.limiter(|s| &mut s.limiter);
        if let Err(e) = store.set_fuel(fuel) {
            return (
                Err(ScriptError::Internal {
                    message: format!("cannot set fuel: {e}"),
                }),
                0,
            );
        }
        store.set_epoch_deadline(self.deadline_ticks);
        store.epoch_deadline_trap();

        let result = self.run_in_store(&mut store, pre, op);
        let consumed = fuel.saturating_sub(store.get_fuel().unwrap_or(0));
        (result, consumed)
    }

    fn run_in_store(
        &self,
        store: &mut Store<CallState>,
        pre: &InstancePre<CallState>,
        op: GuestOp<'_>,
    ) -> Result<Vec<u8>, ScriptError> {
        let instance = pre
            .instantiate(&mut *store)
            .map_err(|e| classify(&e, store, |m| ScriptError::Instantiation { message: m }))?;
        let memory = instance
            .get_memory(&mut *store, abi::EXPORT_MEMORY)
            .ok_or_else(|| abi_violation("memory export missing"))?;
        let trap = |e: wasmtime::Error, store: &Store<CallState>| {
            classify(&e, store, |m| ScriptError::Trap { message: m })
        };

        let packed = match op {
            GuestOp::Describe => {
                let describe = instance
                    .get_typed_func::<(), i64>(&mut *store, abi::EXPORT_DESCRIBE)
                    .map_err(|e| abi_violation(&e.to_string()))?;
                describe.call(&mut *store, ()).map_err(|e| trap(e, store))?
            }
            GuestOp::Invoke(input) => {
                let len = i32::try_from(input.len())
                    .map_err(|_| abi_violation("input does not fit an i32 length"))?;
                let alloc = instance
                    .get_typed_func::<i32, i32>(&mut *store, abi::EXPORT_ALLOC)
                    .map_err(|e| abi_violation(&e.to_string()))?;
                let invoke = instance
                    .get_typed_func::<(i32, i32), i64>(&mut *store, abi::EXPORT_INVOKE)
                    .map_err(|e| abi_violation(&e.to_string()))?;
                let ptr = alloc.call(&mut *store, len).map_err(|e| trap(e, store))?;
                if ptr == 0 {
                    return Err(abi_violation("rsh_alloc returned 0"));
                }
                memory
                    .write(&mut *store, ptr as u32 as usize, input)
                    .map_err(|_| abi_violation("rsh_alloc returned a buffer outside memory"))?;
                invoke
                    .call(&mut *store, (ptr, len))
                    .map_err(|e| trap(e, store))?
            }
        };

        let (ptr, len) = abi::unpack_ptr_len(packed);
        let len = len as usize;
        let max = to_usize(u64::from(self.config.max_output_bytes));
        if len > max {
            return Err(ScriptError::OutputTooLarge { len, max });
        }
        let start = ptr as usize;
        let bytes = start
            .checked_add(len)
            .and_then(|end| memory.data(&*store).get(start..end))
            .ok_or_else(|| ScriptError::MalformedOutput {
                message: format!("output range {start}+{len} lies outside linear memory"),
            })?;
        Ok(bytes.to_vec())
    }
}

impl HandlerInvoker for ScriptHost {
    fn invoke(
        &self,
        handler: &HandlerRef,
        invocation: &Invocation,
    ) -> Result<HandlerOutcome, ScriptError> {
        ScriptHost::invoke(self, handler, invocation)
    }
}

fn abi_violation(message: &str) -> ScriptError {
    ScriptError::AbiViolation {
        message: message.to_owned(),
    }
}

/// Maps a wasmtime error to a typed error: limiter refusals, fuel, epoch, other traps.
fn classify(
    err: &wasmtime::Error,
    store: &Store<CallState>,
    other: impl FnOnce(String) -> ScriptError,
) -> ScriptError {
    if store.data().limiter.hit {
        return ScriptError::MemoryLimit;
    }
    match err.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => ScriptError::CpuLimit,
        Some(Trap::Interrupt) => ScriptError::Timeout,
        Some(trap) => ScriptError::Trap {
            message: trap.to_string(),
        },
        None => other(truncate(err.to_string(), 512)),
    }
}

/// Truncates text to at most `max` bytes on a character boundary.
fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut cut = max;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        text.truncate(cut);
    }
    text
}
