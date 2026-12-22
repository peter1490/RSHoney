//! The sandbox host.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use parking_lot::{Condvar, Mutex, RwLock};
use rsh_base::Env;
use rsh_handler_sdk::abi::{self, DeterministicInputs, HandlerResult, Invocation};
use serde::{Deserialize, Serialize};
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, InstancePre, Linker, Module,
    PoolingAllocationConfig, ResourceLimiter, Store, Trap, WasmBacktraceDetails,
};

use crate::config::{CallLimits, HostConfig, ModuleLimits};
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
    active: RwLock<Arc<HashMap<String, Arc<LoadedModule>>>>,
    cache: Mutex<HashMap<[u8; 32], Module>>,
    /// Serialises `install`, `upsert` and `remove`, so concurrent changes of the module set
    /// apply one after the other and none is lost.
    admin: Mutex<()>,
    metrics: Metrics,
    /// Memory of a pool slot, when instances come from a pool: no limit may exceed it.
    pool_memory: Option<u64>,
    /// Free pool instances, when calls wait for one.
    slots: Option<(Slots, Duration)>,
    _ticker: EpochTicker,
}

/// The limits of one call, after [`HostConfig::handler_limits`].
#[derive(Clone, Copy, Debug)]
struct Effective {
    fuel: u64,
    deadline_ticks: u64,
    max_memory: usize,
    max_output: usize,
    max_delay_ms: u32,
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
    /// Limits given with this version of the module ([`ScriptHost::upsert_with_limits`]).
    limits: Option<ModuleLimits>,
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

/// A count of free instances that callers wait on.
struct Slots {
    free: Mutex<u32>,
    released: Condvar,
}

impl Slots {
    fn new(count: u32) -> Self {
        Self {
            free: Mutex::new(count),
            released: Condvar::new(),
        }
    }

    /// Takes a slot, waiting at most `wait`; `None` when none became free.
    fn take(&self, wait: Duration) -> Option<Slot<'_>> {
        let deadline = std::time::Instant::now().checked_add(wait)?;
        let mut free = self.free.lock();
        while *free == 0 {
            if self.released.wait_until(&mut free, deadline).timed_out() && *free == 0 {
                return None;
            }
        }
        *free -= 1;
        Some(Slot(self))
    }
}

/// A taken slot, given back when dropped.
struct Slot<'a>(&'a Slots);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut free = self.0.free.lock();
        *free = free.saturating_add(1);
        self.0.released.notify_one();
    }
}

/// What the cache check needs to know of a file.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct Stat {
    mode: u32,
    uid: u32,
    dir: bool,
    file: bool,
}

#[cfg(unix)]
impl Stat {
    /// Of the path itself: a symbolic link is neither a directory nor a file.
    fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path)?;
        Ok(Self {
            mode: m.mode(),
            uid: m.uid(),
            dir: m.is_dir(),
            file: m.is_file(),
        })
    }
}

/// Most entries looked at in a cache directory. The compiler keeps far fewer.
#[cfg(unix)]
const MAX_CACHE_ENTRIES: usize = 1_000_000;

/// Refuses a cache directory that another account could put code into: by writing it or
/// anything in it, by owning it or anything in it, or by replacing it or a directory above
/// it. Returns the directory itself, with no symbolic link in its path left to change
/// afterwards. A directory above it that its group may write is accepted: many systems give
/// each account a group of its own.
#[cfg(unix)]
fn check_cache_dir(dir: &Path) -> Result<std::path::PathBuf, LoadError> {
    check_cache_tree(dir, &Stat::of)
}

#[cfg(unix)]
fn check_cache_tree(
    dir: &Path,
    stat: &dyn Fn(&Path) -> std::io::Result<Stat>,
) -> Result<std::path::PathBuf, LoadError> {
    use std::os::unix::fs::DirBuilderExt;

    let refused = |why: String| LoadError::Config {
        message: format!("compilation cache {}: {why}", dir.display()),
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| refused(e.to_string()))?;
    let dir = std::fs::canonicalize(dir).map_err(|e| refused(e.to_string()))?;
    let top = stat(&dir).map_err(|e| refused(e.to_string()))?;
    if top.mode & 0o022 != 0 {
        return Err(refused(format!(
            "its group or others may write it (mode {:o})",
            top.mode & 0o7777
        )));
    }
    // A file made here belongs to this account: the directory's owner must be the same. The
    // name is unique so that two hosts starting at once do not collide; one left by a
    // process that died under the same number is removed first.
    static PROBES: AtomicU64 = AtomicU64::new(0);
    let probe = dir.join(format!(
        ".rsh-script-owner-{}-{}",
        std::process::id(),
        PROBES.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&probe);
    let ours = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|f| f.metadata())
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m));
    let _ = std::fs::remove_file(&probe);
    let ours = ours.map_err(|e| refused(format!("not writable: {e}")))?;
    if top.uid != ours {
        return Err(refused(format!(
            "owned by another account (uid {})",
            top.uid
        )));
    }
    for above in dir.ancestors().skip(1) {
        let meta = stat(above).map_err(|e| refused(e.to_string()))?;
        // In a sticky directory (/tmp) others cannot replace what is not theirs.
        let replaceable = meta.mode & 0o002 != 0 && meta.mode & 0o1000 == 0;
        if replaceable || (meta.uid != ours && meta.uid != 0) {
            return Err(refused(format!(
                "another account could replace it: {} has mode {:o} and owner {}",
                above.display(),
                meta.mode & 0o7777,
                meta.uid
            )));
        }
    }
    // What is in it already: the compiler reads code from there. A group that cannot enter
    // the directory cannot write below it, whatever the modes there say.
    let group_enters = top.mode & 0o010 != 0;
    let mut entries = 0usize;
    let mut below = vec![dir.clone()];
    while let Some(at) = below.pop() {
        let listed = match std::fs::read_dir(&at) {
            Ok(l) => l,
            // Pruned by another host since it was seen.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(refused(format!("{}: {e}", at.display()))),
        };
        for entry in listed {
            let path = entry.map_err(|e| refused(e.to_string()))?.path();
            entries += 1;
            if entries > MAX_CACHE_ENTRIES {
                return Err(refused("holds too many files to be checked".into()));
            }
            let meta = match stat(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(refused(format!("{}: {e}", path.display()))),
            };
            let writable = meta.mode & 0o002 != 0 || (group_enters && meta.mode & 0o020 != 0);
            if !(meta.dir || meta.file) || writable || (meta.uid != ours && meta.uid != 0) {
                return Err(refused(format!(
                    "another account could put code in it: {} has mode {:o} and owner {}",
                    path.display(),
                    meta.mode,
                    meta.uid
                )));
            }
            if meta.dir {
                below.push(path);
            }
        }
    }
    Ok(dir)
}

#[cfg(not(unix))]
fn check_cache_dir(dir: &Path) -> Result<std::path::PathBuf, LoadError> {
    Ok(dir.to_owned())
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

fn engine_config(cfg: &HostConfig) -> Result<Config, LoadError> {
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
    if let Some(dir) = &cfg.cache_dir {
        let dir = check_cache_dir(dir)?;
        let mut cache = CacheConfig::new();
        cache
            .with_directory(dir.clone())
            .with_files_total_size_soft_limit(cfg.cache_max_bytes);
        let cache = Cache::new(cache).map_err(|e| LoadError::Config {
            message: format!("compilation cache {}: {e}", dir.display()),
        })?;
        c.cache(Some(cache));
    }
    if let Some(p) = &cfg.pooling {
        if p.max_instances == 0 {
            return Err(LoadError::Config {
                message: "pooling.max_instances must be positive".into(),
            });
        }
        let max_memory = pool_memory(cfg);
        let mut pool = PoolingAllocationConfig::new();
        pool.total_core_instances(p.max_instances)
            .total_memories(p.max_instances)
            .total_tables(p.max_instances.saturating_mul(4))
            .max_memories_per_module(1)
            .max_tables_per_module(4)
            .max_memory_size(to_usize(max_memory))
            .table_elements(to_usize(u64::from(cfg.max_table_elements)))
            .max_unused_warm_slots(p.max_unused_warm_slots.min(p.max_instances));
        c.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    }
    Ok(c)
}

/// Memory of a pool slot: the largest memory limit of the configuration.
fn pool_memory(cfg: &HostConfig) -> u64 {
    cfg.handler_limits
        .values()
        .filter_map(|l| l.max_memory_bytes)
        .fold(cfg.max_memory_bytes, u64::max)
}

/// Checks one set of call limits (`what` names it in errors).
fn check_call_limits(what: &str, l: &CallLimits, pool: Option<u64>) -> Result<(), LoadError> {
    if l.fuel_per_call == Some(0) || l.timeout_ms == Some(0) {
        return Err(LoadError::Config {
            message: format!("{what}: fuel_per_call and timeout_ms must be positive"),
        });
    }
    if let (Some(pool), Some(m)) = (pool, l.max_memory_bytes)
        && m > pool
    {
        return Err(LoadError::Config {
            message: format!(
                "{what}: max_memory_bytes {m} exceeds the pool's {pool} bytes per instance"
            ),
        });
    }
    Ok(())
}

/// Checks the overrides of [`HostConfig::handler_limits`].
fn check_limits(cfg: &HostConfig) -> Result<(), LoadError> {
    for (key, l) in &cfg.handler_limits {
        let parts: Vec<&str> = key.split('/').collect();
        if key.is_empty() || parts.len() > 2 || parts.iter().any(|p| p.is_empty()) {
            return Err(LoadError::Config {
                message: format!(
                    "handler_limits key {key:?}: expected <module> or <module>/<handler>"
                ),
            });
        }
        if l.fuel_per_call == Some(0) || l.timeout_ms == Some(0) {
            return Err(LoadError::Config {
                message: format!(
                    "handler_limits.{key}: fuel_per_call and timeout_ms must be positive"
                ),
            });
        }
    }
    Ok(())
}

fn to_usize(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

fn to_u64(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl ScriptHost {
    /// Creates a host with no module loaded.
    pub fn new(config: HostConfig, env: Arc<dyn Env>) -> Result<Self, LoadError> {
        if config.epoch_tick_ms == 0 || config.timeout_ms == 0 || config.fuel_per_call == 0 {
            return Err(LoadError::Config {
                message: "timeout_ms, epoch_tick_ms and fuel_per_call must be positive".into(),
            });
        }
        check_limits(&config)?;
        let trust = TrustStore::from_policy(&config.signatures)?;
        let engine = Engine::new(&engine_config(&config)?).map_err(|e| LoadError::Config {
            message: format!("wasmtime engine: {e}"),
        })?;
        let ticker = EpochTicker::start(&engine, Duration::from_millis(config.epoch_tick_ms))?;
        Ok(Self {
            engine,
            trust,
            env,
            active: RwLock::new(Arc::new(HashMap::new())),
            cache: Mutex::new(HashMap::new()),
            admin: Mutex::new(()),
            metrics: Metrics::default(),
            pool_memory: config.pooling.as_ref().map(|_| pool_memory(&config)),
            slots: config
                .pooling
                .as_ref()
                .filter(|p| p.max_wait_ms > 0)
                .map(|p| {
                    (
                        Slots::new(p.max_instances),
                        Duration::from_millis(u64::from(p.max_wait_ms)),
                    )
                }),
            config,
            _ticker: ticker,
        })
    }

    /// The limits of a call of `handler` in `module` (`None`: the module's description),
    /// with the limits given with the module, if any.
    fn limits_for(
        &self,
        module: &str,
        handler: Option<&str>,
        given: Option<&ModuleLimits>,
    ) -> Effective {
        let cfg = &self.config;
        let given_handler = given.and_then(|g| handler.and_then(|h| g.handlers.get(h)));
        let given_module = given.map(|g| &g.module);
        let specific = handler.and_then(|h| cfg.handler_limits.get(&format!("{module}/{h}")));
        let general = cfg.handler_limits.get(module);
        let pick = |f: fn(&CallLimits) -> Option<u64>, default: u64| {
            given_handler
                .and_then(f)
                .or_else(|| given_module.and_then(f))
                .or_else(|| specific.and_then(f))
                .or_else(|| general.and_then(f))
                .unwrap_or(default)
        };
        let timeout_ms = pick(|l| l.timeout_ms, cfg.timeout_ms);
        Effective {
            fuel: pick(|l| l.fuel_per_call, cfg.fuel_per_call),
            // One extra tick: the current epoch may be about to end when a call starts.
            deadline_ticks: timeout_ms.div_ceil(cfg.epoch_tick_ms).saturating_add(1),
            max_memory: to_usize(pick(|l| l.max_memory_bytes, cfg.max_memory_bytes)),
            max_output: to_usize(pick(
                |l| l.max_output_bytes.map(u64::from),
                u64::from(cfg.max_output_bytes),
            )),
            max_delay_ms: u32::try_from(pick(
                |l| l.max_delay_ms.map(u64::from),
                u64::from(cfg.max_delay_ms),
            ))
            .unwrap_or(u32::MAX),
        }
    }

    /// The configuration in force.
    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    /// Replaces the active module set. All-or-nothing: every module is verified, compiled,
    /// checked and described first; on any error the previous set stays active. Calls in
    /// flight finish on the modules they started with.
    pub fn install(&self, set: ModuleSet) -> Result<Vec<ModuleInfo>, LoadError> {
        let _admin = self.admin.lock();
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
            let module = self.load(source, None)?;
            loaded.insert(module.info.id.clone(), Arc::new(module));
        }
        let mut infos: Vec<ModuleInfo> = loaded.values().map(|m| m.info.clone()).collect();
        infos.sort_by(|a, b| a.id.cmp(&b.id));
        *self.active.write() = Arc::new(loaded);
        self.prune_cache();
        tracing::info!(modules = infos.len(), "handler module set installed");
        Ok(infos)
    }

    /// Adds a module to the active set, or replaces the module with the same id. The new
    /// version's limits are those of [`HostConfig::handler_limits`]; limits given with the
    /// version it replaces ([`ScriptHost::upsert_with_limits`]) are dropped.
    pub fn upsert(&self, source: ModuleSource) -> Result<ModuleInfo, LoadError> {
        self.upsert_inner(source, None)
    }

    /// [`ScriptHost::upsert`] with limits for this version of the module ([`ModuleLimits`]):
    /// they apply to its description at load and to every call until the module is replaced
    /// or removed. Refused (the previous version stays active) when a limit is zero
    /// (`fuel_per_call`, `timeout_ms`), exceeds the pool's memory per instance, or names a
    /// handler the module does not declare.
    pub fn upsert_with_limits(
        &self,
        source: ModuleSource,
        limits: ModuleLimits,
    ) -> Result<ModuleInfo, LoadError> {
        let what = format!("limits of module {:?}", source.id);
        check_call_limits(&what, &limits.module, self.pool_memory)?;
        for (h, l) in &limits.handlers {
            check_call_limits(&format!("{what}, handler {h:?}"), l, self.pool_memory)?;
        }
        self.upsert_inner(source, Some(limits))
    }

    /// The limits given with an active module ([`ScriptHost::upsert_with_limits`]), if any.
    pub fn module_limits(&self, id: &str) -> Option<ModuleLimits> {
        self.active.read().get(id).and_then(|m| m.limits.clone())
    }

    fn upsert_inner(
        &self,
        source: ModuleSource,
        limits: Option<ModuleLimits>,
    ) -> Result<ModuleInfo, LoadError> {
        let _admin = self.admin.lock();
        let module = self.load(source, limits)?;
        if let Some(l) = &module.limits
            && let Some(unknown) = l.handlers.keys().find(|h| !module.handlers.contains(*h))
        {
            return Err(LoadError::Config {
                message: format!(
                    "limits of module {:?}: no handler {unknown:?} in its manifest",
                    module.info.id
                ),
            });
        }
        let module = Arc::new(module);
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
        let _admin = self.admin.lock();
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

        let limits = self.limits_for(
            &handler.module,
            Some(&handler.handler),
            module.limits.as_ref(),
        );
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
            Ok(input) => self.run_guest(&module.pre, GuestOp::Invoke(&input), limits),
        };
        let outcome = output.as_ref().map_err(Clone::clone).and_then(|bytes| {
            let result = abi::decode_result(bytes).map_err(|e| ScriptError::MalformedOutput {
                message: e.to_string(),
            })?;
            self.check_result(result, limits)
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
    fn check_result(
        &self,
        result: HandlerResult,
        limits: Effective,
    ) -> Result<HandlerOutcome, ScriptError> {
        match result {
            HandlerResult::Miss => Ok(HandlerOutcome::Miss),
            HandlerResult::Fail { reason } => Err(ScriptError::HandlerFailed {
                reason: truncate(reason, 512),
            }),
            HandlerResult::Respond(reply) => {
                if let Some(plan) = &reply.response
                    && plan.delay_ms > limits.max_delay_ms
                {
                    return Err(ScriptError::InvalidOutput {
                        message: format!(
                            "delay {} ms exceeds the limit of {} ms",
                            plan.delay_ms, limits.max_delay_ms
                        ),
                    });
                }
                Ok(HandlerOutcome::Respond(reply))
            }
        }
    }

    /// Verifies, compiles, checks and describes one module.
    fn load(
        &self,
        source: ModuleSource,
        limits: Option<ModuleLimits>,
    ) -> Result<LoadedModule, LoadError> {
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
        let at_load = self.limits_for(&id, None, limits.as_ref());
        let initial_memory = module::validate_shape(&id, &compiled, at_load.max_memory)?;
        let pre = Linker::<CallState>::new(&self.engine)
            .instantiate_pre(&compiled)
            .map_err(|e| LoadError::Compile {
                module: id.clone(),
                message: e.to_string(),
            })?;

        let (described, _fuel) = self.run_guest(&pre, GuestOp::Describe, at_load);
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
        // A handler limited below the module's initial memory could never run.
        for handler in &manifest.handlers {
            let max = self
                .limits_for(&id, Some(handler), limits.as_ref())
                .max_memory;
            if initial_memory > to_u64(max) {
                return Err(LoadError::MemoryTooLarge {
                    module: id,
                    declared: initial_memory,
                    max: to_u64(max),
                });
            }
        }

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
            limits,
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
        limits: Effective,
    ) -> (Result<Vec<u8>, ScriptError>, u64) {
        let fuel = limits.fuel;
        // Held until the instance is gone (declared before the store, so dropped after it).
        let _slot = match &self.slots {
            None => None,
            Some((slots, wait)) => match slots.take(*wait) {
                Some(slot) => Some(slot),
                None => {
                    return (
                        Err(ScriptError::Instantiation {
                            message: format!("no free instance within {} ms", wait.as_millis()),
                        }),
                        0,
                    );
                }
            },
        };
        let mut store = Store::new(
            &self.engine,
            CallState {
                limiter: CallLimiter {
                    max_memory: limits.max_memory,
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
        store.set_epoch_deadline(limits.deadline_ticks);
        store.epoch_deadline_trap();

        let result = self.run_in_store(&mut store, pre, op, limits.max_output);
        let consumed = fuel.saturating_sub(store.get_fuel().unwrap_or(0));
        (result, consumed)
    }

    fn run_in_store(
        &self,
        store: &mut Store<CallState>,
        pre: &InstancePre<CallState>,
        op: GuestOp<'_>,
        max_output: usize,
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
        let max = max_output;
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

#[cfg(all(test, unix))]
mod cache_tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::{Stat, check_cache_tree};

    /// The owner checks, with another account's ownership put where the file system of a
    /// test cannot.
    #[test]
    fn a_cache_another_account_owns_any_part_of_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap().join("cache");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/compiled"), b"code").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ours = std::fs::metadata(&dir).unwrap().uid();
        let with_owner = |path: std::path::PathBuf, uid: u32| {
            check_cache_tree(&dir, &move |p| {
                let mut s = Stat::of(p)?;
                if p == path {
                    s.uid = uid;
                }
                Ok(s)
            })
            .map_err(|e| e.to_string())
        };
        assert!(with_owner(dir.clone(), ours).is_ok());
        let other = ours.wrapping_add(1).max(1);
        for (path, why) in [
            (dir.clone(), "owned by another account"),
            (dir.parent().unwrap().to_owned(), "could replace it"),
            (dir.join("sub"), "could put code in it"),
            (dir.join("sub/compiled"), "could put code in it"),
        ] {
            let e = with_owner(path.clone(), other).unwrap_err();
            assert!(e.contains(why), "{}: {e}", path.display());
        }
        // Root can write anything anyway: what it owns is accepted above and inside.
        assert!(with_owner(dir.parent().unwrap().to_owned(), 0).is_ok());
        assert!(with_owner(dir.join("sub/compiled"), 0).is_ok());
    }
}
