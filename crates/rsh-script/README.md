# rsh-script

Sandboxed WebAssembly host for profile handlers (plan: [02 §2.5](../../docs/02-architecture.md),
[03 §6](../../docs/03-fidelity-engine.md), [07 §4](../../docs/07-security-safety-legal.md)).

Profiles sometimes need logic that templates cannot express — a product-specific token
algorithm, a multi-step API. That logic ships in the profile bundle as a WebAssembly module
built with [`rsh-handler-sdk`](../rsh-handler-sdk). Handlers process attacker-controlled
requests, so this crate is a security boundary with **no ambient capability**:

- a module may import **nothing** (no WASI, no host function) — refused at load otherwise;
- time and randomness arrive as data in the invocation, so handlers are deterministic and
  replayable;
- a **fresh instance per call**: no state leaks between sessions or actors;
- **bounds**: fuel (CPU), epoch interruption (wall clock), a resource limiter (memory, tables),
  input, output and delay limits; every trap or violation is a typed error, never a panic;
- optional **ed25519 signatures** verified against trusted keys before compilation.

The wire format is specified in [ABI.md](ABI.md).

## Public API

```rust
// Host
pub struct ScriptHost;
impl ScriptHost {
    pub fn new(config: HostConfig, env: Arc<dyn rsh_base::Env>) -> Result<Self, LoadError>;
    pub fn install(&self, set: ModuleSet) -> Result<Vec<ModuleInfo>, LoadError>; // atomic swap
    pub fn upsert(&self, source: ModuleSource) -> Result<ModuleInfo, LoadError>;
    // Same, with limits for this version of the module (module-wide and per handler); they
    // win over `handler_limits` field by field and last until the module is replaced or removed.
    pub fn upsert_with_limits(&self, source: ModuleSource, limits: ModuleLimits)
        -> Result<ModuleInfo, LoadError>;
    pub fn module_limits(&self, id: &str) -> Option<ModuleLimits>;
    pub fn remove(&self, id: &str) -> bool;
    pub fn modules(&self) -> Vec<ModuleInfo>;
    pub fn metrics(&self) -> Vec<HandlerMetrics>;
    pub fn fresh_inputs(&self) -> DeterministicInputs;          // time + random from Env
    pub fn invoke(&self, h: &HandlerRef, inv: &Invocation) -> Result<HandlerOutcome, ScriptError>;
    pub fn invoke_detailed(&self, h: &HandlerRef, inv: &Invocation) -> CallReport; // + raw bytes, fuel, time
    pub async fn invoke_async(self: &Arc<Self>, h: HandlerRef, inv: Invocation)
        -> Result<HandlerOutcome, ScriptError>;                // spawn_blocking
}

// What the profile runtime adapts to its own HandlerHost trait
pub trait HandlerInvoker: Send + Sync + 'static {
    fn invoke(&self, handler: &HandlerRef, invocation: &Invocation)
        -> Result<HandlerOutcome, ScriptError>;
}
pub struct HandlerRef { pub module: String, pub handler: String }
pub enum HandlerOutcome { Miss, Respond(Reply) }

// Modules
pub struct ModuleSource { pub id: String, pub wasm: Vec<u8>, pub signature: Option<Vec<u8>> }
pub struct ModuleSet { pub modules: Vec<ModuleSource> }
impl ModuleSet { pub fn from_dir(dir: &Path, max_module_bytes: u32) -> Result<Self, LoadError>; }
pub fn signing_message_for(id: &str, wasm: &[u8]) -> Vec<u8>; // what the toolchain signs (v2: id bound)
pub fn signing_message(wasm: &[u8]) -> Vec<u8>;   // v1: bytes only (refused with bind_module_id)

// Hot reload of a module directory (polling; the first install is synchronous)
impl ScriptHost {
    pub fn watch_dir(self: &Arc<Self>, dir: impl Into<PathBuf>, interval: Duration)
        -> Result<DirWatcher, LoadError>;
}
impl DirWatcher { pub fn status(&self) -> WatchStatus; pub fn stop(self); }
pub fn connection_facts(conn: &rsh_base::ConnInfo) -> ConnectionFacts;

// Wire types (re-exported from rsh_handler_sdk::abi)
pub use rsh_handler_sdk::abi; // Invocation, RequestView, Reply, ResponsePlan, StateMutation, …
```

All public types are plain data with `serde` derives. Errors: `ScriptError` (per call: `CpuLimit`,
`Timeout`, `MemoryLimit`, `Trap`, `AbiViolation`, `OutputTooLarge`, `MalformedOutput`,
`InvalidOutput`, `HandlerFailed`, `UnknownModule`, `UnknownHandler`, `InputTooLarge`, …) and
`LoadError` (per module: `ForbiddenImport`, `MissingExport`, `MemoryTooLarge`,
`SignatureMissing`, `SignatureInvalid`, `Compile`, `Describe`, `BadManifest`, …).

## Configuration

`HostConfig` is operator configuration (serde, every field defaulted). It is not persona data:
nothing in it is attacker-visible except through timing.

| Field | Default | Meaning |
|---|---|---|
| `fuel_per_call` | 200 000 000 | CPU bound (≈ instructions) for instantiation + alloc + invoke |
| `timeout_ms` / `epoch_tick_ms` | 250 / 10 | wall-clock bound and its granularity |
| `max_memory_bytes` | 32 MiB | linear memory per instance |
| `max_table_elements` | 10 000 | table growth bound |
| `max_wasm_stack_bytes` | 512 KiB | guest stack |
| `max_input_bytes` / `max_output_bytes` | 4 MiB / 2 MiB | encoded call / result or manifest |
| `max_delay_ms` | 60 000 | largest `delay_ms` a handler may request |
| `max_module_bytes` | 16 MiB | module size |
| `max_handlers_per_module` / `max_handler_name_len` | 64 / 128 | manifest limits |
| `max_cached_modules` | 64 | compiled modules kept beyond the active set |
| `random_bytes_per_call` | 64 | size of `inputs.random` from `fresh_inputs` |
| `signatures.required` / `signatures.trusted_keys` | false / [] | ed25519 policy, keys in hex |
| `signatures.bind_module_id` | false | accept only signatures that bind the module id (v2) |
| `handler_limits` | {} | per `<module>` or `<module>/<handler>`: `fuel_per_call`, `timeout_ms`, `max_memory_bytes`, `max_output_bytes`, `max_delay_ms` (most specific wins, field by field) |
| `cache_dir` / `cache_max_bytes` | none / 512 MiB | on-disk cache of compiled modules (wasmtime cache). Its contents run as native code: on Unix a directory that group or others may write, that another account owns, or that another account could replace (a directory above it that others may write without the sticky bit, or that neither this account nor root owns) is refused; links are resolved once, at start; a missing one is created 0700. A directory above it that its *group* may write is not refused. Everything already in it is checked the same way: a file or directory others may write (or its group, where the group can enter), another account's, or anything that is neither file nor directory (a symbolic link) refuses the whole cache, as do more than 1,000,000 entries |
| `pooling` | none | `{ max_instances: 64, max_unused_warm_slots: 16, max_wait_ms: 0 }`: pooling instance allocator. A call beyond `max_instances` waits up to `max_wait_ms` (blocking its thread), then fails; 0 fails at once |

Handler *behaviour* (status lines, headers, bodies, thresholds) is persona or profile data the
handler reads from `persona_json`; see [handlers/](../../handlers/README.md).

Measured on the development machine (arm64): compiling the 150 KB example module ≈ 35 ms
(cached by SHA-256 afterwards); one `derive-token` call ≈ 60 µs and ≈ 313 000 fuel.

## Tests

```
cd crates/rsh-script && cargo test
```

- `tests/sandbox.rs` — hand-written WAT modules: infinite loop stopped by fuel and by the wall
  clock, unbounded memory and table growth stopped by the limiter, stack overflow, guest panic,
  oversized / out-of-bounds / malformed / wrong-version output, handler failure, delay policy,
  every kind of import refused, missing and mistyped exports, oversized initial memory (judged
  by the module's own limit, and by every handler's), waiting for a pool instance, a cache
  directory others can write, bad manifests, runaway start function, text format refused, bad `rsh_alloc`, fresh instance per
  call, all-or-nothing install, metrics.
- `tests/examples.rs` — the prebuilt example handlers end to end (token recomputed
  independently; counter changes its answer after the threshold), determinism (same inputs →
  same bytes and same fuel, across two separately compiled hosts), hot reload, signature
  accept/reject (trusted, missing, rogue key, tampered module, malformed, optional policy),
  signed directory loading, async and trait-object invocation.
- `tests/props.rs` — proptest: arbitrary bytes as a module, as a manifest, as a result (decoder
  and full pipeline), arbitrary requests through both example handlers.

The example tests read `handlers/prebuilt/*.wasm` and print `SKIP` when they are missing
(run `handlers/build.sh`).

## Verified against a real system / not

This crate emulates no product; there is nothing to capture. What is verified is the sandbox
behaviour of wasmtime 51 under the configuration above, by the tests listed. Not verified: the
timing profile of handler calls as seen from the network (a handler adds tens of microseconds
to a response; the profile runtime owns response timing).

## Known gaps

- `HoneytokenRequest::Mint` substitution, `StateMutation` storage and the v2 effects (flow
  events, latency class) are applied by the profile runtime when the caller's adapter maps a
  `Reply` into `rsh_profile::HandlerHost::call_with_effects`; this crate returns them as data.
- The module directory watcher polls (`watch_dir`, at least 50 ms); it uses no OS change
  notification. Notifications need a dependency (`notify`: FSEvents, inotify, kqueue) that is
  not in the workspace lockfile yet, and this crate forbids `unsafe`; the polling API would
  keep its signature and stay the fallback.
- Limits given at `upsert_with_limits` belong to that version of the module: a plain
  `upsert`, an `install` or a directory reload of the same id falls back to
  `HostConfig::handler_limits`, which stay fixed for the host's life.
- No streaming of request or response bodies: an invocation carries the request (body
  included, up to `max_input_bytes`) and the reply carries the whole response
  (`max_output_bytes`). Streaming would need host imports or a resumable guest, both against
  the no-import, fresh-instance-per-call design; the ABI stays at its current version.
- The pooling allocator reserves virtual memory for every slot at start.
- The cache directory, what is above it and what is in it are checked once, at start: what is
  changed afterwards is not seen. Unix only: elsewhere the directory is taken as it is.
