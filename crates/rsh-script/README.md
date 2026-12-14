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
pub fn signing_message(wasm: &[u8]) -> Vec<u8>;   // what the toolchain signs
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
  every kind of import refused, missing and mistyped exports, oversized initial memory, bad
  manifests, runaway start function, text format refused, bad `rsh_alloc`, fresh instance per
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

- `HoneytokenRequest::Mint` substitution and `StateMutation` storage are the profile runtime's
  job; this crate returns them as data (`StateSnapshot::apply` in the SDK is the reference
  semantics).
- No on-disk compilation cache: each process compiles its modules once at install.
- Hot reload is an API (`install`/`upsert`/`remove`); there is no file watcher.
- Limits are per host, not per handler.
- The default on-demand instance allocator is used; the pooling allocator would cut
  instantiation cost if call rates demand it.
- Concurrent `install` calls race (last one wins); callers serialise reloads.
- The signature covers the module bytes, not the module id it is installed under; the profile
  bundle's own signature (07 §4) binds ids to modules.
