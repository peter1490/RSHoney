# RSHoney handler ABI — version 1, result envelope version 2

Normative description of the boundary between the `rsh-script` host and a handler module.
The Rust definitions live in `crates/rsh-handler-sdk/src/abi.rs`; when this document and that
file disagree, the code is wrong and both are fixed together.

A handler module is a **core WebAssembly module** (not a component). It processes
attacker-controlled input, so the boundary is designed to give it nothing but bytes in and
bytes out.

## 1. Module shape

| Rule | Detail |
|---|---|
| Imports | **None.** Not WASI, not a host function, not a memory, global or table. A module with any import is refused at load (`LoadError::ForbiddenImport`). |
| `memory` | Exported, 32-bit, not shared. Initial size ≤ the host's memory bound. |
| `rsh_alloc` | `func (param i32) (result i32)`. Returns the address of `len` writable bytes owned by the guest, or 0 on failure. |
| `rsh_describe` | `func (result i64)`. Returns a packed pointer (§3) to a **manifest** envelope. |
| `rsh_invoke` | `func (param i32 i32) (result i64)`. Takes the address and length of a **call** envelope previously written into an `rsh_alloc` buffer; returns a packed pointer to a **result** envelope. |
| Other exports | Ignored. |
| Start function | Allowed, and bounded by the same fuel and time as the call it precedes. |

Memory allocation is the guest's own business through `rsh_alloc`: the host never imports an
allocator into the guest and the guest never calls the host.

Wasm features: threads (shared memory), relaxed SIMD, memory64, multi-memory, GC, stack
switching and the component model are disabled in the host engine. NaNs are canonicalised.
These choices keep execution deterministic.

## 2. Calling sequence

**Load** (once per module, at install time):

1. Size check, then signature check if present or required (§6), before any compilation.
2. Compile from the binary format only (the text format is refused).
3. Shape check (§1).
4. Fresh instance → `rsh_describe()` → read and decode the manifest → validate it (at least
   one handler, unique non-empty names, count and length limits) → discard the instance.

**Call** (each invocation):

1. Fresh instance. Nothing survives between calls: no globals, no memory, no heap.
2. `rsh_alloc(len)` with the length of the encoded call. The result must be non-zero and
   `[ptr, ptr + len)` must lie in linear memory.
3. The host writes the call envelope at `ptr`.
4. `rsh_invoke(ptr, len)` → packed `(out_ptr, out_len)`. `out_len` must not exceed the output
   bound and `[out_ptr, out_ptr + out_len)` must lie in linear memory.
5. The host copies the bytes, discards the instance, decodes the result envelope.

One budget covers instantiation, `rsh_alloc` and `rsh_invoke` together: fuel (≈ one unit per
instruction), wall-clock deadline (epoch interruption), memory and table growth (resource
limiter), output size.

## 3. Packed pointer

`rsh_describe` and `rsh_invoke` return an `i64` read as `u64`:
`address = value >> 32`, `length = value & 0xFFFF_FFFF`.

## 4. Envelopes

```
offset 0  magic     4 bytes   "RSHI" call · "RSHR" result · "RSHM" manifest
offset 4  version   u16 LE    1 (a result: 1 or 2, §5.2)
offset 6  body      postcard encoding of the message type, nothing after it
```

Both sides reject a wrong magic, a version they do not speak, a body that does not decode and
trailing bytes. The guest answers a call it cannot decode with a `Fail` result; the host turns
any undecodable result into `ScriptError::MalformedOutput`.

**Versioning.** The version changes whenever any type below changes on the wire: a field
added, removed, reordered or retyped, an enum variant added anywhere. There is no optional
extension mechanism inside a version. Additions are versioned and optional: a new version
appends to the previous body, and a side sends it only when it has something to say with it,
so modules and hosts of the earlier version keep working unchanged. Calls and manifests are
version 1. Results are version 1, or version 2 when the reply carries effects (§5.2); a host
of this ABI accepts both, and a guest built with this SDK sends version 1 whenever it can.

## 5. Body encoding

Bodies use the [postcard 1.x wire format](https://postcard.jamesmunns.com/wire-format):

| Type | Encoding |
|---|---|
| `bool` | one byte, 0 or 1 |
| `u8` | one byte |
| `u16`, `u32`, `u64` | unsigned LEB128 varint |
| `i64` | zigzag, then unsigned LEB128 varint |
| `String` | varint byte length, UTF-8 bytes |
| `bytes` | varint length, raw bytes |
| `Option<T>` | `0x00` (none) or `0x01` followed by `T` |
| `Vec<T>` | varint count, then each element |
| `Map<K, V>` | varint count, then key, value pairs (keys in ascending order) |
| struct | fields in the order listed, no tags, no lengths |
| enum | varint variant index (listed below), then the variant's fields |

### 5.1 Call (`RSHI`)

| Type | Fields, in order |
|---|---|
| `Call` | `handler: String`, `invocation: Invocation` |
| `Invocation` | `request: RequestView`, `connection: ConnectionFacts`, `persona_json: String` (the persona fact tree as JSON text), `state: StateSnapshot`, `inputs: DeterministicInputs` |
| `RequestView` | `method: bytes`, `target: bytes` (raw request target), `version: bytes`, `headers: Vec<Header>` (wire order, original case), `body: bytes` (after de-chunking), `anomalies: Vec<String>` (parser anomaly codes) |
| `Header` | `name: bytes`, `value: bytes` |
| `ConnectionFacts` | `peer_ip: String`, `peer_port: u16`, `local_ip: String`, `local_port: u16`, `transport: String` (`tcp`/`udp`), `decoy_id: String`, `session_id: String`, `tls: Option<TlsFacts>` |
| `TlsFacts` | `version: String`, `cipher_suite: String`, `sni: Option<String>`, `alpn: Option<String>` |
| `StateSnapshot` | `session: Map<String, StateValue>`, `actor: Map<String, StateValue>` |
| `StateValue` | enum: 0 `Null` · 1 `Bool(bool)` · 2 `Int(i64)` · 3 `Text(String)` · 4 `Bytes(bytes)` |
| `DeterministicInputs` | `unix_time_ms: u64`, `random: bytes` |

All request fields are raw and lossless, including malformed input. Time and randomness come
**only** from `inputs`: a handler has no other source, so the same call yields the same result.

### 5.2 Result (`RSHR`)

| Type | Fields, in order |
|---|---|
| `HandlerResult` | enum: 0 `Miss` (no opinion) · 1 `Respond(Reply)` · 2 `Fail { reason: String }` |
| `Reply` | `response: Option<ResponsePlan>` (none: the route's template answers), `mutations: Vec<StateMutation>`, `annotations: Annotations` |
| `ResponsePlan` | `status_line: bytes` (no line terminator), `headers: Vec<Header>` (exact wire order), `body: bytes`, `framing: Framing`, `delay_ms: u32`, `disposition: Disposition` |
| `Framing` | enum: 0 `AsIs` (verbatim; handler supplied framing headers) · 1 `ContentLength` · 2 `Chunked { chunk_size: u32 }` (0: one chunk) · 3 `CloseDelimited` |
| `Disposition` | enum: 0 `KeepAlive` · 1 `Close` · 2 `Reset` |
| `StateMutation` | `scope: Scope`, `key: String`, `op: StateOp` |
| `Scope` | enum: 0 `Session` · 1 `Actor` |
| `StateOp` | enum: 0 `Set(StateValue)` · 1 `Delete` · 2 `Add(i64)` (saturating; missing or non-integer counts as 0) |
| `Annotations` | `route_id: Option<String>`, `vuln: Option<VulnMark>`, `honeytokens: Vec<HoneytokenRequest>`, `tags: Vec<String>` |
| `VulnMark` | `pack: String`, `stage: String` |
| `HoneytokenRequest` | enum: 0 `Mint { kind: String, placeholder: bytes }` (host mints a token and substitutes every occurrence of `placeholder` in headers and body) · 1 `Register { kind: String, value: bytes }` (handler planted `value` itself) |

Mutations apply in order. `StateSnapshot::apply` in the SDK is the reference implementation.

Example: `Miss` is `52 53 48 52 01 00 00`.

**Version 2** (`RESULT_EFFECTS_VERSION`): the version 1 body (a `HandlerResult` that is a
`Respond`) followed by one `Effects` value, nothing after it. A version 2 envelope whose result
is not `Respond` is malformed.

| Type | Fields, in order |
|---|---|
| `Effects` | `flow_events: Vec<FlowEvent>` (applied in order after the route's own events), `latency_class: Option<String>` (a latency class of the profile, replacing the route's) |
| `FlowEvent` | `flow: String` (flow id), `event: String` |

A guest sends version 2 only when `flow_events` is not empty or `latency_class` is set. In
the SDK: `Reply::flow_event`, `Reply::latency_class`; the effects are `Reply::effects`.

### 5.3 Manifest (`RSHM`)

| Type | Fields, in order |
|---|---|
| `Manifest` | `sdk_version: String` (informative), `handlers: Vec<String>` |

## 6. Signatures

Optional, per host policy (`HostConfig.signatures`). A signature is 64 bytes of ed25519 over
one of

```
v2: "rshoney/handler-module/v2\0" || u32 BE byte length of the module id || module id (UTF-8) || SHA-256(module bytes)
v1: "rshoney/handler-module/v1\0" || SHA-256(module bytes)
```

verified with the strict variant against the configured trusted keys, before compilation.
Version 2 binds the id the module is installed under, so a signed module cannot be served
under another module's id; `SignaturePolicy.bind_module_id` refuses version 1 signatures.
A signature that is present is always checked, even when signatures are optional. In a
directory, `<id>.wasm.sig` holds the signature as 64 raw bytes or 128 hex digits.

## 7. Host errors

| Condition | Error |
|---|---|
| Fuel exhausted | `ScriptError::CpuLimit` |
| Deadline passed | `ScriptError::Timeout` |
| Memory or table growth past the bound (instantiation or run time) | `ScriptError::MemoryLimit` |
| Any other trap (`unreachable`, a Rust panic, stack overflow, out-of-bounds access) | `ScriptError::Trap` |
| `rsh_alloc` returned 0 or an out-of-memory range | `ScriptError::AbiViolation` |
| Output length over the bound | `ScriptError::OutputTooLarge` |
| Output range outside memory; bad envelope; undecodable body; trailing bytes | `ScriptError::MalformedOutput` |
| `delay_ms` over the host maximum | `ScriptError::InvalidOutput` |
| `Fail { reason }` | `ScriptError::HandlerFailed` |

The same conditions during `rsh_describe` at load become `LoadError::Describe`.

## 8. Writing a handler in another language

Any toolchain that emits a core module with the exports of §1 and no imports will do: write the
call envelope decoder and result encoder from §4–§5, keep the output buffer alive until the
function returns, and return the packed pointer. Rust authors use `rsh-handler-sdk`, which does
all of this behind `export_handlers!`.
