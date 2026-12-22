# rsh-handler-sdk

SDK for writing RSHoney profile handlers in Rust, compiled to `wasm32-unknown-unknown` and run
by the [`rsh-script`](../rsh-script) sandbox. It also holds the **shared ABI types and codec**
(`abi` module) that the host uses, so both sides cannot drift. The wire format is specified in
[`crates/rsh-script/ABI.md`](../rsh-script/ABI.md).

A handler is a pure function `fn(&Invocation) -> HandlerResult`. It sees the request (raw,
lossless), connection facts, the persona fact tree (JSON), session and actor state, and the
time and random bytes the host drew. It has no clock, no randomness, no I/O of its own.

## Public API sketch

```rust
use rsh_handler_sdk::prelude::*;

fn my_handler(inv: &Invocation) -> HandlerResult {
    // Read attacker-visible strings from the persona, never from constants (rule R1).
    let Some(spec) = inv.persona_at::<ResponseSpec>("/handlers/my/response") else {
        return HandlerResult::Miss;                 // no opinion
    };
    let n = inv.session("hits").and_then(StateValue::as_int).unwrap_or(0);
    Reply::new()
        .respond(spec.render(&[("n", &n.to_string())]))
        .add_session("hits", 1)                     // state mutation
        .route("my-route")                          // annotations
        .vuln("cve-xxxx-yyyy", "detect")
        .mint_token("aws-key", "@@KEY@@")
        .into()
}

rsh_handler_sdk::export_handlers! { "my-handler" => my_handler }
```

| Item | Purpose |
|---|---|
| `export_handlers!` | Emits `RSH_HANDLERS` (all targets) and the `rsh_alloc` / `rsh_describe` / `rsh_invoke` exports (wasm32 only) |
| `Invocation` accessors | `header`, `header_str`, `headers_all`, `path`, `query`, `query_param`, `cookie`, `persona`, `persona_at::<T>(pointer)`, `session`, `actor`, `unix_time_secs`, `random`, `random_or_derived(label, len)` |
| `fact_at::<T>(&tree, pointer)` | Read a typed fact from an already-parsed persona |
| `Reply` builder | `respond`, `set_session`, `set_actor`, `add_session`, `add_actor`, `delete`, `route`, `vuln`, `mint_token`, `register_token`, `tag`, `flow_event(flow, event)` and `latency_class(name)` (sent in a version 2 result envelope) |
| `ResponsePlan` builder | `new(status_line)`, `header`, `body`, `framing`, `delay_ms`, `disposition` |
| `ResponseSpec` | A response as data (JSON in the persona/profile), rendered with `{placeholder}` substitution |
| `encoding` | hex, base64 (standard, URL-safe), percent-encoding, query and cookie parsing, SHA-256, HMAC-SHA-256 — all total, no panics |
| `testing::run(RSH_HANDLERS, name, &inv)` | Run a handler natively through the same encode → dispatch → decode path as the sandbox |
| `abi` | Wire types, `encode_*` / `decode_*`, `StateSnapshot::apply` (reference mutation semantics) |

## Building a handler

```toml
[lib]
crate-type = ["cdylib", "rlib"]   # cdylib for wasm, rlib for native tests
[dependencies]
rsh-handler-sdk = { path = "../crates/rsh-handler-sdk" }
```

`cargo build --release --target wasm32-unknown-unknown`, `panic = "abort"`. See
[`handlers/`](../../handlers) for the build script (which also strips local paths from the
module). The SDK has no `unsafe` code; the macro's `#[unsafe(no_mangle)]` exports carry
`#[allow(unsafe_code)]`, so a handler crate can `#![deny(unsafe_code)]` but not `forbid` it.
A panic in a handler aborts, which the host reports as `ScriptError::Trap`.

## Persona / descriptor reference

The SDK reads nothing on its own. `ResponseSpec` is the suggested shape for persona-held
responses: `status_line`, `headers` (`[[name, value], …]`), `body`, `framing`
(`"as_is"`, `"content_length"`, `{"chunked":{"chunk_size":N}}`, `"close_delimited"`),
`delay_ms`, `disposition` (`"keep_alive"`, `"close"`, `"reset"`).

## Tests

```
cd crates/rsh-handler-sdk && cargo test
cargo check --target wasm32-unknown-unknown
```

Codec round trips, golden bytes pinned to ABI.md, version / magic / trailing-byte rejection,
encoding helpers against RFC 4231 and SHA-256 vectors, accessor and builder behaviour, and
proptests feeding arbitrary bytes to `dispatch` and the encoding helpers.

## Verified / not verified

Nothing here models a product. The encoding helpers are checked against published test
vectors. No product algorithm ships in the SDK.

## Known gaps

- Only Rust has an SDK; ABI.md §8 describes what another language needs.
- `persona_at` parses the persona once per call only under the dispatcher (the sandbox and
  `testing::run`); called directly it parses every time.
- `Reply::effects` travel in the result envelope (version 2) and in text formats such as JSON
  (an `effects` field); other binary serde formats skip them, so that the postcard body of a
  reply does not change.
- No streaming: request and response bodies are whole buffers, bounded by the host limits.
