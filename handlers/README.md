# handlers/

WebAssembly handler modules built with [`rsh-handler-sdk`](../crates/rsh-handler-sdk) and run
by [`rsh-script`](../crates/rsh-script). This directory is its own Cargo workspace, excluded
from the root workspace, because its crates target `wasm32-unknown-unknown`.

| Path | Content |
|---|---|
| `examples/derive-token/` | Handler `derive-token`: a token derived from request and persona facts |
| `examples/session-counter/` | Handler `session-counter`: a per-session counter that changes its answer after a threshold |
| `fixtures/illustrative-persona.json` | **Illustrative, UNVERIFIED** persona used by the examples and their tests |
| `prebuilt/*.wasm` | Modules produced by `build.sh`, loaded by `rsh-script`'s integration tests |
| `build.sh` | Builds the modules and refreshes `prebuilt/` (`--check` verifies they are current) |

(`prebuilt/` rather than `dist/`: `dist/` is ignored by the repository's `.gitignore`.)

## Build

```
./build.sh            # rustup target add wasm32-unknown-unknown if needed, build, copy
./build.sh --check    # fail if prebuilt/ differs from a fresh build
cargo test --target-dir ../target/agents/handlers   # native unit tests of the handlers
```

The build remaps source paths (`--remap-path-prefix`) so modules carry no local path or user
name and are reproducible: the same sources give the same bytes.

## The examples

Both are mechanisms only: every attacker-visible string, the threshold, the token length and
the header used come from the persona (rule R1). Without their configuration they return
`Miss`.

**`derive-token`** — `HMAC-SHA-256(key = /device/serial, msg = method \n target \n
<client_header value> \n floor(unix_secs / window_secs))`, hex, truncated to `token_len`. Renders
`/handlers/derive-token/response` with `{token}`, `{host}`, `{request_id}` (from the host's
random bytes), records the token with `Register` (kind `token_kind`), stores it in session
variable `last_token`.

**`session-counter`** — reads session variable `counter_key`, answers `normal` while the
count (including this request) is ≤ `threshold` and `locked` after, returns `Add(1)` on the
counter, sets actor variable `locked_out` and tag `lock_tag` once locked. Placeholders:
`{attempt}`, `{remaining}`, `{host}`.

## Verified / not verified

The persona fixture and both handler behaviours are **illustrative**, written from no
reference system. They demonstrate the SDK and the sandbox and must not be used as a product
profile. Real handlers belong to a profile bundle and are derived from captures of the
reference build (plan 03 §4).

## Known gaps

- No handler for a real product yet.
- Prebuilt modules are committed binaries; `./build.sh --check` (or CI) must keep them current.
