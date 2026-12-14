# RSHoney — agent guide

High-fidelity honeypot platform for a security team. The plan is in `docs/` (start with `docs/README.md`). Read the sections your task names before writing code.

## You are one of many agents editing this checkout at the same time

- **Edit only the paths your task assigns.** Never edit root `Cargo.toml`, `CLAUDE.md`, `docs/`, `crates/rsh-base/`, or any crate or directory you do not own.
- **No git command that writes**: no add, commit, stash, checkout, restore, reset, clean, branch, merge. The orchestrator commits. Reading (`git status`, `git diff` on your paths) is fine.
- **Run cargo from inside your crate directory** (`cd crates/<your-crate> && cargo test`). Each crate has its own target directory configured there, so builds do not block each other. Never `cargo clean`, never `--workspace`, never `cargo fix`.
- If cargo fails on a manifest or lockfile problem in a crate you do not own, another agent is mid-edit. Wait 30–60 s and retry, for up to 5 minutes, then report it. Do not fix other people's files.
- **Dependencies**: use `{ workspace = true }` for anything in root `[workspace.dependencies]`; declare anything else in your own `Cargo.toml` at the latest stable version (`cargo info <crate>`). Pure Rust and permissive licences (MIT, Apache-2.0, BSD, ISC) preferred. No OpenSSL.
- **Keep your manifest loadable at every save.** One `Cargo.toml` that does not parse stops cargo for every agent. The usual cause: `{ workspace = true, default-features = false }` is rejected when the workspace entry leaves default features on — to drop default features, declare that dependency in your own manifest with an explicit version instead. After any manifest edit, run `cargo metadata --format-version 1 > /dev/null` in your crate and fix what it reports before doing anything else.
- **Tests** bind ephemeral ports only (port 0), never need the internet, and skip cleanly when Docker or an external tool is missing. Docker is running on this machine (arm64, 8 GB): prefix container and network names with your crate name, remove them when done, keep images small. Memory on this machine is tight: do not run more than one heavy build or container stack at a time.
- Do not start subagents. Do not ask questions: decide, note the assumption in your report, continue.

## Design rules

1. **Evidence, not memory (rule R1 of the plan).** Engines are mechanisms. Everything an attacker could fingerprint — banners, orderings, texts, codes, timings, limits, defaults — comes from a serde-deserialisable persona or descriptor, never from constants buried in logic. Do not ship product profiles written from memory. Fixtures written from memory live under `tests/fixtures/`, are named `illustrative-*`, and start with the comment `UNVERIFIED — not captured from a reference system`.
2. **Hostile input.** Every byte from the network is attacker-controlled. No panics: no `unwrap`/`expect`, unchecked indexing or unchecked arithmetic on input-derived values. Bounded memory and time, with explicit configurable limits. Raw bytes are preserved losslessly even when malformed. Add property tests (proptest) that feed arbitrary bytes and assert no panic.
3. **Never act on attacker input on the host.** No shelling out with input, no file access outside a virtual filesystem, no outbound connection derived from input except through the fetch-proxy policy path designed for it.
4. **Standalone crates.** A crate depends only on `rsh-base` (frozen) and external crates, unless its task says otherwise. Define your own input and output types and traits; integration crates adapt them later.
5. **I/O shape.** Stream protocols expose `pub async fn serve_connection(io, conn: ConnInfo, persona: Arc<XPersona>, handler: Arc<dyn XHandler>, env: Arc<dyn Env>) -> Result<XSummary, XError>` with `io: impl rsh_base::Io`; the crate never binds or listens. Datagram protocols are sans-IO state machines (`handle_datagram(now, peer, bytes) -> actions`). Time and randomness come only from `rsh_base::Env`.
6. **Telemetry.** Emit typed, serde-serialisable events through your handler or observer trait: every credential (as `rsh_base::CapturedCredential`), command, file, protocol anomaly, and the raw material for client fingerprints (client hello, banner, proposal bytes). The caller records the raw stream by wrapping `io`; do not duplicate that.
7. **Shared building blocks** from `rsh-base`: in-band TLS upgrade through `TlsUpgrader`; NTLM and SPNEGO through `TokenExchangeFactory`; accept or reject through `AuthPolicy`. Do not depend on `rsh-tls` or `rsh-proto-ntlm` directly.
8. **Style.** Rust 2024, tokio, `bytes`, `thiserror` for library errors, `tracing` for logs, `#![forbid(unsafe_code)]` unless your task justifies otherwise. Public API documented.

## Done means

- `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` pass in your crate directory.
- A `README.md` in your crate or directory: purpose, public API sketch, persona or descriptor reference, what is verified against a real system and what is not, known gaps.
- A complete, tested core beats breadth. If the scope is more than you can finish well, finish the prioritised core and list what is left.

## Final report (your last message, 60 lines at most)

1. What exists now (modules, files).
2. Public API other crates will call (signatures).
3. Test evidence: exact commands and pass/fail counts.
4. Behaviours that are assumed rather than verified against a real system.
5. Gaps and follow-ups.
6. Cross-crate requests (shared dependencies, changes to `rsh-base`).
