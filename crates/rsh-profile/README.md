# rsh-profile

Profile bundles and the **Replica runtime**: the evidence-driven answer engine of RSHoney.

A *profile* describes one product build, compiled from lab captures: which requests it answers,
with which exact bytes, through which front-end layers, with which state machines, timings and
vulnerability packs. This crate defines the on-disk bundle format (documented precisely in
[`FORMAT.md`](FORMAT.md)), loads and validates bundles, and turns an HTTP request view into a
bytes-exact response plan with annotations — or a `Miss` carrying the nearest degraded answer.

Everything fingerprintable comes from the bundle and the persona facts; the code holds no
product knowledge. Time and randomness come only from `rsh_base::Env`.

## Public API sketch

```rust
// Load (strict validation, located errors, manifest integrity, signature slot, gate).
let bundle = Arc::new(Bundle::load_dir(path, &LoadOptions::default())?);   // or Bundle::from_files
bundle.id(); bundle.spec(); bundle.digest(); bundle.signature(); bundle.gate_status();
bundle.surfaces(); bundle.connection_policy(); bundle.packs(); bundle.warnings();

// Instantiate for one decoy: persona facts, enabled vuln packs (coherence-checked).
let deps = RuntimeDeps::new(env, store)            // Arc<dyn Env>, Arc<dyn StateStore>
    .with_auth(auth)                               // Arc<dyn rsh_base::AuthPolicy> (default RejectAll)
    .with_honeytokens(tokens)                      // Arc<dyn HoneytokenSource>
    .with_handlers(host);                          // Arc<dyn HandlerHost>
let rt = Runtime::new(bundle, DecoyConfig { decoy_id, facts, enabled_packs, state_ttls }, deps)?;

// Answer.
let outcome: Outcome = rt.respond(&HttpRequestView, &RequestContext { conn: &ConnInfo, actor: Option<&str> }).await;
match outcome {
    Outcome::Answer(plan) => { plan.wire_bytes(); plan.delay; plan.connection; plan.annotations; }
    Outcome::Miss(miss) => { miss.reason; miss.degraded; miss.near; miss.credentials; }
}
// A head whose body is not read yet (engine `before_body` hook): `Some` when the selected
// route has `before_body` (FORMAT.md §7.7); then the body is drained or ignored.
let early: Option<EarlyAnswer> = rt.respond_before_body(&head_view, &ctx).await;  // { plan, body: BodyFate }
rt.render_text("ssh_banner", &TextRequest { conn, actor, inputs }).await?;   // banners
rt.seeded_files("pack-id", Some(&conn), Some(actor)).await?;                 // VFS content

// Protocol-neutral templates without a bundle (SSH/SMTP/FTP texts).
let t = TextTemplates::from_yaml("smtp.yaml", bytes, &GeneratorRegistry::new())?;
t.render("greeting", &TextInput { env, facts, inputs, conn, state }).await?;

// Writing bundles (for the compiler).
spec::to_yaml(&ProfileSpec { … })?; spec::from_yaml::<RouteFileSpec>("routes/a.yaml", bytes)?;
write_manifest(dir)?; build_manifest(&files); manifest_yaml(&manifest);
```

Traits implemented by the caller: `StateStore` (`MemoryStateStore` provided),
`HoneytokenSource`, `HandlerHost` (WASM host lives in another crate), `SignatureVerifier`,
`GeneratorFactory`/`Generator` (extension generators, `ext:` variables), plus
`rsh_base::AuthPolicy`.

Output types are self-contained and serde-serialisable (raw bytes as strings when printable,
`{hex}` otherwise, losslessly): `ResponsePlan { message, connection, delay, annotations }`,
`HttpMessage { status_line, headers (ordered, exact casing, custom separators, raw lines),
line_ending, body, framing (content-length / close-delimited / none / explicit chunk sizes and
trailers) }`, `Annotations { route_id, source exact|class|degraded, tier, layer, params, vuln
{pack, stage, cves, outcome}, signature, handoff, honeytokens, state_changes, credentials
(rsh_base::CapturedCredential + AuthDecision), handler, evidence }`.

## Persona and descriptor reference

- **Bundle**: see `FORMAT.md` (layout, YAML conventions, profile, routes, conditions,
  responses, variables and generators, templates and encoders, layers, misses, credentials,
  latency, flows, vuln packs, honeytokens, texts, handlers, manifest and signature).
- **Persona facts** (`DecoyConfig::facts`): a free JSON tree. The profile names the facts it
  reads (`fact: host.name`, `${fact.product.version_label}`, time sources `{ fact: … }`);
  `Runtime::new` refuses a persona that lacks a referenced scalar fact or a parsable time
  (`InstantiateError::MissingFacts`, with the location of each use).
- **State scopes**: decoy, session (`ConnInfo::session_id`), actor (caller-attributed, else
  `peer:<ip>`); keys are namespaced by decoy and profile; TTLs from `StateTtls` (session 24 h,
  actor 90 d, decoy none by default) or the flow's `ttl_secs`.

## Verification status

- **Nothing in this crate is verified against a real product.** The only bundle shipped is
  `tests/fixtures/illustrative-gateway/`, a fictional appliance written by hand, every file
  marked `UNVERIFIED — not captured from a reference system`. Its CVE id is a placeholder.
  `tests/golden/` holds outputs of the runtime on that fixture (regression goldens, regenerated
  with `RSH_PROFILE_BLESS=1 cargo test --test golden`), not captures.
- Formats checked against references: IMF-fixdate against the RFC 9110 example; RFC 850,
  asctime, RFC 3339, Unix/hex, FILETIME epoch, SHA-1/SHA-256/base64 values against
  independent Python computations (`tests/runtime.rs::remaining_formats_and_filters`).
- Matching, layering, flows, packs and misses are tested for the semantics in `FORMAT.md`
  only; whether those semantics are sufficient for a given product is for the compiler and the
  differential gate to establish.

## Tests

`cargo test` — unit tests per module; `tests/golden.rs` (byte-exact wire and JSON outcome for
15 cases); `tests/runtime.rs` (layers, tiers, misses, flows, credentials, packs, failures,
determinism with `TestEnv`, latency, texts, every condition kind and format);
`tests/loader.rs` (integrity, signature, gate, located validation errors, spec round trip);
`tests/text.rs` (text templates, extension generators); `tests/props.rs` (proptest: arbitrary
requests through the runtime, arbitrary templates, arbitrary and mutated YAML — no panic,
lossless JSON round trip). After editing the fixture, regenerate its manifest with
`cargo test --test manifest_regen -- --ignored`.

## Known gaps

- **State races**: `StateStore` offers `get`/`put`/`put_if_absent`/`increment` but no
  compare-and-swap; two concurrent requests of the same actor can lose a flow update (last
  writer wins). Counters and stable values are atomic.
- **Handlers** receive flows read-only: a handler answer cannot emit flow events or
  honeytokens. Handler responses carry no latency class (the route's class applies).
- **HTTP authentication schemes** beyond extracted fields (NTLM/Negotiate over HTTP via
  `rsh_base::TokenExchangeFactory`, Digest) are not implemented; they need a multi-leg
  extractor.
- **Content codings**: templated bodies are not compressed; a gzip answer must be a blob.
- **HTTP/2**: the request view is HTTP/1-shaped; an h2 engine has to map pseudo-headers.
- **Timing**: one target delay per answer; no per-chunk pacing or first-byte/last-byte split.
- **Exact keys** include the raw target; virtual hosts are expressed with `when` conditions.
  `exact_rendered` keys render their target from persona facts once per decoy (absolute-form
  and authority-form targets naming the decoy's own host).
- **Answers before the body** (`before_body`) are selected on the head alone: `body`
  conditions see an empty body and `auth` conditions see no credential. A product whose early
  answer depends on the body or on credentials cannot be expressed. The farm's HTTP/1 adapter
  does not call `respond_before_body` yet: there, a `before_body` route answers after the body.
- Seeded content and texts are rendered on every call (no cache).
- Signature algorithms are delegated to the caller's `SignatureVerifier`.
