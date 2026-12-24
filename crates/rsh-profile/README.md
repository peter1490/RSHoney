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

// The fidelity gate (FORMAT.md §3): what was measured over this content, and whether that is
// enough for the caller. A check that did not run is not measured, one that ran over part of
// its probes is incomplete: neither is passed.
let report: GateReport = bundle.gate_verdict(&GatePolicy::requiring([GateCheck::Bytes]));
report.passed(); report.status; report.reasons(); report.required_in(CheckState::NotMeasured);
report.tls_personas; // name and SHA-256 of the TLS personas the measurement served
bundle.content_sha256(); content_digest(&files)?;
record_gate(bundle_dir, measurement)?;             // of the content it names, else an error -> GateRecorded { digest, content_sha256, signature_removed }

// Instantiate for one decoy: persona facts, enabled vuln packs (coherence-checked).
let deps = RuntimeDeps::new(env, store)            // Arc<dyn Env>, Arc<dyn StateStore>
    .with_auth(auth)                               // Arc<dyn rsh_base::AuthPolicy> (default RejectAll)
    .with_honeytokens(tokens)                      // Arc<dyn HoneytokenSource>
    .with_handlers(host)                           // Arc<dyn HandlerHost>
    .with_token_exchange(factory);                 // Arc<dyn rsh_base::TokenExchangeFactory> (NTLM, Negotiate)
// For comparing a replica with its captures only: render a variable's `reference` (the captured
// instance's multipart boundary, header order) instead of drawing it.
let deps = deps.with_reference_values();
// What a profile treats `target` as, when that is another spelling (FORMAT.md §7.2.1).
canonical_target(&profile.canonical, target)       // Option<Vec<u8>>
// A `Host` value without its port, as `req.host_name` renders it.
host_name(host)                                     // &[u8]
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
// Same, with the head's credentials (Basic, token exchanges, Digest) seen by selection:
match rt.check_head(&head_view, &ctx).await {
    HeadOutcome::Answer(early) => { /* send early.plan, then early.body */ }
    HeadOutcome::Continue(head) => {
        head.interim();                            // &[InterimResponse]: write now (100 Continue)
        /* read the body */ rt.respond_after_head(&full_view, &ctx, head).await;
    }
}
plan.interim;                                      // Vec<InterimResponse> before plan.message (§7.8)
plan.delay_after_interim();                        // pause left after the interim pauses
// Verdicts the engine reached itself (its own NTLM / Negotiate exchange), FORMAT.md §7.5:
let extras = RequestExtras::new().with_verdict("ntlm", AuthVerdict::Decided { credential, decision });
rt.respond_with_extras(&view, &ctx, &extras).await;     // also check_head_with_extras,
                                                        // respond_after_head_with_extras, respond_before_body_with_extras
rt.end_session(&conn.session_id);                  // connection closed: drop its token exchanges
let view = HttpRequestView::from_h2(&fields, body, body_len);  // HTTP/2 pseudo-headers mapped
view.is_http2();                                   // selects as HTTP/1.1 keep-alive too (FORMAT.md §4.4)
// The one anomaly spelling (kebab case) and the view of bytes no engine could delimit, the
// shapes bundles are compiled against:
anomaly_name(&engine_anomaly);                     // `bare_lf` -> "bare-lf"
HttpRequestView::unparseable(&raw, &cause, &anomalies);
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
- **Spellings**: `profile.yaml` `canonical` (FORMAT.md §7.2.1) says which spellings of a target
  are one, and whether an address `Host` is served as a name; an empty map is the default. The
  optional persona fact `canonical_host` is the name an address `Host` is matched as
  (`localhost` without it); nothing is rendered from it.
- **Request values in templates** (FORMAT.md §6.2): `req.host` is the `Host` as sent,
  `req.host_name` the same without its port; `req.xml.<name>` is the text of the first element
  of that name in the body.
- **Parts of a body** (FORMAT.md §4.2, §4.3): the `byte_range` condition tells which kind of
  single range a request asks for, and a body with `range` serves that part, with
  `${range.first}`, `${range.last}` and `${range.total}` for the headers. `byte_range` is
  exposed as a function so that a compiler reads a value as the runtime does.
- **Reflections** (FORMAT.md §5) may be limited to the shapes a capture showed (`only`), with
  another template written for the rest (`otherwise`).
- **Persona facts** (`DecoyConfig::facts`): a free JSON tree. The profile names the facts it
  reads (`fact: host.name`, `${fact.product.version_label}`, time sources `{ fact: … }`, a
  `field` condition's `fact: [users.logins]`, matched against the value or list of values);
  `Runtime::new` refuses a persona that lacks a referenced fact or holds a time that does
  not parse (`InstantiateError::MissingFacts`, with the location of each use).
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
- Spellings, the fact-composed header condition, the XML element source, `req.host_name`,
  byte ranges, limited reflections and reference values are tested on hand-written fixtures;
  spellings, the XML element and byte ranges also by property tests for hostile input. Which steps and
  values a product needs is learned by the compiler from captures (`crates/rsh-lab/FORMATS.md`).
- The gate (`tests/gate.rs`, unit tests in `src/gate.rs`) is tested on the fixture: it checks
  what a bundle says about itself. Whether the recorded numbers are true is the word of the
  tool that wrote them, protected by the bundle signature.
- Request forms (FORMAT.md §4.4) are tested for what they tell apart (`src/form.rs`) and for
  what a route with forms answers (`tests/runtime.rs`). Which forms a product treats alike is
  not established here: a route answers the forms it lists and no other, except that an HTTP/2
  request takes the HTTP/1.1 keep-alive forms.
- **HTTP/2** (FORMAT.md §4.4): routes, class rules, `version` conditions and the miss answer
  take an HTTP/2 request as an HTTP/1.1 one on a kept connection. **Assumed**: no published
  bundle was captured over HTTP/2. The farm has a test that compares two published bundles
  over both (`crates/rsh-farm/tests/it/svc_http.rs`); it compares the decoy with itself, not
  with the product.
- No `HEAD` answer has a body, whatever the route says (RFC 9110 §9.3.2; tested on fixtures).
- Matching, layering, flows, packs and misses are tested for the semantics in `FORMAT.md`
  only; whether those semantics are sufficient for a given product is for the compiler and the
  differential gate to establish.

## Tests

`cargo test` — unit tests per module; `tests/golden.rs` (byte-exact wire and JSON outcome for
15 cases); `tests/runtime.rs` (layers, tiers, misses, flows, credentials, packs, failures,
determinism with `TestEnv`, latency, texts, every condition kind and format);
`tests/loader.rs` (integrity, signature, gate, located validation errors, spec round trip);
`tests/gate.rs` (recording a measurement, content binding, coverage of the digest,
not-measured checks, strict load);
`tests/text.rs` (text templates, extension generators); `tests/props.rs` (proptest: arbitrary
requests through the runtime, arbitrary templates, arbitrary and mutated YAML — no panic,
lossless JSON round trip). After editing the fixture, regenerate its manifest with
`cargo test --test manifest_regen -- --ignored`.

## Known gaps

- **Exact keys** include the raw target; virtual hosts are expressed with `when` conditions.
  `exact_rendered` targets read persona facts and the connection's local address only.
- **Answers before the body**: `respond_before_body` selects on the head with no credential;
  `check_head` / `respond_after_head` also see the credentials of the head. A product whose
  early answer depends on the body cannot be expressed. The farm and the lab call
  `check_head` / `respond_after_head`.
- **Digest**: nonces are stateless; `nonce_count` tracking is opt-in, in memory per `Runtime`
  (not shared between nodes, lost on restart), bounded by `max_nonces` with oldest-first
  eviction (an evicted nonce is accepted again from any count). Without it a captured response
  replays within `lifetime_secs`. A count is used when presented, whether or not the password
  verifies (assumed; real servers differ). `auth-int` needs the whole body in the request
  view; `userhash` is refused. `auth: { failure: stale }` tells a stale nonce apart; the
  `stale=true` challenge is still written by the profile.
- **External verdicts** (`RequestExtras`): the farm still uses its improvised path
  (`ProfileAuth` wrapping the policy, `services/http/verdict.rs`); moving it to
  `respond_with_extras` / `check_head_with_extras` and `scheme: { external: {} }` extractors is
  the farm's change. A verdict is trusted as given (its credential fields are the engine's).
- **Interim responses** (`interim/*.yaml`) are written by the farm
  (`services/http/plan.rs`) and the lab (`replica.rs`) over HTTP/1 only (no h2 mapping). The
  lab's compiler does not produce `interim/` files: a captured `100 Continue` becomes the
  connection policy's.
- **HEAD**: without `head_as_get` a `HEAD` request is answered by whatever route matches it
  (its head alone); a route not written for `HEAD` then lends it its status and headers. With
  `head_as_get` an unmatched `HEAD` is selected as `GET`; a product that answers `HEAD`
  otherwise for some path needs a `HEAD` route there.
- **Token exchanges** in progress live in the `Runtime` (per process): a connection served by
  two nodes starts over. Callers should call `Runtime::end_session` when a connection closes.
- **Handler effects** reach the runtime through `HandlerHost::call_with_effects` (the farm's
  adapter implements it). After a flow conflict the handler is not called again: its answer
  reflects the flows of the first attempt.
- **Timing**: `Annotations::timing` reports the per-chunk and last-byte split; pacing the
  chunks on the wire is the engine's job.
- **Compare-and-swap**: the trait's default body is not atomic; `MemoryStateStore` overrides
  it, a shared store (the farm's `KvStateStore`) must too for flow updates to be race-free.
- **Request counts** cost one store increment per counted scope and request, and exist only
  while some condition or `request_count(…)` template reads them. Keep-Alive countdowns from
  `request_count(…)` are as exact as the session scope is: one connection per session for
  HTTP/1 is the engine's convention.
- **Random forms** `one_of`, `chars_range`, `bytes` draw from `Env` with a modulo reduction
  (a bias below 2⁻⁵² for the ranges allowed), as the older forms do.
- **Layer wraps** rewrite headers of HTTP answers only (not raw answers, status or body).
- **HTTP/2**: there is no h2 engine here and no condition on h2 frames or settings. A product
  that answers HTTP/2 otherwise than HTTP/1.1 (error texts, a status) cannot be expressed
  beyond a `version` condition on `HTTP/2` listed first.
- **`max_session_held_bytes`** is only read by the farm's HTTP service.
- `rsh-lab` has its own `anomaly_name` and unparseable view; they match `anomaly_name` and
  `HttpRequestView::unparseable` by inspection, not by shared code.
- The render cache covers texts and seeded content of a `Runtime`; `TextTemplates` renders on
  every call.
- Signature algorithms are delegated to the caller's `SignatureVerifier`.
