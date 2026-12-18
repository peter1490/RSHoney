# rsh-lab — Golden Lab tooling

`rsh-lab` makes "byte-identical" measurable (docs/03 §4, §5, §9–§13; docs/01 §4). It runs probe
sets against a real reference, finds which bytes vary between runs and why, and compares a
candidate decoy against that reference: bytes, variables, connection outcome, timing and
the verdicts of external scanners. Its profile compiler turns classified captures into an
rsh-profile bundle and proves the bundle by replaying the corpus against it. Library plus the
`rsh-lab` binary.

```
corpus (lab/corpus/<set>/*.yaml) ──capture──▶ lab/captures/<id>/   (reference, N runs per condition)
                                              │
                                              ▼ analyze
                               analysis.json (templates + variable registry)  ──▶ profile compiler
                                              │
candidate decoy ──capture──▶ captures ──diff──▶ diff.json / diff.md
reference + candidate ──tools (Docker)──────▶ tools.json
diff.json + tools.json ──score──────────────▶ score.json (gate verdict)
analysis.json + captures ──compile──────────▶ bundle/ (rsh-profile) + bundle/.lab/ (provenance, reports)
bundle ──build (runtime + rsh-http on 127.0.0.1:0, replay, diff, gate)──▶ build.json
```

## CLI

```sh
rsh-lab corpus lint [lab/corpus]                     # errors → exit 3
# Reference: immediate repeats, a later time, a second persona instance.
rsh-lab capture --corpus lab/corpus/http-core --target lab/refs/apache-a --reps 10
rsh-lab capture --corpus lab/corpus/http-core --target lab/refs/apache-a --reps 3 \
        --condition time-shift --label plus-3h
rsh-lab capture --corpus lab/corpus/http-core --target lab/refs/apache-b --reps 3 \
        --condition persona-variant
rsh-lab analyze lab/captures/apache-a-* lab/captures/apache-b-* \
        --explain lab/refs/apache-a/explain.yaml --out analysis.json --report analysis.md
# Candidate: live capture (or --candidate-captures <dirs>).
rsh-lab diff --analysis analysis.json --candidate lab/refs/decoy --corpus lab/corpus/http-core \
        --reps 10 --json diff.json --report diff.md
rsh-lab tools --reference lab/refs/apache-a --candidate lab/refs/decoy --tool curl-i --out tools.json
rsh-lab fingerprints --reference lab/captures/apache-a-* --candidate lab/captures/decoy-* \
        --json fp.json --consistency consistency.json --report fp.md
rsh-lab score --diff diff.json --tools tools.json --fingerprints fp.json --consistency consistency.json \
        --gate gate.yaml --out score.json --report score.md
# Profile compiler.
rsh-lab compile --analysis analysis.json --captures lab/captures/apache-a-* lab/captures/apache-b-* \
        --config compiler.yaml --out bundles/apache --report compile.md     # --partial to drop failures
rsh-lab build --bundle bundles/apache --corpus lab/corpus/http-core --reps 5 --json build.json --report build.md
        # --global-floor: one floor for every timing class; --class-floor-min-samples 8
rsh-lab explain --bundle bundles/apache --route http-core.get-root.0 --offset 0 --offset 120
rsh-lab coverage --bundle bundles/apache
rsh-lab learn --bundle bundles/apache --analysis new.json --captures lab/captures/new-* --corpus lab/corpus
rsh-lab drift --bundle bundles/apache --fresh lab/captures/apache-a-2027* --report drift.md
```

Exit codes: 0 ok, 1 operational error, 2 usage, 3 a check failed (unclassified variability,
any byte/variable/outcome difference or timing failure, gate not passed, lint errors, a probe
or field the compiler cannot compile, incomplete provenance, a leftover reference literal,
drift found).
Conditions: `immediate`, `time-shift`, `persona-variant`, `client-variant`, `state`.
Client variants: `--tls-version 1.2`, `--alpn h2 --alpn http/1.1`, `--bind <ip>`.

## Public API sketch

```rust
// corpus and targets
corpus::load_set(path) -> Result<ProbeSet, LabError>
corpus::lint_paths(&[PathBuf]) -> Vec<Diagnostic>
target::load_target(path) -> Result<TargetDef, LabError>
// capture
capture::capture(&ProbeSet, &TargetDef, &CaptureOptions, Arc<dyn Env>, out_root) -> Result<PathBuf, LabError>
capture::rig::run_probe(&Probe, set, &TargetDef, &RigConfig, Arc<dyn Env>, &RunIds) -> RawRun
capture::store::{CaptureWriter, Capture::load(dir), Capture::blob(&BlobRef)}
capture::view::Captures::load(&[PathBuf]) -> Result<Captures, LabError>
// analysis
analysis::analyze(&Captures, &AnalyzeOptions) -> Result<Analysis, LabError>   // schema rsh-lab/analysis@1
analysis::classify::classify(&[Obs], &ClassifyOptions) -> FieldClass
segment::segment(&[u8], &SegmentOptions) -> Segmented
align::align(&[Vec<&[u8]>]) -> Vec<Row>
template::{induce, widen, match_parts}
recognise::{find_dates, Alphabet, Structure, Transform, shannon}
// comparison
differ::diff(&Analysis, &Captures, &DiffOptions) -> DiffReport                  // rsh-lab/diff@1
stats::ks_two_sample(&[f64], &[f64]) -> Option<KsResult>
tools::{ToolsConfig::load, ToolRunner, DockerToolRunner, compare_tools(..) -> ToolParityReport}
score::score(&DiffReport, Option<&ToolParityReport>, &GateConfig) -> ScoreReport // rsh-lab/score@1
score::score_with(&DiffReport, Option<&ToolParityReport>, Measured { fingerprints, consistency }, &GateConfig)
fingerprints::Observed::load(&[PathBuf]) -> Result<Observed, LabError>
fingerprints::compare_fingerprints(&Observed, &Observed) -> FingerprintReport   // rsh-lab/fingerprints@1
fingerprints::compare_consistency(&Observed, &Observed) -> ConsistencyReport    // rsh-lab/consistency@1
// corpus format 2
placeholder::{Placeholder::{Fact, Var, Len, Begin, End}, LenEnc, V2Ctx, Piece, fact_value, region_lengths, flatten}
corpus::{Extract, Step::Shutdown, Probe::fresh_server, ProbeSet::format, expansion_group, MAX_FORMAT}
capture::restart_reference(&RestartSpec, &TargetDef, service) / target::TargetDef::restart()
report::{analysis_markdown, diff_markdown, tools_markdown, score_markdown}
// profile compiler
compiler::compile(&[Source], &CompilerConfig, Arc<dyn Env>) -> Result<Compiled, CompileError>
compiler::write_bundle(&Compiled, out) -> Result<(), LabError>
compiler::build::build(bundle_dir, &[Source], &BuildOptions, Arc<dyn Env>) -> Result<BuildOutcome, CompileError>
compiler::learn::learn(bundle_dir, Vec<Source>, Option<CompilerConfig>, Arc<dyn Env>)
    -> Result<(Compiled, LearnReport), CompileError>
compiler::drift::drift(&Source, &Captures, &DiffOptions) -> DriftReport
compiler::provenance::{verify(..), explain(&Provenance, route, offset, rx) -> Result<String, String>}
compiler::coverage::coverage(..) -> Coverage
replica::start(Arc<Runtime>, ConnPolicy, decoy_id, Arc<dyn Env>) -> io::Result<Replica>  // 127.0.0.1:0
```

`CompileError` separates operational failures (`Lab`, `Bundle`, `Invalid` → exit 1) from
failed checks (`Probes`, `SelfCheck`, `Provenance`, `Leftover` → exit 3), each naming the probe,
field, route or byte offset concerned.

Time and randomness come from `rsh_base::Env` (run timestamps, placeholder values, capture ids);
interval and timeout timers use tokio time.

## Descriptors

- **Corpus**: [`lab/corpus/FORMAT.md`](../../lab/corpus/FORMAT.md) (steps, recv modes,
  escapes, placeholders, `lab/refs/<ref>/target.yaml`).
- **File formats** (capture directory, analysis, diff, tools, score, explanations, gate,
  `tools.yaml`, compiler configuration, provenance, compile/build/learn/drift/coverage
  reports): [`FORMATS.md`](FORMATS.md). The analysis JSON is the contract with the profile
  compiler.
- **Tools**: [`tools/tools.yaml`](tools/tools.yaml) — `curl-i` (`curlimages/curl:8.11.1`)
  and `nmap-sv` (`instrumentisto/nmap:7.98`, pinned by digest like the lab wrappers, `-sV -oX -` parsed to one line per port and script).
  Add tools by configuration; images must be pinned; argv only, no shell.

## How variability is explained

Each `recv` step is segmented (HTTP: status line, each header line keyed by lower-case name and
occurrence, end of head, body lines/chunks; TLS, SSH and HTTP/2 by protocol fields
(`wire.rs`): one message per TLS record with handshake fields such as
`server_hello.random`, `certificate.cert` or `server_key_exchange.signature`, the SSH
identification line and one message per binary packet with `kexinit.*` name-lists and
`kex_reply.*` keys until NEWKEYS, one message per HTTP/2 frame with `settings.<id>` entries
and HPACK representations; other protocols: lines, fixed windows for constant-length binary,
or datagrams), aligned across runs (anchors shared by all runs, then
gap matching), and each varying segment is turned into a template by byte-level induction.
Slots are widened by recognisers (dates, persona facts, request values) and classified in
this order: length → written time → Unix time → client reflection (also hex/base64/URL/case
transforms) → persona fact → echo of an earlier response field → elapsed time → counter →
random/enumerated (alphabet, length, structure, entropy, fixed positions) → state by
condition label. What is left is `unclassified`, listed first in the report, and fails the
analysis until an engineer explains it (`--explain`). Constant literals are also scanned for
persona facts, `target.host`, addresses, and dates that match the capture time (a reference
captured within one second still gets its `Date` as a time field).

The differ segments every candidate response the same way, matches it against the templates
with the candidate's own persona facts and request values filled in, reports the first
differing byte per segment (status line, header names in order with exact casing, header values,
body with line number, framing, outcome), validates every extracted value against its class
(date style and offset, alphabet/length/structure, counter monotonicity, randomness across
runs, actual body length), and runs a two-sample Kolmogorov–Smirnov test per route class
(`class:<x>` tag, else the probe id) on response times.

## Profile compiler

`compile` reads analyses with their reference captures and writes an rsh-profile bundle that
`Bundle::load_dir` accepts. Nothing in a response is written by hand: every literal byte is
copied from a capture, every varying byte is a generator chosen from the field's
classification (FORMATS.md §6 has the mapping), and a classification with no generator stops
the compile with the field and the probe named (`--partial` drops such probes and reports them).

0. **Connection policy** (`compiler/policy.rs`, `compiler/counted.rs`): before routes, the
   engine's `ConnPolicy` is derived from the captures, each value with the probes it comes
   from in the report (`connection-policy`, or `connection-policy-unknown` with the reason
   when the captures do not determine it): head limits (`max_request_line`,
   `max_header_line`, `max_head`, `max_headers`) bracketed between the largest size answered
   and the smallest refused with a closing 400/413/414/431; the request-line grammar
   (`non_http.request_line_rules`: method byte sets, CR without LF, missing target or
   version, leading empty lines, SP-only separators) as the fewest components that explain
   the answers given before the head ended and the closing 400s the engine would read as
   requests, without refusing any request the reference accepted; `parse.version`; the
   initial-idle and header timeouts (and whether the header timer starts at the first byte);
   lingering close (`linger`); `max_requests` and the edits of the last allowed answer
   (`last_request`); `half_close` and `eof.incomplete_head` from format-2 `shutdown` probes
   (an incomplete head the reference answered after the half close is delegated to its
   route, one it closed on gets a silent closing route). Runs whose client half-closed or
   closed first never count as a server timeout or linger. A limit with no refusal of its
   own is raised above the requests another limit refused, so that the engine, which checks
   limits as the head streams in, reaches the same one. A header value
   that counts with the request position is emitted as `${request_count(offset, step)}`
   (rsh-profile FORMAT.md §6.2). Requests beyond a derived limit get a class route on the
   limit anomaly; probes the policy alone reproduces (no request, or a body that never
   completes, and no answer) get tier `policy`.
1. **Routes** are keyed on the raw method and raw target (a non-origin-form target holding
   placeholders: method and a pattern of the whole target). Routes that share a key form a
   decision list: each is guarded by request features that hold in every run of its members
   and in no run of the routes after it, and the last is the key's default. What features
   cannot separate is told apart by the previous route on the connection (a proven `session`
   flow state); otherwise the members that cannot be told apart are dropped and reported
   with their twin, and the route's other members compile. A route that answers on the head
   (`before_body`) is also guarded against the heads of the other routes' requests, since
   the runtime selects on the head first. Features holding a reference-specific value are
   never used; a `Host` that is the connection's address is told by its IP-literal form. Raw TCP to a TLS port and probes without a `recv`
   step are skipped (not measured).
2. **Flows**: a value issued in one response and echoed in a later request or response
   compiles to a flow variable set by the issuing route. Sequences that look stateful but are
   not proven are listed under `unproven`.
3. **Self-check**: each compiled route is rendered by the real `Runtime` for every member run
   and must pass the differ before the bundle is written. Requests that announce a body are
   offered on their head first (`respond_before_body`), as the engine does.
4. **Generalisation**: class rules for `class:<x>` families and parametric routes for probes
   that differ in one path segment are trained on part of the family and must predict the
   held-out members through the runtime and the differ, then reproduce every member.
   Rejected proposals keep exact routes and report a counter-example.
5. **Provenance** (`.lab/provenance.json`) maps every byte of every route and blob to a capture,
   a run and a byte range. Compile fails if any byte is uncovered. `explain` prints the origin
   of a byte offset.
6. **Persona separation**: persona values become `facts.*` references, the required facts are
   listed, and the reference's values go to `.lab/persona-illustrative.yaml` (lab replays only).
   Compile fails if a reference-specific literal survives (host names, addresses, vhost, SNI,
   fact values in six encodings, certificate DER).
7. **build** loads the bundle with the real loader, serves it with the real `Runtime` behind
   the real rsh-http engine on an ephemeral loopback port, replays the corpus with the capture
   rig, and runs the existing differ and gate. The per-probe report gives the tier (exact,
   parametric, class, failed) and the first differing byte of each failure. Before each
   repetition it measures the replica's floor through the capture rig itself (median of 32
   calibration exchanges, minus their fixed delay) for the report, and subtracts from planned
   delays the floor the replica's real answers showed (first byte measured minus target delay
   plus the floor in use; median over a discarded warm-up repetition and the earlier ones).
8. **learn** recompiles from the recorded sources plus new captures and reports routes added,
   removed, changed and generalised; with `--corpus` it re-runs the gate over the whole corpus.
   **drift** diffs fresh reference captures against the bundle's sources and classifies every
   change as content change, new variability, or behavioural change.

### What a passing build gate proves

- For every TCP HTTP probe in the replayed corpus, the bundle served by the production
  runtime and engine produces responses whose bytes match the reference after the analysis'
  normalisation: status line, header names, order, casing and values, body, framing, and
  connection outcome. Every generated value is validated against its class (date format and
  offset, alphabet and length, counter monotonicity, randomness across runs, computed lengths).
- Response times (first byte, per route class) pass one family of tests at a family-wise
  false-alarm rate of `--timing-alpha` (FORMATS.md §3): an exact two-sample
  Kolmogorov–Smirnov test per class that can reach the level with its sample sizes, plus a
  van Elteren stratified rank-sum test over every class, with Holm's step-down adjustment.
  The report states, per class, the test, the samples on each side, the adjusted p-value and
  the smallest KS distance that would have failed it.
- The bundle loads with `Bundle::load_dir` and has complete provenance and no leftover
  reference literal.

### What it does not prove

- Anything about requests the corpus does not contain, beyond what generalisation validated on
  held-out members. Class and parametric rules are evidence for their family, not a proof.
- TLS, TCP/TLS/HTTP fingerprints, external tool verdicts, detectors and cross-protocol
  consistency: reported `not measured` and waived for this gate.
- Behaviour with the decoy's real persona: the replay uses the illustrative persona unless
  `--persona` is given.
- Timing equality. A passing timing family means no difference was detected at the sample
  sizes used: with 10 runs per probe a single-probe class only catches a KS distance of about
  0.9 on its own, and the omnibus test a consistent shift of about 0.05–0.1 in P(candidate
  slower) across all classes; smaller or class-specific differences can pass. Latency was
  captured client-side, so the lab's loopback round trip is part of the compiled
  distribution.
- Behaviour under load, after long uptime, or across connections beyond the proven flows.
- Requests with a known key but unseen headers: they get the key's default route (the last of
  its decision list), which is the reference's answer to *some* request with that key.
- Connection-policy values the report marks `connection-policy-unknown`: they are the
  engine's defaults, not the product's. A derived limit is bracketed, not measured: any value
  between the largest size accepted and the smallest refused fits the captures.

## Verified against a real system vs not

- Verified: capture/analysis/diff/tool parity against `nginx:alpine` 1.31.11 in Docker
  (`tests/docker_nginx.rs`): every field classified, a second container passes the diff, curl
  output identical after normalisation. TCP/TLS/STARTTLS/UDP rig behaviour against local
  servers (`tests/rig.rs`), including FIN, RST, client close, timeouts.
- Compiler, verified: `tests/docker_nginx.rs` compiles a bundle from captures of a real
  `nginx:1.30.9-alpine` container (exact routes, a class rule accepted by hold-out, HEAD,
  malformed requests, keep-alive) and the build gate's byte component passes against it,
  every probe at its compiled tier. The other compiler tests use synthetic servers in
  `tests/common`.
- What the tests assert about timing: in the build and drift tests the reference is a local
  server or container, so both sides of the timing family are wall-clock latencies measured
  at different moments on the test host, and a CPU burst elsewhere shifts samples by
  hundreds of microseconds, more than the spread of a class answered after a fixed sleep.
  Those tests assert the byte component, that the timing family was measured and that the
  verdicts follow from it, not that it passed (`tests/common/gate.rs`). Timing is asserted
  where the outcome does not depend on the host: the statistics on fixed samples (differ and
  stats unit tests), a candidate or a reference 30 ms slower failing the family (`e2e_http.rs`,
  the drift test), and the compiled latency model equal to the reference's samples with the
  replayed classes on the right side of the midpoint between a 2 ms and a 30 ms answer
  (`answers_given_at_different_speeds_keep_their_latency`). The timing gate's pass on real
  references is verified through the CLI on a quiet host (below), not in `cargo test`.
- Lab references, verified through the CLI (10 reference runs per probe, corpus `http-core`
  v1, variant A; bundles, reports and the commands in `profiles/`): nginx 1.30.9 and nginx
  1.28.3 each compile **without `--partial`** (176 probes: 157 TCP probes compiled, 154 exact
  and 3 by the accepted class rule `notfound@GET`; the 19 TLS probes are skipped) and **pass
  the build gate**: byte parity 157/157, 98 timing classes tested (exact KS, Holm at 5 %), none
  failed, and the van Elteren omnibus test passes (figures in `profiles/README.md`). 1.28.3
  was compiled with no code change; its differences from 1.30.9 (Host with userinfo or a bad
  port, CONNECT, many ranges, `Server`) come from the captures alone.
- Generalisation, verified on nginx 1.30.9 `http-class` (233 probes, partial compile): five
  class rules accepted on held-out probes (`notfound@GET` 92 trained / 48 held out,
  `header@GET` 11 / 6, `autoindex` 4 / 2, `query path /` 6 / 3, `limits path /` 3 / 1): 176
  probes answered by a class rule, 61 routes instead of 211; `notfound@GET` lists 22
  exceptions (percent-encoded paths nginx normalises). One probe dropped (`q-16k`: a request
  line beyond the engine's 16 KiB limit).
- Timing, measured: the `range` class (14 probes, 140 samples, the gate's most sensitive class
  test, critical KS distance 0.243) was the replica's closest call. Before the floor was
  measured on the replica's own answers, its median was 601–636 µs against 629 µs (1.30.9)
  and 667 µs (1.28.3), with D between 0.14 and 0.24, and it failed once at D = 0.243
  (adjusted p = 0.049). In the published gates: 648 and 652 µs, D 0.129 and 0.086. The
  replica answers `host-empty` 1.8–2.5 ms after its target (the runtime's work on an empty
  `Host` exceeds the sampled latency); its 10-vs-10 class test cannot see this. Two reference sessions of the same nginx 1.30.9 range probes, six
  hours apart, differ by D = 0.393 (median 628 → 727 µs): the reference varies more between
  sessions than the replica differs from it, and the gate's 5 % false-alarm rate holds only for
  a replay in the conditions of the capture.
- Not verified: the image tags in `tools/tools.yaml` (chosen offline; pull and pin by digest
  before use); nmap XML parsing is tested on a hand-written report only; KS thresholds and
  the 120 s window for constant dates are engineering choices; the end-to-end test servers
  are synthetic (`tests/common`), not product profiles.

## Known gaps

- Fingerprints are compared by `rsh-lab fingerprints` (JA3S over the wire ServerHello, X.509
  shape per certificate, TLS session, hasshServer, HTTP header order) and cross-service
  consistency by the same command (`Server` headers, `Location` hosts, certificate names, SSH
  identification); `score --fingerprints --consistency` turns them into gate components.
  `build` does not compute them: the replica serves HTTP over TCP only, so there is no TLS or
  SSH material to compare. No TCP/IP-stack fingerprint (SYN-ACK), no JARM, no favicon hash,
  no HTTP/2 SETTINGS comparison; detectors are not run.
- Protocol segmentation: TLS records (handshake fields: random, session id, certificate,
  key share, signature), SSH (identification line, binary packet fields) and HTTP/2 frames
  are segmented by field in the analysis and the differ. Exercised against a capture for TLS
  only (nginx `tls-clienthello-no-sni`); no SSH set was captured this round and no lab
  reference answers in HTTP/2 frames (h2c and prior knowledge get HTTP/1.1 answers). Other
  binary protocols (LDAP BER, SMB, DNS over TCP, RDP) are still segmented generically.
- Header-order variance and optional body rows are modelled up to 16 shapes per message; more
  stay issues. The compiler emits one response per route: a route whose reference shows
  several shapes is checked against its exemplar's shape only.
- Generators: `one_of` is emitted with uniform weights (the reference frequencies are not
  modelled), a varying length as a uniform range (`chars` with `min_length`/`max_length`, or
  random bytes), both capped at 4096; variable-length decimal/hex values and contiguous
  integer enumerations compile to `random.integer`. Variable-length padded base64 is refused
  (a length range of characters would draw `=` anywhere; `bytes` with a base64 encoding is
  not derived yet), and unpadded base64 of a varying length draws lengths no encoder
  produces (≡ 1 mod 4).
- Request position: `request_count` conditions on the routes of one key cover the positions
  observed, and values computed from the request count (Apache `Keep-Alive: max=N`) are
  emitted as counted values. `connection_policy.max_requests` is derived only when a capture
  runs past the product's maximum (Apache 2.4.72: 101 answers on `pipeline-120`); nginx's
  `keepalive_requests` is not reached by any probe and stays the engine default.
- Connection policy is derived from captures (limits bracketed between the largest accepted
  and the smallest refused size, request-line grammar, version syntax, idle and header
  timeouts, linger, half close, end of stream inside a head). What the engine cannot express
  stays on exact routes and is reported: nginx's `HTTP/3` answers (read, unlike every other
  2-digit version), a tab between request-line tokens (refused with a closing 400 but told
  apart only by the separator rule). Two Apache 2.4.72 `http-malformed` behaviours have no
  form and keep that set out of its strict compile (4 probes dropped): a limit on leading
  empty lines (2 are skipped, 200 are refused with 400; the engine's `leading_empty_lines` is
  allowed or not), and an answer to a header timeout (408 after 20 s once the request line is
  complete, a silent close before; the compiler models timeouts as closes only, and a
  constant 20 s fits the data, so no minimum rate is derivable). Not observable through the socat gateway: how long a
  product keeps reading after FIN (linger duration beyond the observed close), resets, the
  line cutoff of oversized lines sent in one write.
- Format-2 `fresh_server` probes need the reference restarted before each run:
  `capture` runs `product.deployment.restart`, but `build` serves one in-process replica and
  does not restart it, so these probes compare a warm replica with a fresh reference.
  `http-state` (the only format-2 set) is compiled and checked by the compile self-check, not
  replayed by the published gates.
- Interim responses: only constant `100 Continue` to `Expect: 100-continue` (engine
  `interim.expect_continue`, one policy per profile); 102/103 and varying interim bytes have no
  form. The compile-time self-check adds the engine's interim bytes but not the engine's
  suppression of them for routes answered on the head.
- Timing compares response times only (no slow-path or first-request-after-idle modelling);
  the rig's timers are tokio timers, so timing is measured from the client side. Floors are
  per timing class when a class has 8 in-situ samples (else global); the gate compares one
  replica session with one reference session, and the reference's session-to-session drift is
  not modelled. Latency includes the lab's loopback round trip.
- The tool runner rewrites loopback targets to `host.docker.internal` (Docker Desktop and
  Linux with `host-gateway`); targets bound to 127.0.0.1 on Linux need `--network`.
- `curl-i` normalisation replaces IMF dates and tokens of ≥ 16 characters; counters in headers
  need a per-target rule.
- Compiler: no layers (docs/03 §4.4 c); history-conditioned values without a proven setter;
  early answers (`before_body`) are derived only when the reference answers on the head and
  the body arrives in a later send burst. Absolute-form targets with `{{target.addr}}` or
  `{{target.port}}` compile to a parametric `target` regex route (`TargetPattern`), not to a
  path pattern. `{{var.x}}` (a value from an earlier response) keys like the literal bytes the
  reference was sent; `{{fact.x}}` in a target has no route pattern yet (the probe fails with
  that reason).
- Class rules generalise over the request-line dimensions their members vary in; header lines
  are never conditions. Exceptions are excluded from an accepted rule by `not path contains`
  / `not path one_of` conditions when the exclusion is verified through the runtime; an unseen
  request shaped like an excluded exception falls through to the next tier.
- Corpus: `half-close-after-request` has no `recv` step in `http-core` v1 and is skipped; the
  format-2 set `http-state` captures half closes instead. No probe was added to `http-core`
  v1: the published profiles are bound to its SHA-256.
- Persona variants that serve different site content (lab `nginx-1.30.9` B, `httpd-2.4.72` B)
  cannot be analysed together with A: the differing bodies are content, not facts. The A+B
  analysis is used to confirm which bytes are persona bindings (dates, titles, contact facts,
  host reflection); the profile is compiled from one variant; a content pack per persona is
  outside this crate.
