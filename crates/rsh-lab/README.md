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
bundle + running reference ──measure────────▶ fidelity_gate.measured + bundle/.lab/measure.json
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
        --json fp.json --consistency consistency.json --report fp.md   # + packets.pcap per directory
rsh-lab score --diff diff.json --tools tools.json --fingerprints fp.json --consistency consistency.json \
        --gate gate.yaml --out score.json --report score.md
# Profile compiler.
rsh-lab compile --analysis analysis.json --captures lab/captures/apache-a-* lab/captures/apache-b-* \
        --config compiler.yaml --out bundles/apache --report compile.md     # --partial to drop failures
rsh-lab build --bundle bundles/apache --corpus lab/corpus/http-core --reps 5 --json build.json --report build.md
        # --tls-persona profiles/tls/<product>/<version>/persona.yaml: serve the TLS surfaces
        #   (rsh-tls) and compare TLS fingerprints; without it the TLS probes are not replayed.
        #   It must be the persona the surfaces name; its name and digest go into the record
        # --held-out lab/captures/<held-out captures>: replayed by the gate only (generalisation)
        # --timing: also compare response times (off by default);
        #   --global-floor: one floor for every timing class; --class-floor-min-samples 8
        # --require bytes: exit 0 when these checks passed; --no-record: leave the bundle as it is
rsh-lab verdict --bundle bundles/apache            # what the recorded measurement amounts to
        # --require bytes,consistency: judge these checks only (default: every check the profile asks for)
        # --report gate.md: every check, its reason and the evidence `measure` kept
# Tool verdicts, honeypot detectors and response times, against the running reference.
cargo run --release -- measure --bundle bundles/apache --reference apache-httpd-2.4.72/a \
        --tls-persona profiles/tls/apache-httpd/2.4.72/persona.yaml   # paths from the repository root
        # --only tools,detectors,timing; --second-variant b; --persona facts.yaml; --no-record
        # --quick: no server timeouts; --auth-path /wp-login.php; --samples 40 --shift-us 1000
        # (a timing pass that looked for a larger shift than 1000 µs is recorded as incomplete)
rsh-lab serve-bundle --bundle bundles/apache --tls-persona profiles/tls/apache-httpd/2.4.72/persona.yaml
        # the replica of build, kept up for external tools; prints http=<port> https=<port>
rsh-lab explain --bundle bundles/apache --route http-core.get-root.0 --offset 0 --offset 120
rsh-lab coverage --bundle bundles/apache
rsh-lab learn --bundle bundles/apache --analysis new.json --captures lab/captures/new-* --corpus lab/corpus
rsh-lab drift --bundle bundles/apache --fresh lab/captures/apache-a-2027* --report drift.md
        # --report drift.json: the machine-readable report (nothing is posted anywhere)
# TLS behaviour of a server, compiled into a persona of rsh-tls, and compared.
rsh-lab tls --addr 127.0.0.1:18001 --sni www.northwind-trading.example --name nginx-1.30.9 \
        --out tls/nginx          # observation.json, persona.yaml, provenance.json, check.json
        # --other-name x.invalid: the name nobody serves; --lifetime-wait 600: measure the lifetime
        # --starttls smtp|ftp|ldap|postgres: TLS that begins in band
rsh-lab tls-compare --reference tls/nginx/observation.json --addr <decoy> --json tls-diff.json
# Requests a decoy could not answer, replayed on the reference (and nowhere else).
rsh-lab import-misses --misses misses.json --objects ./objects --target lab/refs/apache-a \
        --out misses/            # starts its own reference, without network; --dry-run: send nothing
# The lab's worker: the console's replays, scores and drift checks.
rsh-lab serve --server https://console.example --token-file lab.token --root . \
        --label patched=<reference> --label unpatched=<reference>
        # without --token-file: RSH_LAB_TOKEN. --kind score (only those jobs); --once: one job
        # (exit 3 if it failed); --lease-seconds, --poll-seconds, --job-timeout-seconds, --reps
```

`diff`, `build` and `drift` compare response times only with `--timing`. Without it the reports
say timing was not measured, and a build's verdict is `Incomplete` (exit 3).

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
// the parts of the release gate `build` does not measure
runner::gate::measure(&gate::Options, Arc<dyn Env>) -> Result<gate::Outcome, LabError>
runner::gate::{load_evidence(bundle_dir, content_sha256) -> Option<Evidence>, merge(..)}
runner::gate::timing::{classes_of, measure, judge}        // -> (Rounds, PathSeen), TimingReport
runner::gate::timing::Paced                               // the timed decoy (a Replica is one)
runner::gate::{timed_sides, conclude}                     // what is timed; evidence, then teardown
detectors_checks::run(&Subject) -> detectors::DetectorReport   // docs/03 §12; also one fn per check
tools::{Relay::start(listen, to), LoopbackBridge::{open(docker, ports), on(address, ports)}}
report::{verdict_markdown, evidence_lines}
// comparison
differ::diff(&Analysis, &Captures, &DiffOptions) -> DiffReport                  // rsh-lab/diff@1
stats::ks_two_sample(&[f64], &[f64]) -> Option<KsResult>
tools::{ToolsConfig::load, ToolRunner, DockerToolRunner, compare_tools(..) -> ToolParityReport}
score::score(&DiffReport, Option<&ToolParityReport>, &GateConfig) -> ScoreReport // rsh-lab/score@1
score::score_with(&DiffReport, Option<&ToolParityReport>, Measured { fingerprints, consistency }, &GateConfig)
fingerprints::Observed::load(&[PathBuf]) -> Result<Observed, LabError>           // reads packets.pcap too
pcap::handshakes(&[u8]) -> Result<Vec<pcap::Handshake>, LabError>               // SYN + SYN-ACK pairs
pcap::handshakes_within(&[u8], max_bytes) / pcap::read_handshakes(reader, max_bytes) // the size limit
// what the target declares against what runs
reference::{RunningImage, look_up(&dyn Docker, &TargetDef), confirm(&TargetDef, &RunningImage)}
fingerprints::compare_fingerprints(&Observed, &Observed) -> FingerprintReport   // rsh-lab/fingerprints@1
fingerprints::compare_consistency(&Observed, &Observed) -> ConsistencyReport    // rsh-lab/consistency@1
// corpus format 2
placeholder::{Placeholder::{Fact, Var, Len, Begin, End}, LenEnc, V2Ctx, Piece, fact_value, region_lengths, flatten}
corpus::{Extract, Step::Shutdown, Probe::fresh_server, ProbeSet::format, expansion_group, MAX_FORMAT}
capture::restart_reference(&RestartSpec, &TargetDef, service) / target::TargetDef::restart()
capture::{CaptureOptions::fresh, FreshServer}       // a restart that is not a command
report::{analysis_markdown, diff_markdown, tools_markdown, score_markdown}
// TLS behaviour of a server
tlsref::observe(SocketAddr, &ObserveOptions, Arc<dyn Env>) -> Result<TlsObservation, LabError>
tlsref::compare(&TlsObservation, &TlsObservation) -> Vec<Difference>
tlsref::compile::compile(&TlsObservation, name) -> Result<CompiledTls, LabError>
tlsref::compile::check(&TlsPersona, &TlsObservation, &ObserveOptions, Arc<dyn Env>)
    -> Result<(TlsObservation, Vec<Difference>), LabError>
// the learning loop
misses::{parse_misses(&[u8]), select(&[MissRecord], objects_dir, max_probes),
    write_probe_set(dir, set, &[MissProbe])}
isolation::{Plan::from_lab(..), Route::start(Arc<dyn Docker>, Plan, &dyn Env), Route::{check, connect,
    address, covers, verified}, DockerCli::local(), Docker (trait)}
    // capture::CaptureOptions::isolated (a Route): the only way an `untrusted` probe is ever sent
// profile compiler
compiler::compile(&[Source], &CompilerConfig, Arc<dyn Env>) -> Result<Compiled, CompileError>
compiler::write_bundle(&Compiled, out) -> Result<(), LabError>
compiler::build::build(bundle_dir, &[Source], &BuildOptions, Arc<dyn Env>) -> Result<BuildOutcome, CompileError>
compiler::build::serve(bundle_dir, &[Source], persona, tls_persona, Arc<dyn Env>) -> Result<Replica, CompileError>
    // BuildOptions { timing: false, record: true, tls_persona: None, .. }; BuildReport { timing, checks,
    //   release_gate, release_reasons, signature_removed, .. }; DiffOptions { timing: true, .. }
replica::start(runtime, policy, decoy_id, env, Option<ReplicaTls>) -> io::Result<Replica>
tlsref::certificate::{template_of(chain_der, env), identity_of(chain_der, names, env)}
compiler::learn::learn(bundle_dir, Vec<Source>, Option<CompilerConfig>, Arc<dyn Env>)
    -> Result<(Compiled, LearnReport), CompileError>
compiler::drift::drift(&Source, &Captures, &DiffOptions) -> DriftReport
compiler::drift::DriftReport::identify(DriftProfile, baseline, fresh, timing_compared, &dyn Env)
compiler::provenance::{verify(..), explain(&Provenance, route, offset, rx) -> Result<String, String>}
compiler::coverage::coverage(..) -> Coverage
replica::start(Arc<Runtime>, ConnPolicy, decoy_id, Arc<dyn Env>) -> io::Result<Replica>  // 127.0.0.1:0
replica::Replica::fresh_server(make_runtime) -> Arc<dyn FreshServer>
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
   and the smallest refused with a closing 400/413/414/431; `max_leading_empty_lines` from
   the most empty lines answered and the fewest refused; a header timeout the reference
   answered 408 is delegated to the route of the timeout anomaly, with a silent close before
   the request line ended when that is what was captured; the request-line grammar
   (`non_http.request_line_rules`: method byte sets, CR without LF, missing target or
   version, leading empty lines, SP-only separators) as the fewest components that explain
   the answers given before the head ended and the closing 400s the engine would read as
   requests, without refusing any request the reference accepted; `parse.version`; the
   initial-idle and header timeouts (and whether the header timer starts at the first byte);
   lingering close (`linger`); `max_requests` and the edits of the last allowed answer
   (`last_request`); `half_close` and `eof.incomplete_head` from format-2 `shutdown` probes
   (an incomplete head the reference answered after the half close is delegated to its
   route, one it closed on gets a silent closing route); `non_http.on_signature` when bytes
   that cannot start a request were read on, with no answer and no close (the engine would
   otherwise hand them over at once). Runs whose client half-closed or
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
   and in no run of the routes after it, and the last is the key's default. Routes told apart
   by what their requests have come first, then by what they lack, and only then by the number
   of header lines, so the plain request stays the default. In a form body the features are
   the fields a server reads: whether one is sent, empty, holds `@`, or is among the values of
   a persona fact it was captured with (`fact`, so the accounts of the instance, not those of
   the reference); in an XML-RPC body, the method name. The `Content-Length` of a body sent
   in full is never a condition. The bytes of a body or of a form value are one only when
   nothing else separates two captured requests. What features
   cannot separate is told apart by the previous route on the connection (a proven `session`
   flow state); otherwise the members that cannot be told apart are dropped and reported
   with their twin, and the route's other members compile. A route that answers on the head
   (`before_body`) is also guarded against the heads of the other routes' requests, since
   the runtime selects on the head first. Features holding a reference-specific value are
   never used; a `Host` that is the connection's address is told by its IP-literal form. Probes over TLS compile like plain ones: the bundle gets an
   `https` surface (`tls: true`, and `tls_persona` from the compiler config), and a condition on
   TLS can tell the two apart. A route keeps answering on both surfaces unless a captured
   request told them apart, or its answer names its own scheme or port (a redirect to
   `http://…` sent in clear), or moves the client to the same resource on the other surface:
   then it stays on the surface it was captured on. A class or parametric rule also stays on
   its surface when the identical request of one of its members got another status on the
   other one. Two such rules that contradict each other, each learned on its own surface, are
   both kept, each held to its surface. A form asked only in clear is otherwise answered over TLS as it was in clear. Each surface needs its own probes
   (`lab/corpus/http-forms-tls`, `wordpress-forms-tls`). UDP probes,
   and plain bytes sent to a TLS port (the TLS engine answers them from its persona), are not
   compiled; probes without a `recv` step are not measured.
   A route's latency class holds the reference's first-byte times. An answer whose first byte
   came a second or more after the client's last one, to a request still unfinished, was sent
   by a timer of the server: it is no sample, and, unless the engine has that timer (the
   header timeout), the probe has no runtime form and is not compiled.
2. **Flows**: a value issued in one response and echoed in a later request or response
   compiles to a flow variable set by the issuing route. Sequences that look stateful but are
   not proven are listed under `unproven`.
   A value the server answers back is compiled as an echo (`${req.form.<name> | html}` in a
   page). That needs a probe that draws it: a probe whose answer repeats a form value it
   writes as it is does not compile, since nothing tells the echo from what the page says.
   Values that are equal in every reference run (one random id written four times, a MIME
   boundary) share one variable, and the differ requires them equal in the candidate.
   A chunked answer keeps the captured chunk sizes, except one chunk that takes what changes
   in length: the first that holds a value of the request, else the first that holds a
   generated value, else the last. Chunks after it are counted from the end (`tail`).
3. **Self-check**: each compiled route is rendered by the real `Runtime` for every member run
   and must pass the differ before the bundle is written. Requests that announce a body are
   offered on their head first (`respond_before_body`), as the engine does.
4. **Generalisation**: class rules for `class:<x>` families and parametric routes for probes
   that differ in one path segment are trained on part of the family and must predict the
   held-out members through the runtime and the differ, then reproduce every member.
   Rejected proposals keep exact routes and report a counter-example. When a class family is
   refused, the members that share the response form of more than half of it, on two paths or
   more, are tried as a rule of their own (`... answered mostly`), only when that form is a
   404: a rule that stands for part of a family never says that something exists. A path asked with query
   strings whose names are drawn anew, in two shapes at least, and always answered as the
   bare path, takes any query; the queries that were captured still come first.
   A class rule whose members' queries differ in their values only is for those parameter
   names (`^s=[^&]*$`). Redirects are checked on the members' requests and on the same
   requests for paths nobody captured. A redirect to the request's own path plus `/` says the
   path is a directory: a rule that is not held to its captured paths is refused for it. A
   rule whose redirect, followed, comes back to the rule is refused too (8 redirects).
5. **Provenance** (`.lab/provenance.json`) maps every byte of every route and blob to a capture,
   a run and a byte range. Compile fails if any byte is uncovered. `explain` prints the origin
   of a byte offset.
6. **Persona separation**: persona values become `facts.*` references, the required facts are
   listed, and the reference's values go to `.lab/persona-illustrative.yaml` (lab replays only).
   Compile fails if a reference-specific literal survives (host names, addresses, vhost, SNI,
   fact values in six encodings, certificate DER).
7. **build** loads the bundle with the real loader, serves it with the real `Runtime` behind
   the real rsh-http engine on an ephemeral loopback port, replays the corpus with the capture
   rig, and runs the existing differ and gate. With `--tls-persona` the TLS services are served
   on a second port through rsh-tls, with that persona and a certificate built for this run in
   the shape of the captured one (`tlsref::certificate`: names, key type and size, extensions,
   validity and serial length; the key is ours). A persona other than the one the surfaces name
   (`surfaces[].tls_persona`) is refused, as is one of another product or version: two servers
   can give the same fingerprint score. `fidelity_gate.measured.tls_personas` records the name
   and the SHA-256 of the persona file, for the host to compare with the one it serves.
   Application bytes are compared as for plain
   HTTP. Plain bytes sent to the TLS port are answered by the persona's reactions; their
   answer is compared by the shape of the TLS records (`DiffOptions::tls_flights`), since
   randoms, key shares and certificates differ by design. The per-probe report gives the tier (exact,
   parametric, class, failed) and the first differing byte of each failure. Before each
   repetition it measures the replica's floor through the capture rig itself (median of 32
   calibration exchanges, minus their fixed delay) for the report, and subtracts from planned
   delays the floor the replica's real answers showed (first byte measured minus target delay
   plus the floor in use; median over a discarded warm-up repetition and the earlier ones).
8. **learn** recompiles from the recorded sources plus new captures and reports routes added,
   removed, changed and generalised; with `--corpus` it re-runs the gate over the whole corpus.
   **drift** diffs fresh reference captures against the bundle's sources and classifies every
   change as content change, new variability, or behavioural change.

### What `build` records

After the replay `build` writes `fidelity_gate.measured` into `profile.yaml`
(rsh-profile FORMAT.md §3): when, by which version, the SHA-256 of the content measured, the
references (variant, version, image, capture time), the corpus sets, and one record per check.
`bytes` comes from the replay; `generalisation` from the replay of the held-out captures
(`--held-out`, `not_measured` without them); `consistency` is compared only when the captures
hold two or more services. `fingerprints` compares, probe by probe, what the reference and the
replica showed on the replayed TLS probes (JA3S, X.509 shape, TLS session, HTTP header
order) and the JARM of each TLS service (`capture` scans it and writes `jarm.json`); the detail says how many were
equal and names the first difference. It is `not_measured` when nothing over TLS was replayed.
JA4S is not computed and TCP/IP fingerprints are not compared. `tools` and `detectors` are
recorded `not_measured` (`build` runs neither), and so is `timing` without `--timing`. A check
over a set is `passed` only when **every** probe of the set was replayed: with fewer it is
`incomplete`, which is not passed, however good the ones that were replayed. The measurement is
bound to the SHA-256 of the content; a bundle edited afterwards reads as not measured. The
manifest is rewritten and an existing `signature.yaml` removed: sign after building.
`release_gate` in the report judges every check the profile asks for, so a `build` alone
never reports it passed.

A build records the reference image only when Docker was asked: a capture of a lab stack reads
the image the container really runs (name, digest, and the version the image states through
`product.version_env`), refuses to go on when it is not what `target.yaml` declares, and keeps it
in the capture manifest (`running`).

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
  held-out members and what the held-out sets replayed. Class and parametric rules are evidence
  for their family, not a proof.
- External tool verdicts and detectors: `build` reports them `not measured` and waives them
  for this gate (`measure` measures them). TLS fingerprints are measured only when TLS probes
  were replayed (`--tls-persona`); a measured difference fails that check. TCP/IP
  fingerprints are never compared here.
- The TLS handshake beyond what those fingerprints and JARM's ten hellos show. `rsh-lab tls`
  compares more (see below); what rsh-tls cannot express is listed in
  [`profiles/tls`](../../profiles/tls). The certificate is not the reference's: its issuer,
  names and dates are shaped like it, its key and signature are not.
- Behaviour with the decoy's real persona: the replay uses the illustrative persona unless
  `--persona` is given.
- Timing equality. A passing timing family means no difference was detected at the sample
  sizes used: with 10 runs per probe a single-probe class only catches a KS distance of about
  0.9 on its own, and the omnibus test a consistent shift of about 0.05–0.1 in P(candidate
  slower) across all classes; smaller or class-specific differences can pass. Latency was
  captured client-side, so the lab's loopback round trip is part of the compiled
  distribution.
- Behaviour under load, after long uptime, or across connections beyond the proven flows.
- Requests of a captured form with other headers not seen: they get the key's default route (the
  last of its decision list), which is the reference's answer to *some* request with that key and
  form. Header lines outside the form (cookies, encodings, user agent) are taken not to matter.
- A 413 to a request that declares a body is read as a refusal of the body, never as a limit of
  the request head (the compiler used to derive a head limit from it).
- Connection-policy values the report marks `connection-policy-unknown`: they are the
  engine's defaults, not the product's. A derived limit is bracketed, not measured: any value
  between the largest size accepted and the smallest refused fits the captures.

### Request forms

What a server does with a request depends on more than method and target: HTTP version,
`Connection`, `Host`, `Expect` and the framing and size of the body decide the status and whether
the connection stays open. With `forms.enabled` (the default) a compiled route lists the forms
of the requests it was compiled from (`forms`, rsh-profile FORMAT.md §4.4) and answers only
those. A request of another form is a miss, recorded as `uncaptured_form` and answered by the
profile's `miss` rule (`miss.answer` in the compiler configuration: a captured probe whose
answer is used). So an answer's connection outcome or status is never carried over to a form
nobody captured, and the corpus has to ask: `lab/corpus/*-forms`.

### Held-out sets

A set with `held_out: true` (lab/corpus/FORMAT.md §2.2) is what nobody compiled: `compile`
refuses its captures, `build --held-out` replays them, and the result is the separate check
`generalisation` (`gate.held_out_parity`, default 1.0). A held-out probe that sends what a
compiled probe sends is an error, and so is a near copy: the same request once the values
drawn at random, header casing and order that no server reads, and the `Connection` form are
set aside (`corpus::essence`; `tests/corpus.rs` checks every held-out set of the lab). A
held-out capture of another product or version than the bundle's is refused. Its failures are
listed in the report and are not fixed by compiling the held-out requests.

## Measuring the release gate (`measure`)

`build` measures bytes, fingerprints, consistency and generalisation. `measure` adds the other
three components of docs/03 §10 to the record of the same content: it serves the bundle as
`serve-bundle` does, points everything at it and at the running reference, writes
`fidelity_gate.measured` (rsh-profile `record_gate`, which removes a signature) and keeps why in
`bundle/.lab/measure.json`, which `verdict` and `--report` print. Records of components not
measured are kept. Exit 3 unless every component measured passed (with `--require`: the
bundle's verdict on those checks, which needs recording). With `--no-record` the bundle is not
changed and `--report` writes what was measured.

Nothing is judged about a decoy that was not reached. Before any component runs, one request
through the gateway must be answered as the decoy answers it directly; if not, `tools` are not
measured and the public detectors are skipped, with the reason (which names a loopback bridge
that could not be opened). `timing` uses no gateway: it times the decoy on its own ports. Each
tool run against the decoy must also have made the decoy handle at least one request. Every run
of a tool writes to a fresh directory of its own (`<work>/<role>/run-<n>/`), so a second
measurement with the same `--work` cannot read the first one's output. On Ctrl-C or SIGTERM the running tool, its container and the gateway are
removed before the program ends. What was measured is written to `<work>/measure.json` before
the gateway is taken down; a gateway that will not come down is a warning that names the
candidate, not the end of the run.

`.lab/measure.json` (`rsh-lab/measure@1`): `schema`, `content_sha256`, and for each component
measured (`tools`, `detectors`, `timing`) `{at, reference, report}`; a part whose record is no
longer in the bundle is not shown.

Needs: the reference up (`lab/up.sh <id>`), the pinned tool images
(`lab/tools/fetch-tools.sh`; `--no-wpscan` without a WordPress reference), Docker, and a
release build of `rsh-lab` (a build without optimisation refuses to time the decoy).

| Component | What runs | Failed | Not a verdict |
|---|---|---|---|
| `tools` | the wrappers nmap, whatweb, nuclei (and wpscan for `wordpress-*`), reference and decoy each behind a lab gateway, normalised by `lab/tools/compare.py` | a tool concluded differently, and the same about the reference on a second run | a tool did not run, or differs from itself on the reference: incomplete |
| `detectors` | `lab/tools/honeypot.sh` on both sides, then the checks below | any hit | a check, or a part of one, did not run: incomplete |
| `timing` | four arms in interleaved rounds | a route class, or the omnibus test, tells the decoy from the reference, or the decoy does not answer what the reference answers | refused (see below): not measured; a pass for a shift above 1000 µs: incomplete |

The check `value` is the share of tools with the same verdict, and the number of detector hits.

On a Linux engine without Docker Desktop, `host.docker.internal` is the address of the default
bridge, where nothing listening on 127.0.0.1 answers. `measure` and the in-process tool runner
(`tools::DockerToolRunner`) bridge it: `LoopbackBridge` listens on that address and passes each
connection on to the same port of the loopback, for as long as the run lasts.

### Detectors

A finding the real reference shows too says nothing about the decoy: it is listed under
`on_reference` and not counted. A difference from the reference counts only when the reference
shows the same thing when asked again (greetings, plain HTTP on the TLS port, HTTP/2,
`Server` headers and missing answers, request limits, pipelining, idle connections, server
timeouts; `shared` fetches everything a second time and keeps what both rounds found). If the
reference changes its answer, the part is listed as not run. `authentication` is not repeated:
a product that locks an account answers a second run of wrong passwords differently for that
reason.

| Check | docs/03 §12 item | What is compared |
|---|---|---|
| `public-detectors` | public detectors | nuclei's `honeypot` templates and UnaPibaGeek/honeypots-detection (both MIT, pinned in `lab/tools/tools.lock`) |
| `ports` | no open port the product does not offer | the ports of the bundle's surfaces against the reference's internal ports |
| `protocols` | no protocol the product does not offer | greetings of other protocols (SSH, SMTP, FTP, Redis, RTSP, the HTTP/2 preface, TLS, RDP, noise, silence) on every port, plain HTTP on the TLS port, and HTTP/2 after ALPN agreed on it |
| `versions` | versions and dates consistent | for each decoy: `Server` headers and error pages against the bundle's version; `Date`, `Last-Modified`, `ETag` of the front page, up to 8 pages it links to and errors; the certificate's validity and names |
| `per-install` | values a product generates per install | for each decoy: certificate and serial against its reference's; private keys or the reference's certificate in the bundle's files; cookies that do not change |
| `shared` | nothing shared between two replicas that must differ | two decoys (the second with the facts of variant B) against two installations of the reference: certificate, statuses, headers, bodies, whole and value by value |
| `authentication` | authentication fails like the product's | 12 wrong HTTP Basic passwords on each `--auth-path`: answers and delays |
| `limits` | resource limits | long targets and header values, many headers, a huge `Content-Length`, 1100 pipelined requests, 200 idle connections, and (without `--quick`) how long unfinished requests and idle connections are kept |

Three items of §12 are not automated and every report lists them: hosting and reverse DNS, how
public search engines tag a deployed decoy, and the patch-level item.

`shared` counts a whole field the two installations differ in and the two decoys do not, and,
inside fields that differ elsewhere (a different title and the same identifier; one half of an
`ETag`), two kinds of value both decoys carry: one that only one installation shows anywhere,
and one that neither shows and that looks like an identifier (at least 16 letters and digits,
three or more of each). Values are runs of letters and digits, at least 4 long in bodies and 3
in headers, so a shorter value, an identifier split by punctuation into short pieces (as the
groups of a UUID that are under 4 characters would be) or one that the reference pages also
show in both installations is not seen.

`protocols`, `versions`, `per-install`, `shared`, `authentication` and `limits` cover HTTP and
TLS only. A bundle of another protocol gets `ports` and the public templates; the rest is not
run, so its record is never a pass.

### Timing

One sample is the time from the end of a request to the first byte of its answer, on a fresh
connection. In each round the reference, the reference again (the control), the decoy and a
calibration request to the decoy are sent in random order. The calibration request gets a fixed
reply after 2 ms, by the path of any answer of the decoy. The reference is timed where its
captures were taken, with no hop added. The decoy is timed on its own loopback ports, with no hop
either: the captured times already hold the reference's path, and the replica takes the floor of
its own path out of them, so a hop on the decoy's side would only add to what that floor may be
wrong by. The floor is the median of what the calibration requests of the warm-up rounds (at
least 64 of them) took over their 2 ms; it is measured among the other requests, as the samples
are. Routes are grouped by the `class:` tag of the probes of the bundle's probe sets (at most 10
classes, single-request probes only).

Every exchange counts, also one without a first byte (nothing within 5 s, or a connection ended
without an answer): these are the slowest ones. They are counted per class and arm, in
`.lab/measure.json` and in the report.

- A round in which the decoy does not do what both sessions against the reference did is never
  a pass. The run **fails** when the reference did the same both times in every round and no
  calibration request was lost, or when the decoy differs in clearly more rounds than the
  reference from itself and than the path lost calibration requests (Fisher's exact test,
  one-sided, 5 %), and is **refused** otherwise.
- A round in which the two sessions against the reference differ refuses the run, and so does
  one in which the reference sent nothing to either and the decoy did something else (that says
  more of the reference than of the decoy).
- A request that neither server ever answers is not timed.

The run is also **refused** when the decoy's path lost most calibration requests (it broke: this
refuses a failure too). A verdict on times is **refused** when:

- the floor the calibration requests of the measured rounds show is more than a quarter of
  `--shift-us` (250 µs) from the floor the answers were padded by;
- more than 5 % of the decoy's answers of a class were due sooner than that floor. They could not
  be padded, so their times are the path's, whatever the bundle says: a class compiled too slow
  would go unseen, and one compiled fast would be blamed for the path.

The test per class is the exact two-sample Kolmogorov–Smirnov test with Holm–Bonferroni over the
classes and the van Elteren omnibus test, at a family-wise level of 5 %. The run is **refused**
also when (some rules refuse only a pass or only a failure, and say so):

- a class has fewer than 20 answered samples in an arm;
- the control already differs from the reference (the machine is too noisy, or drifting);
- a shift of `--shift-us` (1000 µs) in one class alone, slower or faster, would go unseen: for
  each class and direction, the reference's own samples (both sets) are split at random into two
  parts 200 times, the noise of the decoy's path (what the calibration requests took about their
  median) is added to both, one part is shifted by `--shift-us` less what the floor was off by,
  and tested at the strictest level of the family; the difference must be found in at least 90 %
  of splits;
- the two sets of the reference have medians more than the shift apart: no pass when that happens
  in any class, and no failure when every class that differs is one of them (a loaded machine
  gives several modes, between which a median jumps);
- the decoy's median is more than the shift from the reference's in a class although no test
  rejects: no pass;
- the difference found is gone with the decoy's times all moved by up to a quarter of the shift
  (what its floor may be wrong by), against the reference's times or against those with the
  path's noise added: no failure.

A pass therefore means: every request was answered by the decoy as by the reference; in every
class at most 5 % of the decoy's answers were due sooner than the floor of its path; no
difference in times was found by a test that found none between the reference and itself and
would have found, in at least 90 % of runs, a 1 ms shift of any one class (less what the floor
was off by, at most 0.25 ms) through the path's noise; and every median of the control and of the
decoy was within 1 ms of the reference's. It does not mean the times are equal: a difference in
the tail alone can go unseen, a pass can still happen with a 1 ms shift in up to 10 % of runs,
and a latency the bundle asks for in at most 5 % of a class's answers is not judged. A failure
means a difference that neither a floor wrong by 0.25 ms nor the noise of the path, as the
calibration requests of the same rounds show it, explains. With `--shift-us` above 1000 the pass
says less than the gate asks and is recorded as `incomplete`.

The report gives the floor in both sets of rounds, and per class the median of the latency class
the bundle pads to (`profile's class`) and the answers that could not be padded. A decoy that is
slower than today's reference by about what that median exceeds it was compiled from captures
taken under slower conditions: capture and build again.

## TLS behaviour of a server

`tls` asks a running server what a client can learn without credentials, and writes it down
(`rsh-lab/tls-observation@1`): versions; suites, groups and signature schemes in order and who
chooses; finite-field DH parameters; the extensions of the ServerHello, HelloRetryRequest and
EncryptedExtensions and their order; ALPN; server names; downgrade protection; the answer to
thirteen kinds of bad input; session tickets, session ids and resumption, also under another
name; record sizes; the certificate chain; `max_fragment_length` over TLS 1.2; what it answers
to plain HTTP on the TLS port, by method, and to bytes that are no TLS at all (the answer
becomes a reaction of the persona, with `{http_date}` for the date). TLS 1.3 handshakes are read by decrypting the
client's own session (`ring`). Nothing is assumed: what was not probed is listed in `unknown`.

The observation compiles into an `rsh_tls::TlsPersona`, each value with its source in
`provenance.json`. `tls` then serves that persona on `127.0.0.1` with a certificate of its own
of the same shape, observes it in the same way and lists every difference in `check.json`
(exit 3 when anything besides the certificate differs). Run against the lab references nginx
1.30.9, Apache httpd 2.4.72, WordPress 7.2.0, vsftpd 3.0.5, Postfix 3.10.13 and OpenLDAP
2.6.10, the results are in [`profiles/tls`](../../profiles/tls): between 6 and 11 fields still
differ besides the certificate, each something rsh-tls cannot express. A persona also has fields no probe settles; they
hold the engine's default and `unknown` names every one. The PostgreSQL preamble is tested against a
scripted server only (the lab reference has TLS off).

With `--starttls` every connection first asks for TLS as the protocol does (SMTP `STARTTLS`,
FTP `AUTH TLS`, LDAP StartTLS, PostgreSQL `SSLRequest`), and what follows is observed; the
observation records which, and `check` and `tls-compare --starttls none` compare a persona
served as TLS from the first byte. Ordinary hellos then carry no ALPN, as those protocols'
clients send none, except a registered name the server serves (`ftp`, `postgresql`): vsftpd
refuses a hello that names anything else.

The timing of a handshake is not measured. Post-handshake behaviour (renegotiation,
heartbeats), 0-RTT, client certificates and OCSP stapling are not probed.

## Replaying misses

`import-misses` reads an export of the platform's misses (a page of the list `{"items": [...]}`,
an array, or one record per line), streaming: 8 MiB and 10,000 records at most, checked as it
reads. It takes the raw requests from the object store (`objects/<sha256>`, verified). HTTP and
HTTPS only. Equal requests become one probe, the most seen first, within 500 probes
(`--max-probes`, 5,000 at most), 64 KiB per request and 8 MiB in all. The bytes are sent as they
are: nothing in them is expanded.

**An attacker wrote these requests**, so they are tagged `untrusted`, and the capture rig sends
such a probe only through an `isolation::Route`. `capture`, `diff` and `build` never have one
and skip them. The reference is **started by the command and removed after it**, from the lab's
compose definition, never a stack someone else started. It has no network:

- a holder container is started with `--network none`; the reference and a relay (pinned socat
  image) join its namespace. Docker refuses to attach a network to such a container, so nothing
  that happens to the reference during the run (stopped, replaced, reconfigured) gives the bytes
  a way out. There is no DNS and no proxy variable;
- the bytes go in through `docker exec -i` in the relay, to an address inside the namespace,
  never to a name, and never as an argument;
- the holder and the relay drop every capability (the holder adds `NET_ADMIN` for its
  addresses); the reference drops `NET_RAW` and keeps Docker's other defaults, which hold no
  `NET_ADMIN`. All three have `no-new-privileges`, a read-only root, memory and process limits
  and `core=1:1`, run an image pinned by digest (`--pull never`), and mount only read-only files
  of the lab and tmpfs.
  A compose key that was not judged is refused, so the definition cannot ask for more;
- before every request the three containers are inspected again (same identifier, start time
  and settings). The structure holds without this; it is the second line;
- the containers are removed when the command ends, also when it is killed (a watcher process).

Verified against the `nginx-1.30.9` reference with real Docker (`tests/isolation_docker.rs`):
requests answered; a victim container received nothing when the reference was stopped, replaced
or re-attached in the middle of the run; a killed run left nothing behind; in the relay and the
reference nothing but loopback is up, has an address or appears in a route (IPv4 and IPv6) and
every attempt to change that is refused. A Linux kernel may give each namespace dormant tunnel
devices (`tunl0`, `sit0`…, Docker Desktop does): they stay down, without address or route. The refusals of every
forbidden option are tested with the answers Docker would give (`tests/misses.rs`). Docker must
be the one of this machine (a unix socket, whatever `DOCKER_HOST` or the context says).

## The lab worker (`serve`)

The console asks for lab work; the lab fetches it. `serve` connects **out** to the control plane
(`https://`, or `http://` to this machine), asks whether work waits, takes one job at a time
under a lease and reports the result. The control plane never connects to the lab. The key (`rshl_…`, made under
`/api/v1/lab/workers`) does this and nothing else. It comes from a file or `RSH_LAB_TOKEN`,
never from an argument.

**The key vouches for the results.** The control plane cannot check that a result was measured.
Whoever holds a worker key can report results that never were: a clean drift check and a score
included (a score stays `fail` or `incomplete`, never `pass`). Keep the key on the lab machine.
If it is lost, or the machine is not trusted any more:

1. revoke it: `revokeLabWorker` (`DELETE /api/v1/lab/workers/{id}`), and make a new one;
2. find what it reported: every job and result names the key (`worker: {id, name}` on the job
   list, scorecard, diff, drift check, miss replay, proposed route and session replay), and the
   audit log has `labworker:{id}` on each claim and result;
3. ask again for those measurements and replays, and delete the probe set versions it
   published (`deleteCorpusSet`, `DELETE /api/v1/corpora/{set}?version=`).

| Job | What is done | What is reported |
|---|---|---|
| miss replay | one HTTP or HTTPS request, on a reference without network | the answer (64 KiB at most), and a candidate route compiled from that one capture, marked not approved |
| session replay | the session's requests (200 at most), each on its own connection, on a reference without network | each answer and how it differs from what the decoy answered |
| score | the published bundle served by the real runtime, replayed with the probe sets it was compiled from, held-out ones too | byte parity per set (probes compared, held out or not) and per probe; no score when nothing was compared |
| drift | the same, always against new captures of the reference | what changed, and the alert |

- Every result names the reference, the image digest, the capture ids and the corpus versions.
- **Response times are never measured**, and neither are fingerprints, tools, detectors,
  consistency and generalisation. The report says `not measured` for each.
- A score uses the captures the bundle was compiled from, when `lab/out` has all of them with
  what the image ran; otherwise it captures the reference again.
- A score or drift check needs this checkout's bundle to be the registered one (same
  `manifest.yaml`).
- Attacker bytes go only through `isolation::Route` (see above). A score or drift check sends the
  corpus only, to the reference started by `lab/up.sh`; a stack of another checkout is left alone
  and the job is tried again later. The worker takes down only what it started.
- Each stack the worker starts has a marker, `lab/out/runner/stacks/<reference>.json`, locked
  while the worker lives. A worker killed (SIGKILL, power) leaves the marker: at the next start,
  and before the next use of that reference, the stack it names is taken down. Containers it did
  not start are left. Killed while `lab/up.sh` ran, it takes what was created in that run
  (the 15 minutes `up.sh` may take, 2 minutes of clock difference either side). So a stack of
  the same reference that somebody starts by hand from this checkout, shortly after a worker was
  killed during `lab/up.sh`, is removed by the next worker start.
- A job names a profile version and a reference. Both must be plain names of directories of
  `--root`. `patched` and `unpatched` mean what `--label` says, and nothing without it; any
  other name is used as it is.
- A request that does not begin with a request line is refused: only its body was kept.
- A Docker failure, a busy reference or a stopped worker is worth another try (the control
  plane waits before giving it out again); a refusal is not.
- Bounds: the lease is renewed every third of its length until the result is taken, and a lost
  lease reports nothing. A result is sent again, 5 times at most, after a 5xx or no answer;
  `--job-timeout-seconds`; requests and uploaded answers 64 KiB; reports 900 KiB; 500 probes in
  a report; the last 200 job directories under `lab/out/runner/jobs`.
- SIGINT or SIGTERM gives the current job back.
- With a job in hand, it tells the control plane which probe sets `lab/corpus` holds, when
  they changed. It warns when some were not stored (no room, or a version already published
  with other content), and sends them again with its next job while there was no room.

## Verified against a real system vs not

- Lab worker, verified against a real control plane and real Docker (rsh-api
  `tests/it/lab_worker.rs`; the control plane's state is in memory):
  a miss replayed on nginx 1.30.9 without network, with a candidate route proposed; a session
  replayed the same way; a score and a drift check of the published `apache-httpd@2.4.72` (only
  with `RSH_LAB_E2E_MEASURE=1`: 10 minutes). That score failed: 365 of 390 probes
  byte-identical. The other 25 are 24 `OPTIONS` and method probes (order of `Allow`, compared by
  eye on three of them) and `range-multi` (multipart boundary). This Apache picks both when it
  starts (seen on three instances) and the bundle holds them as constants. So a drift check of
  this bundle depends on the instance it meets: it found 25 probes changed in one run and 1 in
  the next. Not run: the worker against a deployed control plane, over TLS.
- Stack cleanup is tested with stand-in lab scripts and a stand-in `docker` command
  (`runner/refs.rs`), and Docker failures and report retries with a stand-in Docker and control
  plane (`tests/runner_worker.rs`). Not tried: killing a real worker during a real run.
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
  verdicts follow from it, not that it passed (`tests/common/gate.rs`). Everything that times
  a server runs only when `RSH_LAB_TIMING` is set; otherwise the tests require the build and
  diff to report timing as not measured, and the timing-only parts print `skip:`. Timing is asserted
  where the outcome does not depend on the host: the statistics on fixed samples (differ and
  stats unit tests), a candidate or a reference 30 ms slower failing the family (`e2e_http.rs`,
  the drift test), and the compiled latency model equal to the reference's samples with the
  replayed classes on the right side of the midpoint between a 2 ms and a 30 ms answer
  (`answers_given_at_different_speeds_keep_their_latency`). The timing gate's pass on real
  references is verified through the CLI on a quiet host (below), not in `cargo test`.
- `measure`, verified on 2026-12-24 (Linux x86_64, Docker Engine without Docker Desktop, 4
  cores shared with other work) against lab references, on copies of the bundles in
  `profiles/`, which were not changed. Each TLS persona was the one the bundle was built with
  (commit 0f62165): the personas in `profiles/tls/` have changed since, and `measure` refuses
  to mix the two until the bundle is built again.
  - nginx 1.30.9, all three components, 40 samples per class, load 8 to 13:
    - tools: whatweb and nuclei same verdict; nmap different (its `http-robots.txt` script
      finds the file on the reference and not on the decoy).
    - detectors: 33 hits, among them HTTP 404 where nginx answers 400 to other protocols, `h2`
      agreed by ALPN and not spoken, one of 1100 pipelined requests answered, a request body
      awaited 60 s where nginx gives up after 5 s, surfaces that declare the lab's published
      ports (18000, 18001), a second decoy whose ETag states the captured length, and content
      and ETag halves of installation A in both decoys. One public template
      (`dionaea-mongodb-honeypot-detection`) matches the real reference and is not counted;
      the public detectors are otherwise clean.
    - timing: refused (a 1 ms faster `notfound` class would have been found in 62 % of
      splits).
  - nginx 1.30.9, timing alone, five runs with 200 samples per class at load 7 to 9, by an
    earlier form of the rules (the decoy timed through a lab gateway, the floor of its path
    taken from requests sent one after another before and after the rounds): four refused
    because that floor moved by more than 500 µs during the run (between 0.5 and 3.3 ms),
    one failed: `request-line`, reference median 2513 µs, decoy 3960 µs. **That failure
    cannot be told from a wrong floor** (the two floors of a run were kept only when they
    refused it), and it is no evidence about the bundle. No run passed.
  - The floor of that replica's path, nginx reference and bundle, load 16 to 18: through a
    lab gateway 3.4 to 8.6 ms at the median (10th percentile 1.1 to 3.3 ms); on the replica's
    own port 0.2 to 0.4 ms (10th percentile about 0.1 ms). The bundle pads its classes to
    0.75 to 2.1 ms: the decoy is therefore timed with no hop.
  - With the rules above, the same bundle and reference, timing alone, 150 samples per class,
    load about 22: refused, the floor (451 µs; 283 µs in the measured rounds) is not below
    what the bundle asks in 19 of 150 answers of `bad-uri`. The reference's class medians
    were 6.3 to 9.9 ms at that load, the decoy's 0.7 to 3.2 ms.
  - A stand-in that is ideal by construction (it answers after latencies drawn from those the
    nginx reference showed just before, less its floor), 7 runs of 150 samples per class at
    load 15 to 30: one passed (load 15, floor 85 µs in the warm-up rounds and 94 µs in the
    measured ones), six were refused (two of them on the floor: 1262 and 198 µs, 764 and
    457 µs; four because a 1 ms shift would go unseen). The same stand-in 2 ms slower, 4 runs
    of 150 and 3 of 300 samples at load 15 to 26: all refused. No run of these rules on a
    bundle has passed or failed, and none was made on a quiet machine.
  - A TCP hop in front of the reference alone (the lab's relay, 200 samples, debug build, load
    7) added 130 to 160 µs at the 10th percentile and 290 to 340 µs at the median: the
    reference is therefore timed with none.
  - WordPress 7.2.0, tools alone: the reference was the same to itself in all four; whatweb
    same verdict on the decoy, nmap (no `(Debian)` in its server line), nuclei and wpscan
    different. wpscan does not find on the decoy the user `nwt_admin`, the plugins Akismet
    and Classic Editor, or XML-RPC. No WPScan API token was used, so no vulnerability data
    was compared. The run of 4 tools on both sides took about 6 minutes.
  - With a gateway that forwards to nothing, `tools` were not run and the public detectors
    skipped, each with the reason, and `--no-record --report` wrote the report. SIGTERM during
    an nmap run removed the tool container, the gateway and its networks.
  - Not run: `--auth-path` against a real product, a bundle of a protocol other than HTTP,
    a wpscan run that exits 5 (it needs vulnerability data).
  The detector checks, the timing rules and the guards are otherwise tested against small fake
  servers and stand-in lab scripts (`tests/detectors.rs`, `tests/gate.rs`, `tests/timing.rs`,
  `runner::gate::timing`), which are not evidence about any product.
- Lab references, verified through the CLI (2026-12-22 and 23; variant A, no `--timing`, 2
  replica repetitions; bundles, reports and commands in `profiles/`). nginx 1.30.9 compiles
  strict from `http-core`, `http-class`, `http-forms`, `http-forms-tls`, `http-state`,
  `http-malformed` and `http-known` and replays byte-identical (1796/1796, TLS probes included;
  held out 35/53). nginx 1.28.3, without `http-known`: 1590/1590, held out 34/53. Apache httpd
  2.4.72 compiles from the sets of 1.30.9 with `--partial` (6 probes dropped): 1791/1796, held
  out 26/53. WordPress 7.2.0 compiles from `wordpress`, `wordpress-forms` and
  `wordpress-forms-tls` with `--partial` (3 probes dropped): 3158/3160, held out 7/18, 1
  repetition. No release gate passes: `tools`, `detectors` and `timing` are not measured, JARM
  differs, and held-out probes fail.
- Tool parity through `lab/candidate.sh` and `rsh-lab serve-bundle`: see `profiles/README.md`.
- Timing on lab references: measured on 2026-12-15 to 2026-12-17 only, on bundles since
  replaced (`http-core`, 10 runs per probe): they passed the timing family. The replica
  answers `host-empty` 1.8–2.5 ms late, which its own class test cannot see. Two sessions of
  the same reference six hours apart differed more (D = 0.393) than the replica differed from
  it: the gate's false-alarm rate holds only for a replay in the conditions of the capture.
- Not verified: the image tags in `tools/tools.yaml` (chosen offline; pull and pin by digest
  before use); nmap XML parsing is tested on a hand-written report only; KS thresholds and
  the 120 s window for constant dates are engineering choices; the end-to-end test servers
  are synthetic (`tests/common`), not product profiles.

## Known gaps

- `build --timing` still compares the replica with captures taken earlier; only `measure`
  interleaves the two. `build` replaces the whole record of a measurement, so run `measure`
  after the last `build`.
- `measure` times single requests on fresh connections over HTTP and TLS: not keep-alive,
  pipelining, load or long uptime. On a loaded machine it refuses (see Timing). A product
  that answers some class sooner than the replica's own path takes is refused on any machine:
  padding only adds. The floor is one median over a run for all routes, HTTPS ones included,
  taken from a plain HTTP request with a short fixed answer.
- The detector checks speak HTTP and TLS. Other protocols get `ports` and the public templates,
  and an incomplete record. `authentication` tries HTTP Basic only, not login forms. Nothing
  checks behaviour after long uptime or state shared between sessions of one decoy.
- `shared` gives the second decoy the facts of variant B; persona facts the two targets do not
  both declare stay shared, and the check names them. A value shorter than 4 characters in a
  body or 3 in a header is not compared.
- The power estimate of the timing measurement is made from the reference's own 2 x 40 samples
  of a class: it says how noisy this run was, not how the decoy's noise differs.
- The public detectors and the tool verdicts run only over HTTP and HTTPS through the lab's
  gateway.
- Replays (`import-misses` and `serve`) are `http` and `https` only, one request per connection:
  a request that depended on an earlier one on the same connection or session is replayed
  without it. `import-misses` does not compile anything: its captures go to `analyze` and
  `learn`. `serve` compiles a candidate route from the one capture of a miss: nothing says which
  of its bytes vary.
- A drift check by `serve` compares a new server instance with captures of others. What differs
  between instances but not within one (Apache 2.4.72's order of `Allow` and its multipart
  boundary) shows as drift. A value chosen once per instance is compiled only as a reordered comma list or
  a repeated hex delimiter in a header, and needs captures of a second instance
  (`compiler/instances.rs`).
- The `drift` command writes a file and posts nothing; only a drift job of `serve` reaches the
  console.
- Echoes are looked for in urlencoded form fields and in the text of XML leaf elements
  (`req.xml.<name>`). A literal header or cookie value that an answer repeats is not detected;
  XML bodies are told apart by their method name alone, so what an XML-RPC answer says about its
  parameters otherwise is that of the captured parameters.
- A form no probe asked is answered only where at least two resources show what it changes
  (derived routes, `FORMATS.md` section 6); otherwise it is a miss. The present corpora give no
  Range part, no conditional but an exact `If-None-Match`, and nothing for a directory with a
  query. `held_out` does not measure conditionals, parts, class rules for missing paths, methods
  that ignore the path, or spellings. The published bundles were compiled before these rules.
- Absolute-form targets are not learned as a spelling: where the corpus did not ask a path in
  absolute form, the replica answers 404 and closes, and nginx and Apache answer as for the
  path (`FORMATS.md` section 6).
- A derived route can contradict a capture of its own resource: a change refused because its
  pairs disagree can still be predicted from another captured form (seen on a synthetic server,
  not in the nginx 1.30.9 or Apache 2.4.72 bundles of the review).
- Over TLS, a `POST` with a query to an existing page is answered 404; nginx answers it 405
  and Apache 200.
- Other request forms that still differ from nginx or Apache: `PUT`, `DELETE`, `PATCH`,
  `PROPFIND`, `TRACE` and some `OPTIONS` on uncaptured paths get 404 (the reference answers
  405, 200 or 400); a path above the root gets 404, not 400; a `GET` with
  `Expect: 100-continue` for an existing file gets 404; the first of several pipelined misses
  closes the connection; on Apache a `Host` with a port is not echoed in the directory redirect
  or the 404. The derived rules were not re-verified on WordPress, and no release gate was run
  on an Apache or WordPress bundle built with them.
- Redirects are followed for one request per member and two uncaptured paths. A loop that
  needs another request (a query, a header) is not looked for.
- A parametric route is named after its set and pattern. A second rule of one set with the
  same pattern gets the same name, the runtime refuses the duplicate, and the rule is lost.
- Chunked answers: only one chunk grows. When a second chunk holds a value whose length
  changes, it keeps its captured size, so its end falls at another place in the page than the
  product's would.
- Two captures of one request can see different ranges of one random number (nine or ten
  digits in one, tens only in the other). Their rules differ, one of the two probes is dropped
  and reported, and the gate can fail on it when the replica draws a length it never showed.
- Fingerprints are compared by `rsh-lab fingerprints` (JA3S over the wire ServerHello, X.509
  shape per certificate, TLS session, JARM, hasshServer, HTTP header order, the HTTP/2 server
  fingerprint and the TCP SYN-ACK) and cross-service consistency by the same command
  (`Server` headers, `Location` hosts, certificate names, SSH identification);
  `score --fingerprints --consistency` turns them into gate components. `build` computes the
  TLS part of them for the TLS probes it replays; it has no SSH surface, and `consistency`
  needs two services in the captures.
- JA4S is not computed: `rsh-fingerprint`'s `ja4plus` feature is off (its licence allows
  internal use only, see that crate's README).
- `jarm.json` holds one scan of each TLS service at the end of a capture. A JARM scan ends at
  the first timeout, which gives a fingerprint of zeros: compare it only when it is not. The capture rig does not see packets: a SYN-ACK is compared only when a capture
  directory holds `packets.pcap` (a classic pcap, `tcpdump -w`, taken where the server is,
  restricted to the rig's connections: a SYN-ACK echoes what the SYN offered, so compare
  captures made by the same client). A lab reference is a container, so its SYN-ACK is that
  of the Docker host's kernel in the container's namespace, not of the image's distribution.
  The SSH, HTTP/2 and SYN-ACK comparisons are tested on hand-written frames and packets only.
  No favicon hash; detectors are not run.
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
  apart only by the separator rule). On the Apache 2.4.72 captures the leading empty lines
  derive; the header timeout does not, and `partial-request-line`, `partial-headers` and
  `slowloris-25s` are dropped: Apache's limit depends on the data rate (a slow request was
  answered after the 20 s at which an incomplete one was closed), and no capture determines
  the rule. Not observable through the socat gateway: how long a product keeps reading after
  FIN (linger duration beyond the observed close), resets, the line cutoff of oversized lines
  sent in one write.
- `100 Continue` when the body is already there: Apache does not send it when head and body
  arrive together. The engine sends it to every request that asks, so the compiler cannot
  keep both probes and drops `post-expect-100` (needs an `InterimPolicy` option in rsh-http).
- The TLS persona's handshake timeout is not observed (engine default, 15 s): Apache keeps a
  silent TLS connection open longer than the probe waits (`tls-idle`).
- The method name of an XML-RPC call has an expression now (`req.xml.<name>`), but the published
  WordPress bundle was compiled before it: `xmlrpc-unknown` is still dropped there.
- `fresh_server` probes: `capture` runs the target's `product.deployment.restart`; `build`
  gives its replica a fresh runtime instead (sessions, request counts, flows and token
  exchanges are gone) and never runs that command. The compile self-check keeps one runtime
  for the whole corpus.
- Interim responses: only a constant `100 Continue` to `Expect: 100-continue` has a compiled
  form. When every such request got the same one, it is the engine's
  `connection_policy.interim`; when the reference sends it to some requests and not to others
  (nginx: before a file, not before a 404 or 405), each route says for itself
  (`interim/compiled.yaml`, `before: body`), and a decoy has to call `Runtime::check_head` as
  for any `before: body` interim. Requests of one route answered both ways, captured 102/103 and
  varying interim bytes have no form.
- HEAD: with `forms.enabled` (the default) a `HEAD` is answered only in a captured form, and
  `head_as_get` is not set. Without forms the compiler sets it when every captured answer to
  `HEAD` ends at its head and every `HEAD` probe with a `GET` twin got the same status line and
  header names (`head-as-get:` in the compile report).
- Forms are told apart by literal `Connection` and `Expect` tokens: an expectation nobody
  captured is a miss, even where the reference answers every unknown one alike. Body sizes are
  told apart only by class (`forms.body_classes`), so a limit inside a class is not seen.
- `pcap`: a capture file beyond 64 MiB (or the limit given to `handshakes_within`) is refused.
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
- Persona variants that serve different site content (lab `nginx-1.30.9` B, `httpd-2.4.72` B)
  cannot be analysed together with A: the differing bodies are content, not facts. The A+B
  analysis is used to confirm which bytes are persona bindings (dates, titles, contact facts,
  host reflection); the profile is compiled from one variant; a content pack per persona is
  outside this crate.
