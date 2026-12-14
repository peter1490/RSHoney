# rsh-lab — Golden Lab tooling

`rsh-lab` makes "byte-identical" measurable (docs/03 §4, §5, §9–§11; docs/01 §4). It runs probe
sets against a real reference, finds which bytes vary between runs and why, and compares a
candidate decoy against that reference: bytes, variables, connection outcome, timing and
the verdicts of external scanners. Library plus the `rsh-lab` binary.

```
corpus (lab/corpus/<set>/*.yaml) ──capture──▶ lab/captures/<id>/   (reference, N runs per condition)
                                              │
                                              ▼ analyze
                               analysis.json (templates + variable registry)  ──▶ profile compiler
                                              │
candidate decoy ──capture──▶ captures ──diff──▶ diff.json / diff.md
reference + candidate ──tools (Docker)──────▶ tools.json
diff.json + tools.json ──score──────────────▶ score.json (gate verdict)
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
rsh-lab score --diff diff.json --tools tools.json --gate gate.yaml --out score.json --report score.md
```

Exit codes: 0 ok, 1 operational error, 2 usage, 3 a check failed (unclassified variability,
any byte/variable/outcome difference or timing failure, gate not passed, lint errors).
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
report::{analysis_markdown, diff_markdown, tools_markdown, score_markdown}
```

Time and randomness come from `rsh_base::Env` (run timestamps, placeholder values, capture ids);
interval and timeout timers use tokio time.

## Descriptors

- **Corpus**: [`lab/corpus/FORMAT.md`](../../lab/corpus/FORMAT.md) (steps, recv modes,
  escapes, placeholders, `lab/refs/<ref>/target.yaml`).
- **File formats** (capture directory, analysis, diff, tools, score, explanations, gate,
  `tools.yaml`): [`FORMATS.md`](FORMATS.md). The analysis JSON is the contract with the profile
  compiler.
- **Tools**: [`tools/tools.yaml`](tools/tools.yaml) — `curl-i` (`curlimages/curl:8.11.1`)
  and `nmap-sv` (`instrumentisto/nmap:7.95`, `-sV -oX -` parsed to one line per port and script).
  Add tools by configuration; images must be pinned; argv only, no shell.

## How variability is explained

Each `recv` step is segmented (HTTP: status line, each header line keyed by lower-case name and
occurrence, end of head, body lines/chunks; other protocols: lines, fixed windows for
constant-length binary, or datagrams), aligned across runs (anchors shared by all runs, then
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

## Verified against a real system vs not

- Verified: capture/analysis/diff/tool parity against `nginx:alpine` 1.31.11 in Docker
  (`tests/docker_nginx.rs`): every field classified, a second container passes the diff, curl
  output identical after normalisation. TCP/TLS/STARTTLS/UDP rig behaviour against local
  servers (`tests/rig.rs`), including FIN, RST, client close, timeouts.
- Not verified: the image tags in `tools/tools.yaml` (chosen offline; pull and pin by digest
  before use); nmap XML parsing is tested on a hand-written report only; KS thresholds and
  the 120 s window for constant dates are engineering choices; the end-to-end test servers
  are synthetic (`tests/common`), not product profiles.

## Known gaps

- Fingerprints (TLS/SSH/TCP/HTTP2), detectors and cross-protocol consistency are not measured
  here; the score reports them `not-measured` (waivable in the gate file).
- HTTP/2, SSH and other binary protocols are segmented generically (lines or windows), not
  by protocol fields. TLS captures record version/cipher/ALPN/certificates but the differ does
  not compare them.
- Optional body rows (present in some reference runs only) are required in the candidate;
  header-order variance between reference runs must be explained, not modelled.
- Timing compares response times only (no slow-path or first-request-after-idle modelling);
  the rig's timers are tokio timers, so timing is measured from the client side.
- The tool runner rewrites loopback targets to `host.docker.internal` (Docker Desktop and
  Linux with `host-gateway`); targets bound to 127.0.0.1 on Linux need `--network`.
- `curl-i` normalisation replaces IMF dates and tokens of ≥ 16 characters; counters in headers
  need a per-target rule.
