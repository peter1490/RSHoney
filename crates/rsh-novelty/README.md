# rsh-novelty

Novelty detection for RSHoney (docs/06 §5, docs/05 W7). Among the millions of requests
hitting decoys, it finds the few that look like a **new exploit** rather than a scanner
walking a list. It groups repeats into one **candidate**, ranks candidates, **explains** every
score so an analyst can triage in a minute, and **learns** from analyst verdicts.

The crate only analyses. It never sends, fetches or executes anything, never reads a clock
(time comes with each observation and with `Engine::tick`), and uses no randomness. Its only
workspace dependency is `rsh-base`.

## Public API sketch

```rust
use rsh_novelty::*;

let markers = MarkerDescriptor::starter()?;               // or MarkerDescriptor::from_json(..)
let mut engine = Engine::new(EngineConfig::default(), &markers)?;
// or Engine::with_state(cfg, &markers, Box<dyn NoveltyState>)

let updates: Vec<CandidateUpdate> = engine.observe(&observation);   // per request
let o: Option<Observed> = engine.observe_scored(&observation);       // + the request's own score,
                                                                     //   template, family, candidate
let updates = engine.tick(Millis(now_ms));                           // periodic rescoring/expiry
let queue: Vec<&Candidate> = engine.ranked();                        // active, best first
let all = engine.ranked_all();
let (analysis, score) = engine.assess(&observation);                 // dry run, no state change

engine.apply_verdict(Verdict { id, candidate, analyst, at, label: VerdictLabel::Dismissed,
                               note: None, suppress: None })?;
engine.revert_verdict("verdict-id", Millis(now))?;
engine.add_suppression(suppression)?;  engine.remove_suppression("id", Millis(now));
let lab: Option<ReplayRequest> = engine.replay_request("c1-…");

let snap: EngineSnapshot = engine.snapshot();                        // serde
let engine = Engine::restore(cfg, &markers, snap)?;
let engine = Engine::restore_with_state(cfg, &markers, snap, |st| make_state(st))?;
// Several engines over one compilation (patterns shared between clones):
let compiled = markers.compile()?;
let engine = Engine::with_compiled(cfg, compiled.clone(), state)?;
let engine = Engine::restore_compiled(cfg, compiled, snap, |st| make_state(st))?;

let report: Report = replay(labelled_stream, &proposed_cfg, &markers)?;
let diff: ReportDiff = baseline_report.compare(&report);            // found / lost / ranks
```

Input: `Observation { id, at: Millis, protocol, raw: Bytes, context: ObservationContext }`.
The context holds the decoy, the product and version, `pre_auth`, `edge_device`, the
`route: RouteMatch` (exact, parametric, class rule {validated}, miss, unknown), the signature
ids, the source address and `SourceClass`, the session, the non-HTTP `operation`, and the
`credential_user`. Raw bytes are kept losslessly (base64 in JSON). For HTTP/1.x, a tolerant
parser (`http::parse_http`) builds a view that never fails: method, raw target, path, query
pairs, ordered headers, body, and 23 kinds of grammar anomaly. Other protocols are scored from
the raw bytes (through an ASCII/UTF-16LE strings view) and the context.

Output: `CandidateUpdate { candidate, at, state, score, kind }`. `kind` is one of `created`,
`observed`, `score_changed`, `follow_up`, `re_raised {reasons}`, `suppressed`,
`state_changed {from,to,verdict}`, `evicted` or `expired`. Each `Candidate` carries its
template, first and last seen, count, distinct sources (sketch) and sample sources, source
classes, the products and versions it touched, its decoys, its best example (raw bytes capped),
its current `NoveltyScore`, its score history, its follow-up evidence, its state and its
verdict ids.

## Modules

| module | role |
|---|---|
| `observation`, `http`, `span` | input model, tolerant HTTP view, byte spans and evidence |
| `decode` | layered percent / `%u` / overlong-UTF-8 decoding with origin maps, bounded base64/hex |
| `descriptor` | serde marker descriptor (tables of the extractors) and its compiled form |
| `features::*` | traversal, length (route baselines), serialised objects, injection shapes, encodings, binary-where-text, header anomalies, protocol violations |
| `template`, `sketch`, `hashing` | structural templates (`t1-`), families (`f1-`), routes (`r1-`); MinHash, HyperLogLog, Count-Min |
| `state` | `NoveltyState` trait and the bounded `MemoryState` |
| `followup` | payload echo, second stage after a fixed delay, return to the candidate path |
| `score` | additive, versioned scoring with breakdown and explanation |
| `candidate`, `engine` | queue, states, grouping, re-raise; the `Engine` |
| `feedback`, `replay` | verdicts, priors, suppressions; offline evaluation |
| `lab` | replay requests for the lab (data only) |

## Marker descriptor (`descriptors/starter-heuristics.json`)

Format `rsh-novelty/markers`, `deny_unknown_fields`, versioned. The `provenance` field says
where the tables come from. Sections:

- `limits` — work caps per observation: `max_field_scan` (64 KiB), `max_total_scan` (1 MiB),
  `max_decode_layers` (4), `max_wrap_depth` (3), `max_blob_runs`, `max_blob_decode`,
  `max_blob_budget`, `min_b64_run`, `min_hex_run`, `max_evidence`, `max_fields`.
- `traversal` — `patterns` (`id`, `label`, `regex`) and `strength` (base, per step, encoded,
  double-encoded, overlong, unicode, mixed separators, NUL).
- `serialisation` — `{id, label, magic_hex[], text[] (regex), strength}`. Markers are also
  searched inside base64 and hex runs, up to `max_wrap_depth` levels.
- `injection` — `{id, label, family, regex, strength}`. The families are shell, template,
  expression, sql, xxe, ssrf, script, file_target, crlf and other.
- `encoding` — thresholds and strengths for double, deep, overlong, `%u`, look-alike,
  needless and invalid encodings, HTML entities, escapes and wrapped base64.
- `headers` — hop-by-hop, sensitive end-to-end and singleton header names; names of
  Content-Length / Transfer-Encoding / `chunked`; `max_count`; strengths.
- `lengths` — absolute ceilings per field, plus the route-baseline z-score test
  (`z_threshold`, `min_samples`, `min_outlier_len`).
- `binary` — entropy and control/high-byte shares; `text_protocols`.
- `protocol` — known methods; strengths per parser anomaly; long-line and NUL limits.
- `follow_up` — file extensions, account parameters and commands, common tokens that are not
  worth echo-matching.

All regexes are byte regexes: ASCII-only classes, case-insensitive, size-limited, and linear
time (the `regex` crate). **The starter descriptor is a set of generic attack-shape
heuristics. It is not product facts and was not captured from a reference system** (rule R1).
Replace or extend it per deployment.

## Scoring (`ScoringConfig`, version 1, docs/06 §5)

The score is additive on a 0–100 scale, and every term appears in `NoveltyScore.terms` with
its input, points, detail and evidence spans. The terms sum exactly to `total`. Ceiling and
floor are explicit terms.

- Surface: `pre_auth` 8; `edge_device` 4 (only with pre-auth); `miss` 10; unvalidated
  class rule 5; unknown route 3; `no_signature` 6.
- Traits: weight × strength (0–1) per feature kind, each capped (traversal 14, length 10,
  serialised 18, injection 16, encoding 10, binary 10, header anomaly 10, protocol 8). The
  group is capped at `features_cap` 36 and scaled proportionally above it. Analyst feature
  priors multiply these terms (0.5–1.5).
- Rarity 8 × (1 − ln count / ln 1000); few sources 6 (≤ 3 sources, then decays); focused
  source 10 × (1 − ln breadth / ln 50), damped by the decoy spread; follow-ups (echo 15,
  second stage 5, fixed delay +4, return 6, cap 20); hands-on operator +5; targeted +8;
  template prior 5 per step (−6..+4 steps).
- Discounts multiply what is left (the factor is the share kept): signature 0.15, exact or
  parametric route 0.6, validated class rule 0.7, research scanner 0.3, own tooling 0,
  commodity bot 0.6, exploit sprayer 1.0, and the analyst suppression factor.
- `queue_threshold` 60 creates a candidate. A plain probe on a pre-auth edge miss at first
  sight scores 52, so it does not create a candidate.

`explanation` is one plain paragraph: the raising and lowering terms with byte ranges and
excerpts, then the counts.

## State, memory bounds and eviction

`StateLimits` sets the caps: 100k templates, 100k sources, 10k routes, 32 length measures
per route. Distinct counts are exact up to 32, then HyperLogLog (256 registers, ±6.5% RSE).
Evicted common templates keep their count in a Count-Min sketch (16384×4, conservative
update; never under-estimates; over-estimate ≤ e/w·M with probability 1 − e^−d). Template
eviction runs in this order:

1. Templates of active candidates are protected.
2. A source owning more than 5% of the table loses its own oldest entries first.
3. Otherwise the lowest best score goes, then the oldest.
4. A forced eviction happens only if everything is protected; it is counted.

Single-hit flood entries never enter the Count-Min sketch. The queue (10k candidates), seeds
(4096), follow-up windows (10k × 16 entries), delay pairs, dedup ids, feedback log and every
per-candidate list are also capped. Payload clusters use MinHash with K = 64 (standard error
≤ 0.0625). The tests flood 20,000 unique templates against a cap of 500: the caps hold, the
candidate's template and a quiet source's rare template both survive, and the candidate keeps
first rank.

## Follow-ups

Windows are keyed by source+decoy and by session, so correlation stays bounded and
deterministic. Three kinds are detected:

- **Payload echo**: a later request references a file, path, segment or account introduced
  by an earlier payload. Account matches also come from Basic auth and `credential_user`.
- **Second stage**: a quiet gap (2 s – 10 min) inside a window that touched at most 3
  templates. `fixed_delay` is set when the same template pair recurs with the same delay
  from another source (±max(1 s, 5%)).
- **Return to candidate**: the source comes back after ≥ 10 min and touches only that
  request shape.

Follow-up evidence attaches to the earlier request's candidate. A below-threshold earlier
request is kept as a *seed*, and a follow-up can promote it to a candidate.

## Queue, states, re-raise, feedback

- **Grouping**: a candidate is one template id plus one payload cluster (MinHash ≥ 0.5, at
  most 8 clusters per template). A full template joins its nearest cluster.
- **States**: `new`, `triaging`, `known_variant`, `broken_scanner`, `confirmed_new`,
  `dismissed`. Only the engine sets `new`, and `confirmed_new` cannot become
  `broken_scanner`. Closed candidates keep a behaviour digest. They are **re-raised** on a
  new trait, a first pre-auth sighting, or a follow-up. Without a suppression, a score 10
  points above the digest or a new product also re-raises them.
- **Verdicts**: each label adds integer steps to the template prior and to the priors of
  the features present (`PriorConfig`). Priors are clamped when read, logged with what they
  changed (log capped at 10k), and exactly reversible with `revert_verdict`. A verdict may
  create a suppression (`template` or `family` scope, optionally limited to one product,
  factor 0–1). It discounts matching observations and auto-closes matching `new`
  candidates. Removing it reopens what it closed.
- **Replay**: `replay(stream, cfg, markers)` runs a labelled stream through a fresh engine.
  The resulting `Report` gives the candidates, the ranking and, per label, found/rank.
  `Report::compare` lists the labels found or lost and the rank changes.

## Lab replay request

`ReplayRequest` holds the best example's raw bytes, the protocol, the product and its versions
(plus every product touched), `pre_auth`, the ordered follow-up steps (raw bytes, delay,
reason), the score and the evidence spans. It is data only.

## Versioning and snapshots

`TEMPLATE_VERSION` (1), `SCORING_VERSION` (1) and the descriptor `version` are stamped into
`EngineSnapshot`. A snapshot with a different template version is refused, because its ids
would not match. JSON floats round-trip exactly (`serde_json/float_roundtrip`), so a restored
engine continues bit-for-bit identically (tested). The state limits stored in the snapshot
win over the `cfg.state` passed to `restore`.

## Verified vs assumed

**Nothing in this crate has been verified against a real system or real attack traffic.**
All tests use synthetic requests. They contain generic shapes that trigger the extractors,
not working exploits. The starter marker descriptor, the default weights and thresholds, and
the follow-up windows are heuristics chosen by reasoning, not by measurement. Calibrate them
on recorded traffic with `replay`. Assumed behaviours:

- Scanners reveal themselves by breadth (many templates) and spread (many sources).
- Operators send few requests from few sources.
- A fixed-delay second stage is meaningful.
- A random token of ≤ 16 characters versus > 16 characters is a meaningful structural
  difference (length buckets split template ids; `family` ignores them).

## Known gaps

- Gzip, deflate and chunked bodies are decoded (bounded) and scanned, but templates and
  lengths are still computed from the raw bytes, and evidence spans found in a decoded body
  point into the decoded bytes, not the raw stream. Other encodings (brotli, zstd,
  multipart) are not decoded.
- Binary protocols are scanned through a strings view. Their framing is not parsed, so the
  caller supplies `operation`.
- Candidates merge across length buckets only when their family id matches and the
  configured similarity is met (`merge_across_buckets`); `split_families` is analyst-driven.
- The first two or three steps of a list walk can look like a second stage. Breadth
  rescoring at `tick` corrects this once the walk continues.
- HyperLogLog and Count-Min error bounds apply above 32 sources and after eviction.
- State merges are not idempotent: `Baseline::merge_delta` relies on the per-contributor
  sequence number to drop replays; `merge_baseline` of the same snapshot twice double-counts.
- No job here writes the shared baseline: the caller decides when to `take_state_delta` and
  where `Baseline` lives (its snapshot is serde/JSON).
- Every repeat of a candidate emits an `observed` update. Callers that need fewer updates
  must aggregate them.
- The number of suppressions is not capped (they are analyst-created).

## Tests

```
cd crates/rsh-novelty
cargo test                                  # unit + integration + proptest + doc
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

- `tests/population.rs`: one operator among 10,000 scanner requests ranks first. A sprayed
  probe is queued at first sight and then rescored below the operator.
- `tests/engine_flow.rs`: grouping, clusters, dedup, states and errors, re-raise, priors
  change the ranking and revert exactly, suppressions, follow-up attach and seed promotion,
  lab request, expiry, snapshot/restore identity, determinism, the flood caps, replay
  found/lost, config round trip.
- `tests/props.rs`: arbitrary bytes as HTTP, HTTP-shaped and other protocols. These tests
  check for no panic, that the breakdown sums to the total, that spans stay in range, that
  analysis is pure, and that engine invariants hold over sequences and snapshot round trips.
  They also check template stability, megabyte fields, pathological repetition and the
  nested-encoding cap.
