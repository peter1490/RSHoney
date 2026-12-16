# Compiled product profiles

Each directory `profiles/<product>/<version>/` holds a profile bundle compiled by `rsh-lab`
from captures of a real reference instance (a pinned container image run by `lab/up.sh`),
together with everything needed to judge it: the compiler configuration, the reports of every
lab run, and the gate result. Nothing here is written by hand except `compiler.yaml`.

## What a profile directory contains

| path | what |
|---|---|
| `compiler.yaml` | compiler configuration (`rsh-lab compile --config`, crates/rsh-lab/FORMATS.md §6): product identity the target definition lacks. The only hand-written file |
| `bundle/` | the compiled `rsh-profile/1` bundle, as written by `rsh-lab compile`: `profile.yaml`, `routes/`, `blobs/`, `manifest.yaml` (SHA-256 of every file), `coverage.yaml` |
| `bundle/.lab/` | compiler sidecar: `provenance.json` (where every response byte comes from: literal, generator, fact, computed), `compile.json` (compile report), `coverage.json`, `sources.json` (the analyses, captures and configuration used, paths relative to the checkout root), `persona-illustrative.yaml` (the replay persona) |
| `reports/capture-<id>.manifest.json` | manifest of each reference capture: target definition, corpus set, version and SHA-256, repetitions |
| `reports/analysis-<set>.md` | variability analysis: every varying byte and its class |
| `reports/compile.md` | strict compile report (no `--partial`): routes, tiers, generalisation proposals with hold-out results |
| `reports/build.md`, `reports/build.json` | build gate: the bundle served by the production runtime (`rsh-profile`) behind the production engine (`rsh-http`) on loopback, the corpus replayed, per-probe result and the timing family |
| `reports/diff-<set>.md` | the differential report of the gate replay: failing probes with the first differing byte, and the timing table |

Raw captures (request and response bytes of every run) are not in git: they stay under
`lab/out/` (git-ignored). `sources.json` names them by path relative to the checkout root;
they can be retaken with the commands below.

## How a profile is produced

From the checkout root, with `rsh-lab` built in release mode
(`cd crates/rsh-lab && cargo build --release`; binary `target/<dir>/release/rsh-lab`):

```sh
# 1. Reference up (pinned digests, loopback ports, internal networks), capture, down.
lab/up.sh nginx-1.30.9
rsh-lab capture --corpus lab/corpus/http-core --target lab/refs/nginx-1.30.9/a/target.yaml \
        --reps 10 --out lab/out/captures
lab/down.sh nginx-1.30.9

# 2. Analyse (every varying byte must be classified).
rsh-lab analyze lab/out/captures/<capture-id> --out lab/out/work/analysis.json \
        --report profiles/nginx/1.30.9/reports/analysis-http-core.md

# 3. Compile, strict: any probe that cannot be compiled fails the compile.
rsh-lab compile --analysis lab/out/work/analysis.json --captures lab/out/captures/<capture-id> \
        --config profiles/nginx/1.30.9/compiler.yaml --out profiles/nginx/1.30.9/bundle \
        --report profiles/nginx/1.30.9/reports/compile.md

# 4. Build gate: serve the bundle in-process, replay the corpus, diff, gate.
rsh-lab build --bundle profiles/nginx/1.30.9/bundle --corpus lab/corpus/http-core --reps 10 \
        --captures-out lab/out/replica-1309 --json profiles/nginx/1.30.9/reports/build.json \
        --report profiles/nginx/1.30.9/reports/build.md

# 5. The differential report of the gate replay (the replica captures listed in build.json).
rsh-lab diff --analysis lab/out/work/analysis.json \
        --candidate-captures $(jq -r '.sets[0].rep_captures[]' profiles/nginx/1.30.9/reports/build.json) \
        --report profiles/nginx/1.30.9/reports/diff-http-core.md
```

nginx 1.28.3 is produced by the same commands with `nginx-1.28.3`, `lab/refs/nginx-1.28.3/a/target.yaml`
and `profiles/nginx/1.28.3/compiler.yaml`: no code differs between the two versions, every
difference between the bundles comes from the captures.

The commands must run from the checkout root: `sources.json` records paths relative to it.
The gate's replay runs one warm-up repetition (captured and discarded), then one capture per
repetition. The replica pads each answer to the latency the runtime sampled minus a floor, the
overhead the capture rig sees on top of a padded answer. The floor in use is the median floor
the replica's own answers showed in the warm-up and earlier repetitions (first byte measured
minus target delay, plus the floor then in use). The build report lists it per repetition, next
to the floor measured through the rig on a fixed reply.

## What the gate proves, and what it does not

Proved, for every TCP HTTP probe of the corpus sets named in the build report, at the number
of repetitions stated there:

- **Bytes**: the replica's responses equal the reference's after the analysis' normalisation:
  status line, header names, order, casing and values, body, framing, and connection outcome
  (keep-alive, FIN, RST, idle close). Every generated value is checked against its class (date
  format and offset, alphabet and length, counter monotonicity, randomness across runs,
  computed lengths).
- **Timing**: no difference in first-byte response time was detected by a family of tests at
  a family-wise false-alarm rate of 5 % (crates/rsh-lab/FORMATS.md §3): an exact two-sample
  Kolmogorov–Smirnov test per route class that can reach the level with its sample sizes,
  and a van Elteren stratified rank-sum test over all classes, Holm-adjusted. The build
  report gives, per class, the test, the samples on each side and the smallest distance that
  would have failed it.
- **Provenance and persona separation**: every response byte is accounted for, and no value
  specific to the reference instance (host names, persona facts, certificate) survives as a
  literal: each is a persona fact the decoy supplies.

Not proved:

- Anything about requests outside the corpus, except where a generalisation rule (class or
  parametric) was accepted on held-out probes; such a rule is evidence for its family, not a
  proof.
- TLS, HTTP/2, TCP/TLS fingerprints, external scanner verdicts: not measured by this gate.
- Timing beyond what the sample sizes can resolve: at 10 runs per probe a single-probe class
  only fails on gross differences (KS distance about 0.9); the omnibus test resolves a
  consistent shift of a few percent in P(replica slower) across all classes. Latency was
  measured from the client over the lab's loopback gateway, which is part of the compiled
  distribution.
- Behaviour with another persona than the illustrative one, under load, after long uptime,
  or across connections beyond the flows the compiler proved.
- Connection-policy limits other than the observed ones (keep-alive idle timeout): other
  limits are the engine's defaults.

## Privacy

Before a profile is committed, the bundle and reports are checked for the host name, user
name, home paths and network addresses of the machine that produced them. Addresses that do
appear are the lab's own: loopback ports of the gateway, the lab's internal network
(`10.231.0.0/16`) and literal targets of the corpus probes. The persona (Northwind Trading,
`*.example` domains, an Ofcom drama telephone number) is fictitious.

## Profiles

Both bundles: corpus `http-core` v1 (176 probes), lab variant A, 10 reference runs per probe,
compiled **without `--partial`**, gated with 10 replica repetitions. Of the 176 probes, 19 are
TLS probes: they are not compiled (skipped: this gate replays HTTP over TCP only) and not
replayed. The other 157 are compiled: 154 by an exact route, 3 by the class rule
`notfound@GET` (trained on 2 probes, the third held out and predicted through the runtime).

| profile | image | routes | bytes | timing classes tested / failed | omnibus (van Elteren) | `range` (140 vs 140) |
|---|---|---|---|---|---|---|
| [`nginx/1.30.9`](nginx/1.30.9/reports/build.md) | `nginx:1.30.9-alpine@sha256:83cc137b…` | 148 | 157/157 | 98 / 0 (smallest adjusted p 0.12) | z = -0.36, p = 0.72, P(replica slower) = 0.496 | medians 629 / 648 µs, D = 0.129 (fails at 0.243) |
| [`nginx/1.28.3`](nginx/1.28.3/reports/build.md) | `nginx:1.28.3-alpine@sha256:a8b39bd9…` | 149 | 157/157 | 98 / 0 (smallest adjusted p 0.36) | z = 1.27, p = 0.20, P(replica slower) = 0.513 | medians 667 / 652 µs, D = 0.086 (fails at 0.243) |

Verdict of both gates: **Pass** (bytes and timing; tools, fingerprints, detectors and
consistency not measured, waived).

### The timing test, and what it can detect

The 157 replayed probes fall into 107 route classes (a probe's `class:` tag, else its id); 9
of them are TLS-only classes with no replica sample, leaving 98 classes with samples on both
sides. Per class, an exact two-sample Kolmogorov–Smirnov test enters the family only if its
smallest attainable p-value can reach the per-class level (Tarone): all 98 qualify. Together
with one van Elteren stratified rank-sum test over the 98 classes, the family has 99 tests.
Holm's step-down procedure keeps the probability of any false alarm in the family at or below
5 % when the replica's response times have the reference's distribution (FORMATS.md §3).

At these sample sizes:

- 86 classes have 10 samples per side: a class test fails only at a KS distance of 0.9
  (`critical_d`), i.e. it catches gross differences only.
- The pooled classes are more sensitive: `range` (140 vs 140 samples) fails at D ≥ 0.243,
  `static` (150 vs 140) at D ≥ 0.236, `root` (70 vs 50) at D ≥ 0.369.
- The omnibus test detects, with 80 % power, a consistent shift of |P(replica slower) − ½| ≥
  0.044 across all classes.

`reports/diff-http-core.md` lists every class: the test, the samples on each side, medians,
the KS distance, the adjusted p-value and the distance that would have failed it.

### What the timing gate taught us

- **The replica's floor.** The replica pads each answer to the latency sampled from the
  reference minus a floor, the overhead the capture rig sees on top of a padded answer. The
  floor measured on 32 fixed exchanges before each repetition swung from 79 to 190 µs on this
  shared host and shifted whole repetitions by up to 92 µs. Once, it made `range` fail at
  D = 0.243 against a critical 0.2429 (adjusted p = 0.049). The floor in use is now the median
  floor the replica's own answers showed (first byte measured minus target delay, plus the
  floor in use, over a discarded warm-up repetition and the earlier repetitions). A repetition
  then typically lands within ±25 µs of its targets (`build.md`). Under a load spike it does
  not: in the published 1.30.9 gate the rig floor read 231 and 721 µs in the first two
  repetitions, the first missed its targets by +176 µs, and the later ones by −23 to −61 µs,
  because the pooled median carried the spike. The gate still passed.
- **One floor for all answers.** The replica's overhead differs a little between classes:
  per-class median residuals mostly run from about −60 to +110 µs (listed in `build.json`,
  `residuals_by_class_us`). One class is an outlier: `host-empty` (empty `Host` header)
  answers 1.8–2.5 ms after its target in every gate. The runtime's work on that request
  exceeds the sampled latency; its class test (10 vs 10, fails at D 0.9) does not catch it.
  Before the floor was measured on the replica's answers, the replica's `range` median sat
  15–30 µs below the reference's (601–636 µs against 629 and 667 µs). In the published gates
  it is 648 µs (1.30.9) and 652 µs (1.28.3).
- **The reference drifts.** Two captures of the 14 `range` probes on the same nginx 1.30.9
  container, six hours apart (the second while another capture ran), differ by D = 0.393
  (median 628 → 727 µs). That alone would fail this gate. The gate's 5 % false-alarm rate
  holds only for a replay in the conditions of the capture; a session-to-session difference
  in the reference is not modelled.

### Differences between nginx 1.28.3 and 1.30.9

Both bundles were compiled by the same code and configuration (only the identity in
`compiler.yaml` differs). Every difference below comes from the captures:

| probe | 1.28.3 | 1.30.9 |
|---|---|---|
| `host-port-invalid` (`Host: <host>:abc`), `host-userinfo` (`Host: user@<host>`) | 200 OK | 400 Bad Request |
| `connect-external`, `connect-self` (`CONNECT`) | 400 Bad Request | 405 Not Allowed |
| `range-many` (many ranges) | 206 Partial Content, multipart | 200 OK, whole file |
| `range-unit` | own route, 200 OK | same answer as `range-many` (one route) |
| every answer | `Server: nginx/1.28.3` | `Server: nginx/1.30.9` |

### Generalisation beyond `http-core` (nginx 1.30.9; partial compiles, not published as bundles)

`reports/compile-http-class-partial.md` and `reports/compile-http-malformed-partial.md` are
partial compiles of the two other corpus sets captured on the same reference (10 runs per
probe; analyses in `reports/analysis-http-*.md`). They test generalisation layers: a class
rule is accepted only if, trained on part of its family, it predicts the held-out members
through the real runtime and reproduces every member, and still predicts the held-out members
of the rules accepted before it.

- **`http-class`** (233 probes): five class rules accepted: `notfound@GET` (140 members, 92
  trained, 48 held out), `header@GET` (17: 11 / 6), `autoindex` (6: 4 / 2), `query path /`
  (9: 6 / 3) and `limits path /` (4: 3 / 1). 176 probes are answered by a class rule, 43 by
  an exact route and 13 by a parametric route: 61 routes instead of 211. Rejected, with the
  counter-example: `deep`, `normalise`, `query`, `limits` (mixing an existing page with missing
  ones; their per-path parts were proposed and two accepted) and the parametric `/{p}`. One
  probe dropped (`q-16k`: a request line beyond the engine's 16 KiB limit). `notfound@GET`
  lists 22 exceptions, percent-encoded paths that nginx normalises: an unseen request of that
  shape gets the rule's 404.
- **`http-malformed`** (149 probes): 104 exact, 11 by two accepted class rules
  (`limits@GET@no-version` 3 / 1, `request-line@GET path /` 5 / 2), 1 skipped (no `recv`
  step), 33 dropped with a reason. 9 answers that nginx gives to request lines it rejects on
  their first bytes ("responses for 0 requests": the engine waits for the line end), and
  `get-body-no-length` (two answers for one request). 7 probes that send no complete request.
  6 version variants whose raw token the request view lacks. 4 oversized headers or header
  counts (the engine's limits are its own, not derived). 2 with two placeholders in one path
  segment. 2 `{{target.addr}}` absolute URIs. 1 oversized request line (70 KiB). 1 chunked
  body without its last chunk.

