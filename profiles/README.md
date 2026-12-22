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
difference between the bundles comes from the captures. Apache httpd 2.4.72 is produced by the
same commands with `httpd-2.4.72`, `lab/refs/httpd-2.4.72/a/target.yaml`,
`profiles/apache-httpd/2.4.72/compiler.yaml` and `--captures-out lab/out/replica-httpd-2472`.

The commands must run from the checkout root: `sources.json` records paths relative to it.
The gate's replay runs one warm-up repetition (captured and discarded), then one capture per
repetition. The replica pads each answer to the latency the runtime sampled minus a floor, the
overhead the capture rig sees on top of a padded answer. The floor in use is the median floor
the replica's own answers showed in the warm-up and earlier repetitions (first byte measured
minus target delay, plus the floor then in use). The build report lists it per repetition, next
to the floor measured through the rig on a fixed reply.

## Recorded measurements

`build` now writes what it measured into the bundle (`fidelity_gate.measured`, rsh-profile
FORMAT.md §3), and compares response times only with `--timing`. **The bundles committed here
predate both**: they carry no measurement, so `rsh-lab verdict --bundle …` reports every check
`not measured`, and a farm that requires the gate refuses them. The figures below are those of
the build reports of their time. Rebuild from fresh captures to record a measurement; without
`--timing` it records timing as not measured.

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
- Connection-policy values the captures do not determine: the compile report lists each
  derived value with its probes (`connection-policy`) and each one left at the engine's
  default with the reason (`connection-policy-unknown`). The published bundles derive the
  keep-alive idle timeout and, for Apache 2.4.72, `max_requests`, the interim
  `100 Continue` and the request-line limit; limits, grammar and timeouts that only
  `http-malformed` exercises are not part of a published bundle.

## Privacy

Before a profile is committed, the bundle and reports are checked for the host name, user
name, home paths and network addresses of the machine that produced them. Addresses that do
appear are the lab's own: loopback ports of the gateway, the lab's internal network
(`10.231.0.0/16`) and literal targets of the corpus probes. The persona (Northwind Trading,
`*.example` domains, an Ofcom drama telephone number) is fictitious.

## Profiles

Every bundle: lab variant A, 10 reference runs per probe, compiled **without `--partial`**,
gated with 10 replica repetitions on every corpus set it was compiled from. TLS probes are
not compiled (skipped: the gate replays HTTP over TCP only) and not replayed: 19 of the 176
`http-core` probes, 229 of the 242 `wordpress` probes.

| profile | image | sets | routes | bytes | timing classes tested / failed | omnibus (van Elteren) | `range` (140 vs 140) |
|---|---|---|---|---|---|---|---|
| [`nginx/1.30.9`](nginx/1.30.9/reports/build.md) | `nginx:1.30.9-alpine@sha256:83cc137b…` | `http-core` | 148 | 157/157 | 98 / 0 (smallest adjusted p 0.12) | z = -0.36, p = 0.72, P(replica slower) = 0.496 | medians 629 / 648 µs, D = 0.129 (fails at 0.243) |
| [`nginx/1.28.3`](nginx/1.28.3/reports/build.md) | `nginx:1.28.3-alpine@sha256:a8b39bd9…` | `http-core` | 149 | 157/157 | 98 / 0 (smallest adjusted p 0.36) | z = 1.27, p = 0.20, P(replica slower) = 0.513 | medians 667 / 652 µs, D = 0.086 (fails at 0.243) |
| [`apache-httpd/2.4.72`](apache-httpd/2.4.72/reports/build.md) | `httpd:2.4.72-alpine@sha256:d56f7c9e…` | `http-core`, `http-class` | 361 | 157/157, 233/233 | 98 / 0 (smallest adjusted p 0.21); 8 / 0 (0.96) | core z = 2.88, p = 0.0039 (adjusted 0.39), P = 0.530; class z = -1.78, p = 0.074 (adjusted 0.67), P = 0.485 | medians 837 / 837 µs, D = 0.050 (fails at 0.243) |
| [`wordpress/7.2.0`](wordpress/7.2.0/reports/build.md) | `rshlab/wordpress-lamp:deb13-apache2.4.71-php8.4.28-mariadb11.8.9` (local build), core archive sha256 `acacf7a3…` | `wordpress` (13 plain-HTTP probes) | 14 | 13/13 | 12 / 0 (smallest adjusted p 1.00) | z = -0.30, p = 0.76, P = 0.489 (detects ≥ 0.131) | — |

Verdict of every gate: **Pass** (bytes and timing; tools, fingerprints, detectors and
consistency not measured, waived).

### Apache httpd 2.4.72

Revision of 2026-12-17 compiled from `http-core` (capture `…T112848Z-16bb`) and `http-class`
(`…T114801Z-a0f3`) together. It replaced the `http-core`-only revision of the same day after
passing the gate on both sets. 361 routes: 276 probes by an exact route, 90 by parametric
routes, 24 by three accepted class rules (`notfound@GET`, `header@GET`, `limits@GET path /`).
Two forms nginx did not need:

- **Interim response**: Apache answers `Expect: 100-continue` (`post-expect-100`) with
  `HTTP/1.1 100 Continue` before the body. It compiles to the engine's
  `connection_policy.interim` (requests declaring a body, HTTP/1.1 and later: what was
  observed). The probe's first-byte timing is the engine's interim, not the route's padded
  answer: its residual (about −0.6 ms) is the only one far from zero.
- **Request position**: `Keep-Alive: timeout=5, max=<101 − n>` on the n-th request of a
  connection compiles to the counted value `${request_count(offset=100, step=-1)}` (107
  answers at positions 1–100), so identical requests at different positions share a route.
  `max_requests = 101` is derived from `pipeline-120` (101 answers, then FIN), with the edit
  of the last allowed answer (`Keep-Alive` removed, `Connection: close`). Keep-alive idle
  timeout 5005 ms (`keepalive-timeout`); `max_request_line` 8115 bytes (`q-16k` refused with
  414).

`notfound@GET` lists 64 exceptions (existing resources, each answered by its exact route);
an unseen path gets the rule's 404 as Apache gives. Variant B (persona `kestrel`, 3 runs of
`http-core`, manifest in `reports/`) was captured to check the persona bindings: B serves
another site, so A and B cannot be compiled together, but the bindings of dates, site title,
tagline, telephone, organisation, city and admin e-mail follow the persona, and the
`server_names` values turn out to be the client's `Host` reflected. The bundle's facts stay
`unconfirmed` in the analysis of A alone.

`http-malformed` (149 probes, capture `…T142922Z-71d6`) and the format-2 set `http-state`
(22 probes, `…T142339Z-7319`) were captured too. `http-state` compiles completely (partial
compile: 17 exact or parametric, 3 class, 1 policy); `http-malformed` compiles with 4 probes
dropped, so no strict bundle includes it: `leading-crlf` (2 empty lines, answered 200) and
`many-leading-crlf` (200, refused with 400) differ only in the number of leading empty
lines, which the engine's grammar (`leading_empty_lines`: allowed or not) cannot express;
Apache answers incomplete heads with `408` after 20 s once the request line is complete
(`partial-headers`, `slowloris-25s`, hence `byte-split`, the same bytes sent fast) and closes
silently before (`partial-request-line`); the compiler has no route form for an answer to a
header timeout.

### Apache httpd 2.4.65 (compiled, not published)

`httpd:2.4.65-alpine@sha256:07b2fabb…` through the same pipeline (`compiler.yaml` here,
lab ref `httpd-2.4.65`): `http-core` and `http-class` analyse with every field classified
(1533 and 871) and compile strict to 363 routes (276 exact, 90 parametric, 24 by class
rules, 19 TLS skipped). The gate gives **bytes 157/157 and 233/233** and no runtime miss, but
**timing failed** twice, on two pairs of captures (15:26/15:45 and 18:00/18:19): in both, the
reference was the slower side (replica slower in 61 and 38 of the 157 `http-core` probes;
pooled medians 1392 µs reference, 1273 µs replica). The reference captures' connect times
(median 237–279 µs, against 204 µs for 2.4.72 and 159 µs for the replica) show a slower
capture path at the time of capture, not a property of 2.4.65. The bundle is not published;
`reports/` holds the analyses, compile report, capture manifests and the failed `build.md`
of the second attempt. `http-malformed` was captured too (1490 runs) and not compiled.

### WordPress 7.2.0

Captured 2026-12-17 (`wordpress-7.2.0-A-immediate-20261217T152532Z-0616`, all 242 probes, 10
runs each; analysis 10 580 fields, all classified). Only the 13 probes of `plain-http.yaml`
are HTTP over TCP; the other 229 are HTTPS and are skipped by the compile and the gate. The
13 compile to 12 exact routes and one parametric route; responses are whole WordPress pages
(up to about 120 KB) whose persona content (site title, URL, post titles, user names, page
slugs) is written from persona facts, list facts by position (`users.display_names.2`,
`page_slugs.1`). A `Host` that is the decoy's address (`http-host-addr`) is told apart from
the persona host name by its IP-literal form. Persona bindings are `unconfirmed` (variant B,
persona `kestrel`, was not captured); the timing figures (`reports/diff-wordpress.md`) are
computed on the 13 replayed probes. A short persona value inside other text is bound by
coincidence when it matches (`contact` in `contact-form-7` was bound to `page_slugs.1`).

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

### Generalisation beyond `http-core` (nginx 1.30.9; compiled and gated, not published)

The three HTTP sets were captured again on the same reference (2026-12-17, 10 runs per probe:
`http-malformed` `…T125153Z-94ae`, `http-class` `…T133904Z-8154`, `http-core`
`…T133906Z-3056`) and compiled together **strict**: 423 routes, no probe dropped (383 exact,
90 parametric, 58 by eight accepted class rules, 7 by the connection policy alone, 20 skipped:
TLS, or no `recv` step). The 33 `http-malformed` probes the earlier partial compile dropped
all compile now, through the connection policy derived from the captures (crates/rsh-lab
README, compiler step 0): limits `max_request_line` 8115, `max_header_line` 8103, `max_head`
8280 bytes, `max_headers` raised to 1003 lines so that the head limit fires first as it did;
the request-line grammar (method bytes: tchar without lower case; CR must be followed by LF;
a line ending after the method refused; SP only); `parse.version` (2 digits, no leading zeros;
`HTTP/3`, read by nginx unlike other versions, stays on its exact route); initial-idle 60006
ms, header 60010 ms and keep-alive 65012 ms timeouts; FIN-first lingering close, with a route-level 5 s hang for
the two probes whose close nginx delayed (`chunk-no-last`, `cl-long-wait`). Absolute-form
targets holding `{{target.addr}}` compile to a target-pattern route.

Gate (`build`, 10 replica repetitions, `lab/out/work/n1309/build-all4.md`, not copied here):
**bytes 157/157, 233/233 and 148/148**, no runtime miss, but **timing failed** in all three
sets: the replica was slower than the reference in 92 of 157, 151 of 233 and 66 of 141
probes (pooled medians 1055/1061, 759/777 and 1127/1131 µs), enough for the omnibus test. The
machine was shared with other builds during both the captures and the gate. The published
1.30.9 revision (`http-core` only, the captures of 2026-12-15) stays; the wider bundle
replaces it only after a gate that passes.

## Other protocols

Profile bundles are HTTP only. The captured behaviour of the other references is kept as
engine personas beside the engines, each written and tested by its protocol crate; nothing is
duplicated here. Under `crates/<crate>/tests/fixtures/captured-<reference>/`:

| lab reference | crate | where each value comes from |
|---|---|---|
| `openssh-10.0p1` | rsh-proto-ssh | `PROVENANCE.md` |
| `postfix-3.10.13` | rsh-proto-smtp | `PROVENANCE.md` |
| `postgres-18.7` | rsh-proto-postgres | `PROVENANCE.md` |
| `openldap-2.6.10` | rsh-proto-ldap | scenario ids in comments of `persona.yaml` |
| `samba-4.22.11` | rsh-proto-smb | `PROVENANCE.md` |
| `redis-8.12.2` | rsh-proto-redis | `PROVENANCE.md` |
| `vsftpd-3.0.5` | rsh-proto-ftp | `PROVENANCE.md` |

## TLS behaviour (`tls/`)

`tls/<product>/<version>/` holds the TLS behaviour of a lab reference, taken with
`rsh-lab tls` against variant A through the gateway on 2026-12-22 (crates/rsh-lab/README.md,
"TLS behaviour of a server"): `observation.json` (what the server did), `persona.yaml` (the
`rsh_tls` persona compiled from it), `provenance.json` (where each value comes from),
`check.json` (what still differs when the persona is served and observed again) and
`source.yaml` (reference, image, date). These are personas, not bundles: no gate result comes
with them, and handshake timing was not measured.

| reference | how TLS starts | differences left besides the certificate |
|---|---|---|
| nginx 1.30.9 | direct | 13 |
| apache-httpd 2.4.72 | direct | 14 |
| wordpress 7.2.0 (the lab's Apache 2.4.71 image) | direct | 13 |
| vsftpd 3.0.5 | `AUTH TLS` | 6 |
| postfix 3.10.13 | `STARTTLS` | 8 |
| openldap 2.6.10 | StartTLS | 11 |

`check.json` names each difference. All of them are things rsh-tls cannot express yet:

- the groups secp521r1 and x448, and the CCM, ARIA and Camellia suites several of these
  servers also accept;
- application bytes as a reaction: a 400 page or a `500 OOPS` line for plain HTTP on the TLS
  port, or a page for a record of unknown type;
- an alert for a record of unknown type (rsh-tls just closes);
- refusing a hello without extensions;
- a TLS 1.2 ticket length that differs from the TLS 1.3 one;
- answering an SSLv2-framed hello with a TLS 1.0 ServerHello (postfix).

A decoy using these personas can be told apart by each of them. vsftpd also refuses any ALPN
name but `ftp` with `no_application_protocol`; the persona reproduces that.

PostgreSQL (`ssl off` in the lab reference), Samba, Redis (no TLS in the lab reference) and
OpenSSH have no TLS observation.

## Known gaps

- Only HTTP over TCP is gated: TLS probes are skipped and not replayed, so TLS, certificate
  and other fingerprints are not part of any gate (`rsh-lab fingerprints` can compare
  captures, but the replica serves no TLS). For WordPress this leaves 13 of 242 probes.
  Tools, detectors and consistency are waived.
- `http-malformed` is in no published bundle: nginx 1.30.9 compiles it completely (bytes
  148/148 in the gate) but the wider bundle failed the timing gate; Apache 2.4.72 drops 4 of
  its probes (leading empty lines counted, answers to header timeouts). `http-state` (format
  2) is compiled but was not gated when these bundles were built: the replica could not start
  afresh for its `fresh_server` probes then. It can now; the bundles have not been rebuilt.
- Every bundle is compiled from one instance (variant A): persona bindings are
  `unconfirmed`. Variant B was captured for Apache 2.4.72 only (it confirms the bindings it
  shares with A, see above); short persona values can be bound by coincidence inside other
  text (WordPress `contact-form-7`), which only a second persona would show.
- A request the corpus holds only in one form is answered in that form. The probes for `HEAD /`
  and for most missing paths ask for `Connection: close`, so nginx 1.30.9 as compiled answers
  them with `Connection: close` and a FIN to a client that did not ask, where the real server
  keeps the connection open; `HEAD /` without `Host` gets 200 (real: 400), and `GET /` with
  `Expect: 100-continue` no interim answer (real: `100 Continue`). Byte parity in the gate says
  nothing about this: it replays the same probes. Probes with keep-alive and `HEAD` forms are
  needed.
- Request position: values counted from the position (Apache `Keep-Alive: max`) and
  `max_requests` are derived when the captures show them; nginx's `keepalive_requests`
  is never reached by a probe and stays the engine default.
- The timing gate compares one replica session with one reference session under the host's
  load at that time (see "What the timing gate taught us"); this machine is shared with other
  builds, which shifted the nginx wider bundle's replica by 1–2 % and failed its gate.
