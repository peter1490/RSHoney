# rsh-lab file formats

Every JSON document carries a `schema` string; readers must refuse an unknown schema. Byte
strings that may not be UTF-8 (`ByteString`) are written as a plain JSON string when the bytes
are valid UTF-8, otherwise as `{"b64": "<standard base64>"}`. The corpus format is in
[`lab/corpus/FORMAT.md`](../../lab/corpus/FORMAT.md).

## 1. Capture directory — `rsh-lab/capture@1`

```
lab/captures/<capture_id>/
  manifest.json        what was captured, against what, under which condition
  runs.jsonl           one ProbeRun per line, in execution order
  jarm.json            `rsh-lab/jarm@1`, only when a probe of the set used TLS:
                       {schema, services: {<service>: <JARM fingerprint>}}, one scan per TLS
                       service after the runs (never for a service of an `untrusted` probe).
                       A scan stops at the first timeout: all zeros
  blobs/<aa>/<sha256>  every byte stream, content-addressed (aa = first two hex digits)
```

`capture_id` is `<ref>-<variant>-<condition label>-<YYYYMMDDTHHMMSSZ>-<4 hex>`.

### manifest.json

| Key | Meaning |
|---|---|
| `schema` | `rsh-lab/capture@1` |
| `capture_id`, `created_at` (RFC 3339 UTC), `tool` (`rsh-lab <version>`) | |
| `condition` | `{kind, label, note?}`; `kind` ∈ `immediate`, `time-shift`, `persona-variant`, `client-variant`, `state` |
| `target` | snapshot of the target definition (`ref`, `variant`, `host`, `services`, `facts`…) |
| `corpus` | `{set, version, sha256}`; the hash covers every file of the set (name and bytes) |
| `reps`, `interval_ms` | repetitions per probe (round robin) and pause between runs |
| `client` | `{bind?, tls: {versions, cipher_suites, alpn, sni?, no_sni}}` |
| `probes` | `[{id, tags, route_class, transport, service, recv_steps}]` |
| `skipped` | `[{probe, reason}]` probes not run (service missing in the target…) |
| `runs` | number of lines in `runs.jsonl` |

### runs.jsonl (one `ProbeRun` per line)

| Key | Meaning |
|---|---|
| `v` | record version (1) |
| `run` | `<capture_id>/<seq>`; `seq` = execution order from 0; `rep` = repetition index |
| `set`, `probe`, `transport` (`tcp`/`tls`/`udp`) | |
| `target` | `{service, host, port, addr?, vhost, sni?}` actually contacted (`vhost` = `{{target.host}}`) |
| `client` | local `ip:port` |
| `started_at`, `started_unix_ms` | wall clock at the start of the run (from `rsh_base::Env`) |
| `steps` | `[{index, kind, t_start_us, t_end_us, tx?: [a,b], rx?: [a,b], end?, response_us?, error?}]` — `tx`/`rx` are ranges in the application streams; `end` ∈ `complete`, `idle`, `eof`, `reset`, `timeout`, `max-bytes`, `refused`, `error`; `response_us` = first byte of this `recv` minus the last write before it |
| `tx`, `rx` | `{sha256, len}` blobs: every application byte written / read |
| `events` | `[{t_us, dir: tx|rx, off, len}]` every read and write in time order (one `rx` event per UDP datagram) |
| `expansions` | `[{expr, value, step, off, len}]` placeholder values and where they are in `tx` (format-2 `fact.*`, `var.*` and `len*` placeholders included) |
| `extractions` | corpus format 2: `[{var, step, off, len}]` values extracted by `recv.extract`, located in `rx` (absent when none) |
| `tls` | `[{at_step?, t_us, version, cipher_suite, alpn?, sni?, certs: [blob…]}]` (`at_step` null for `transport: tls`) |
| `wire` | TLS only: `{tx, rx, events}` raw wire bytes (records included) |
| `outcome` | `{kind, by, t_us, detail?}`; `kind` ∈ `fin`, `rst`, `timeout`, `open`, `refused`, `connect-timeout`, `tls-error`, `io-error`; `by` ∈ `server`, `client`, `none` |
| `timing` | `{connect_us?, tls_us?, first_byte_us?, total_us}` |

All `t_us` are microseconds since the start of the run (before connect), monotonic.

## 2. Analysis — `rsh-lab/analysis@1` (input of the profile compiler)

```json
{
  "schema": "rsh-lab/analysis@1",
  "tool": "rsh-lab 0.1.0",
  "corpus": {"set": "http-core", "version": 1, "sha256": "…"},
  "captures": [{"id": "…", "ref": "apache-a", "variant": "A", "condition": {…}, "runs": 40}],
  "verdict": {"ok": true, "unclassified": 0, "explained": 1, "responses": 8,
              "constant_segments": 41, "fields": 9, "by_class": {"random": 2, "time-derived": 2}},
  "probes": [ProbeModel…],
  "fields": [Field…],
  "issues": [Issue…]
}
```

`verdict.ok` is false while any issue has no `explained`; the CLI then exits with status 3.

### ProbeModel

`{probe, route_class, tags, transport, service, runs, outcome: {kind, by, consistent}, responses: [ResponseModel]}`

`ResponseModel` = `{step, protocol: http|generic|empty, window?, messages: [MessageModel], response_us: [µs per reference run]}`.

`MessageModel` = `{framing, header_order: [ByteString], head: [SegmentModel], body: [SegmentModel]}` with
`framing` ∈ `content-length`, `chunked`, `close-delimited`, `no-body`, `incomplete`, `none`
(generic). `header_order` keeps the exact casing of the first reference run.

`SegmentModel` = `{key, optional, template}`; `template` is a list of `{"lit": ByteString}` and
`{"field": "<field id>"}`. Concatenating the head templates, then the body templates, gives the
exact response bytes. Segment keys:

| Key | Segment |
|---|---|
| `m<i>/status` | status line of message *i* (CRLF included) |
| `m<i>/h/<lower-case name>/<occurrence>` | one header line (name, value, CRLF; obs-fold lines included) |
| `m<i>/eoh` | the empty line ending the head |
| `m<i>/b<row>` | body unit (text line, chunk-size line, chunk data, window, or the whole binary body); `<row>` is the alignment row (`3`, `2-4` for merged gaps, `+1` for insertions) |

### Field (variable registry)

`{id, probe, step, segment, class, samples, len_min, len_max, alphabet, varies_with, examples}`.
`id` = `<probe>/<step>/<segment key>/<n>`. `alphabet` is the smallest of `digits`, `hex-lower`,
`hex-upper`, `lower`, `upper`, `alnum-lower`, `alnum-upper`, `hex-mixed`, `alpha`, `alnum`,
`base64-url`, `base64`, `printable`, `bytes` containing every byte seen. `varies_with` lists the condition kinds under which
the value was seen to change.

`class` is tagged by `"class"`:

| class | Keys | A generator must |
|---|---|---|
| `time` | `style {format: imf|rfc850|asctime|iso8601|syslog|time-of-day, zone?, weekday, seconds, frac_digits, sep?}`, `offset_s`, `jitter_s` | write the current time + `offset_s` in exactly this style |
| `epoch` | `unit` (`s`/`ms`/`us`), `digits`, `offset_s`, `jitter_s` | write the Unix time |
| `elapsed` | `per_second`, `origin_unix` | write a number growing with time (uptime) |
| `counter` | `base`, `width?`, `step_min`, `step_max` | increase between requests by a step in range |
| `random` | `alphabet`, `len_min`, `len_max`, `structure` (tagged by `kind`: `uuid {version, upper}`, `decimal`, `hex`, `base64 {padded}`, `base64-url`, `token`, `text`, `binary`), `entropy {max_bits_per_char, observed_bits_per_char, estimated_bits}`, `fixed: [{pos, byte}]`, `distinct`, `samples` | draw a fresh value with that alphabet, length, structure and fixed positions |
| `enumerated` | `values` | pick one of the values |
| `persona` | `fact`, `transform` (`identity`, `lower`, `upper`, `first-label`, `first-label-upper`, `hex`, `hex-upper`, `base64`, `url-encoded`), `confirmed`, `alternatives`, `index` | write the persona fact through the transform (`confirmed`: seen to follow the fact across variants; `index`: which value of a fact with several values, from 0, absent for a single value) |
| `client` | `source` (`placeholder:<expr>@<n>`, `target.host`, `target.addr`, `target.port`, `client.addr`, `client.port`), `transform`, `confirmed` | reflect that request value |
| `length` | `of` (`body`/`chunk`), `base` (10/16) | write the actual length |
| `state` | `source: {kind: echo, field}` or `{kind: condition, by_label}` | repeat an earlier field of the connection / depend on history |
| `explained` | `note`, `as_class?` | engineer's explanation; no automatic check |
| `unclassified` | `reason`, `hint` | (blocks the profile) |

### Issue

`{kind, probe, step?, segment?, field?, reason, hint, examples, explained?}` with `kind` ∈
`unclassified-field`, `structure`, `header-order`, `presence`, `outcome`.

### Explanations file (`rsh-lab analyze --explain x.yaml`)

```yaml
explanations:
  - probe: get-root              # or "*"
    step: 1                      # optional
    segment: m0/h/etag/*         # optional; trailing * = prefix
    kind: unclassified-field     # optional
    class: random-per-instance   # optional free text, becomes `as_class`
    note: ETag is inode-mtime-size, fixed per instance
```

A matching issue gets `explained: <note>`; an unclassified field it covers becomes `explained`.

## 3. Diff — `rsh-lab/diff@1`

`{schema, tool, corpus, reference: [capture ids], reference_ok, candidate: [{id, ref, variant, runs}], byte_parity: {passed, failed, total, ratio}, probes: [ProbeDiff], timing: [TimingClass], timing_passed, timing_procedure?}`

`ProbeDiff` = `{probe, route_class, passed, runs, checks: {<check>: {passed, findings}}, findings: [Finding]}`
with checks `structure`, `status-line`, `header-names`, `header-values`, `body`, `framing`,
`outcome`, `variables`. `Finding` = `{check, step?, run?, segment?, field?, message, expected?, actual?}`;
`expected`/`actual` are escaped excerpts from the first differing byte (`\r`, `\n`, `\xNN`).

A probe that sends plain bytes to a TLS port and is answered with TLS records is compared by
the shape of those records (`DiffOptions::tls_flights`, filled by `build`): type and version,
alerts, the ServerHello without its random, session id value and key share bytes, the shape of
the certificates, the ECDHE curve, scheme and signature length. Randoms and keys differ between
any two handshakes, and the replica's certificate is its own.

`TimingClass` = `{class, reference_n, candidate_n, reference_median_us, candidate_median_us, ks_d?, p_value?, passed?, test, p_adjusted?, min_p?, critical_d?}`.

**Timing procedure** (`timing_procedure` = `{method: "holm", alpha, family, classes_tested,
classes_untested, min_samples, class_level, omnibus?}`). Response times (first byte) are
grouped by route class; the gate is one family of tests with a family-wise false-alarm rate of
at most `alpha` (`--timing-alpha`, default 0.05), whatever the dependence between tests. A class
compares like with like: when the candidate ran some of its probes, the reference samples of the
probes it did not run (a TLS probe a TCP-only replay skips) are left out; a class none of whose
probes ran keeps the reference samples and is reported untested.

1. **Per class**: a two-sample Kolmogorov–Smirnov test, exact (lattice-path count, ties
   handled by the step function; `test: ks-exact`) when `n·m ≤ 4·10⁶`, asymptotic otherwise
   (`ks-asymptotic`). A class with fewer than `min_samples` (`--timing-min-samples`, default 3)
   samples on a side is not tested alone.
2. **Family** (Tarone's rule): the smallest attainable KS p-value depends only on `n` and `m`
   (`min_p`; 5 vs 5: 7.9·10⁻³, 10 vs 10: 1.1·10⁻⁵). A class enters the family only when
   `min_p ≤ class_level = alpha / K`, with `K` the smallest integer such that at most `K` tests
   qualify. The family is fixed by sample sizes before any timing is looked at; classes left
   out are reported (`test` says why) and covered by the omnibus test.
3. **Omnibus** (`omnibus` = `{test: "van-elteren", strata, z, p_value, p_adjusted, superiority,
   detectable_shift, passed}`): van Elteren's stratified Wilcoxon rank-sum test over every
   class with samples on both sides (weights `1/(n+m+1)`, mid-ranks, tie-corrected variance).
   It detects a consistent shift spread over many small classes that no class test can.
   `superiority` is the pooled estimate of P(candidate slower than reference);
   `detectable_shift` the `|P − ½|` it detects with 80 % power at `alpha / family`.
4. **Holm–Bonferroni** step-down over the family (classes in it, plus the omnibus test):
   `p_adjusted` per test; a test fails when `p_adjusted ≤ alpha`. `timing_passed` is true when
   no test of the family fails, null when the family is empty.

`critical_d` is the smallest KS distance that fails the class at the strictest Holm step
(`alpha / family`): what the class can detect with its sample sizes. At 10 runs per probe (10
vs 10 per single-probe class) and a family near 100, `critical_d` is 0.9: a class test only
catches gross differences, and finer ones are the omnibus test's job.

## 4. Tool parity — `rsh-lab/tools@1`

`{schema, passed, total, tools: [{name, image, passed, reference?, candidate?, diff, error?}]}`;
each side is `{label, exit_code?, timed_out, duration_ms, normalised: [lines]}`; `diff` is a
unified diff of the normalised lines (at most 400 lines).

### tools.yaml

```yaml
tools:
  - name: curl-i
    image: curlimages/curl:8.11.1   # must be pinned: tag ≠ latest, or @sha256:
    entrypoint: curl                # optional
    args: ["-sS", "-i", "{{url}}"]  # {{host}} {{port}} {{scheme}} {{hostport}} {{url}} {{vhost}}
    timeout_s: 60
    parser: none                    # none | nmap-xml
    compare_stderr: false
    compare_exit: true
    normalise:
      - { replace: '<regex>', with: '<text>' }
      - { drop_lines: '<regex>' }
```

Before the rules, the target's `host:port`, host, vhost, port (whole number) and persona facts
(≥ 4 characters) are replaced by `{{hostport}}`, `{{host}}`, `{{vhost}}`, `{{port}}` and
`{{fact:<key>}}`.

## 4.1 Fingerprints and consistency — `rsh-lab/fingerprints@1`, `rsh-lab/consistency@1`

`rsh-lab fingerprints --reference <captures>… --candidate <captures>… --json f.json
--consistency c.json --report r.md` measures, through `rsh-fingerprint`, per probe and over
every run: `ja3s` (the server's TLS records from `wire.rx`: ServerHello version, cipher and
extension order as on the wire), `x509_shape[<n>]` (every certificate presented, leaf 0),
`tls_session` (`<version> <cipher> alpn=<alpn|->`), `hassh_server` (responses that start with
`SSH-`), `http_server_headers@<step>` (header order and casing of every HTTP response) and
`http2_server` (responses that start with HTTP/2 frames: settings, first window update, frame
types of the first response). A capture directory may also hold `packets.pcap`, a classic
pcap (not pcapng) of its connections taken where the server is: each SYN-ACK whose SYN is in
it gives `tcp_syn_ack` under the probe `(tcp)`. Link types Ethernet (with VLAN tags), Linux
cooked v1 and v2, raw IP and loopback; at most 64 MiB and 256 handshakes.
`{schema, tool, kinds, checked, passed, items: [{probe, kind, reference: [values], candidate:
[values], passed, detail?}], parse_errors}`: an item passes when every candidate value is a
reference value; a kind seen on one side only fails.

Consistency relates what the services of one host say about it, per service: `Server` header
values (`<svc>.http.server`), hosts of absolute `Location` headers
(`<svc>.http.location-host`), the leaf certificate's subject CN and DNS SANs
(`<svc>.tls.cert-names`), the SSH identification line (`<svc>.ssh.identification`).
`{schema, tool, sources: {<source>: distinct values}, checked, passed, relations: [{kind:
shared|single, sources, passed, detail}]}`: every pair of sources sharing a value on the
reference must share one on the candidate; a source with one value on the reference must have
one on the candidate. Values are compared as captured, so a candidate with its own persona
keeps a relation (its certificate names its own host) without matching the reference's values.

## 5. Score — `rsh-lab/score@1`

`{schema, tool, verdict: pass|fail|incomplete, score, components: [{name, state, value?, threshold?, detail}], gate}`;
components `bytes`, `tools`, `timing`, `fingerprints`, `detectors`, `consistency`; `state` ∈
`passed`, `failed`, `not-measured`, `waived`. The gate passes only when nothing failed and
nothing required is unmeasured; `score` (0–100) is a weighted mean for trends only.
A diff taken without `--timing` has `timing_skipped: true`, no timing classes, and scores
`timing` as `not-measured`.
`rsh-lab score --fingerprints f.json --consistency c.json` measures those two components
(passed when every item passes); without them they stay `not-measured`.

### Gate file (`rsh-lab score --gate gate.yaml`)

```yaml
byte_parity_min: 1.0
tool_parity_min: 1.0
waive: [fingerprints, detectors, consistency]   # measured elsewhere
weights: { bytes: 0.6, tools: 0.3, timing: 0.1 }
```

## 6. Profile compiler

`rsh-lab compile` writes an rsh-profile bundle (`profile.yaml`, `routes/compiled.yaml` or,
past 3 MiB, its parts `routes/compiled-001.yaml`…, read in that order,
`flows/session.yaml` when needed, `blobs/<sha256>`, `coverage.yaml`, `manifest.yaml`) plus a
hidden sidecar `.lab/` that the runtime does not load:

| File | Schema | Content |
|---|---|---|
| `.lab/provenance.json` | `rsh-lab/provenance@2` | origin of every byte of every route and blob |
| `.lab/compile.json` | `rsh-lab/compile@1` | per-probe tier, proposals, flows, required facts, errors |
| `.lab/coverage.json` | `rsh-lab/coverage@1` | coverage report (also summarised in `coverage.yaml`) |
| `.lab/sources.json` | `rsh-lab/sources@1` | analyses, capture directories and configuration used (paths under the working directory of the compile are recorded relative to it, so a bundle compiled at the checkout root names no machine path) |
| `.lab/persona-illustrative.yaml` | — | the reference's own fact values, for lab replays only |

An output directory is replaced only if it is empty or holds an earlier compiler output
(`.lab/compile.json` present).

### Compiler configuration (`compile --config compiler.yaml`)

All keys are optional; unknown keys are rejected.

```yaml
profile:                 # identity written to profile.yaml; empty fields come from the
  id: nginx-1.30.9       # reference target's `product:` map; id defaults to the reference id
  vendor: F5
  name: nginx
  version: 1.30.9
  build: docker
  platform: linux
  captured: 2026-12-15   # default: date of the first reference run
tls_persona: nginx/1.30.9 # `tls_persona` of the `https` surface, when a compiled probe used TLS
allow_literals: []       # strings the leftover-literal check accepts
generalise:
  parametric: true       # propose `/a/{x}/c` routes for probes differing in one path segment
  class_rules: true      # propose class rules for `class:<x>` families
  holdout: 0.34          # share of a family held out for validation, 0 < h < 1
  min_members: 3         # smallest family for a proposal (≥ 2)
partial: false           # drop probes that cannot be compiled instead of failing
echo_written_values: false # compile a written form value shown as an echo by a drawing probe
inline_body_max: 256     # constant bodies above this many bytes become blobs
forms:
  enabled: true          # a route answers only the request forms it was compiled from
  body_classes: [0, 1024, 65536, 1048576, 16777216, 1073741824]  # upper ends of the body sizes told apart
miss:
  answer: http-core/get-404-fixed   # `<set>/<probe>` whose answer a miss gets; unset: none
  # over TLS, the answer to the same request bytes as captured there (`miss.tls_fallback`)
leftover_min_len: 4      # shortest persona value searched by the leftover check
idle_close_ms: 1000      # a server FIN later than this after the last response byte is an idle timeout
gate:                    # `fidelity_gate` in profile.yaml (docs/03 §10 defaults)
  tool_parity: 1.0
  byte_parity: 1.0
  detector_hits: 0
  consistency_contradictions: 0
  fingerprints_equal: true
  timing_test: true
  held_out_parity: 1.0   # share of held-out probes answered like the reference; 0: not required
```

### What is compiled from what

- **Probes compiled**: TCP probes that send at least one complete request and have a `recv`
  step, of sets that are not held out. A response that arrives after the request head and before the client has sent the
  rest of the body (in every run) compiles to a `before_body` route (rsh-profile FORMAT.md
  §7.7): its request features are those of an empty body, and the body's fate comes from the
  server's close: a FIN before the client sends the rest, in at least one run, is `ignore`
  (a server that waits for the body cannot close before it is sent; a later FIN in other runs
  is a delayed close); a FIN after it in every run (or a kept-alive connection) is `drain`. A response before the head is complete, or early in some
  runs only, is an error. Skipped (reported, not measured, not replayed by `build`): `tls` and `udp` probes,
  raw TCP to a TLS service (the corpus uses `transport: tls` on it, or its target definition
  sets `sni`), and probes without a `recv` step (no response observed). Requests are parsed
  with only the bytes of their send burst (consecutive `send` steps), so `pipelined-data` is
  flagged only when the engine would see it.
- **Routes**: one per distinct (raw method, raw target, response, connection fate, latency
  class) of a probe exchange, keyed exactly. The latency class is part of the route: the same
  answer given at different speeds to requests a feature can tell apart is two routes, each
  timed like its own requests. When no request feature (nor the connection's history) tells
  two of them apart (in either direction), their latency classes are merged: one route, whose
  latency class `pool.<a>.<b>…` holds the samples of every merged class; the compile report
  lists each merge with the two requests no feature tells apart. A target that holds a corpus placeholder (`{{rand.alnum:12}}`)
  compiles to a parametric route whose parameter is constrained to the placeholder's alphabet
  and length. A target whose only placeholders are `{{target.host}}` (absolute-form
  `http://{{target.host}}/x`, authority-form `{{target.host}}:443`) compiles to an
  `exact_rendered` route, its target rendered from the `canonical_host` fact; every run must
  rebuild the same target and the host must be UTF-8.
- **Routes sharing a key** form a decision list (route `priority`). The compiler repeatedly
  puts first a route whose every member has a conjunction of request features, held in every
  run of the member and in no run of the remaining routes (version, anomaly present or
  absent, header present or absent, header value, header value pattern, body, header count;
  greedy, simplest first). Routes are looked for in three passes: by what their requests have
  (no absence, no header count), then also by what they lack, then also by the header count.
  The last route is the key's default and gets no condition. The plainest request of a key so
  stays the default: a header count or a list of absences is true of the captured requests
  only, and would send any other request to the answer of a conditional or partial one. A header value that holds a
  placeholder expansion becomes a pattern of its literal bytes (`Host: {{target.host}}:abc`
  → `(?-u)^.*\x3Aabc$`). Whether a header-value condition holds for a request of another
  route is decided on that request's value, as the runtime decides it (a pattern holds for
  values other than the one it was made from). Features whose value holds a reference-specific value are not used
  (a condition cannot compare with a fact). Routes no feature separates are told apart by the
  route that answered the previous request on the connection (a `session` flow state);
  failing that, one is dropped and reported with the route it cannot be told from (the
  smallest that has a twin no feature tells apart in either direction, else the smallest), and
  the rest are separated again.
- **Empty request tokens**: an exchange whose method or request-target is empty (a malformed
  request line) cannot have an `exact` key; it is keyed by a validated `class` rule whose `when`
  requires that exact method and target (`validation: captured exactly…`). Its tier in the
  reports stays `exact`.
- **Responses**: status line, header lines in captured order and casing, body, and framing
  (`content-length`, `chunked` with captured chunk sizes, `close`, none). A complete head whose
  framing announces a body of which no byte arrives (the answer to `HEAD`) compiles with
  `send_body: false`; a partly received body is an error. Responses are matched to the
  requests of their connection in order (interim 1xx responses answer none), so an answer to
  a `HEAD` inside a pipeline ends at its head and the next response starts after it
  (`segment::head_answers`). Up to 256 messages per response are segmented; bytes beyond form
  one trailing unit. Constant segments become
  literals; constant bodies above `inline_body_max` become blobs, deduplicated by SHA-256. A
  literal `Content-Length` equal to a body that holds generated fields becomes
  `${body.length}`.
- **Generators** (one per classified field; a class with no generator is a compile error naming
  the field and the probe):

| Analysis class | Compiled to (route variable unless stated) |
|---|---|
| `time` | `clock` with the captured format (verified by re-rendering every example), zone and fraction digits; offset rounded to the format's resolution |
| `epoch` | `clock` with a Unix format in the observed unit (s, ms, µs) |
| `elapsed` | `uptime` since fact `instance.boot_unix`, in the observed unit (1, 100, 1000 or 10⁶ per second) |
| `counter` | `counter` (decoy scope) starting at the exemplar value, observed step, base 10 or 16, width and case (zero-padded decimal tokens of any width, such as a 20-digit multipart boundary, are read as numbers) |
| `random` | `random` characters with the observed alphabet and length; GUIDs and padded base64 as such; fixed characters kept as literals. A variable length: `random.integer` when the values are integers (below), else `chars_range` (`bytes` for binary) over the observed lengths, uniform, at most 4096; with fixed characters or base64 padding it is an error |
| `persona` | `fact: <path>` with the observed transform as a filter (`lower`, `upper`, hex, base64, URL encoding); first-label transforms read a derived `<fact>_first_label` fact; list facts read the matching index; the fact is listed under `required_facts` |
| `client` | an expression on the request (`req.peer_ip`, `req.local_port`, the located header, target, path, query part or form field of an urlencoded body) with its transform; a `target.host` that cannot be located in the request reads the `canonical_host` fact. A value that is only part of a request part (inside an XML element, say) has no form and fails the probe |
| `length` (body, decimal, in the head) | `${body.length}` |
| `length` (chunk, hex) | the chunk size line of the compiled chunked framing |
| `state` (echo) | the issuing route sets `flow.session.vars.<v>` on its event; the echoing route reads it |
| `explained` as `per-instance` / `instance` / `persona` | `fact: instance.<field>` |
| `enumerated` | `random.integer` over the range when the values are every integer of a range, else `random.one_of` the observed values (uniform weights; 1–4096 values of at most 4096 bytes, more is an error) |
| `state` (condition), other `explained`, `unclassified` | error: no generator |

- **Connection fate** (`keep-alive`, `close`, `reset`, `hang`) per route from the captured
  outcome. A server FIN that comes more than `idle_close_ms` after the last response byte in
  every run, with every request fully sent, is an idle timeout: the route keeps the
  connection, and `profile.yaml` gets `connection_policy: {timeouts: {keepalive_idle:
  {after_ms: <shortest observed gap>}}}`; **latency** per route class (`class:<x>`, else the probe) as a quantile
  distribution of the captured response times.
- **Interim responses**: a 1xx message other than `101` belongs to the exchange of the next
  final message. A constant `100 Continue` answering `Expect: 100-continue` compiles to the
  engine's interim policy, `connection_policy.interim: {expect_continue: [<bytes>],
  only_with_body, min_version}`: one policy for the whole profile, so every such request of
  every probe must have received the same bytes (a request with the expectation and no interim
  response, unless answered on the head, fails its probe). `only_with_body` is true when every
  observed request declared a body, `min_version` is the lowest version observed: outside
  what was observed the engine sends none. Other 1xx codes (102, 103), a 100 to a request
  without the expectation, or interim bytes that vary have no runtime form (probe error).
  These, `timeouts.keepalive_idle` and the probe-level forms below are the only
  `connection_policy` values written; everything else is the engine default.
- **Request position**: routes sharing a key that no request feature separates are told apart
  by the request's position in its connection when their members' positions are disjoint
  (`when: {request_count: {scope: session, min, max}}`, contiguous positions as one range;
  reported as a `request-count` flow: Apache's `Keep-Alive: timeout=5, max=<101 − n>`);
  connection history (`flow_state`, reported as `history`) comes after.
- **Persona separation**: every persona value is a `facts.*` reference. Compile fails when a
  reference-specific literal survives in a compiled file: target host, service host, vhost,
  SNI, any fact value in identity, lower, upper, hex, base64 or URL-encoded form (≥
  `leftover_min_len` bytes), or certificate DER. The finding names the file, the offset and
  what the value is, never the value.

### `Expect: 100-continue`

One policy for the engine (`connection_policy.interim`: the bytes, whether only for requests that
declare a body, the lowest version) when every request with the expectation that was not answered
on its head received the same interim response. Otherwise no policy, and `interim/compiled.yaml`
holds one `before: body` entry per route whose requests received it, on the condition that the
request has `Expect: 100-continue` and one of the versions observed. A route whose requests were
answered both ways is a compile error; a class or parametric proposal that would mix them is
rejected.

### Generalisation

A proposal (class rule for a `class:<x>` family, parametric route for single-request probes
that differ in one path segment) is built from a training subset. A `class:<x>` family whose
members use several request methods or versions is proposed once per (method, version), as
`<x>@<METHOD>` (`@<version>` appended unless HTTP/1.1, `@no-version` without one): a rule
carries its members' shared method and version, so a HEAD among GETs is its own rule.
`profile.head_as_get` is set only when every captured answer to `HEAD` ends at its head and
each `HEAD` probe that has a `GET` twin (same source, target, version and header lines) got
the same status line and header names in the same order, with at least one such pair; the
compile report says which (`head-as-get: set|not set: …`). Each
proposal is built from a training subset (members ordered by the
SHA-256 of their label; the last `round(n × holdout)` are held out). It is accepted only if

1. every member's response, in generalised form, is the same (else the counter-example names the
   first differing byte of two members), and
2. the bundle with the proposal, served by the real `Runtime`, predicts each held-out member:
   its rendered response passes the differ against the member's reference runs, reproduces
   every member, and still predicts the held-out members of every proposal accepted before it
   (a new rule must not take an earlier rule's requests).

A `class:` family that is rejected and spans several request paths is proposed again per path
(`<x> path <path>`, route `class.<set>.<x>.p<sha256(path)[..8]>`), for each path with at least
`min_members` members: a query family that mixes an existing page with missing ones gives a
rule for the existing page's queries.

**Precedence.** The runtime answers with the first validated class rule whose conditions hold.
A class rule is placed before every class rule that is less specific: one that names no path
(or target) when it names one, else one with fewer conditions other than anomaly exclusions.
A rule for one path thus precedes a rule for any path, whatever order they were accepted in.

**Exceptions** (`exceptions` in the proposal report, at most 64, and the compile report's last
column). After all proposals, every probe outside the accepted families whose route is exact is
asked of a runtime holding only the generalised routes (parametric routes, then class rules in
precedence order). A probe a class rule would answer, and whose reference answer has another
generalised form, is an exception of that rule: it keeps its exact route, and requests of its
shape that the corpus does not contain get the rule's answer, which is wrong for them. Exceptions
do not reject a rule (an existing page among missing ones is an exception of the not-found
rule by construction); they say where the rule stops being evidence.

A class rule generalises only over the request-line dimensions its members vary in, the ones
its held-out members test. Every dimension all members share becomes a condition: `method`,
`path` (the path part of the target, as the runtime splits it), the query (`query_present:
false` when no member has one; `query_present: true` and `query` equal to the shared query
when all have the same one) and `version`; the rule excludes every anomaly label (`not:
anomaly:`) seen on any request of the compile that none of its members has (at most 64), and
the parse anomalies `unparseable`, `bad-version` and `missing-host` when every member is well
formed: a rule trained on well-formed headers does not answer a malformed one. Six directory
listings of `/downloads/?<sort option>` thus give a rule for `/downloads/` with any query, not
for every GET, and fifty missing `/<random>.<ext>` pages give a rule for any path without a
query. Header lines are not conditions: a class rule's evidence about headers is whatever its
members' headers were (a family that varies headers tests that). Rejected proposals keep their
exact routes and are reported with the counter-example.

A `%` not followed by two hexadecimal digits in the path counts like an anomaly, when some
request of the compile has one: a family whose members all have it gives a rule for such paths
(`path: {regex: …}`, placed before the rules for any path), and a family none of whose members
has it gives a rule that leaves them alone. Larger families are proposed first, and a proposal
with the same conditions (and overlapping request forms) as an accepted rule that answers
differently is rejected: two rules cannot both be right about a request.

### Derived routes (forms nobody captured)

A resource (a request target) answered in several forms shows what a change of form does:
another method, another HTTP version, another `Connection`, `Expect` or `Host`. The change is
learned as a delta over compiled answers, per class of resource (`file`, `directory`, `page`,
`redirect`, `error`, with the status code): the header names and order of the answer, and for
each header, the status line, the body, framing, connection outcome, line ending and the moment
of the answer, whether it is kept from the source or is the same in every pair. A source that
carries a header none of the pairs' sources had is not changed (a directory listing says
nothing about an index page). A delta is
accepted only when at least `derive.min_pairs` different resources show it (copies of one
resource count once), every captured pair of the class obeys it, and it gives back each of
them. When two captured forms of a resource predict different answers, none is used. A change
from one form that is refused because its pairs disagree does not refuse the form asked for:
it is still predicted from another captured form where one can, so a derived route can differ
from what a capture of the same resource shows. The accepted changes then answer the resources
captured in one form only, and the class rules of missing paths.

Every compiled answer names its variables from `v1` again. A part taken from a pair's answer
reads the source's variable only where both answers hold the same generator at the same kept
place (one value of the server, a `Date` say, written twice); otherwise its variable gets a
name of its own, so that a value is never generated by another field's generator.

A request whose `Host` announces a port and gives none (`name:`) is never a resource's plain
one: its form reads as a name's, and a server may refuse it for itself.

A directory asked without its final slash is redirected as the captured directories are (at
least `min_pairs` of them, contradicted by none; where the body writes the path too, that place
is filled with the path asked for). A path is a directory of the site when it was captured as
one or a file was captured below it, and no captured `GET` or `HEAD` denies it: a 404 or 410
for the spelling with the slash, or a 403, 404 or 410 without it while the spelling with it
was never answered with success (an alias or a script mapping serves files below a path that
does not exist). A redirect derived this way may lead to a directory no probe asked with its
slash, which the replica then answers as a missing path: the compile report names each in
`derivation.notes`. A corpus should ask such a directory with its slash.

**Conditional requests.** A captured request with one of `If-Match`, `If-None-Match`,
`If-Modified-Since`, `If-Unmodified-Since` beside the plain answer of its resource shows a
change, by what the header holds: the validator that answer writes (`ETag`, `Last-Modified`),
`*`, or another value (entity tags only). It is learned over at least `min_pairs` different
resources sent with 200 and the validator, and given to every such resource, in the captured
form and the forms of the same method, version, expectation and body that no capture
contradicts and whose plain answer has no header that the captured plain answers lacked (a
change learned with `Connection: close` is not guessed onto an answer with `Keep-Alive`).
A request that closes the connection says nothing about what the change does to one that would
persist: where the same conditional was also captured on a persistent connection, those changes
are carried first, and no change is carried there that leaves the connection otherwise (nginx
closes after its `412` although the header says `keep-alive`). Where it was never captured on
one, the connection of the plain answer is kept, which is an assumption. Parts are not checked
this way. Separately, every captured `304` route whose members sent exactly what their
answer states asks for that value, not for the header's mere presence (`header_facts`,
rsh-profile FORMAT.md §4.2).

**Parts.** A captured `206` or `416` route answers only the `Range` values its members sent. A
captured single range of a resource sent whole (200, a `Content-Length`) is read, from the
captured bytes, as the plain answer with the named bytes served and `Content-Range` and
`Content-Length` written by the engine, or, past the end, as another page (whose
`Content-Range`, if it has one, names the resource's length). The change is learned per kind of
value (`byte_range`, rsh-profile FORMAT.md §4.2) and per class of resource, over at least
`min_pairs` different resources, and given to every resource of the class whose body holds
nothing generated: the length of a generated body is the persona's (`GET` only; a request that
is also conditional is left to the other routes).

**A method that ignores the path.** When every captured path answers a method other than `GET`
and `HEAD` alike, and one form was asked of a path the site has and of one it does not, that
answer is given to any path (a validated class rule behind every other route). A surface that
was not asked enough to show it takes the other surface's rule when every answer it did give is
that rule's answer.

**Surfaces.** A class rule captured on one surface only, whose counterpart on the other
surface answers the same requests with another page of the same status (a footer naming the
port), is held to its surface, and missing paths of the other surface are derived from that
surface's own rules. When no capture on one surface asked a missing path with a query (in a
method) and, on the other, a rule that takes any query answers exactly as the rule without one
does, and no rule for the same requests answers otherwise, the query changes nothing: the
first surface's rules without a query also answer with one. The rules compared are captured or
derived (the other surface's `HEAD` and `POST` rules for any query are usually derived).
This is done for missing paths only: over TLS, a `POST` with a query to an existing page is
answered as a missing page, where the reference answers as without the query or refuses the
method.

**The miss answer.** `miss.answer` names the probe whose answer a miss gets. When the same
request, byte for byte, was also captured over TLS, its answer there becomes
`miss.tls_fallback` (rsh-profile FORMAT.md §7.4). When TLS was captured but not that request,
the compile report's `flows` say (kind `miss`) that a miss over TLS gets the clear page.

A derived route has `tier: derived` in the compile report and `derived: {rule, pairs}` in its
provenance, naming the captured pairs that show the change. Its spans may come from several
runs: `["j", run, rx]` makes the following spans bytes of `runs[run]` from `rx`.

```yaml
derive:
  enabled: true        # needs forms.enabled
  min_pairs: 2         # different resources that must show a change
  directories: true    # redirect a directory asked without its slash
  conditional: true    # conditional requests and parts (Range)
  canonical: true      # learn the spellings the reference treats as one
```

`compile.json` carries `derivation`: `routes`, `derived` (by axis), `refused` (by reason),
`notes`, and `held_out`: leave-one-out over the compiled sets, holding out each captured
(resource, form) answer in turn and deriving it from the rest, counted as `correct`, `wrong`
or `refused` per axis (changes of form, and each captured directory redirect from the other
directories). Holding out a path leaves out all its queries. It measures the rules against the
corpus they were learned from, not against requests of another shape, and does not hold out
conditional requests, parts, class rules of missing paths, methods on any path or spellings.

### Spellings (`canonical` of the profile)

A step (`percent_decode`, `merge_slashes`, `dot_segments`, `backslash_to_slash`, `lowercase`,
`trailing_slash`, address `Host`) is adopted only when a captured spelling it
changes was answered exactly as its captured canonical request was, with an answer that is not
an error, and no captured pair says otherwise. A step that one capture contradicts is left
out. The absolute-form step is never learned: an absolute-form request carries the anomaly
`absolute-form-target`, only requests with no anomaly but a missing `Host` are evidence, and
the captured pairs are dropped without a note. The address-`Host` step compares the shape of the answers (status, header names, body and
connection), since a server writes the `Host` it was asked with into some of them. See
rsh-profile FORMAT.md §7.2.1.

### Answers that name the `Host`

A `Location` of exactly `scheme://<Host><path>/` (with the query) may name the `Host` sent.
Only the shapes of host a capture showed written back are echoed (lower-casing, a port,
brackets); a value of another shape gets the persona's server name (`reflect.only` and
`otherwise`, rsh-profile FORMAT.md §5), and hosts written back in different ways refuse the
echo.
Redirects with the same status and header names are one code path (a server's own directory
redirect and an application's redirect to its configured address answer with different
headers). The place, and the same text in the body, are compiled as `req.host` when at least
two different `Host` values are named back in one code path and none of its redirects names
anything else.

A body may also write the host without its port (an error page's footer). A place is the up to
10 bytes before and 6 after it on the same line. It is compiled as `req.host_name` when at
least two different hosts of at least 4 bytes were each written there in answer to their own
requests, and no answer to a `Host` that is a name or an address writes another one there. A
request whose `Host` is absent, empty or neither keeps the bytes captured for that form. A port
written next to the host stays the captured one.

### Values of one server instance

A capture given to `compile` that no analysis was made from (extra `--captures` of the same
corpus set, taken from another instance of the reference) is evidence only, compiled into
nothing. Two shapes are read from it: a comma-separated header value in another order, and a
lower-case hexadecimal token of at least 12 characters written twice or more in one answer (a
multipart boundary), of the same length and another value. Each becomes a variable with the
decoy's lifetime (`one_of` the observed orders, or `hex` of the observed length) with the
exemplar as `reference`, which lab replays render; every probe showing the place must agree.
Without a second instance the value stays a literal.

### Values a probe writes as it is

A probe that writes a form field as it is (`log=admin`) cannot show that the answer echoes it,
and by default it is not compiled. With `echo_written_values: true` in the configuration, when
another probe of the same method and path draws that field (a random string or a persona
fact) and its answer holds the value at the same places, the written word is compiled as
`req.form.<name>` (escaped with `html` in a body). A word is taken for an echo only when the
answer holds it on its own and no answer of the path without it does. A value written inside an
XML element of a request body is located by the element (`req.xml.<name>`).

### Provenance — `rsh-lab/provenance@2`

Written on one line.

```json
{"schema": "rsh-lab/provenance@2", "bundle_digest": "<sha256 of manifest.yaml>",
 "runs": [{"source": 0, "capture": "<capture id>", "run": "<capture id>/<seq>"}],
 "names": ["status line", "line ending", "header 0", "time HttpDate", "v1"],
 "routes": [{"route": "http-core.get-root.0", "tier": "exact|parametric|class",
             "members": ["http-core/get-root#0"], "exemplar": 0, "rx": 0,
             "wire": [["l", 17, 0], ["c", 2, 1], ["l", 6, 2], [29, "f3", 3, 4]],
             "generators": {"v1": "f7 random"}}],
 "blobs": [{"sha256": "…", "len": 612, "spans": [[0, 612, 0, 240]]}]}
```

A run is named once, in `runs`; `exemplar` and the third number of a blob span are positions
in it. `names` holds what spans share.

`wire` covers the exemplar response in order and without a gap (a derived route's spans may
name other runs, see above). `["l", len, at]` are `len`
bytes copied from the capture into the bundle (`names[at]`: where), `["c", len, what]` bytes
the runtime computes (`names[what]`), `[len, field, class, expr]` a generated field
(`names[class]`, `names[expr]`). A span's offset in the response is the sum of the lengths
before it; its bytes are the same number of bytes of the exemplar's received stream from `rx`
on. Neighbouring literal (or computed) spans of one name are one span.

A blob span `[off, len, run, rx]` says that the `len` bytes of the blob from `off` are the
bytes of `runs[run]`'s received stream from `rx`.

Compile fails when a route or blob has no provenance, a span leaves a gap or overlaps, the
concatenated literal spans of the capture differ from the route's literal template content, a
route has more field spans than template expressions, or a blob byte is not covered by equal
capture bytes. A sidecar of another schema is refused: compile the bundle again. `rsh-lab
explain --bundle <dir> --route <id> --offset <n>` prints the span holding byte `n` with its
capture, run and range.

### Compile report — `rsh-lab/compile@1`

`{schema, profile, digest, routes, probes: [{set, probe, tier: exact|parametric|class|failed|skipped, routes, errors}], proposals: [{kind, family, route, members, trained, held_out, accepted, reason, exceptions?, exclusions?}], flows: [{kind: history|request-count|issued-value|connection-policy|miss, detail}], unproven, required_facts: [{path, note}], warnings, errors: [{set, probe, field?, message}], runtime_needs: [{form, probes}]}`.
Skip reasons start with `not compiled: `.
`exclusions` (class proposals) lists the conditions added to an accepted rule so that its
exceptions (requests the rule covers but the reference answered otherwise) fall outside it,
only when the exceptions are fewer than the requests the rule answers in its own form (else
the rule's answer is the product's answer to unseen requests and the exceptions are only
reported): `{condition, covers}`, a
`not path contains <n-gram>` shared by at least two exceptions and absent from every kept
member, else `not path one_of [...]`, at most 8; the rule with its exclusions is checked
again through the runtime against every member, and a failing check drops the exclusions
(the rule is then refused as before).
`runtime_needs` groups the probe errors whose cause is a generator or form the runtime lacks
(message prefix `needs <form>:`): random characters with a length range, random choice
among fixed values (`one_of`), random bytes. When a compile fails, `--report` still gets a
report with the errors and these needs.

Generators the runtime has are preferred to errors: a variable-length decimal or hex random
value becomes `random: {integer: {min, max, number}}` when the digits fit (no leading zeros
observed, `min = base^(lmin−1)`, `max = min(base^lmax − 1, 2^bits − 1)` from the observed
lengths, and the share of longest-length values consistent with a uniform integer: binomial
test at 10⁻³); an enumerated field whose values are contiguous integers becomes the same
integer generator over the observed range.

Header-order variance and optional body rows are modelled in the analysis
(`MessageModel.header_orders`, the distinct header-name orders observed, first run first;
`MessageModel.body_variants`, the distinct row-presence shapes), up to 16 shapes each, and
the differ accepts any observed shape; beyond 16, or for the compiler's single-response
routes, they stay issues.
`unproven` lists sequences that look stateful (a response differs by connection history or by
an earlier request) but cannot be compiled to a proven flow.

### Build report — `rsh-lab/build@1`

`rsh-lab build` loads the bundle with `Bundle::load_dir`, serves it with the real `Runtime`
behind the real rsh-http engine on `127.0.0.1:0`, replays each corpus with the capture rig,
then runs the differ and the gate per set.
`{schema, bundle, bundle_digest, replica, floor_us, floors_us, floor_corrections_us, residuals_us, residuals_by_class_us: {<class>: [answers, median µs]}, sets: [{set, captures, rep_captures, probes, byte_parity, timing, verdict, components}], probes: [{set, probe, tier, compiled, first_difference?}], skipped, not_measured, answers, misses, verdict}`,
plus `held_out` and `held_out_probes` (the same shape as `sets` and `probes`, for the held-out captures), `timing` (whether response times were compared), `checks` (`[check, state, detail]`, what
was written into the bundle), `release_gate` (`passed`, `failed`, `not measured`; empty with
`--no-record`), `release_reasons` and `signature_removed`. `bundle_digest` is the digest after
recording. Without `--timing` the floor and residual fields are empty or zero, no warm-up or
calibration runs, and each repetition only replays.
`tier` is `exact`, `parametric`, `class` or `failed`; `first_difference` is the differ's first
finding. Each repetition is a capture of its own (`rep_captures`), preceded by a floor
calibration through the capture rig itself: 32 runs of a one-request probe against the replica
in calibration mode (a fixed reply padded to 2 ms, runtime bypassed); the floor is their median
first-byte time minus 2 ms, i.e. the overhead the rig sees on top of a padded fixed answer.
`floors_us` lists them; `floor_us` is their median. (The calibration uses a plain TCP service
of the corpus.) The calibration captures are deleted once
read. Real answers carry an overhead of their own (a longer request to parse, a rendered
response to write), and 32 fixed exchanges are a noisy estimate under a fluctuating host load,
so the floor actually used is measured on the real answers: the replica notes the target delay
of the first answer on every connection and, after each repetition, pairs it with the
first-byte time the rig measured on that connection. `first byte − target + floor in use` is
the floor that answer had; each repetition uses the median of these samples over the warm-up
and the earlier repetitions. The warm-up repetition (captured and discarded) runs on the rig
floor. `floor_corrections_us` is, per repetition, the floor in use minus the rig floor;
`residuals_us` the median `first byte − target` (0: the replica met its targets), and
`residuals_by_class_us` the same per timing class over all repetitions: a class far from 0 is
one whose answers cost the replica more or less than the floor. The floor
uses only the replica's own targets and measurements, never the reference's.
By default the floor is per timing class (`floor_mode: per-class`, `class_floors_us: {<class>:
[samples, correction µs]}`): a class with at least `--class-floor-min-samples` (8) in-situ
samples uses its own median correction, the others the global one; `--global-floor` keeps one
floor for every class. With `--tls-persona`, the services reached over TLS are replayed on the
replica's TLS port. `skipped` lists the probes left out, and the gate's details say why: over
UDP, on a TLS service without `--tls-persona`, without a receive step, not compiled. `tools` and
`detectors` are `not_measured`; `consistency` is compared only with two services in the
captures. `fingerprints` is measured when TLS probes were replayed (a difference fails it) and
is `not_measured` otherwise. A check that was not measured is waived for this gate.
A check over part of a set is `incomplete`, not `passed`; `answers` and `misses` count the
compiled sets, the held-out replay is not counted in them.

### Sources, learn and drift

- `rsh-lab/sources@1`: `{schema, config, sources: [{set, version, analysis, captures}]}`.
- `rsh-lab learn` replaces the sources of a corpus set already in the bundle (else adds them),
  recompiles, and writes `rsh-lab/learn@1`:
  `{schema, replaced, added_sources, added, removed, changed, generalised: [{route, tier, detail}], unchanged, replayed, old_digest, new_digest}`.
  With `--corpus` the build gate is re-run over the whole corpus.
- `rsh-lab drift` diffs fresh reference captures against the analysis the bundle was compiled
  from and writes `rsh-lab/drift@1`:
  `{schema, tool, generated_at, profile: {id, vendor, product, version, build, content_sha256},
  reference: [{id, variant, version, image, captured}], baseline: [...], timing_compared, drifted,
  compared, unchanged, by_class, probes: [{set, probe, class?}], items: [{set, probe, class, check, segment?, field?, detail, runs}], notes}`.
  `reference` is what the fresh captures were taken from, `baseline` what the profile was
  compiled from; `timing_compared: false` says nothing about response times.
  Classes: `behavioural-change` (structure, status line, header names or order, framing,
  outcome, a failing timing class), `new-variability` (a field no longer valid, a constant now
  differing between runs or in some runs only, or a segment the fresh analysis finds varying),
  `content-change` (a constant replaced by another constant in every run).

### Misses (input of `rsh-lab import-misses`)

`{"items": [Miss]}`, `[Miss]` or one `Miss` per line, where
`Miss = {id?, profile?, count?, request: {protocol, request_sha256?}}` and other keys are
ignored. The bytes are read from `<objects>/<request_sha256>` and checked against the name.
The document is read record by record, so the limits apply before anything large is
built. The output is a corpus set (`corpus/misses/probes.yaml`, probes tagged `class:miss` and
`untrusted`), a capture directory, and `import-report.json`:
`{records, probes, duplicates, skipped: {reason: records}, profiles}`.

### TLS observation — `rsh-lab/tls-observation@1`

Written by `rsh-lab tls`; the fields are those of `tlsref::TlsObservation` (serde). Lists are
in the server's order where `preference` is `server`, and certificates are base64 DER. An
answer that was not TLS (`Reply::Other`) keeps how it starts and, when the server closed and it
was at most 16 KiB, all of it in hex (`data`): the persona's plain-HTTP reactions are built from
it, with `Date` replaced by `{http_date}`.
`provenance.json` maps each persona key to where its value comes from; `check.json` is
`[{field, reference, candidate}]`.

### Coverage — `rsh-lab/coverage@1`

`{probes, requests, methods, distinct_paths, status_classes, request_anomalies, response_framing, connection_outcomes, stateful_flows, families: [{family, probes, compiled}], tiers, exact_share, generalised_share, missing}`.
Families (docs/03 §5): `invalid-method`, `invalid-version`, `oversized-header` (a line over
4 KiB or a head over 8 KiB), `duplicate-header`, `bad-framing`, `pipelining`, `missing-host`,
`absolute-uri`, `slow-or-partial`, `unknown-path`, `unknown-method`, `unknown-header-family`.
`missing` lists families with no probe: work for the corpus owner.

### Illustrative persona

`.lab/persona-illustrative.yaml` holds the reference's fact values as nested YAML, marked
`ILLUSTRATIVE`. `build` uses it when `--persona` is not given, so the replay can reproduce the
reference bytes; a deployed decoy must supply its own facts (`required_facts`).
