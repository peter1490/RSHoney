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
| `expansions` | `[{expr, value, step, off, len}]` placeholder values and where they are in `tx` |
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
| `persona` | `fact`, `transform` (`identity`, `lower`, `upper`, `first-label`, `first-label-upper`, `hex`, `hex-upper`, `base64`, `url-encoded`), `confirmed`, `alternatives` | write the persona fact through the transform (`confirmed`: seen to follow the fact across variants) |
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

`{schema, tool, corpus, reference: [capture ids], reference_ok, candidate: [{id, ref, variant, runs}], byte_parity: {passed, failed, total, ratio}, probes: [ProbeDiff], timing: [TimingClass], timing_passed}`

`ProbeDiff` = `{probe, route_class, passed, runs, checks: {<check>: {passed, findings}}, findings: [Finding]}`
with checks `structure`, `status-line`, `header-names`, `header-values`, `body`, `framing`,
`outcome`, `variables`. `Finding` = `{check, step?, run?, segment?, field?, message, expected?, actual?}`;
`expected`/`actual` are escaped excerpts from the first differing byte (`\r`, `\n`, `\xNN`).

`TimingClass` = `{class, reference_n, candidate_n, reference_median_us, candidate_median_us, ks_d?, p_value?, passed?}`;
`passed` is null when either side has fewer than `--timing-min-samples` (default 3) samples.
`timing_passed` is null when no class had a verdict.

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

## 5. Score — `rsh-lab/score@1`

`{schema, tool, verdict: pass|fail|incomplete, score, components: [{name, state, value?, threshold?, detail}], gate}`;
components `bytes`, `tools`, `timing`, `fingerprints`, `detectors`, `consistency`; `state` ∈
`passed`, `failed`, `not-measured`, `waived`. The gate passes only when nothing failed and
nothing required is unmeasured; `score` (0–100) is a weighted mean for trends only.

### Gate file (`rsh-lab score --gate gate.yaml`)

```yaml
byte_parity_min: 1.0
tool_parity_min: 1.0
waive: [fingerprints, detectors, consistency]   # measured elsewhere
weights: { bytes: 0.6, tools: 0.3, timing: 0.1 }
```
